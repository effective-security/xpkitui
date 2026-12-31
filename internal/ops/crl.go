package ops

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"
)

// ErrCRL is the cause when a CRL is not one a next CRL can follow, or the
// next one can not be made: the last CRL is of another CA, is not a
// complete CRL, has no number, or is dated after the clock.
var ErrCRL = errors.New("the CRL can not be signed")

const (
	// firstCRLNumber is the number of the first CRL of a CA.
	firstCRLNumber = 1

	// crlWait is how long a signature waits for the clock to pass the date
	// of the last CRL: the date of a CRL has seconds, and two CRLs that a
	// session signs in a row can fall into one. crlTries is how often the
	// clock is read for it.
	crlWait  = 2 * time.Second
	crlTries = 3

	// serialHex starts a serial number that is written in hex.
	serialHex = "0x"

	serialWarning     = "The serial number %s is given without a certificate: nothing shows that the CA signed a certificate with it."
	extensionsWarning = "An entry of the last CRL has an extension that is not its reason, which is kept: trustyca does not import such a CRL."
	cutCRLWarning     = "The CRL ends with the certificate of its CA, before the validity that was asked for."
)

// The extensions of a CRL and of its entries that are looked at (RFC 5280,
// 5.2 and 5.3).
var (
	oidAuthorityKeyID    = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidCRLNumber         = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidDeltaCRL          = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistPoint  = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidReasonCode        = asn1.ObjectIdentifier{2, 5, 29, 21}
	oidInvalidityDate    = asn1.ObjectIdentifier{2, 5, 29, 24}
	oidCertificateIssuer = asn1.ObjectIdentifier{2, 5, 29, 29}
)

// The codes of the reasons that are treated on their own.
const (
	reasonUnspecified   = 0
	reasonRemoveFromCRL = 8
)

// reasonNames are the reasons of RFC 5280, 5.3.1, by their code.
var reasonNames = map[int]string{
	reasonUnspecified:   ReasonUnspecified,
	1:                   "keyCompromise",
	2:                   "cACompromise",
	3:                   "affiliationChanged",
	4:                   "superseded",
	5:                   "cessationOfOperation",
	6:                   "certificateHold",
	reasonRemoveFromCRL: "removeFromCRL",
	9:                   "privilegeWithdrawn",
	10:                  "aACompromise",
}

// offeredReasons are the codes a certificate can be revoked with. A hold
// is not one: an entry is kept in every next CRL, so a hold would never
// end. The one of an attribute authority is none of a certificate.
var offeredReasons = []int{reasonUnspecified, 1, 2, 3, 4, 5, 9}

// RevocationReasons returns the names of the reasons a certificate can be
// revoked with, as RFC 5280 writes them.
func RevocationReasons() []string {
	out := make([]string, len(offeredReasons))
	for i, code := range offeredReasons {
		out[i] = reasonNames[code]
	}
	return out
}

// ReasonUnspecified is the reason of a certificate that is revoked without
// one.
const ReasonUnspecified = "unspecified"

// reasonCode returns the code of a reason; no reason is unspecified.
func reasonCode(name string) (int, error) {
	if name == "" {
		return reasonUnspecified, nil
	}
	for _, code := range offeredReasons {
		if reasonNames[code] == name {
			return code, nil
		}
	}
	return 0, errors.Errorf("%q is not a reason to revoke a certificate: one of %s", name, strings.Join(RevocationReasons(), ", "))
}

// CheckReason reports a text that is not a reason of RevocationReasons. No
// reason is unspecified.
func CheckReason(name string) error {
	_, err := reasonCode(name)
	return err
}

// ParseSerial reads the serial number of a certificate: decimal, as this
// program shows it, or hex after 0x, as openssl prints it.
func ParseSerial(text string) (*big.Int, error) {
	digits, base := text, 10
	if after, ok := strings.CutPrefix(strings.ToLower(text), serialHex); ok {
		digits, base = after, 16
	}
	serial, ok := new(big.Int).SetString(digits, base)
	if !ok || strings.ContainsAny(digits, "+-_") || serial.Sign() <= 0 {
		return nil, errors.Errorf("%q is not a serial number: decimal digits, or hex digits after %s", text, serialHex)
	}
	return serial, nil
}

// Revocation names a certificate a CRL revokes.
type Revocation struct {
	// Cert is the file with the certificate, which the CA has signed: the
	// first one of the file. Serial is its serial number (ParseSerial), for
	// a certificate that is not there. One of the two is set.
	Cert   string
	Serial string
	// Reason is one of RevocationReasons; empty is unspecified.
	Reason string
	// Date is when the certificate was revoked; the zero value is the date
	// of the CRL.
	Date time.Time
}

// SignCRLRequest asks for the next CRL of a CA, signed with its key. It
// has every entry of the last CRL and the certificates of Revoke.
type SignCRLRequest struct {
	// CACert is the file with the certificate of the CA.
	CACert string
	// CAKey is the file with the key of the CA, as in SignCSRRequest.
	CAKey string
	// Last is the file with the last CRL of the CA, in PEM or DER; empty
	// for the first one.
	Last string
	// Revoke are the certificates that are revoked since. A CRL without a
	// new entry only renews the last one.
	Revoke []Revocation
	// Valid is the time from the date of the CRL to its next update. A CRL
	// does not outlive the certificate of its CA.
	Valid time.Duration
	// Output is the prefix of the file that is written: the CRL with
	// ExtCRL.
	Output string
	// Force replaces the file when it exists.
	Force bool

	// Number is the number of the CRL, one more than the last. ReviewCRL
	// sets it.
	Number int64
	// Inputs has the SHA-256 of each file the request names, as the review
	// read it. ReviewCRL sets it.
	Inputs map[string]string
}

// clone returns a copy that shares nothing with req.
func (req *SignCRLRequest) clone() *SignCRLRequest {
	if req == nil {
		return nil
	}
	c := *req
	c.Revoke = slices.Clone(req.Revoke)
	c.Inputs = maps.Clone(req.Inputs)
	return &c
}

// sources are the files the request reads.
func (req *SignCRLRequest) sources() []source {
	files := []source{
		{
			path: req.CACert,
			role: roleCACert,
		},
		{
			path: req.CAKey,
			role: roleCAKey,
		},
		{
			path: req.Last,
			role: roleLastCRL,
		},
	}
	for _, rev := range req.Revoke {
		files = append(files, source{
			path: rev.Cert,
			role: roleRevoked,
		})
	}
	return files
}

// Operation names the operation.
func (req *SignCRLRequest) Operation() string {
	return opSignCRL
}

func (req *SignCRLRequest) canonical() any {
	if req == nil {
		return nil
	}
	return req
}

// Validate reports a request that can not be served. It needs no provider
// and reads no file.
func (req *SignCRLRequest) Validate() error {
	switch {
	case req == nil:
		return errors.New("invalid CRL request: nil")
	case req.CACert == "":
		return errors.New("the certificate of the CA is required")
	case req.CAKey == "":
		return errors.New("the key of the CA is required")
	case req.Valid < time.Second:
		return errors.New("the time to the next update of the CRL is required")
	}
	if err := checkText(req); err != nil {
		return err
	}
	for _, rev := range req.Revoke {
		if (rev.Cert == "") == (rev.Serial == "") {
			return errors.New("a certificate to revoke is named by its file or by its serial number")
		}
		if rev.Serial != "" {
			if _, err := ParseSerial(rev.Serial); err != nil {
				return err
			}
		}
		if err := CheckReason(rev.Reason); err != nil {
			return err
		}
	}
	return validatePrefix(req.Output)
}

// RevokedCert describes an entry of a CRL.
type RevokedCert struct {
	// Serial is the serial number in decimal.
	Serial string
	// Subject is the subject of the certificate, when its file is known; a
	// CRL has none.
	Subject string
	// Reason is the name of the reason.
	Reason string
	// Date is when the certificate was revoked; the zero value, in a
	// review, is the date of the CRL.
	Date time.Time
}

// CRLSummary describes a CRL.
type CRLSummary struct {
	// Issuer is the CA, and IKID its key identifier in hex.
	Issuer string
	IKID   string
	// Number is the number of the CRL in decimal; empty for none.
	Number string
	// ThisUpdate is the date of the CRL, and NextUpdate the date by which
	// the next one is there.
	ThisUpdate time.Time
	NextUpdate time.Time
	// Entries are the certificates it revokes, in its order.
	Entries []RevokedCert
}

// SummarizeCRL describes a CRL.
func SummarizeCRL(list *x509.RevocationList) CRLSummary {
	out := CRLSummary{
		Issuer:     certutil.NameToString(&list.Issuer),
		IKID:       hex.EncodeToString(list.AuthorityKeyId),
		ThisUpdate: list.ThisUpdate.UTC(),
		NextUpdate: list.NextUpdate.UTC(),
	}
	if list.Number != nil {
		out.Number = list.Number.String()
	}
	for _, entry := range list.RevokedCertificateEntries {
		out.Entries = append(out.Entries, revokedCert(entry))
	}
	return out
}

// revokedCert describes an entry of a CRL.
func revokedCert(entry x509.RevocationListEntry) RevokedCert {
	reason, ok := reasonNames[entry.ReasonCode]
	if !ok {
		reason = "reason " + big.NewInt(int64(entry.ReasonCode)).String()
	}
	return RevokedCert{
		Serial: entry.SerialNumber.String(),
		Reason: reason,
		Date:   entry.RevocationTime.UTC(),
	}
}

// CRLReview is what the operator approves before SignCRL.
type CRLReview struct {
	// Request is the request as it runs. The approval is for it.
	Request *SignCRLRequest
	// Digest is the digest of Request.
	Digest string
	// Issuer is the certificate of the CA, and Key its key.
	Issuer CertInfo
	Key    IssuerKey
	// Last describes the last CRL, whose entries are all kept; nil for the
	// first CRL. LastDigest is the SHA-256, in hex, of it in DER.
	Last       *CRLSummary
	LastDigest string
	// Revoked are the certificates that are revoked with this CRL.
	Revoked []RevokedCert
	// ThisUpdate and NextUpdate are the dates as they would be now.
	ThisUpdate time.Time
	NextUpdate time.Time
	// Writes are the files that are written.
	Writes []string
	// Warnings say what the operator should know before approving.
	Warnings []string
}

// SignCRLResult describes a CRL that was signed.
type SignCRLResult struct {
	// CRL describes the CRL.
	CRL CRLSummary
	// CRLFile is the file with the CRL; empty when it was not written.
	CRLFile string
	// PlainIssuer reports that the key of the CA was read from a file in
	// plain.
	PlainIssuer bool
}

// ParseCRL reads a CRL: one PEM block X509 CRL and nothing else, or DER.
func ParseCRL(data []byte) (*x509.RevocationList, error) {
	der := data
	if trimmed := bytes.TrimSpace(data); bytes.HasPrefix(trimmed, []byte(pemBegin)) {
		block, rest := pem.Decode(trimmed)
		if block == nil || block.Type != pemCRL {
			return nil, errors.Errorf("the PEM text has no %s", pemCRL)
		}
		if len(bytes.TrimSpace(rest)) > 0 {
			return nil, errors.New("the PEM text has more than the CRL")
		}
		der = block.Bytes
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to parse the CRL")
	}
	return list, nil
}

// CheckCRL reports a CRL that is not a complete CRL of a CA with a number
// a next one can follow: it is signed by the certificate of the CA, has
// no part of the revocations in another CRL (a delta CRL or a
// distribution point), and has nothing critical that is not known. Its
// dates are not looked at: the last CRL may have ended.
func CheckCRL(list *x509.RevocationList, ca *x509.Certificate) error {
	if !bytes.Equal(list.RawIssuer, ca.RawSubject) ||
		(len(list.AuthorityKeyId) > 0 && !bytes.Equal(list.AuthorityKeyId, ca.SubjectKeyId)) {
		return errors.Wrapf(ErrCRL, "the CRL is of another CA: %s", certutil.NameToString(&list.Issuer))
	}
	if err := list.CheckSignatureFrom(ca); err != nil {
		return errors.Wrapf(ErrCRL, "the CA did not sign the CRL: %v", err)
	}
	if list.Number == nil || list.Number.Sign() <= 0 || !list.Number.IsInt64() {
		return errors.Wrap(ErrCRL, "the CRL has no number that a next one can follow")
	}
	known := []asn1.ObjectIdentifier{oidAuthorityKeyID, oidCRLNumber}
	for _, ext := range list.Extensions {
		switch {
		case ext.Id.Equal(oidDeltaCRL):
			return errors.Wrap(ErrCRL, "the CRL is a delta CRL: a complete one is needed")
		case ext.Id.Equal(oidIssuingDistPoint):
			return errors.Wrap(ErrCRL, "the CRL is of a distribution point: a complete one is needed")
		case ext.Critical && !slices.ContainsFunc(known, ext.Id.Equal):
			return errors.Wrapf(ErrCRL, "the CRL has the critical extension %s, which is not known", ext.Id)
		}
	}
	for _, entry := range list.RevokedCertificateEntries {
		if err := checkEntry(entry); err != nil {
			return errors.Wrapf(ErrCRL, "the entry of %s: %v", entry.SerialNumber, err)
		}
	}
	return nil
}

// checkEntry reports an entry that does not belong in a complete CRL of
// the CA that signs it.
func checkEntry(entry x509.RevocationListEntry) error {
	if entry.ReasonCode == reasonRemoveFromCRL {
		return errors.New("it takes a certificate off the list, which a complete CRL has no entry for")
	}
	for _, ext := range entry.Extensions {
		switch {
		case ext.Id.Equal(oidCertificateIssuer):
			return errors.New("it is of a certificate of another CA")
		case ext.Critical && !ext.Id.Equal(oidReasonCode) && !ext.Id.Equal(oidInvalidityDate):
			return errors.Errorf("it has the critical extension %s, which is not known", ext.Id)
		}
	}
	return nil
}

// CheckCRLIssuer reports a certificate that is not the one of a CA that
// signs CRLs.
func CheckCRLIssuer(ca *x509.Certificate) error {
	switch {
	case !ca.IsCA:
		return errors.Wrap(ErrCRL, "the certificate is not the certificate of a CA")
	case ca.KeyUsage&x509.KeyUsageCRLSign == 0:
		return errors.Wrap(ErrCRL, `the certificate of the CA has no key usage "crl sign"`)
	case len(ca.SubjectKeyId) == 0:
		return errors.Wrap(ErrCRL, "the certificate of the CA has no subject key identifier, which its CRL names")
	}
	return nil
}

// CheckRevoked reports a certificate a CA can not revoke: it did not sign
// it, or it is its own.
func CheckRevoked(crt, ca *x509.Certificate) error {
	subject := certutil.NameToString(&crt.Subject)
	if bytes.Equal(crt.RawIssuer, crt.RawSubject) && crt.CheckSignatureFrom(crt) == nil {
		return errors.Wrapf(ErrCRL, "%q signed itself: no CA can revoke it", subject)
	}
	if !bytes.Equal(crt.RawIssuer, ca.RawSubject) {
		return errors.Wrapf(ErrCRL, "%q is a certificate of another CA: %s", subject, certutil.NameToString(&crt.Issuer))
	}
	if err := crt.CheckSignatureFrom(ca); err != nil {
		return errors.Wrapf(ErrCRL, "the CA did not sign %q: %v", subject, err)
	}
	return nil
}

// crlPlan is a CRL that is ready to be signed.
type crlPlan struct {
	ca *signingCA
	// last is the last CRL; nil for the first one.
	last   *x509.RevocationList
	number *big.Int
	// entries are the entries that are kept, and added the new ones: a
	// date that is zero is the date of the CRL.
	entries []x509.RevocationListEntry
	added   []x509.RevocationListEntry
	// subjects has the subjects of the new entries.
	subjects []string
}

// planCRL reads what a SignCRLRequest names and checks everything that can
// be checked before the key signs.
func (r *Runner) planCRL(ctx context.Context, in *inputs, req *SignCRLRequest) (*crlPlan, error) {
	ca, err := r.caOf(ctx, in, req.CACert, req.CAKey)
	if err != nil {
		return nil, err
	}
	if err := CheckCRLIssuer(ca.cert); err != nil {
		return nil, errors.WithMessagef(err, "%s", req.CACert)
	}
	plan := &crlPlan{
		ca:     ca,
		number: big.NewInt(firstCRLNumber),
	}
	revoked := make(map[string]bool)
	if req.Last != "" {
		data, err := in.read(req.Last)
		if err != nil {
			return nil, errors.WithMessage(err, roleLastCRL)
		}
		if plan.last, err = ParseCRL(data); err != nil {
			return nil, errors.WithMessagef(err, "%s", req.Last)
		}
		if err := CheckCRL(plan.last, ca.cert); err != nil {
			return nil, errors.WithMessagef(err, "%s", req.Last)
		}
		plan.number.Add(plan.last.Number, plan.number)
		if !plan.number.IsInt64() {
			return nil, errors.Wrap(ErrCRL, "the CRL has the last number there is")
		}
		plan.entries = KeptEntries(plan.last)
		for _, entry := range plan.entries {
			revoked[entry.SerialNumber.String()] = true
		}
	}
	for _, rev := range req.Revoke {
		entry, subject, err := revocation(in, rev, ca.cert)
		if err != nil {
			return nil, err
		}
		serial := entry.SerialNumber.String()
		if revoked[serial] {
			return nil, errors.Wrapf(ErrCRL, "the certificate %s is revoked already", serial)
		}
		revoked[serial] = true
		plan.added = append(plan.added, entry)
		plan.subjects = append(plan.subjects, subject)
	}

	output := req.Output + ExtCRL
	if err := keepSources([]string{output}, req.sources()...); err != nil {
		return nil, err
	}
	return plan, checkOutput(output, req.Force)
}

// KeptEntries returns the entries of a CRL as the next one has them: each
// with its date, its reason and the rest of its extensions.
func KeptEntries(list *x509.RevocationList) []x509.RevocationListEntry {
	var out []x509.RevocationListEntry
	for _, entry := range list.RevokedCertificateEntries {
		kept := x509.RevocationListEntry{
			SerialNumber:   entry.SerialNumber,
			RevocationTime: entry.RevocationTime,
			ReasonCode:     entry.ReasonCode,
		}
		kept.ExtraExtensions = KeptExtensions(entry)
		out = append(out, kept)
	}
	return out
}

// KeptExtensions returns the extensions of an entry of a CRL but its
// reason, which the library writes from ReasonCode.
func KeptExtensions(entry x509.RevocationListEntry) []pkix.Extension {
	var out []pkix.Extension
	for _, ext := range entry.Extensions {
		if !ext.Id.Equal(oidReasonCode) {
			out = append(out, ext)
		}
	}
	return out
}

// revocation returns the entry of a certificate that is revoked, and its
// subject when its file is known.
func revocation(in *inputs, rev Revocation, ca *x509.Certificate) (x509.RevocationListEntry, string, error) {
	var (
		entry   x509.RevocationListEntry
		subject string
		err     error
	)
	if rev.Cert == "" {
		if entry.SerialNumber, err = ParseSerial(rev.Serial); err != nil {
			return entry, "", err
		}
		if entry.SerialNumber.Cmp(ca.SerialNumber) == 0 && bytes.Equal(ca.RawIssuer, ca.RawSubject) {
			return entry, "", errors.Wrapf(ErrCRL, "%s is the serial number of the CA itself", entry.SerialNumber)
		}
	} else {
		data, err := in.read(rev.Cert)
		if err != nil {
			return entry, "", errors.WithMessage(err, roleRevoked)
		}
		crt, err := certutil.ParseFromPEM(data)
		if err != nil {
			return entry, "", errors.WithMessagef(err, "%s %s", roleRevoked, rev.Cert)
		}
		if err := CheckRevoked(crt, ca); err != nil {
			return entry, "", errors.WithMessagef(err, "%s", rev.Cert)
		}
		entry.SerialNumber = crt.SerialNumber
		subject = certutil.NameToString(&crt.Subject)
	}
	if entry.ReasonCode, err = reasonCode(rev.Reason); err != nil {
		return entry, "", err
	}
	// the zero value stays: it is the date of the CRL
	entry.RevocationTime = rev.Date.UTC().Truncate(time.Second)
	return entry, subject, nil
}

// dates returns the dates of the CRL at a time, and whether the
// certificate of the CA ends before the validity that was asked for.
func (plan *crlPlan) dates(now time.Time, valid time.Duration) (this, next time.Time, cut bool, err error) {
	this = now.UTC().Truncate(time.Second)
	end := plan.ca.cert.NotAfter.UTC()
	if !this.Before(end) || this.Before(plan.ca.cert.NotBefore) {
		return this, next, false, errors.Wrapf(ErrCRL, "the certificate of the CA is not valid at %s", this.Format(time.RFC3339))
	}
	for _, entry := range plan.added {
		if entry.RevocationTime.After(this) {
			return this, next, false, errors.Wrapf(ErrCRL, "the certificate %s is revoked from %s, which is later than the date of the CRL, %s",
				entry.SerialNumber, entry.RevocationTime.Format(time.RFC3339), this.Format(time.RFC3339))
		}
	}
	next = this.Add(valid).Truncate(time.Second)
	if next.After(end) {
		return this, end, true, nil
	}
	return this, next, false, nil
}

// behind returns how long the clock takes to pass the date of the last
// CRL; zero when it has. A clock that is far behind is an error: the date
// of the next CRL would be before the one of the last.
func (plan *crlPlan) behind(now time.Time) (time.Duration, error) {
	if plan.last == nil {
		return 0, nil
	}
	first := plan.last.ThisUpdate.Add(time.Second)
	wait := first.Sub(now)
	if wait <= 0 {
		return 0, nil
	}
	if wait > crlWait {
		return 0, errors.Wrapf(ErrCRL, "the last CRL is of %s, and the clock says %s",
			plan.last.ThisUpdate.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	return wait, nil
}

// crlTime returns the time the CRL is dated with, which is after the date
// of the last one: it waits for the next second when the last CRL is of
// this one.
func (r *Runner) crlTime(ctx context.Context, plan *crlPlan) (time.Time, error) {
	for range crlTries {
		now := r.now()
		wait, err := plan.behind(now)
		if err != nil || wait == 0 {
			return now, err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return now, errors.WithStack(ctx.Err())
		case <-timer.C:
		}
	}
	return time.Time{}, errors.Wrap(ErrCRL, "the clock does not pass the date of the last CRL")
}

// ReviewCRL reads what a SignCRLRequest names and returns what the
// operator approves: the CA and its key, the last CRL, what is revoked
// with this one, its number and its dates as they would be now, and the
// request with the digests of its files. The key signs nothing.
func (r *Runner) ReviewCRL(ctx context.Context, req *SignCRLRequest) (*CRLReview, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	in := reviewing()
	plan, err := r.planCRL(ctx, in, req)
	if err != nil {
		return nil, err
	}
	now := r.now()
	wait, err := plan.behind(now)
	if err != nil {
		return nil, err
	}
	this, next, cut, err := plan.dates(now.Add(wait), req.Valid)
	if err != nil {
		return nil, err
	}

	reviewed := req.clone()
	reviewed.Number = plan.number.Int64()
	reviewed.Inputs = in.seen
	review := &CRLReview{
		Request:    reviewed,
		Digest:     Digest(reviewed),
		Issuer:     certInfo(plan.ca.cert),
		Key:        plan.ca.key,
		ThisUpdate: this,
		NextUpdate: next,
		Writes:     outputs(req.Output, ExtCRL),
	}
	if slices.ContainsFunc(plan.entries, func(e x509.RevocationListEntry) bool { return len(e.ExtraExtensions) > 0 }) {
		review.Warnings = append(review.Warnings, extensionsWarning)
	}
	if plan.last != nil {
		last := SummarizeCRL(plan.last)
		review.Last, review.LastDigest = &last, sha256Hex(plan.last.Raw)
	}
	for i, entry := range plan.added {
		info := revokedCert(entry)
		info.Subject = plan.subjects[i]
		review.Revoked = append(review.Revoked, info)
		if req.Revoke[i].Cert == "" {
			review.Warnings = append(review.Warnings, fmt.Sprintf(serialWarning, info.Serial))
		}
	}
	if plan.ca.key.Plain {
		review.Warnings = append(review.Warnings, plainIssuerWarning)
	}
	if cut {
		review.Warnings = append(review.Warnings, cutCRLWarning)
	}
	return review, nil
}

// SignCRL signs the next CRL of a CA with its key and writes it. It fails
// with ErrNotApproved unless a is the approval of req, and with
// ErrNotReviewed or ErrInputChanged when req is not what ReviewCRL
// returned for the files as they are now.
//
// The number is one more than the last and the date is later, whatever the
// clock says: it fails with ErrCRL when that can not be. When the CRL was
// signed and its file could not be written, the result describes the CRL
// and is returned with the error.
func (r *Runner) SignCRL(ctx context.Context, req *SignCRLRequest, a Approval) (*SignCRLResult, error) {
	req = req.clone()
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if err := a.spend(req); err != nil {
		return nil, err
	}
	plan, err := r.planCRL(ctx, pinned(req.Inputs), req)
	if err != nil {
		return nil, err
	}
	if req.Number != plan.number.Int64() {
		return nil, errors.Wrapf(ErrNotReviewed, "the number of the CRL is %s", plan.number)
	}
	if err := probe(filepath.Dir(req.Output)); err != nil {
		return nil, err
	}
	now, err := r.crlTime(ctx, plan)
	if err != nil {
		return nil, err
	}
	this, next, _, err := plan.dates(now, req.Valid)
	if err != nil {
		return nil, err
	}
	template := &x509.RevocationList{
		SignatureAlgorithm:        csr.DefaultSigAlgo(plan.ca.signer),
		Number:                    plan.number,
		ThisUpdate:                this,
		NextUpdate:                next,
		RevokedCertificateEntries: slices.Clone(plan.entries),
	}
	for _, entry := range plan.added {
		if entry.RevocationTime.IsZero() {
			entry.RevocationTime = this
		}
		template.RevokedCertificateEntries = append(template.RevokedCertificateEntries, entry)
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, plan.ca.cert, cryptoprov.BindContext(ctx, plan.ca.signer))
	if err != nil {
		return nil, errors.WithMessage(err, "sign the CRL")
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, errors.WithMessage(err, "the CRL that was signed")
	}
	if err := CheckCRL(list, plan.ca.cert); err != nil {
		return nil, errors.WithMessage(err, "the CRL that was signed")
	}

	// from here on the CRL exists
	res := &SignCRLResult{
		CRL:         SummarizeCRL(list),
		PlainIssuer: plan.ca.key.Plain,
	}
	logger.KV(xlog.NOTICE,
		"status", "signed_crl",
		"issuer", res.CRL.Issuer,
		"number", res.CRL.Number,
		"entries", len(res.CRL.Entries),
		"key", plan.ca.key.ID,
	)
	if err := writePublic(req.Output+ExtCRL, EncodeCRL(der), req.Force); err != nil {
		return res, errors.WithMessagef(err, "the CRL %s was signed, but its file was not written", res.CRL.Number)
	}
	res.CRLFile = req.Output + ExtCRL
	return res, nil
}

// EncodeCRL returns a CRL in DER as the one PEM block a file has.
func EncodeCRL(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemCRL,
		Bytes: der,
	})
}

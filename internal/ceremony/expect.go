package ceremony

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/oid"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// ErrNotRehearsed is a plan without a rehearsal that applies to it: it
// was not rehearsed, or it changed since.
var ErrNotRehearsed = errors.New("the plan was not rehearsed")

const (
	// RehearsalFolder is the folder of the rehearsals in an output folder,
	// where each plan has one of its name (RehearsalPath), and ExpectFile
	// and DigestFile are its files beside the certificates.
	RehearsalFolder = "rehearsal"
	ExpectFile      = "expect.json"
	DigestFile      = "plan.digest"
	// ExpectVersion is the version of the content of ExpectFile.
	ExpectVersion = 1

	// LifetimeOfIssuer is the lifetime of a certificate that ends when
	// its issuer ends.
	LifetimeOfIssuer = "until its issuer ends"

	// checkRehearsal is the check that a result is what the rehearsal made.
	checkRehearsal = "rehearsal"
)

// Expect is what a rehearsal made, which the sessions of the plan must
// make again (ExpectFile): for each root, request, signing and CRL of the
// plan, its request, its certificate or its CRL without a key, a serial
// number or a date.
type Expect struct {
	// Version is ExpectVersion.
	Version int `json:"version"`
	// Plan is the name of the plan, and PlanDigest the plan digest of
	// what was rehearsed.
	Plan       string `json:"plan"`
	PlanDigest string `json:"plan_digest"`
	// Entries are the roots, the requests, the signings and the CRLs, in
	// the order of the plan.
	Entries []Expectation `json:"entries"`
}

// Expectation is what the rehearsal made of an entry of the plan: the
// request of a root or a request, the certificate of a root or a signing,
// the CRL of a CRL.
type Expectation struct {
	// ID and Kind are the ID and the kind of the entry.
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Request and Certificate are what the entry made.
	Request     *RequestShape `json:"request,omitempty"`
	Certificate *CertShape    `json:"certificate,omitempty"`
	CRL         *CRLShape     `json:"crl,omitempty"`
}

// KeyShape is the kind of a key: its algorithm and size.
type KeyShape struct {
	Algorithm string `json:"algorithm"`
	Size      int    `json:"size"`
}

// ExtensionShape is an extension: its identifier and criticality.
type ExtensionShape struct {
	ID       string `json:"id"`
	Critical bool   `json:"critical,omitempty"`
}

// RequestShape is a certificate request without its key: what its
// profile made of it.
type RequestShape struct {
	Subject    string           `json:"subject"`
	Key        KeyShape         `json:"key"`
	Names      []string         `json:"names,omitempty"`
	Extensions []ExtensionShape `json:"extensions,omitempty"`
}

// CertShape is a certificate without its key, serial number and dates:
// what its profiles made of it. Lifetime is the time from its start to
// its end, which a session made on another day has too, or
// LifetimeOfIssuer for a certificate that ends with its issuer: the
// library cuts the validity there, and the time to that end depends on
// the day it is signed.
type CertShape struct {
	Subject string   `json:"subject"`
	Issuer  string   `json:"issuer"`
	Key     KeyShape `json:"key"`
	CA      bool     `json:"ca"`
	// PathLength is the path length of a CA; nil for no limit.
	PathLength  *int             `json:"path_length,omitempty"`
	KeyUsage    []string         `json:"key_usage,omitempty"`
	ExtKeyUsage []string         `json:"ext_key_usage,omitempty"`
	Names       []string         `json:"names,omitempty"`
	Extensions  []ExtensionShape `json:"extensions,omitempty"`
	Lifetime    string           `json:"lifetime"`
}

// CRLShape is a CRL without its serial numbers and its dates. Lifetime is
// the time to its next update, or LifetimeOfIssuer for a CRL that ends with
// the certificate of its CA.
type CRLShape struct {
	Issuer string `json:"issuer"`
	Number string `json:"number"`
	// Revoked has the reason of each entry, in the order of the CRL.
	Revoked    []string         `json:"revoked,omitempty"`
	Extensions []ExtensionShape `json:"extensions,omitempty"`
	Lifetime   string           `json:"lifetime"`
}

// crlShape describes a CRL, and ca the certificate of its CA.
func crlShape(list *x509.RevocationList, ca *x509.Certificate) *CRLShape {
	info := ops.SummarizeCRL(list)
	shape := &CRLShape{
		Issuer:     info.Issuer,
		Number:     info.Number,
		Extensions: extensionShapes(list.Extensions),
		Lifetime:   list.NextUpdate.Sub(list.ThisUpdate).String(),
	}
	if !list.NextUpdate.Before(ca.NotAfter) {
		shape.Lifetime = LifetimeOfIssuer
	}
	for _, entry := range info.Entries {
		shape.Revoked = append(shape.Revoked, entry.Reason)
	}
	return shape
}

// keyShape describes a public key.
func keyShape(pub any) KeyShape {
	info, err := certutil.NewKeyInfo(pub)
	if err != nil {
		return KeyShape{
			Algorithm: fmt.Sprintf("%T", pub),
		}
	}
	return KeyShape{
		Algorithm: info.Type,
		Size:      info.KeySize,
	}
}

// extensionShapes lists extensions in the order they have.
func extensionShapes(list []pkix.Extension) []ExtensionShape {
	var out []ExtensionShape
	for _, ext := range list {
		out = append(out, ExtensionShape{
			ID:       ext.Id.String(),
			Critical: ext.Critical,
		})
	}
	return out
}

// requestShape describes a certificate request.
func requestShape(req *x509.CertificateRequest) *RequestShape {
	return &RequestShape{
		Subject:    certutil.NameToString(&req.Subject),
		Key:        keyShape(req.PublicKey),
		Names:      sanNames(req.DNSNames, req.IPAddresses, req.URIs, req.EmailAddresses),
		Extensions: extensionShapes(req.Extensions),
	}
}

// certShape describes a certificate, and issuer the certificate that
// signed it; nil for a root.
func certShape(crt, issuer *x509.Certificate) *CertShape {
	shape := &CertShape{
		Subject:     certutil.NameToString(&crt.Subject),
		Issuer:      certutil.NameToString(&crt.Issuer),
		Key:         keyShape(crt.PublicKey),
		CA:          crt.IsCA,
		KeyUsage:    oid.KeyUsages(crt.KeyUsage),
		ExtKeyUsage: oid.ExtKeyUsages(crt.ExtKeyUsage...),
		Names:       sanNames(crt.DNSNames, crt.IPAddresses, crt.URIs, crt.EmailAddresses),
		Extensions:  extensionShapes(crt.Extensions),
		Lifetime:    crt.NotAfter.Sub(crt.NotBefore).String(),
	}
	if issuer != nil && !crt.NotAfter.Before(issuer.NotAfter) {
		shape.Lifetime = LifetimeOfIssuer
	}
	for _, id := range crt.UnknownExtKeyUsage {
		shape.ExtKeyUsage = append(shape.ExtKeyUsage, id.String())
	}
	if crt.IsCA && (crt.MaxPathLen > 0 || crt.MaxPathLenZero) {
		n := crt.MaxPathLen
		shape.PathLength = &n
	}
	return shape
}

// sanNames returns subject alternative names as text, in the order DNS,
// IP, URI, email.
func sanNames[IP, URI fmt.Stringer](dns []string, ips []IP, uris []URI, emails []string) []string {
	out := slices.Clone(dns)
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	for _, uri := range uris {
		out = append(out, uri.String())
	}
	return append(out, emails...)
}

// differences lists the fields of two shapes that differ, by their names
// in ExpectFile: "subject: rehearsed `a`, made `b`".
func differences(want, got any) []string {
	return changes(want, got, "rehearsed", "made")
}

// changes lists the fields of two shapes that differ, by their names in
// ExpectFile, with the words of the one before and of the one after:
// "subject: was `a`, is `b`".
func changes(want, got any, before, after string) []string {
	fields := func(v any) map[string]json.RawMessage {
		out := map[string]json.RawMessage{}
		data, err := json.Marshal(v)
		if err == nil {
			_ = json.Unmarshal(data, &out)
		}
		return out
	}
	w, g := fields(want), fields(got)
	var names []string
	for name := range w {
		names = append(names, name)
	}
	for name := range g {
		if _, ok := w[name]; !ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var out []string
	shown := func(v json.RawMessage) string {
		if v == nil {
			return "nothing"
		}
		return "`" + string(v) + "`"
	}
	for _, name := range names {
		if !bytes.Equal(w[name], g[name]) {
			out = append(out, fmt.Sprintf("%s: %s %s, %s %s", name, before, shown(w[name]), after, shown(g[name])))
		}
	}
	return out
}

// parseExpect reads ExpectFile and checks that it is the rehearsal of the
// plan of a report, with an entry for each root, request, signing and CRL.
func parseExpect(data []byte, r *Report) (*Expect, error) {
	if r == nil || r.Plan == nil || r.Digest == "" {
		return nil, errors.Wrap(ErrPlanBlocked, "the plan was not read")
	}
	e, err := decodeExpect(data)
	if err != nil {
		return nil, err
	}
	switch {
	case e.Plan != r.Plan.Name:
		return nil, errors.Wrapf(ErrNotRehearsed, "the rehearsal is of the plan %q", e.Plan)
	case e.PlanDigest != r.Digest:
		return nil, errors.Wrapf(ErrNotRehearsed, "the plan changed since its rehearsal: the plan digest was %s, and it is %s",
			e.PlanDigest, r.Digest)
	}
	for _, en := range r.Plan.entries() {
		if en.kind == KindBundle {
			continue
		}
		want := expected(e, en.id, en.kind)
		switch {
		case want == nil:
			return nil, errors.Wrapf(ErrNotRehearsed, "the rehearsal has no %s %q", en.kind, en.id)
		case (en.kind == KindRoot || en.kind == KindRequest) && want.Request == nil,
			(en.kind == KindRoot || en.kind == KindSigning) && want.Certificate == nil,
			en.kind == KindCRL && want.CRL == nil:
			return nil, errors.Wrapf(ErrNotRehearsed, "the rehearsal of %s %q is not whole", en.kind, en.id)
		}
	}
	return e, nil
}

// decodeExpect reads ExpectFile of any plan: one value of the version
// this program reads, with no field it does not know.
func decodeExpect(data []byte) (*Expect, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var e Expect
	if err := dec.Decode(&e); err != nil {
		return nil, errors.Wrapf(ErrNotRehearsed, "%s cannot be read: %s", ExpectFile, err.Error())
	}
	// one value, and nothing after it but white space
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.Wrapf(ErrNotRehearsed, "%s has more than one value", ExpectFile)
	}
	if e.Version != ExpectVersion {
		return nil, errors.Wrapf(ErrNotRehearsed, "%s has the version %d, and %d is read", ExpectFile, e.Version, ExpectVersion)
	}
	return &e, nil
}

// expected returns the expectation of an entry; nil when there is none.
func expected(e *Expect, id, kind string) *Expectation {
	if e == nil {
		return nil
	}
	at := slices.IndexFunc(e.Entries, func(x Expectation) bool { return x.ID == id && x.Kind == kind })
	if at < 0 {
		return nil
	}
	return &e.Entries[at]
}

// rehearsalCheck compares what a step made with what its rehearsal made:
// the request, the certificate, or both; issuerFile is the certificate of
// the issuer of a signing, empty for a root. Nothing when the plan was not
// rehearsed.
func (c *core) rehearsalCheck(st *stepState, requestFile, certFile, issuerFile string) []evidence.Check {
	if c.expect == nil {
		return nil
	}
	want := expected(c.expect, st.ID, st.Kind)
	if want == nil {
		return []evidence.Check{passed(checkRehearsal, errors.Errorf("the rehearsal has no %s %q", st.Kind, st.ID), "")}
	}
	var diff []string
	if requestFile != "" {
		req, err := readRequest(requestFile)
		if err != nil {
			return []evidence.Check{passed(checkRehearsal, err, "")}
		}
		for _, d := range differences(want.Request, requestShape(req)) {
			diff = append(diff, "request "+d)
		}
	}
	if certFile != "" {
		crt, _, err := readCert(certFile)
		var issuer *x509.Certificate
		if err == nil && issuerFile != "" {
			issuer, _, err = readCert(issuerFile)
		}
		if err != nil {
			return []evidence.Check{passed(checkRehearsal, err, "")}
		}
		for _, d := range differences(want.Certificate, certShape(crt, issuer)) {
			diff = append(diff, "certificate "+d)
		}
	}
	return []evidence.Check{asRehearsed(diff)}
}

// asRehearsed is the check of a result with what differs from the
// rehearsal.
func asRehearsed(diff []string) evidence.Check {
	var err error
	if len(diff) > 0 {
		err = errors.Newf("not as rehearsed: %s", strings.Join(diff, "; "))
	}
	return passed(checkRehearsal, err, "as rehearsed")
}

// crlRehearsalCheck is rehearsalCheck of a CRL, with the certificate of its
// CA.
func (c *core) crlRehearsalCheck(st *stepState, list *x509.RevocationList, caFile string) []evidence.Check {
	if c.expect == nil {
		return nil
	}
	want := expected(c.expect, st.ID, st.Kind)
	if want == nil {
		return []evidence.Check{passed(checkRehearsal, errors.Errorf("the rehearsal has no %s %q", st.Kind, st.ID), "")}
	}
	ca, _, err := readCert(caFile)
	if err != nil {
		return []evidence.Check{passed(checkRehearsal, err, "")}
	}
	var diff []string
	for _, d := range differences(want.CRL, crlShape(list, ca)) {
		diff = append(diff, "CRL "+d)
	}
	return []evidence.Check{asRehearsed(diff)}
}

// ReadRehearsal returns ExpectFile of the rehearsal of the plan of a
// report in an output folder, as a session takes it (Options.Rehearsal). It
// is ErrNotRehearsed when the plan has no rehearsal there, or when the plan
// changed since: its digest is not the one of the plan that was rehearsed.
// The folder of the rehearsal is read through the output folder: a link that
// leads out of it is not followed.
func ReadRehearsal(r *Report, output string) ([]byte, error) {
	if r == nil || r.Plan == nil || r.Digest == "" {
		return nil, errors.Wrap(ErrPlanBlocked, "the plan was not read")
	}
	dir := rehearsalDir(r)
	if output == "" || dir == "" {
		return nil, errors.Wrap(ErrNotRehearsed, "there is no output folder with a rehearsal")
	}
	root, err := openOutput(output)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errors.Wrapf(ErrNotRehearsed, "there is no output folder %s", output)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	read := func(name string) ([]byte, error) {
		data, err := pkiconf.ReadFileIn(root, path.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errors.Wrapf(ErrNotRehearsed, "%s has no %s", output, path.Join(dir, name))
		}
		return data, errors.WithMessagef(err, "read %s", path.Join(dir, name))
	}
	digest, err := read(DigestFile)
	if err != nil {
		return nil, err
	}
	if got := strings.TrimSpace(string(digest)); got != r.Digest {
		return nil, errors.Wrapf(ErrNotRehearsed, "the plan changed since its rehearsal: the plan digest was %s, and it is %s",
			cmp.Or(got, "empty"), r.Digest)
	}
	data, err := read(ExpectFile)
	if err != nil {
		return nil, err
	}
	if _, err := parseExpect(data, r); err != nil {
		return nil, err
	}
	return data, nil
}

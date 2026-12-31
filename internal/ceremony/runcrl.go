package ceremony

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"slices"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
)

// crlFile returns the last CRL a CRL of the plan names: made by this
// session, taken from an earlier one, or a file of the plan; empty for
// none.
func (s *SigningSession) crlFile(last string) (string, error) {
	switch {
	case last == "":
		return "", nil
	case !isEntryID(last):
		return s.planFile(last)
	case slices.ContainsFunc(s.steps, func(st *stepState) bool { return st.ID == last && st.Kind == kindCRL }):
		return s.output(evidence.OutFolder, last) + ops.ExtCRL, nil
	}
	return s.output(evidence.InFolder, last) + ops.ExtCRL, nil
}

// reviewCRL returns the review of the next CRL of a CA.
func (s *SigningSession) reviewCRL(ctx context.Context, st *stepState) (*ops.CRLReview, error) {
	c := s.plan.CRLs[st.entry.index]
	valid, err := time.ParseDuration(c.Valid)
	if err != nil {
		return nil, errors.WithMessagef(err, "%s of %s", keyValid, st.ID)
	}
	req := &ops.SignCRLRequest{
		Valid:  valid,
		Output: s.output(evidence.OutFolder, st.ID),
		Force:  st.Attempts > 0,
	}
	if req.CACert, req.CAKey, err = s.issuerFiles(c.Issuer); err != nil {
		return nil, err
	}
	if err := s.checkPlainKey(req.CAKey); err != nil {
		return nil, err
	}
	if req.Last, err = s.crlFile(c.Last); err != nil {
		return nil, err
	}
	for _, r := range c.Revoke {
		rev := ops.Revocation{
			Serial: r.Serial,
			Reason: r.Reason,
		}
		if rev.Date, err = revokedAt(r.Date); err != nil {
			return nil, errors.WithMessagef(err, "%s of %s", keyDate, st.ID)
		}
		switch {
		case r.Cert == "":
		case isEntryID(r.Cert):
			rev.Cert = s.certFile(r.Cert)
		default:
			if rev.Cert, err = s.planFile(r.Cert); err != nil {
				return nil, err
			}
		}
		req.Revoke = append(req.Revoke, rev)
	}
	review, err := s.runner.ReviewCRL(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := s.samePlainKeys(review.Request.Inputs); err != nil {
		return nil, err
	}
	return review, nil
}

// runCRL signs the CRL of an approved review and checks it.
func (s *SigningSession) runCRL(ctx context.Context, st *stepState, review *Review, a ops.Approval) (*Result, error) {
	rev := review.CRL
	if err := s.approve(st, review, signingKey(rev.Key), a); err != nil {
		return nil, err
	}
	res := &Result{}
	if err := s.at(PointRun); err != nil {
		return res, s.fail(st, res, err)
	}
	out, err := s.runner.SignCRL(ctx, rev.Request, a)
	if out != nil {
		err = errors.Join(err, s.addFile(st, res, out.CRLFile, false))
	}
	if err != nil {
		return res, s.fail(st, res, err)
	}

	list, checks := crlChecks(rev.Request, out.CRLFile)
	if list != nil {
		checks = append(checks, s.crlRehearsalCheck(st, list, rev.Request.CACert)...)
	}
	if err := s.checks(st, res, checks); err != nil {
		return res, s.fail(st, res, err)
	}
	f := evidence.StepFinish{
		Subject: certutil.NameToString(&list.Issuer),
		SHA256:  fingerprint(list.Raw),
		CRL: &evidence.CRLMade{
			Number:     list.Number.String(),
			Entries:    len(list.RevokedCertificateEntries),
			ThisUpdate: list.ThisUpdate.UTC(),
			NextUpdate: list.NextUpdate.UTC(),
		},
	}
	if err := s.finish(st, res, f); err != nil {
		return res, s.fail(st, res, err)
	}
	return res, nil
}

// readCRL returns the CRL of a file.
func readCRL(name string) (*x509.RevocationList, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, errors.WithMessage(err, "read the CRL")
	}
	return ops.ParseCRL(data)
}

// crlChecks are the checks of a CRL that was made: it is a complete CRL
// signed by the key of its CA, it follows the last one, and it has every
// entry of the last one and the new ones.
func crlChecks(req *ops.SignCRLRequest, file string) (*x509.RevocationList, []evidence.Check) {
	list, err := readCRL(file)
	details := ""
	if err == nil {
		details = "sha256 " + fingerprint(list.Raw)
	}
	checks := []evidence.Check{passed(checkCRL, err, details)}
	if err != nil {
		return nil, checks
	}

	ca, _, err := readCert(req.CACert)
	if err == nil {
		err = ops.CheckCRL(list, ca)
	}
	checks = append(checks, passed(checkCRLSigned, err, "the CRL is complete, and signed by the key of its CA"))
	if err != nil {
		return nil, checks
	}

	last := &x509.RevocationList{
		Number: new(big.Int),
	}
	details = "the first CRL of its CA: number " + list.Number.String()
	if req.Last != "" {
		if last, err = readCRL(req.Last); err != nil {
			return nil, append(checks, passed(checkCRLFollows, err, ""))
		}
		details = "number " + list.Number.String() + ", after " + last.Number.String()
	}
	switch want := new(big.Int).Add(last.Number, big.NewInt(1)); {
	case list.Number.Cmp(want) != 0:
		err = errors.Errorf("the CRL has the number %s, and %s is the next one", list.Number, want)
	case !list.ThisUpdate.After(last.ThisUpdate):
		err = errors.New("the CRL is not newer than the last one")
	case !list.NextUpdate.After(list.ThisUpdate):
		err = errors.New("the CRL ends when it starts")
	}
	checks = append(checks, passed(checkCRLFollows, err, details))

	return list, append(checks, passed(checkCRLEntries, crlEntries(req, last, list),
		"every entry of the last CRL, and the certificates to revoke"))
}

// crlEntries reports a CRL that does not have the entries of the last one,
// as they were, and one for each certificate that was to be revoked.
func crlEntries(req *ops.SignCRLRequest, last, list *x509.RevocationList) error {
	kept := last.RevokedCertificateEntries
	if got, want := len(list.RevokedCertificateEntries), len(kept)+len(req.Revoke); got != want {
		return errors.Errorf("the CRL has %d entries, and %d were to be in it", got, want)
	}
	for i, entry := range kept {
		got := list.RevokedCertificateEntries[i]
		if got.SerialNumber.Cmp(entry.SerialNumber) != 0 || got.ReasonCode != entry.ReasonCode ||
			!got.RevocationTime.Equal(entry.RevocationTime) || !sameExtensions(got, entry) {
			return errors.Errorf("the entry of %s is not as it was in the last CRL", entry.SerialNumber)
		}
	}
	for i, rev := range req.Revoke {
		var serial *big.Int
		var err error
		if rev.Cert == "" {
			serial, err = ops.ParseSerial(rev.Serial)
		} else {
			var crt *x509.Certificate
			if crt, _, err = readCert(rev.Cert); err == nil {
				serial = crt.SerialNumber
			}
		}
		if err != nil {
			return err
		}
		got := ops.SummarizeCRL(list).Entries[len(kept)+i]
		if got.Serial != serial.String() {
			return errors.Errorf("the CRL revokes %s in the place of %s", got.Serial, serial)
		}
		date := rev.Date
		if date.IsZero() {
			date = list.ThisUpdate
		}
		if reason := cmp.Or(rev.Reason, ops.ReasonUnspecified); got.Reason != reason || !got.Date.Equal(date) {
			return errors.Errorf("the CRL revokes %s for %s from %s, and not for %s from %s", serial,
				got.Reason, got.Date.Format(time.RFC3339), reason, date.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

// sameExtensions reports whether an entry has the extensions of another,
// but the reason, which is compared as a value.
func sameExtensions(a, b x509.RevocationListEntry) bool {
	one, other := ops.KeptExtensions(a), ops.KeptExtensions(b)
	return slices.EqualFunc(one, other, func(x, y pkix.Extension) bool {
		return x.Id.Equal(y.Id) && x.Critical == y.Critical && bytes.Equal(x.Value, y.Value)
	})
}

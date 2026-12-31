package ceremony

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// planCRLs are the CRLs of the plan of the engine: the first of the root,
// the one after it, which revokes l1, and the first of l1.
const planCRLs = `crls:
  - id: root_crl_1
    issuer: root
    valid: 4380h
  - id: root_crl_2
    issuer: root
    last: root_crl_1
    valid: 4380h
    revoke:
      - cert: l1
        reason: superseded
  - id: l1_crl
    issuer: l1
    valid: 4380h
    revoke:
      - serial: "0x1f"
        date: 2026-01-31
`

// relint checks the plan of an engine again after a change of its files.
func (e *engine) relint() {
	e.t.Helper()
	var err error
	e.report, err = Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(e.t, err)
	require.False(e.t, e.report.BlocksSession(), text(e.report.Findings))
}

// withCRLs adds planCRLs to the plan of an engine.
func (e *engine) withCRLs() {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(e.planDir, PlanFile))
	require.NoError(e.t, err)
	e.write(PlanFile, string(data)+planCRLs)
	e.relint()
}

// importer takes CRLs as trustyca does (ca.ParseCrl and ca.UpstreamCrl,
// behind CA.ImportCrl), for the CA it is made with.
type importer struct {
	ca     *x509.Certificate
	stored *x509.RevocationList
}

// take is the import of one CRL.
func (i *importer) take(data []byte, now time.Time) error {
	const maxSize, clockSkew = 2 << 20, 5 * time.Minute
	block, rest := pem.Decode(data)
	if len(data) > maxSize || block == nil || block.Type != "X509 CRL" || len(bytes.TrimSpace(rest)) > 0 {
		return errors.New("not one PEM block X509 CRL")
	}
	list, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(list.AuthorityKeyId, i.ca.SubjectKeyId) || !bytes.Equal(list.RawIssuer, i.ca.RawSubject) {
		return errors.New("the CRL is of another CA")
	}
	if err := list.CheckSignatureFrom(i.ca); err != nil {
		return err
	}
	for _, ext := range list.Extensions {
		// the authority key identifier and the number
		if id := ext.Id.String(); ext.Critical || (id != "2.5.29.35" && id != "2.5.29.20") {
			return errors.Newf("the CRL has the extension %s", id)
		}
	}
	for _, entry := range list.RevokedCertificateEntries {
		for _, ext := range entry.Extensions {
			if ext.Critical || ext.Id.String() != "2.5.29.21" {
				return errors.Newf("an entry has the extension %s", ext.Id)
			}
		}
		if entry.ReasonCode == 8 {
			return errors.New("an entry is of a delta CRL")
		}
	}
	switch {
	case list.Number == nil || list.Number.Sign() <= 0 || list.Number.Cmp(big.NewInt(math.MaxInt64)) > 0:
		return errors.New("the number cannot be stored")
	case list.ThisUpdate.After(now.Add(clockSkew)), !list.NextUpdate.After(now), !list.NextUpdate.After(list.ThisUpdate):
		return errors.New("the CRL is not valid")
	case i.stored != nil && (list.Number.Cmp(i.stored.Number) <= 0 || list.ThisUpdate.Before(i.stored.ThisUpdate)):
		return errors.New("the CRL is not newer")
	}
	i.stored = list
	return nil
}

// TestRehearseCRLs rehearses the first CRL of the root and a second one
// that revokes a certificate: the second has the higher number, a newer
// date and the entries of the first, and trustyca takes both in order.
func TestRehearseCRLs(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.withCRLs()
	out := e.rehearse()
	require.Len(t, out.CRLs, 3)

	read := func(name string) []byte {
		data, err := os.ReadFile(name)
		require.NoError(t, err)
		return data
	}
	root := cert(t, out.Certificates[0])[0]
	l1 := cert(t, out.Certificates[1])[0]
	one, err := ops.ParseCRL(read(out.CRLs[0]))
	require.NoError(t, err)
	two, err := ops.ParseCRL(read(out.CRLs[1]))
	require.NoError(t, err)
	assert.Equal(t, "1", one.Number.String())
	assert.Empty(t, one.RevokedCertificateEntries)
	assert.Equal(t, "2", two.Number.String())
	assert.True(t, two.ThisUpdate.After(one.ThisUpdate))
	require.Len(t, two.RevokedCertificateEntries, 1)
	assert.Equal(t, l1.SerialNumber, two.RevokedCertificateEntries[0].SerialNumber)

	imp := &importer{ca: root}
	require.NoError(t, imp.take(read(out.CRLs[0]), time.Now()))
	require.NoError(t, imp.take(read(out.CRLs[1]), time.Now()))
	require.Error(t, imp.take(read(out.CRLs[0]), time.Now()), "the first after the second")
	require.Error(t, imp.take(read(out.CRLs[2]), time.Now()), "of another CA")
	require.NoError(t, (&importer{ca: l1}).take(read(out.CRLs[2]), time.Now()))

	// what the rehearsal expects of the ceremony has no serial and no date
	var shape *CRLShape
	for _, x := range out.Expect.Entries {
		if x.ID == "root_crl_2" {
			shape = x.CRL
			assert.Equal(t, KindCRL, x.Kind)
			assert.Nil(t, x.Certificate)
		}
	}
	require.NotNil(t, shape)
	assert.Equal(t, "2", shape.Number)
	assert.Equal(t, []string{"superseded"}, shape.Revoked)
	assert.Equal(t, "4380h0m0s", shape.Lifetime)

	// it is found again, and another one replaces it
	found, err := FindRehearsal(e.report, e.output)
	require.NoError(t, err)
	assert.Equal(t, out.CRLs[1], found.CRLs["root_crl_2"])
	assert.NotContains(t, found.Certificates, "root_crl_2")
	again := e.rehearse()
	assert.Empty(t, CompareRehearsals(out.Expect, again.Expect))
}

// TestCRLSession runs the CRLs as steps of a signing session, as rehearsed,
// and verifies the evidence.
func TestCRLSession(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.withCRLs()
	e.rehearse()
	data, err := ReadRehearsal(e.report, e.output)
	require.NoError(t, err)
	expect, err := parseExpect(data, e.report)
	require.NoError(t, err)
	req := sealedRequest(t, e)

	s := e.signing(req)
	s.expect = expect
	for _, id := range []string{"l1", "l2", "cabundle", "root_crl_1"} {
		step, ok := s.Current()
		require.True(t, ok)
		assert.Equal(t, id, step.ID)
		next(t, s)
	}
	review, err := s.Review(e.ctx)
	require.NoError(t, err)
	require.NotNil(t, review.CRL)
	assert.Equal(t, int64(2), review.CRL.Request.Number)
	_, err = s.Run(e.ctx, review, ops.Approval{})
	require.ErrorIs(t, err, ops.ErrNotApproved, "no signature without the approval")
	res := next(t, s)
	assert.Equal(t, []string{"out/t_root_crl_2.crl"}, res.Files)
	var names []string
	for _, c := range res.Checks {
		names = append(names, c.Name)
		assert.Equal(t, evidence.CheckPassed, c.Result, c.Details)
	}
	assert.Equal(t, []string{checkCRL, checkCRLSigned, checkCRLFollows, checkCRLEntries, checkRehearsal}, names)
	all(t, s)
	_, err = s.Close(e.ctx)
	require.NoError(t, err)

	verified(t, evidence.VerifyOptions{
		Dirs:           []string{req, s.Dir()},
		PublicKey:      PublicKeys(e.providers),
		ApprovalDigest: ApprovalDigest,
	})

	// a session that only renews the CRL of the root: it takes the last CRL
	// from the signing session, and the key reference from the request
	// session
	plan, err := os.ReadFile(filepath.Join(e.planDir, PlanFile))
	require.NoError(t, err)
	e.write(PlanFile, string(plan)+`  - id: root_crl_3
    issuer: root
    last: root_crl_2
    valid: 4380h
`)
	e.relint()
	opts := e.options(req, s.Dir())
	opts.Steps = []string{"root_crl_3"}
	later, err := NewSigningSession(opts)
	require.NoError(t, err)
	pass(t, later)
	all(t, later)
	_, err = later.Close(e.ctx)
	require.NoError(t, err)
	third, err := readCRL(filepath.Join(later.Dir(), "out", "t_root_crl_3.crl"))
	require.NoError(t, err)
	assert.Equal(t, "3", third.Number.String())
	assert.Len(t, third.RevokedCertificateEntries, 1)
	verified(t, evidence.VerifyOptions{
		Dirs:           []string{req, s.Dir(), later.Dir()},
		PublicKey:      PublicKeys(e.providers),
		ApprovalDigest: ApprovalDigest,
	})

	// without the session that made the last CRL, it is not opened
	opts.Inputs = []string{req}
	_, err = NewSigningSession(opts)
	require.ErrorContains(t, err, "t_root_crl_2.crl")

	handover, err := os.ReadFile(filepath.Join(s.Dir(), evidence.HandoverFile))
	require.NoError(t, err)
	assert.Contains(t, string(handover), "## CRLs")
	assert.Contains(t, string(handover), "`out/t_root_crl_2.crl`")
	report, err := os.ReadFile(filepath.Join(s.Dir(), evidence.ReportFile))
	require.NoError(t, err)
	assert.Contains(t, string(report), "- CRL number: `2`")
}

// externalCRLPlan is the next CRL of a CA from outside the plan, with its
// last CRL and a certificate it signed.
const externalCRLPlan = `version: 1
name: ca-crl
crypto: token.yaml
output:
  prefix: x_
crls:
  - id: crl_2
    issuer:
      cert: external/root.pem
      key: external/root.key
    last: external/root.crl
    valid: 720h
    revoke:
      - cert: external/l1.pem
        reason: cessationOfOperation
        date: "2026-02-03T04:05:06Z"
`

// useExternalCRLPlan runs the plan of e to make the files of
// externalCRLPlan, and checks it.
func useExternalCRLPlan(t *testing.T, e *engine) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.planDir, PlanFile))
	require.NoError(t, err)
	e.write(PlanFile, string(data)+`crls:
  - id: root_crl
    issuer: root
    valid: 4380h
    revoke:
      - serial: 4711
        reason: keyCompromise
`)
	e.relint()
	sign := e.signing(sealedRequest(t, e))
	all(t, sign)
	_, err = sign.Close(e.ctx)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(e.planDir, "external"), 0o700))
	for from, to := range map[string]string{
		"in/t_root.pem":      "external/root.pem",
		"in/t_root.key":      "external/root.key",
		"out/t_root_crl.crl": "external/root.crl",
		"out/t_l1.pem":       "external/l1.pem",
	} {
		data, err := os.ReadFile(filepath.Join(sign.Dir(), filepath.FromSlash(from)))
		require.NoError(t, err)
		e.write(to, string(data))
	}
	e.write(PlanFile, externalCRLPlan)
	e.relint()
}

// TestResumeCRL: a signing session that stopped while it signed the second
// CRL goes on after the first one, and the CRL it left is signed again with
// the same number.
func TestResumeCRL(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.withCRLs()
	req := sealedRequest(t, e)
	s := e.signing(req)
	for range 4 {
		next(t, s)
	}
	stopAt(s.core, PointFiles)
	runStopped(t, s)

	again, resumed, err := ResumeSigningSession(e.ctx, e.options(req), s.Dir())
	require.NoError(t, err)
	assert.Equal(t, "root_crl_2", resumed.Interrupted)
	pass(t, again)
	all(t, again)
	_, err = again.Close(e.ctx)
	require.NoError(t, err)
	list, err := readCRL(filepath.Join(s.Dir(), "out", "t_root_crl_2.crl"))
	require.NoError(t, err)
	assert.Equal(t, "2", list.Number.String())
	verified(t, evidence.VerifyOptions{
		Dirs:           []string{req, s.Dir()},
		PublicKey:      PublicKeys(e.providers),
		ApprovalDigest: ApprovalDigest,
	})
}

// TestExternalCRL signs the next CRL of a CA that is not in the plan, which
// has no CA configuration, as rehearsed with a CA that stands in for it.
func TestExternalCRL(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	useExternalCRLPlan(t, e)
	assert.Empty(t, e.report.Findings, text(e.report.Findings))
	out := e.rehearse()
	require.Len(t, out.CRLs, 1)
	assert.Equal(t, []string{"keyCompromise", "cessationOfOperation"}, out.Expect.Entries[0].CRL.Revoked)

	data, err := ReadRehearsal(e.report, e.output)
	require.NoError(t, err)
	expect, err := parseExpect(data, e.report)
	require.NoError(t, err)
	s := e.signing()
	s.expect = expect
	res := next(t, s)
	assert.Equal(t, []string{"out/x_crl_2.crl"}, res.Files)
	_, err = s.Close(e.ctx)
	require.NoError(t, err)
	list, err := readCRL(filepath.Join(s.Dir(), "out", "x_crl_2.crl"))
	require.NoError(t, err)
	require.Len(t, list.RevokedCertificateEntries, 2)
	assert.Equal(t, "4711", list.RevokedCertificateEntries[0].SerialNumber.String())
	assert.Equal(t, time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC), list.RevokedCertificateEntries[1].RevocationTime)
	verified(t, evidence.VerifyOptions{
		Dirs:           []string{s.Dir()},
		ApprovalDigest: ApprovalDigest,
	})
}

// TestCRLChecks: what a CRL has to be, against files that are not it.
func TestCRLChecks(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	useExternalCRLPlan(t, e)
	at := func(name string) string { return filepath.Join(e.planDir, "external", name) }
	req := &ops.SignCRLRequest{
		CACert: at("root.pem"),
		Last:   at("root.crl"),
		Revoke: []ops.Revocation{{Cert: at("l1.pem")}},
	}
	failed := func(req *ops.SignCRLRequest, file, check, details string) {
		t.Helper()
		_, checks := crlChecks(req, file)
		i := slices.IndexFunc(checks, func(c evidence.Check) bool { return c.Result == evidence.CheckFailed })
		require.GreaterOrEqual(t, i, 0)
		assert.Equal(t, check, checks[i].Name)
		assert.Contains(t, checks[i].Details, details)
	}
	failed(req, at("nothing.crl"), checkCRL, "read the CRL")
	failed(req, at("root.pem"), checkCRL, "")
	other := *req
	other.CACert = at("l1.pem")
	failed(&other, at("root.crl"), checkCRLSigned, "")
	failed(req, at("root.crl"), checkCRLFollows, "has the number 1, and 2 is the next one")
	first := *req
	first.Last = ""
	failed(&first, at("root.crl"), checkCRLEntries, "in the place of")
	first.Revoke = nil
	failed(&first, at("root.crl"), checkCRLEntries, "1 entries, and 0 were to be in it")
}

// TestAddresses gives a certificate the addresses of the files of its
// issuer, by the key identifier the issuer gets in the session.
func TestAddresses(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	data, err := os.ReadFile(filepath.Join(e.planDir, PlanFile))
	require.NoError(t, err)
	e.write(PlanFile, strings.Replace(string(data), "    profile: L1_CA\n", `    profile: L1_CA
    addresses:
      crl: http://pki.example.com/v1/crl/:ISSUER_ID
      issuer: http://pki.example.com/v1/cert/:ISSUER_ID
`, 1))
	e.relint()
	out := e.rehearse()
	root := cert(t, out.Certificates[0])[0]
	l1 := cert(t, out.Certificates[1])[0]
	id := hex.EncodeToString(root.SubjectKeyId)
	assert.Equal(t, []string{"http://pki.example.com/v1/crl/" + id}, l1.CRLDistributionPoints)
	assert.Equal(t, []string{"http://pki.example.com/v1/cert/" + id}, l1.IssuingCertificateURL)
	assert.Empty(t, l1.OCSPServer)

	// the rehearsal does not tell the session which key identifier: the key
	// of the ceremony is another one
	expect, err := ReadRehearsal(e.report, e.output)
	require.NoError(t, err)
	s := e.signing(sealedRequest(t, e))
	s.expect, err = parseExpect(expect, e.report)
	require.NoError(t, err)
	next(t, s)
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
}

// TestExternalCRLFiles: the files of a CA that is not in the plan, as an
// operator may have them.
func TestExternalCRLFiles(t *testing.T) {
	t.Parallel()
	const another = `  - id: another
    issuer:
      cert: ./external/root.pem
      key: external/root.key
    last: ./external/root.crl
    valid: 720h
`
	e := newEngine(t, false)
	useExternalCRLPlan(t, e)
	file := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(e.planDir, filepath.FromSlash(name)))
		require.NoError(t, err)
		return data
	}
	problems := func() []string {
		var err error
		e.report, err = Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
		require.NoError(t, err)
		var out []string
		for _, f := range e.report.Findings {
			if f.Severity == pkiconf.Error {
				out = append(out, f.Message)
			}
		}
		return out
	}

	// the last CRL by another path is the same CRL
	e.write(PlanFile, externalCRLPlan+another)
	found := problems()
	require.Len(t, found, 1)
	assert.Contains(t, found[0], "follow the same CRL")
	e.write(PlanFile, externalCRLPlan)

	// a private key after a certificate would be copied into the evidence
	block := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: []byte("no key"),
	})
	for _, name := range []string{"external/root.pem", "external/l1.pem", "external/root.crl"} {
		data := file(name)
		e.write(name, string(data)+string(block))
		found := problems()
		require.NotEmpty(t, found, name)
		assert.Contains(t, found[0], "holds a private key", name)
		assert.True(t, e.report.BlocksSession(), name)
		e.write(name, string(data))
	}

	// a CRL is published in DER
	for _, name := range []string{"external/root.pem", "external/root.crl"} {
		b, _ := pem.Decode(file(name))
		require.NotNil(t, b)
		e.write(name, string(b.Bytes))
	}
	require.Empty(t, problems())
	e.rehearse()
	s := e.signing()
	all(t, s)
	_, err := s.Close(e.ctx)
	require.NoError(t, err)
	verified(t, evidence.VerifyOptions{
		Dirs:           []string{s.Dir()},
		ApprovalDigest: ApprovalDigest,
	})
}

// TestExternalLevel1CRL: a CRL of a CA that is not in the plan and did not
// sign itself, as the Level 1 CA of etc/prod.
func TestExternalLevel1CRL(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	useExternalCRLPlan(t, e)
	req, sign := "", ""
	sessions, err := os.ReadDir(e.sessions)
	require.NoError(t, err)
	for _, s := range sessions {
		if strings.HasPrefix(s.Name(), string(evidence.SessionRequest)) {
			req = filepath.Join(e.sessions, s.Name(), "out")
		} else {
			sign = filepath.Join(e.sessions, s.Name(), "out")
		}
	}
	for to, from := range map[string]string{
		"external/l1.key": filepath.Join(req, "t_l1.key"),
		"external/l2.pem": filepath.Join(sign, "t_l2.pem"),
	} {
		data, err := os.ReadFile(from)
		require.NoError(t, err)
		e.write(to, string(data))
	}
	e.write(PlanFile, `version: 1
name: l1-crl
crypto: token.yaml
output:
  prefix: x_
crls:
  - id: crl_1
    issuer:
      cert: external/l1.pem
      key: external/l1.key
    valid: 720h
    revoke:
      - cert: external/l2.pem
        reason: superseded
  - id: crl_2
    issuer:
      cert: external/l1.pem
      key: external/l1.key
    last: crl_1
    valid: 720h
`)
	e.relint()
	require.Len(t, e.report.Findings, 1, text(e.report.Findings))
	assert.Contains(t, e.report.Findings[0].Message, "it is the first CRL of")
	e.rehearse()
	s := e.signing()
	all(t, s)
	_, err = s.Close(e.ctx)
	require.NoError(t, err)
	list, err := readCRL(filepath.Join(s.Dir(), "out", "x_crl_2.crl"))
	require.NoError(t, err)
	assert.Equal(t, "2", list.Number.String())
	assert.Len(t, list.RevokedCertificateEntries, 1)
	verified(t, evidence.VerifyOptions{
		Dirs:           []string{s.Dir()},
		ApprovalDigest: ApprovalDigest,
	})
}

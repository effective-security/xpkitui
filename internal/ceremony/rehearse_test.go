package ceremony

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rehearse rehearses the plan of e, in a folder of the test.
func (e *engine) rehearse() *Rehearsal {
	e.t.Helper()
	out, err := Rehearse(e.ctx, e.report, e.rehearseOptions())
	require.NoError(e.t, err)
	return out
}

// rehearseOptions are the options of a rehearsal of the plan of e.
func (e *engine) rehearseOptions() RehearseOptions {
	folder := filepath.Join(e.dir, "rehearsals")
	require.NoError(e.t, os.MkdirAll(folder, 0o700))
	return RehearseOptions{
		Folder:   folder,
		Redactor: &logcapture.Redactor{},
		Clock:    e.clock,
	}
}

// rehearsed runs the whole plan of e with a rehearsal and returns the
// checks of the rehearsal of each step.
func (e *engine) rehearsed(expect []byte) map[string]evidence.Check {
	e.t.Helper()
	t := e.t
	checks := map[string]evidence.Check{}
	keep := func(res *Result) {
		for _, c := range res.Checks {
			if c.Name == checkRehearsal {
				checks[res.Step.Kind+" "+res.Step.ID] = c
			}
		}
	}
	opts := e.options()
	opts.Rehearsal = expect
	req, err := NewRequestSession(opts)
	require.NoError(t, err)
	pass(t, req)
	for {
		if _, ok := req.Current(); !ok {
			break
		}
		keep(next(t, req))
	}
	_, err = req.Close(e.ctx)
	require.NoError(t, err)

	opts = e.options(req.Dir())
	opts.Rehearsal = expect
	sign, err := NewSigningSession(opts)
	require.NoError(t, err)
	pass(t, sign)
	for {
		if _, ok := sign.Current(); !ok {
			break
		}
		keep(next(t, sign))
	}
	_, err = sign.Close(e.ctx)
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(sign.Dir(), evidence.PlanFolder, filepath.FromSlash(evidence.RehearsalFile)))
	require.NoError(t, err)
	assert.Equal(t, expect, data, "the evidence has the rehearsal")
	return checks
}

// TestRehearse rehearses a plan on a token, and runs the plan with the
// rehearsal: every request and certificate is as rehearsed.
func TestRehearse(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	_, err := ReadRehearsal(e.report)
	require.ErrorIs(t, err, ErrNotRehearsed)

	out := e.rehearse()
	assert.Equal(t, filepath.Join(e.planDir, RehearsalFolder), out.Dir)
	names := func(dir string) []string {
		list, err := os.ReadDir(dir)
		require.NoError(t, err)
		var out []string
		for _, f := range list {
			out = append(out, f.Name())
		}
		return out
	}
	assert.Equal(t, []string{ExpectFile, DigestFile, "t_cabundle.pem", "t_l1.pem", "t_l2.pem", "t_root.pem"}, names(out.Dir))
	assert.Empty(t, names(filepath.Join(e.dir, "rehearsals")), "the sessions of the rehearsal are removed")
	assert.Len(t, out.Certificates, 4)
	for _, name := range names(out.Dir) {
		data, err := os.ReadFile(filepath.Join(out.Dir, name))
		require.NoError(t, err)
		assert.NotContains(t, string(data), "PRIVATE KEY", name)
		assert.NotContains(t, string(data), "pkcs11:", name)
	}
	digest, err := os.ReadFile(filepath.Join(out.Dir, DigestFile))
	require.NoError(t, err)
	assert.Equal(t, e.report.Digest+"\n", string(digest))

	// what the rehearsal expects
	kinds := []string{}
	for _, x := range out.Expect.Entries {
		kinds = append(kinds, x.Kind+" "+x.ID)
	}
	assert.Equal(t, []string{"root root", "request l1", "request l2", "signing l1", "signing l2"}, kinds)
	root := out.Expect.Entries[0]
	require.NotNil(t, root.Request)
	require.NotNil(t, root.Certificate)
	assert.Equal(t, root.Certificate.Subject, root.Certificate.Issuer)
	assert.Equal(t, KeyShape{Algorithm: "ECDSA", Size: 384}, root.Certificate.Key)
	assert.True(t, root.Certificate.CA)
	l2 := out.Expect.Entries[4].Certificate
	require.NotNil(t, l2)
	require.NotNil(t, l2.PathLength)
	assert.Equal(t, 0, *l2.PathLength)
	assert.Contains(t, l2.Issuer, "Test Level 1 CA")
	assert.NotEmpty(t, l2.Lifetime)

	expect, err := ReadRehearsal(e.report)
	require.NoError(t, err)
	checks := e.rehearsed(expect)
	require.Len(t, checks, 5)
	for step, c := range checks {
		assert.Equal(t, evidence.CheckPassed, c.Result, "%s: %s", step, c.Details)
	}

	// a rehearsal again replaces the one before
	require.NoError(t, os.WriteFile(filepath.Join(out.Dir, "t_old.pem"), []byte("old"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(e.planDir, newFolder), 0o700))
	again := e.rehearse()
	assert.NotContains(t, names(again.Dir), "t_old.pem")
	assert.NoDirExists(t, filepath.Join(e.planDir, newFolder))
	assert.NoDirExists(t, filepath.Join(e.planDir, oldFolder))
	relinted, err := Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	assert.Equal(t, e.report.Digest, relinted.Digest, "a rehearsal is not a part of the plan")
}

// TestNotRehearsed changes a profile after the rehearsal: the plan is not
// rehearsed, and a session does not take the rehearsal.
func TestNotRehearsed(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.rehearse()
	expect, err := ReadRehearsal(e.report)
	require.NoError(t, err)

	e.write("csr/l1.yaml", csrProfile("Test Level 1 CA, changed", "ECDSA", "256"))
	changed, err := Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	require.False(t, changed.BlocksSession(), text(changed.Findings))
	_, err = ReadRehearsal(changed)
	require.ErrorIs(t, err, ErrNotRehearsed)
	assert.Contains(t, err.Error(), "the plan changed since its rehearsal")

	opts := e.options()
	opts.Report = changed
	opts.Rehearsal = expect
	_, err = NewRequestSession(opts)
	require.ErrorIs(t, err, ErrNotRehearsed)
	_, err = NewSigningSession(opts)
	require.ErrorIs(t, err, ErrNotRehearsed)

	// what is not a rehearsal of the plan
	for name, change := range map[string]func(*Expect){
		"version":   func(x *Expect) { x.Version = 2 },
		"plan":      func(x *Expect) { x.Plan = "other" },
		"entry":     func(x *Expect) { x.Entries = x.Entries[1:] },
		"not whole": func(x *Expect) { x.Entries[0].Certificate = nil },
	} {
		var x Expect
		require.NoError(t, json.Unmarshal(expect, &x))
		change(&x)
		data, err := json.Marshal(x)
		require.NoError(t, err)
		_, err = parseExpect(data, e.report)
		assert.ErrorIs(t, err, ErrNotRehearsed, name)
	}
	_, err = parseExpect([]byte(`{"version":1,"unknown":true}`), e.report)
	require.ErrorIs(t, err, ErrNotRehearsed)
	// what comes after the rehearsal: another value, a byte that is not
	// one, and white space, which is not a value
	for _, after := range []string{`{}`, `x`, `]`} {
		_, err = parseExpect(append(slices.Clone(expect), after...), e.report)
		assert.ErrorIs(t, err, ErrNotRehearsed, after)
	}
	_, err = parseExpect(append(slices.Clone(expect), " \n\t"...), e.report)
	require.NoError(t, err)
	_, err = parseExpect(expect, &Report{})
	require.ErrorIs(t, err, ErrPlanBlocked)
	_, err = ReadRehearsal(&Report{})
	require.ErrorIs(t, err, ErrPlanBlocked)

	// a digest file of another plan, and one that is a link out of the
	// folder
	digest := filepath.Join(e.planDir, RehearsalFolder, DigestFile)
	require.NoError(t, os.WriteFile(digest, []byte("\n"), 0o600))
	_, err = ReadRehearsal(e.report)
	require.ErrorIs(t, err, ErrNotRehearsed)
	outside := filepath.Join(e.dir, "digest")
	require.NoError(t, os.WriteFile(outside, []byte(e.report.Digest+"\n"), 0o600))
	require.NoError(t, os.Remove(digest))
	require.NoError(t, os.Symlink(outside, digest))
	_, err = ReadRehearsal(e.report)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotRehearsed)
}

// TestNotAsRehearsed gives sessions a rehearsal that differs from what
// they make: the check of the step fails, in a request session and in a
// signing session.
func TestNotAsRehearsed(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.rehearse()
	expect, err := ReadRehearsal(e.report)
	require.NoError(t, err)
	var x Expect
	require.NoError(t, json.Unmarshal(expect, &x))
	x.Entries[0].Certificate.Subject = "CN=Another Root"
	x.Entries[1].Request.Key.Size = 384
	path := 3
	x.Entries[3].Certificate.PathLength = &path
	changed, err := json.Marshal(x)
	require.NoError(t, err)

	opts := e.options()
	opts.Rehearsal = changed
	req, err := NewRequestSession(opts)
	require.NoError(t, err)
	pass(t, req)
	failed := func(s interface {
		Review(context.Context) (*Review, error)
	}, run func(*Review) (*Result, error), message string,
	) {
		t.Helper()
		review, err := s.Review(e.ctx)
		require.NoError(t, err)
		res, err := run(review)
		require.ErrorIs(t, err, ErrCheck)
		assert.Contains(t, err.Error(), message)
		var check *evidence.Check
		for i := range res.Checks {
			if res.Checks[i].Name == checkRehearsal {
				check = &res.Checks[i]
			}
		}
		require.NotNil(t, check)
		assert.Equal(t, evidence.CheckFailed, check.Result)
	}
	runReq := func(review *Review) (*Result, error) { return req.Run(e.ctx, review, approval(t, review)) }
	failed(req, runReq, "certificate subject: rehearsed `\"CN=Another Root\"`")
	_, err = req.Abort("the test is over")
	require.NoError(t, err)

	// the request of l1 in a session that has the root
	opts.Steps = []string{"l1"}
	req, err = NewRequestSession(opts)
	require.NoError(t, err)
	pass(t, req)
	runReq = func(review *Review) (*Result, error) { return req.Run(e.ctx, review, approval(t, review)) }
	failed(req, runReq, "request key: rehearsed `{\"algorithm\":\"ECDSA\",\"size\":384}`")
	_, err = req.Abort("the test is over")
	require.NoError(t, err)

	// a signing session: l1 has another path length
	sealed := sealedRequest(t, e)
	opts = e.options(sealed)
	opts.Rehearsal = changed
	sign, err := NewSigningSession(opts)
	require.NoError(t, err)
	pass(t, sign)
	runSign := func(review *Review) (*Result, error) { return sign.Run(e.ctx, review, approval(t, review)) }
	failed(sign, runSign, "certificate path_length: rehearsed `3`, made `1`")
	_, err = sign.Abort("the test is over")
	require.NoError(t, err)
}

// TestRehearseInMemory rehearses a plan on the provider in memory with a
// key in plain: the rehearsal writes no key, and the plan run on that
// provider is as rehearsed.
func TestRehearseInMemory(t *testing.T) {
	t.Parallel()
	e := newInMemoryEngine(t)
	out := e.rehearse()
	for _, name := range out.Certificates {
		data, err := os.ReadFile(name)
		require.NoError(t, err)
		assert.NotContains(t, string(data), "PRIVATE KEY")
	}
	leaf := out.Expect.Entries[2]
	assert.Equal(t, "leaf", leaf.ID)
	require.NotNil(t, leaf.Request)
	assert.Equal(t, []string{"localhost"}, leaf.Request.Names)

	expect, err := ReadRehearsal(e.report)
	require.NoError(t, err)
	checks := e.rehearsed(expect)
	require.Len(t, checks, 5)
	for step, c := range checks {
		assert.Equal(t, evidence.CheckPassed, c.Result, "%s: %s", step, c.Details)
	}
}

// TestRehearseExternalIssuer rehearses the signature of a request from
// outside the plan by a CA from outside it, which is not a root: a CA
// with its subject and its issuer stands in for it.
func TestRehearseExternalIssuer(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	useExternalPlan(t, e)
	out := e.rehearse()
	require.Len(t, out.Expect.Entries, 1)
	l2 := out.Expect.Entries[0].Certificate
	require.NotNil(t, l2)
	assert.Contains(t, l2.Issuer, "Test Level 1 CA")
	require.Len(t, cert(t, out.Certificates[0]), 2, "the CA that stands in is not a root: it is in the chain")

	// the files of the plan are as they were
	ca, err := os.ReadFile(filepath.Join(e.planDir, "external", "ca.key"))
	require.NoError(t, err)
	assert.NotContains(t, string(ca), rehearsalSerial)

	expect, err := ReadRehearsal(e.report)
	require.NoError(t, err)
	s := e.signing()
	s.expect, err = parseExpect(expect, e.report)
	require.NoError(t, err)
	res := next(t, s)
	var check *evidence.Check
	for i := range res.Checks {
		if res.Checks[i].Name == checkRehearsal {
			check = &res.Checks[i]
		}
	}
	require.NotNil(t, check)
	assert.Equal(t, evidence.CheckPassed, check.Result, check.Details)
	_, err = s.Close(e.ctx)
	require.NoError(t, err)
}

// TestRehearseRefused rehearses what is not rehearsed: a plan that was not
// read, a plan with an error, and a key reference of a CA from outside
// the plan that names no provider of it.
func TestRehearseRefused(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	_, err := Rehearse(e.ctx, &Report{}, e.rehearseOptions())
	require.ErrorIs(t, err, ErrPlanBlocked)
	blocked := *e.report
	blocked.Files = nil
	_, err = Rehearse(e.ctx, &blocked, e.rehearseOptions())
	require.ErrorIs(t, err, ErrPlanBlocked)

	e.write("ca-config.yaml", strings.Replace(baseCA, "ROOT", "NOT_ROOT", 1))
	broken, err := Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	require.True(t, broken.BlocksRehearsal())
	_, err = Rehearse(e.ctx, broken, e.rehearseOptions())
	require.ErrorIs(t, err, ErrPlanBlocked)

	p := newRehearsalProviders(nil)
	_, err = p.Provider(e.report.Providers[0].Ref)
	require.ErrorContains(t, err, "no provider")
	p = newRehearsalProviders(e.report.Providers)
	_, _, err = p.standIn(e.ctx, []byte("not a certificate"), nil)
	require.Error(t, err)
}

// TestRehearsalStepFails rehearses a plan whose step fails: the error
// names it, and nothing is written.
func TestRehearsalStepFails(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	report := *e.report
	plan := *report.Plan
	plan.Roots = []Root{plan.Roots[0]}
	plan.Roots[0].Provider = "AWSKMS"
	plan.Requests, plan.Signings, plan.Bundles = nil, nil, nil
	report.Plan = &plan
	_, err := Rehearse(e.ctx, &report, e.rehearseOptions())
	require.ErrorContains(t, err, `rehearsal of "root"`)
	assert.NoDirExists(t, filepath.Join(e.planDir, RehearsalFolder))
	assert.NoDirExists(t, filepath.Join(e.planDir, newFolder))
	list, err := os.ReadDir(filepath.Join(e.dir, "rehearsals"))
	require.NoError(t, err)
	assert.Empty(t, list)
}

// TestStandInMLDSA stands in for a root from outside the plan with an
// ML-DSA key, the key of the templates: the CA that stands in has a key
// of its kind and is signed by it.
func TestStandInMLDSA(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	p := newRehearsalProviders(e.report.Providers)
	token, err := p.Provider(provider.Ref{})
	require.NoError(t, err)
	prv, err := token.GenerateKey(e.ctx, &cryptoprov.GenerateKeyRequest{
		Label: "outside",
		Type:  certutil.KeyTypeMLDSA,
		Size:  cryptoprov.MLDSA65,
	})
	require.NoError(t, err)
	signer := prv.(crypto.Signer)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "Outside Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: der})
	ref := "pkcs11:manufacturer=" + e.report.Providers[0].Ref.Manufacturer + ";model=" + e.report.Providers[0].Ref.Model +
		";serial=0001;id=outside;type=private"

	standIn, key, err := p.standIn(e.ctx, certPEM, []byte(ref))
	require.NoError(t, err)
	crt := cert(t, writeTemp(t, standIn))[0]
	require.NoError(t, crt.CheckSignatureFrom(crt))
	assert.Equal(t, KeyShape{Algorithm: certutil.KeyTypeMLDSA, Size: cryptoprov.MLDSA65}, keyShape(crt.PublicKey))
	assert.Equal(t, "CN=Outside Root", certutil.NameToString(&crt.Subject))
	assert.Contains(t, string(key), "serial="+rehearsalSerial)
	assert.NotEqual(t, der, crt.Raw)

	_, _, err = p.standIn(e.ctx, certPEM, []byte("pkcs11:manufacturer=Other;serial=1;id=1;type=private"))
	require.ErrorContains(t, err, "no provider")
	_, _, err = p.standIn(e.ctx, certPEM, []byte("not a reference"))
	require.ErrorContains(t, err, "cannot be used")
}

// writeTemp writes data to a file of the test.
func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "file.pem")
	require.NoError(t, os.WriteFile(name, data, 0o600))
	return name
}

// TestRehearsalFolderIsReserved: a file of the plan that is a link into
// the folder a rehearsal replaces stops the rehearsal before anything is
// removed.
func TestRehearsalFolderIsReserved(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.rehearse()
	profile := filepath.Join(e.planDir, "csr", "l1.yaml")
	inside := filepath.Join(e.planDir, RehearsalFolder, "l1.yaml")
	data, err := os.ReadFile(profile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(inside, data, 0o600))
	require.NoError(t, os.Remove(profile))
	require.NoError(t, os.Symlink(filepath.Join("..", RehearsalFolder, "l1.yaml"), profile))
	report, err := Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	require.False(t, report.BlocksRehearsal(), text(report.Findings))

	_, err = Rehearse(e.ctx, report, e.rehearseOptions())
	require.ErrorIs(t, err, ErrPlanBlocked)
	assert.Contains(t, err.Error(), "csr/l1.yaml is a link to rehearsal/l1.yaml")
	assert.FileExists(t, inside)
}

// TestRehearsalRecovers: a replacement of the rehearsal that was
// interrupted after the earlier one was moved aside is put right.
func TestRehearsalRecovers(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.rehearse()
	current := filepath.Join(e.planDir, RehearsalFolder)
	aside := filepath.Join(e.planDir, oldFolder)
	fresh := filepath.Join(e.planDir, newFolder)
	expect, err := os.ReadFile(filepath.Join(current, ExpectFile))
	require.NoError(t, err)

	// moved aside, and the new one not in place
	require.NoError(t, os.Rename(current, aside))
	require.NoError(t, os.Mkdir(fresh, 0o700))
	root, err := os.OpenRoot(e.planDir)
	require.NoError(t, err)
	defer func() { _ = root.Close() }()
	require.NoError(t, recoverRehearsal(root))
	data, err := os.ReadFile(filepath.Join(current, ExpectFile))
	require.NoError(t, err)
	assert.Equal(t, expect, data, "the earlier rehearsal is put back")
	assert.NoDirExists(t, aside)
	assert.NoDirExists(t, fresh)

	// moved aside, and the new one in place: the earlier one goes
	require.NoError(t, os.Mkdir(aside, 0o700))
	require.NoError(t, recoverRehearsal(root))
	assert.NoDirExists(t, aside)
	assert.FileExists(t, filepath.Join(current, ExpectFile))

	_, err = ReadRehearsal(e.report)
	require.NoError(t, err)
	e.rehearse()
	assert.NoDirExists(t, aside)
	assert.NoDirExists(t, fresh)
}

// TestLifetimeOfIssuer: every level of the plan of the engine is valid as
// long as the root, so the library ends l1 and l2 with their issuers, and
// the rehearsal says so: a certificate signed on another day ends there
// too, and is shorter by the days between.
func TestLifetimeOfIssuer(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	out := e.rehearse()
	byID := map[string]*CertShape{}
	for _, x := range out.Expect.Entries {
		if x.Certificate != nil {
			byID[x.Kind+" "+x.ID] = x.Certificate
		}
	}
	assert.Equal(t, "43800h0m0s", byID["root root"].Lifetime, "a root has no issuer to end with")
	assert.Equal(t, LifetimeOfIssuer, byID["signing l1"].Lifetime)
	assert.Equal(t, LifetimeOfIssuer, byID["signing l2"].Lifetime)
	expect, err := ReadRehearsal(e.report)
	require.NoError(t, err)
	checks := e.rehearsed(expect)
	for step, c := range checks {
		assert.Equal(t, evidence.CheckPassed, c.Result, "%s: %s", step, c.Details)
	}

	// two certificates of one issuer, signed two days apart: both end
	// with it, and have one shape
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	start := time.Now().Truncate(time.Minute)
	issuer := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Issuer"},
		NotBefore:             start,
		NotAfter:              start.Add(1000 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	signed := func(notBefore, notAfter time.Time) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "Child"},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), key)
		require.NoError(t, err)
		crt, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return crt
	}
	early := signed(start, issuer.NotAfter)
	late := signed(start.Add(48*time.Hour), issuer.NotAfter)
	assert.Equal(t, LifetimeOfIssuer, certShape(early, issuer).Lifetime)
	assert.Empty(t, differences(certShape(early, issuer), certShape(late, issuer)))
	short := signed(start, start.Add(100*time.Hour))
	assert.Equal(t, "100h0m0s", certShape(short, issuer).Lifetime)
	assert.Equal(t, []string{"lifetime: rehearsed `\"until its issuer ends\"`, made `\"100h0m0s\"`"},
		differences(certShape(early, issuer), certShape(short, issuer)))
}

// TestStandInForTwoKeyFiles: two signings by a CA from outside the plan
// whose key reference is in two files: both files get the key of the one
// stand-in.
func TestStandInForTwoKeyFiles(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	useExternalPlan(t, e)
	data, err := os.ReadFile(filepath.Join(e.planDir, "external", "ca.key"))
	require.NoError(t, err)
	e.write("external/ca2.key", string(data))
	e.write(PlanFile, externalPlan+`  - id: l2b
    csr: external/l2.csr
    issuer:
      cert: external/ca.pem
      key: external/ca2.key
    profile: L2_CA
`)
	e.report, err = Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	require.False(t, e.report.BlocksRehearsal(), text(e.report.Findings))
	out := e.rehearse()
	require.Len(t, out.Expect.Entries, 2)
	assert.Equal(t, out.Expect.Entries[0].Certificate.Issuer, out.Expect.Entries[1].Certificate.Issuer)
}

// TestStandInKeepsExtensions: the CA that stands in for one from outside
// the plan has its extensions, its name constraints among them.
func TestStandInKeepsExtensions(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	p := newRehearsalProviders(e.report.Providers)
	key, err := p.tokens[0].GenerateKey(e.ctx, &cryptoprov.GenerateKeyRequest{
		Label: "outside",
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(t, err)
	signer := key.(crypto.Signer)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9),
		Subject:               pkix.Name{CommonName: "Constrained CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		PermittedDNSDomains:   []string{".allowed.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	require.NoError(t, err)
	ref := "pkcs11:manufacturer=" + e.report.Providers[0].Ref.Manufacturer + ";model=" + e.report.Providers[0].Ref.Model +
		";serial=0001;id=outside;type=private"
	standIn, _, err := p.standIn(e.ctx, pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: der}), []byte(ref))
	require.NoError(t, err)
	crt := cert(t, writeTemp(t, standIn))[0]
	assert.Equal(t, []string{".allowed.test"}, crt.PermittedDNSDomains)
	assert.True(t, crt.MaxPathLenZero)
	assert.Equal(t, x509.KeyUsageCertSign, crt.KeyUsage)
}

// TestRehearsePlainKeyProvider: the provider of a request with plain_key
// is not used, and the rehearsal does not resolve it either.
func TestRehearsePlainKeyProvider(t *testing.T) {
	t.Parallel()
	e := newInMemoryEngine(t)
	e.write(PlanFile, strings.Replace(inMemoryPlan, "    provider: default\n    csr_profile: csr/leaf.yaml",
		"    provider: Nothing\n    csr_profile: csr/leaf.yaml", 1))
	var err error
	e.report, err = Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	assert.Contains(t, text(e.report.Findings), `provider "Nothing" is not used`)
	require.False(t, e.report.BlocksRehearsal(), text(e.report.Findings))
	out := e.rehearse()
	assert.Len(t, out.Expect.Entries, 5)
}

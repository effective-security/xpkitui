package ceremony

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
)

// prodDir has the plans of production, a folder for each machine.
const prodDir = "../../etc/prod"

// machine is the machine of a CA of etc/prod: its HSM, with a token of its
// own, and the plans it runs.
type machine struct {
	*engine
	// token is the configuration of its token.
	token string
}

// newMachine returns the machine of a CA. Its HSM has a token called model.
func newMachine(t *testing.T, model string) *machine {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	m := &machine{
		engine: &engine{
			t:        t,
			ctx:      context.Background(),
			dir:      dir,
			sessions: filepath.Join(dir, "sessions"),
			output:   filepath.Join(dir, "output"),
			now:      time.Now(),
			manager:  provider.New(provider.Options{Loaders: (&providertest.HSM{}).Loaders()}),
		},
	}
	t.Cleanup(func() { _ = m.manager.Close() })
	for _, folder := range []string{m.sessions, m.output} {
		require.NoError(t, os.MkdirAll(folder, 0o700))
	}
	module, err := providertest.WriteModule(dir)
	require.NoError(t, err)
	m.token, err = providertest.WriteConfig(dir, module, model)
	require.NoError(t, err)
	inspected, err := m.manager.Inspect(m.ctx, provider.Source{Config: m.token})
	require.NoError(t, err)
	_, err = m.manager.Open(m.ctx, inspected, inspected.Confirm())
	require.NoError(t, err)
	m.providers = m.manager.Session()
	return m
}

// open checks the plan of a folder and makes it the plan of the machine.
func (m *machine) open(dir string) {
	m.t.Helper()
	m.planDir = dir
	var err error
	m.report, err = Lint(filepath.Join(dir, PlanFile), LintOptions{})
	require.NoError(m.t, err)
	require.Empty(m.t, m.report.Findings, text(m.report.Findings))
	m.rehearse()
}

// prod copies a plan of etc/prod to the machine, with the token of the
// machine in the place of the one of the example.
func (m *machine) prod(name string) string {
	m.t.Helper()
	dir := filepath.Join(m.dir, name)
	require.NoError(m.t, os.CopyFS(dir, os.DirFS(filepath.Join(prodDir, name))))
	token, err := os.ReadFile(m.token)
	require.NoError(m.t, err)
	require.NoError(m.t, os.WriteFile(filepath.Join(dir, "token.yaml"), token, 0o600))
	require.NoError(m.t, os.WriteFile(filepath.Join(dir, devCrypto), []byte("default: token.yaml\n"), 0o600))
	m.open(dir)
	return dir
}

// sign makes the plan of a signature with the template, as the wizard
// does, and runs its session, which takes no other session. It returns the
// certificate.
func (m *machine) sign(name, csr, issuer, key, config, profile string) string {
	m.t.Helper()
	req, err := NewPlan(TemplateSign)
	require.NoError(m.t, err)
	req.Folder = m.dir
	req.Name = name
	req.Crypto = m.token
	req.CSR = csr
	req.IssuerCert = issuer
	req.IssuerKey = key
	req.IssuerConfig = config
	req.Profile = profile
	draft, err := NewDraft(req, LintOptions{})
	require.NoError(m.t, err)
	require.Empty(m.t, draft.Report.Findings, text(draft.Report.Findings))
	_, err = draft.Save()
	require.NoError(m.t, err)

	m.open(draft.Dir)
	require.False(m.t, NeedsInput(m.report.Plan, nil))
	s := m.signing()
	all(m.t, s)
	_, err = s.Close(m.ctx)
	require.NoError(m.t, err)
	m.verified(s.Dir())
	return filepath.Join(s.Dir(), evidence.OutFolder, name+"_ca.pem")
}

// requested runs the request session of the plan and returns its output
// folder.
func (m *machine) requested() string {
	m.t.Helper()
	s := m.request()
	all(m.t, s)
	_, err := s.Close(m.ctx)
	require.NoError(m.t, err)
	m.verified(s.Dir())
	return filepath.Join(s.Dir(), evidence.OutFolder)
}

// verified checks the evidence of a session.
func (m *machine) verified(dir string) {
	m.t.Helper()
	for _, v := range evidence.Verify(m.ctx, evidence.VerifyOptions{
		Dirs:           []string{dir},
		ApprovalDigest: ApprovalDigest,
	}) {
		assert.Empty(m.t, v.Findings, v.Dir)
		assert.Equal(m.t, evidence.OutcomeClosed, v.Result, v.Dir)
	}
}

// TestProduction runs the four ceremonies of etc/prod/README.md, each from
// a plan of its own, on the machines of a root and of a Level 1 CA that
// share nothing but the files the README names: the root, the request of the
// Level 1 CA, its certificate signed by the root, and the certificate of a
// Level 2 CA whose key is on neither machine.
func TestProduction(t *testing.T) {
	t.Parallel()
	root, l1 := newMachine(t, "root"), newMachine(t, "l1")

	rootPlan := root.prod("root")
	rootOut := root.requested()
	l1Plan := l1.prod("l1")
	l1Out := l1.requested()

	rootPEM := filepath.Join(rootOut, "example_root.pem")
	l1PEM := root.sign("sign_l1",
		filepath.Join(l1Out, "example_l1_ca.csr"),
		rootPEM, filepath.Join(rootOut, "example_root.key"),
		filepath.Join(rootPlan, RootConfigFile), "L1_CA")

	// the request of the CA of an org, as its server makes it
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   "Acme Signing CA",
			Organization: []string{"Acme"},
		},
	}, key)
	require.NoError(t, err)
	csr := filepath.Join(l1.dir, "acme.csr")
	require.NoError(t, os.WriteFile(csr, pem.EncodeToMemory(&pem.Block{Type: pemRequest, Bytes: der}), 0o600))
	l2PEM := l1.sign("sign_acme", csr,
		l1PEM, filepath.Join(l1Out, "example_l1_ca.key"),
		filepath.Join(l1Plan, L1ConfigFile), "L2_CA")

	rootCerts, l1Certs, l2Certs := cert(t, rootPEM), cert(t, l1PEM), cert(t, l2PEM)
	require.Len(t, rootCerts, 1)
	require.Len(t, l1Certs, 1, "the root is not in the chain")
	require.Len(t, l2Certs, 2, "the Level 1 CA follows the Level 2 CA")
	assert.True(t, l2Certs[1].Equal(l1Certs[0]))
	crts := []*x509.Certificate{rootCerts[0], l1Certs[0], l2Certs[0]}
	for i, want := range []struct {
		name    string
		years   int
		pathLen int
	}{
		{"Example Org Root CA", 20, -1},
		{"Example Org Level 1 CA", 10, 1},
		{"Acme Signing CA", 5, 0},
	} {
		crt := crts[i]
		assert.Equal(t, want.name, crt.Subject.CommonName)
		assert.True(t, crt.IsCA, want.name)
		assert.Equal(t, want.pathLen, crt.MaxPathLen, want.name)
		assert.WithinDuration(t, time.Now().Add(time.Duration(want.years)*hoursOfYear), crt.NotAfter, 2*time.Hour, want.name)
	}
	assert.Equal(t, []string{"WA"}, l1Certs[0].Subject.Province)

	roots, between := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(rootCerts[0])
	between.AddCert(l1Certs[0])
	_, err = l2Certs[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: between,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	require.NoError(t, err)
	t.Run("openssl", func(t *testing.T) { opensslVerify(t, rootPEM, l1PEM, l2PEM) })
}

// opensslVerify checks a chain with another implementation. OpenSSL has
// ML-DSA since 3.5: the test is skipped without it.
func opensslVerify(t *testing.T, root, between, leaf string) {
	t.Helper()
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("no openssl")
	}
	algos, err := exec.CommandContext(t.Context(), bin, "list", "-signature-algorithms").CombinedOutput()
	if err != nil || !strings.Contains(string(algos), "ML-DSA") {
		t.Skip("this openssl has no ML-DSA")
	}
	out, err := exec.CommandContext(t.Context(), bin, "verify", "-x509_strict", "-CAfile", root, "-untrusted", between, leaf).CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Contains(t, string(out), ": OK")
}

// TestProductionFiles: the plans of etc/prod as they are have no finding
// but that the module of their HSM is not on this machine.
func TestProductionFiles(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"root", "l1"} {
		report, err := Lint(filepath.Join(prodDir, name, PlanFile), LintOptions{})
		require.NoError(t, err)
		assert.False(t, report.BlocksRehearsal(), text(report.Findings))
		for _, f := range report.Findings {
			assert.True(t, SiteRule(f.Rule), "%s: %s", f.Rule, f.Message)
		}
	}
	// the profiles are those of the templates
	for name, template := range map[string]Template{
		"root/" + RootConfigFile: TemplateRoot,
		"l1/" + L1ConfigFile:     TemplateRequest,
	} {
		data, err := os.ReadFile(filepath.Join(prodDir, filepath.FromSlash(name)))
		require.NoError(t, err)
		want, err := os.ReadFile(filepath.Join("testdata", "templates", string(template), filepath.Base(name)+".golden"))
		require.NoError(t, err)
		assert.Equal(t, uncommented(want), uncommented(data), name)
	}
}

// uncommented returns a file without its lines of comments.
func uncommented(data []byte) string {
	var out []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// signRequest returns the request of the template of a signature with the
// files of a site.
func (s *site) signRequest() *NewPlanRequest {
	s.t.Helper()
	req, err := NewPlan(TemplateSign)
	require.NoError(s.t, err)
	req.Folder = s.plans
	req.Name = "sign-l1"
	req.Crypto = s.crypto()
	s.external(req)
	req.CSR = s.write("media/l1.csr", requestPEM(s.t, "Acme Level 1 CA"))
	req.IssuerConfig = s.write("outside/"+RootConfigFile, baseCA)
	req.Profile = "L1_CA"
	return req
}

// requestPEM returns a certificate request in PEM.
func requestPEM(t *testing.T, commonName string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: pemRequest, Bytes: der}))
}

// TestTemplateSign: the plan of a signature has the request, the files of
// the CA that signs and its CA configuration, and makes no key.
func TestTemplateSign(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	d := s.draft(s.signRequest())
	assert.Empty(t, d.Report.Findings, text(d.Report.Findings))
	assert.Equal(t, []string{
		PlanFile,
		"tokens/softhsm.yaml", "tokens/awskms.yaml", "crypto.yaml",
		"issuer/root.pem", "issuer/root.key", "issuer/" + RootConfigFile,
		"request/l1.csr",
	}, names(d))
	golden(t, string(TemplateSign)+"/"+PlanFile, file(t, d, PlanFile).Content)
	assert.Equal(t, baseCA, string(file(t, d, "issuer/"+RootConfigFile).Content), "as the CA keeps it")
	assert.Equal(t, notShown, string(file(t, d, "issuer/root.key").Shown))

	plan := d.Report.Plan
	assert.Empty(t, plan.Roots)
	assert.Empty(t, plan.Requests)
	require.Len(t, plan.Signings, 1)
	assert.True(t, plan.Signings[0].Chain)
	assert.Equal(t, "Sign l1.csr with the CA of root.pem", plan.Description)
	assert.False(t, NeedsInput(plan, nil))
	assert.False(t, NeedsInput(nil, nil))

	_, err := d.Save()
	require.NoError(t, err)
	assertModes(t, d)

	// a profile the configuration does not have is a finding of the draft
	req := s.signRequest()
	req.Name = "sign-l2"
	req.Profile = "L3_CA"
	d = s.draft(req)
	assert.True(t, d.Report.BlocksRehearsal())
	assert.NotEmpty(t, d.Report.Findings.Of(pkiconf.RuleNoProfile), text(d.Report.Findings))
}

// TestTemplateSignRefused: what a request of a signature lacks, what it
// has too much of, and files that are not what they are given as.
func TestTemplateSignRefused(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	for name, change := range map[string]func(*NewPlanRequest){
		"no request":       func(r *NewPlanRequest) { r.CSR = "" },
		"relative request": func(r *NewPlanRequest) { r.CSR = "l1.csr" },
		"no configuration": func(r *NewPlanRequest) { r.IssuerConfig = "" },
		"no certificate":   func(r *NewPlanRequest) { r.IssuerCert = "" },
		"no key":           func(r *NewPlanRequest) { r.IssuerKey = "" },
		"no profile":       func(r *NewPlanRequest) { r.Profile = "" },
		"hostile profile":  func(r *NewPlanRequest) { r.Profile = "L1\x1b[2J" },
		"a subject":        func(r *NewPlanRequest) { r.Organization = "Acme" },
		"a key":            func(r *NewPlanRequest) { r.CAs = []NewCA{{KeyAlgo: algoMLDSA, KeySize: 44}} },
		"no providers":     func(r *NewPlanRequest) { r.Crypto = "" },
	} {
		req := s.signRequest()
		change(req)
		assert.Error(t, req.Validate(), name)
		_, err := NewDraft(req, s.options())
		assert.Error(t, err, name)
	}
	for name, change := range map[string]func(*NewPlanRequest){
		"a certificate as the request":  func(r *NewPlanRequest) { r.CSR = r.IssuerCert },
		"a request as the certificate":  func(r *NewPlanRequest) { r.IssuerCert = r.CSR },
		"a token as the configuration":  func(r *NewPlanRequest) { r.IssuerConfig = s.softHSM("hsm/other.yaml", "") },
		"a CSR profile as the profiles": func(r *NewPlanRequest) { r.IssuerConfig = s.write("x/csr.yaml", csrProfile("A", "ECDSA", "256")) },
	} {
		req := s.signRequest()
		change(req)
		_, err := NewDraft(req, s.options())
		require.ErrorIs(t, err, ErrNotCopied, name)
	}

	// another template takes no request to sign
	for _, name := range []Template{TemplateRoot, TemplateExample} {
		req, err := NewPlan(name)
		require.NoError(t, err)
		req.Folder, req.Name, req.Crypto = s.plans, "other", provider.InMemory
		if name == TemplateRoot {
			req.Organization = "Acme"
		}
		require.NoError(t, req.Validate(), name)
		req.Profile = "L1_CA"
		assert.ErrorContains(t, req.Validate(), "signs no request of another machine", name)
	}
}

// TestNeedsInput: a signing session takes a sealed session when a request,
// a key or a certificate of its steps comes from one.
func TestNeedsInput(t *testing.T) {
	t.Parallel()
	external := Issuer{Cert: "issuer/ca.pem", Key: "issuer/ca.key"}
	p := &Plan{
		Requests: []Request{{ID: "a"}},
		Signings: []Signing{
			{ID: "a", Issuer: external},
			{ID: "b", CSR: "request/b.csr", Issuer: external},
			{ID: "c", CSR: "request/c.csr", Issuer: Issuer{ID: "a"}},
		},
		Bundles: []Bundle{{ID: "bundle", Certs: []string{"b"}}},
	}
	assert.True(t, NeedsInput(p, nil))
	assert.True(t, NeedsInput(p, []string{"a"}), "its request is of a request session")
	assert.False(t, NeedsInput(p, []string{"b"}))
	assert.False(t, NeedsInput(p, []string{"b", "bundle"}))
	assert.True(t, NeedsInput(p, []string{"bundle"}), "the certificate was signed before")
	assert.True(t, NeedsInput(p, []string{"c"}), "its issuer is of the plan")
	assert.False(t, NeedsInput(p, []string{"none"}))
}

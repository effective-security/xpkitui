package ceremony

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/pkiconf"
)

const (
	// literalPIN is a PIN no finding and no file of a report may show.
	literalPIN = "4711-secret-pin"

	// The files of the plan of the tests.
	cryptoFile  = "crypto.yaml"
	caFile      = "ca-config.yaml"
	softHSMFile = "tokens/softhsm.yaml"
	awsFile     = "tokens/awskms.yaml"
	gcpFile     = "tokens/gcpkms.yaml"
	rootProfile = "csr_profile/root.yaml"
	l1Profile   = "csr_profile/l1_ca.yaml"
	l2Profile   = "csr_profile/l2_ca.yaml"
	leafProfile = "csr_profile/server.yaml"
)

// basePlan is the plan of ceremony.md, section 4: a root in a token, two
// CAs in a KMS, and a bundle.
const basePlan = `# the plan of the tests
version: 1
name: trustyca-prod
description: Root, Level 1 and Level 2 CAs of TrustyCA

crypto: crypto.yaml
ca_config: ca-config.yaml

output:
  prefix: trustyca_

options:
  network: false

roots:
  - id: root
    provider: default
    csr_profile: csr_profile/root.yaml
    key_label: prod_trustyca_root*
    profile: ROOT

requests:
  - id: l1_ca
    provider: AWSKMS/trustyca
    csr_profile: csr_profile/l1_ca.yaml
    key_label: prod_trustyca_l1_ca*

  - id: l2_ca
    provider: AWSKMS
    csr_profile: csr_profile/l2_ca.yaml
    key_label: prod_trustyca_l2_ca*

signings:
  - id: l1_ca
    issuer: root
    profile: L1_CA

  - id: l2_ca
    issuer: l1_ca
    profile: L2_CA

bundles:
  - id: cabundle
    certs: [l2_ca, l1_ca]
`

const baseCrypto = `default: tokens/softhsm.yaml
providers:
  - tokens/awskms.yaml
  - tokens/gcpkms.yaml
`

const baseCA = `profiles:
  server:
    expiry: 2190h
    backdate: 30m
    usages:
      - signing
      - server auth

  ROOT:
    expiry: 43800h
    backdate: 30m
    usages:
      - cert sign
      - crl sign
    ca_constraint:
      is_ca: true
      max_path_len: -1

  L1_CA:
    expiry: 43800h
    backdate: 30m
    usages:
      - cert sign
      - crl sign
    ca_constraint:
      is_ca: true
      max_path_len: 1

  L2_CA:
    expiry: 43800h
    backdate: 30m
    usages:
      - cert sign
      - crl sign
    ca_constraint:
      is_ca: true
      max_path_len: 0
`

// fixture is a plan in a folder of a test.
type fixture struct {
	t *testing.T
	// dir is the folder of the plan.
	dir string
	// name is the name of the plan file.
	name string
	// now is the time of the check.
	now time.Time
	// redacted are the secrets the check gave to its redactor.
	redacted []string
}

// csrProfile returns a CSR profile with a subject and a key.
func csrProfile(name, algo, size string) string {
	return "common_name: " + name + "\nnames:\n  - c: US\n    o: TrustyCA\nkey:\n  algo: " + algo + "\n  size: " + size + "\n"
}

// newPlan writes the plan of the tests into a folder of its own. The
// module of its token is a file outside the folder, as a module is.
func newPlan(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{
		t:    t,
		dir:  filepath.Join(root, "plan"),
		name: PlanFile,
		now:  time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
	}
	module := filepath.Join(root, "libtoken.so")
	require.NoError(t, os.WriteFile(module, []byte("not a module\n"), 0o755))

	f.write(PlanFile, basePlan)
	f.write(cryptoFile, baseCrypto)
	f.write(caFile, baseCA)
	f.write(softHSMFile, "manufacturer: SoftHSM\nmodel: xpki_ceremony\npath: "+module+"\ntoken_label: ceremony\n")
	f.write(awsFile, "manufacturer: AWSKMS\nmodel: trustyca\nattributes: Region=us-west-2\n")
	f.write(gcpFile, "manufacturer: GCPKMS\nmodel: trustyca\nattributes: Keyring=projects/p/locations/us/keyRings/r\n")
	f.write(rootProfile, csrProfile("TrustyCA Root CA", "ML-DSA", "65"))
	f.write(l1Profile, csrProfile("TrustyCA Level 1 CA", "ML-DSA", "44"))
	f.write(l2Profile, csrProfile("TrustyCA Level 2 CA", "ECDSA", "384"))
	f.write(leafProfile, "common_name: localhost\nsan:\n  - localhost\nkey:\n  algo: ECDSA\n  size: 256\n")
	return f
}

// path returns the path of a file of the plan.
func (f *fixture) path(name string) string {
	return filepath.Join(f.dir, filepath.FromSlash(name))
}

// write writes a file of the plan.
func (f *fixture) write(name, content string) {
	f.t.Helper()
	path := f.path(name)
	require.NoError(f.t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(f.t, os.WriteFile(path, []byte(content), 0o600))
}

// read returns the content of a file of the plan.
func (f *fixture) read(name string) string {
	f.t.Helper()
	data, err := os.ReadFile(f.path(name))
	require.NoError(f.t, err)
	return string(data)
}

// edit replaces a text that a file of the plan has once.
func (f *fixture) edit(name, old, text string) {
	f.t.Helper()
	content := f.read(name)
	require.Equal(f.t, 1, strings.Count(content, old), "%q in %s", old, name)
	f.write(name, strings.Replace(content, old, text, 1))
}

// plan replaces a text of the plan file.
func (f *fixture) plan(old, text string) {
	f.t.Helper()
	f.edit(f.name, old, text)
}

// add adds lines at the end of the plan file.
func (f *fixture) add(lines string) {
	f.t.Helper()
	f.write(f.name, f.read(f.name)+lines)
}

// line returns the line of the plan file that has a text, which is there
// once.
func (f *fixture) line(text string) int {
	f.t.Helper()
	return lineOf(f.t, f.read(f.name), text)
}

func lineOf(t *testing.T, content, text string) int {
	t.Helper()
	require.Equal(t, 1, strings.Count(content, text), "%q", text)
	return 1 + strings.Count(content[:strings.Index(content, text)], "\n")
}

// lint checks the plan. No finding of any test shows the PIN of the
// tests, and every finding has a file and a message of one line.
func (f *fixture) lint() *Report {
	f.t.Helper()
	report, err := Lint(f.path(f.name), LintOptions{
		Now: f.now,
		Redact: func(secret string) {
			f.redacted = append(f.redacted, secret)
		},
	})
	require.NoError(f.t, err)
	require.NotNil(f.t, report)
	assert.Equal(f.t, f.path(f.name), report.Path)
	for _, finding := range report.Findings {
		assert.NotEmpty(f.t, finding.File, "%s", finding)
		assert.NotEmpty(f.t, finding.Message, "%s", finding)
		assert.NotContains(f.t, finding.String(), "\n", "%s", finding)
		assert.NotContains(f.t, finding.String(), literalPIN, "a finding shows a PIN")
	}
	for _, file := range report.Files {
		assert.NotContains(f.t, string(file.Data), literalPIN, "%s has a PIN", file.Path)
	}
	return report
}

// text returns findings as lines, for the message of a failed check.
func text(findings pkiconf.Findings) string {
	lines := make([]string, len(findings))
	for i, finding := range findings {
		lines[i] = string(finding.Rule) + ": " + finding.String()
	}
	return strings.Join(lines, "\n")
}

// only returns the one finding of a rule.
func only(t *testing.T, findings pkiconf.Findings, rule pkiconf.Rule) pkiconf.Finding {
	t.Helper()
	list := findings.Of(rule)
	require.Len(t, list, 1, "findings of %s in:\n%s", rule, text(findings))
	return list[0]
}

// request makes a certificate request with a key of its own, in PEM.
func request(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: name},
	}, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  pemRequest,
		Bytes: der,
	}))
}

// certificate makes a self-signed certificate in PEM: of a CA with a path
// length, or of something that signs no certificate.
func certificate(t *testing.T, name string, ca bool, pathLen int, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	// valid at testNow, when it has not expired then
	start := notAfter
	if testNow.Before(start) {
		start = testNow
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             start.Add(-24 * time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if ca {
		template.IsCA = true
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		template.MaxPathLen = pathLen
		template.MaxPathLenZero = pathLen == 0
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	}))
}

func TestBasePlan(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	report := f.lint()
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.False(t, report.BlocksSession())
	assert.False(t, report.BlocksRehearsal())

	require.NotNil(t, report.Plan)
	plan := report.Plan
	assert.Equal(t, Version, plan.Version)
	assert.Equal(t, "trustyca-prod", plan.Name)
	assert.Equal(t, "Root, Level 1 and Level 2 CAs of TrustyCA", plan.Description)
	assert.Equal(t, cryptoFile, plan.Crypto)
	assert.Equal(t, caFile, plan.CAConfig)
	assert.Equal(t, "trustyca_", plan.Output.Prefix)
	assert.False(t, plan.Options.Network)
	assert.Equal(t, []Root{{
		ID:         "root",
		Provider:   ProviderDefault,
		CSRProfile: rootProfile,
		KeyLabel:   "prod_trustyca_root*",
		Profile:    "ROOT",
	}}, plan.Roots)
	assert.Equal(t, []Request{
		{
			ID:         "l1_ca",
			Provider:   "AWSKMS/trustyca",
			CSRProfile: l1Profile,
			KeyLabel:   "prod_trustyca_l1_ca*",
		},
		{
			ID:         "l2_ca",
			Provider:   "AWSKMS",
			CSRProfile: l2Profile,
			KeyLabel:   "prod_trustyca_l2_ca*",
		},
	}, plan.Requests)
	assert.Equal(t, []Signing{
		{
			ID:      "l1_ca",
			Issuer:  Issuer{ID: "root"},
			Profile: "L1_CA",
		},
		{
			ID:      "l2_ca",
			Issuer:  Issuer{ID: "l1_ca"},
			Profile: "L2_CA",
		},
	}, plan.Signings)
	assert.Equal(t, []Bundle{{
		ID:    "cabundle",
		Certs: []string{"l2_ca", "l1_ca"},
	}}, plan.Bundles)
}

// TestPlanFolder: a plan is opened by its folder as well as by its file.
func TestPlanFolder(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	report, err := Lint(f.dir, LintOptions{Now: f.now})
	require.NoError(t, err)
	assert.Equal(t, f.path(PlanFile), report.Path)
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.Equal(t, f.lint().Digest, report.Digest)

	_, err = Lint(filepath.Join(f.dir, "missing"), LintOptions{})
	require.Error(t, err)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestIssuer(t *testing.T) {
	t.Parallel()
	assert.True(t, Issuer{}.IsZero())
	assert.False(t, Issuer{}.External())
	assert.False(t, Issuer{ID: "root"}.External())
	assert.Equal(t, "root", Issuer{ID: "root"}.String())
	external := Issuer{
		Cert: "in/root.pem",
		Key:  "in/root.key",
	}
	assert.True(t, external.External())
	assert.False(t, external.IsZero())
	assert.Equal(t, "in/root.pem", external.String())
	assert.True(t, Issuer{Key: "in/root.key"}.External())
}

func TestEntryName(t *testing.T) {
	t.Parallel()
	assert.Equal(t, `root "r"`, entry{kind: kindRoot, id: "r"}.String())
	assert.Equal(t, "signing 2", entry{kind: kindSigning, index: 1}.String())
}

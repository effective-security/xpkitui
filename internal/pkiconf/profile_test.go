package pkiconf

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The profiles of trustyca as they were on 2026-12-08 (its commit
// ff56e65), with the keys of a name in capitals.
const (
	trustyProfiles = "testdata/trustyca/csr_profile"
	trustyCAConfig = "testdata/trustyca/ca-config.bootstrap.yaml"
)

// capitalKey is a line of a profile with a key in capitals.
var capitalKey = regexp.MustCompile(`(?m)^\s*(?:- )?([A-Z]+):`)

// TestTrustyCAProfiles is the acceptance check of the lint: every profile
// of trustyca gives one error for each key in capitals, at the line of the
// key, with the key that was meant.
func TestTrustyCAProfiles(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join(trustyProfiles, "*.yaml"))
	require.NoError(t, err)
	require.Len(t, files, 11)

	total := 0
	for _, file := range files {
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		want := map[int]string{}
		for i, line := range strings.Split(string(data), "\n") {
			if m := capitalKey.FindStringSubmatch(line); m != nil {
				want[i+1] = m[1]
			}
		}
		require.Len(t, want, 3, file)

		report, err := LintCSRProfile(file, CSROptions{})
		require.NoError(t, err)
		assert.True(t, report.Refused, file)
		require.NotNil(t, report.Request, file)
		errs := report.Findings.Count(Error)
		assert.Equal(t, len(want), errs, "%s: %s", file, text(report.Findings))
		assert.Empty(t, report.Findings.Of(RuleRejected), "%s: the keys are not reported twice", file)
		for _, f := range report.Findings.Of(RuleUnknownKey) {
			key, ok := want[f.Line]
			require.True(t, ok, "%s: line %d", file, f.Line)
			assert.Equal(t, Error, f.Severity)
			assert.Equal(t, file, f.File)
			assert.Equal(t, `unknown key "`+key+`": the library refuses the file`, f.Message)
			assert.Equal(t, `write "`+strings.ToLower(key)+`": the keys of a YAML file are matched with their case`, f.Suggestion)
			delete(want, f.Line)
			total++
		}
		assert.Empty(t, want, file)

		// the library refuses the file, as the lint says
		var req csr.CertificateRequest
		require.Error(t, csr.DecodeProfile(file, data, &req), file)

		// the same file with the keys as the library has them
		fixed := capitalKey.ReplaceAllStringFunc(string(data), strings.ToLower)
		fixedPath := write(t, t.TempDir(), filepath.Base(file), fixed, 0o600)
		report, err = LintCSRProfile(fixedPath, CSROptions{Use: UseCA})
		require.NoError(t, err)
		assert.False(t, report.Refused, file)
		assert.Empty(t, report.Findings, "%s: %s", file, text(report.Findings))
		assert.Equal(t, "US", report.Request.Names[0].Country)
	}
	assert.Equal(t, 33, total)

	// what the keys in capitals do to a certificate: the subject of a CA
	// has no organization and no country
	report, err := LintCSRProfile(filepath.Join(trustyProfiles, "trustyca_root.yaml"), CSROptions{Use: UseRoot})
	require.NoError(t, err)
	subject := report.Findings.Of(RuleSubject)
	require.Len(t, subject, 1)
	assert.Equal(t, Warning, subject[0].Severity)
	assert.Equal(t, "the subject of a CA has no organization (o) and no country (c)", subject[0].Message)

	// its CA configuration has nothing wrong
	ca, err := LintCAConfig(trustyCAConfig, CAOptions{})
	require.NoError(t, err)
	assert.Empty(t, ca.Findings, text(ca.Findings))
	require.NotNil(t, ca.Config)
	assert.Len(t, ca.Profiles, 7)
	root, ok := ca.Profile("ROOT")
	require.True(t, ok)
	assert.True(t, root.Profile.CAConstraint.IsCA)
	assert.Positive(t, root.Line)
	_, ok = ca.Profile("none")
	assert.False(t, ok)
}

// lintCSR checks a CSR profile with the given content.
func lintCSR(t *testing.T, name, content string, use Use) *CSRProfileReport {
	t.Helper()
	report, err := LintCSRProfile(write(t, t.TempDir(), name, content, 0o600), CSROptions{Use: use})
	require.NoError(t, err)
	return report
}

func TestCSRProfileKey(t *testing.T) {
	t.Parallel()
	valid := "common_name: x\nkey:\n  algo: %s\n  size: %s\n"
	for name, tc := range map[string]struct {
		algo, size string
		say        string
	}{
		"RSA too small":       {algo: "RSA", size: "1024", say: "RSA key is too weak: 1024"},
		"RSA too large":       {algo: "RSA", size: "8192", say: "RSA key size too large"},
		"a curve":             {algo: "ECDSA", size: "255", say: "invalid curve size: 255"},
		"a parameter set":     {algo: "ML-DSA", size: "50", say: "ML-DSA"},
		"an algorithm":        {algo: "DSA", size: "2048", say: "invalid algorithm: DSA"},
		"ECDSA that encrypts": {algo: "ECDSA", size: "256\n  purpose: 2", say: "ECDSA keys are signing keys"},
		"a purpose":           {algo: "RSA", size: "2048\n  purpose: 7", say: "invalid key purpose: 7"},
	} {
		report := lintCSR(t, "p.yaml", fmt.Sprintf(valid, tc.algo, tc.size), UseUnknown)
		only(t, report.Findings, RuleKeyRequest)
		f := report.Findings[0]
		assert.Equal(t, Error, f.Severity, name)
		assert.Equal(t, 2, f.Line, name)
		assert.Contains(t, f.Message, tc.say, name)
		assert.False(t, report.Refused, "%s: the decoder of the library takes the file; the request fails later", name)

		// the library refuses the same key
		require.Error(t, report.Request.KeyRequest.Validate(), name)
	}

	// keys the library takes
	for _, key := range []string{
		"algo: RSA\n  size: 2048", "algo: rsa\n  size: 4096\n  purpose: 2", "algo: ECDSA\n  size: 521",
		"algo: ML-DSA\n  size: 87", "algo: mldsa\n  size: 44\n  purpose: 1\n  label: a",
	} {
		report := lintCSR(t, "p.yaml", "common_name: x\nkey:\n  "+key+"\n", UseUnknown)
		assert.Empty(t, report.Findings, "%s: %s", key, text(report.Findings))
	}

	// no key, and a key without a value
	report := lintCSR(t, "p.yaml", "common_name: x\n", UseUnknown)
	only(t, report.Findings, RuleKeyRequest)
	assert.Equal(t, Note, report.Findings[0].Severity)
	assert.Contains(t, report.Findings[0].Message, "the key of a request made with it is ECDSA P-256, for signing")
	report = lintCSR(t, "p.yaml", "common_name: x\nkey:\n", UseUnknown)
	only(t, report.Findings, RuleKeyRequest)
	assert.Equal(t, Error, report.Findings[0].Severity)
	assert.Equal(t, 2, report.Findings[0].Line)
}

func TestCSRProfileNames(t *testing.T) {
	t.Parallel()
	report := lintCSR(t, "p.yaml", `common_name: x
san:
  - example.com
  - "bad name with spaces"
  - 10.0.0.1
  - "http://[::1"
key:
  algo: ECDSA
  size: 256
`, UseUnknown)
	san := report.Findings.Of(RuleSAN)
	require.Len(t, san, 2, text(report.Findings))
	assert.Len(t, report.Findings, 2)
	assert.Equal(t, 4, san[0].Line)
	assert.Contains(t, san[0].Message, `invalid SAN "bad name with spaces"`)
	assert.Equal(t, 6, san[1].Line)
	assert.Equal(t, Error, san[1].Severity)
	// the library refuses them when the request is made
	_, err := csr.ParseSAN(report.Request.SAN)
	require.Error(t, err)

	// an extension whose value does not decode
	report = lintCSR(t, "p.yaml", `common_name: x
key:
  algo: ECDSA
  size: 256
extensions:
  - id: 1.2.3.4
    value: "not base64 !"
`, UseUnknown)
	ext := report.Findings.Of(RuleExtension)
	require.Len(t, ext, 1, text(report.Findings))
	assert.Equal(t, 6, ext[0].Line)
	assert.Contains(t, ext[0].Message, "extension 1.2.3.4")
}

func TestCSRProfileUse(t *testing.T) {
	t.Parallel()
	profile := func(names, key string) string {
		return "common_name: x\nnames:\n" + names + "key:\n" + key
	}
	full := "  - c: US\n    o: Acme\n"
	strong := "  algo: ECDSA\n  size: 384\n"

	// the use is not known: no rule of a CA
	weak := profile("  - l: WA\n", "  algo: RSA\n  size: 2048\n")
	assert.Empty(t, lintCSR(t, "p.yaml", weak, UseUnknown).Findings)
	assert.Empty(t, lintCSR(t, "p.yaml", weak, UseLeaf).Findings)

	// a CA: the subject
	report := lintCSR(t, "p.yaml", weak, UseCA)
	only(t, report.Findings, RuleSubject)
	assert.Equal(t, Warning, report.Findings[0].Severity)
	assert.Equal(t, 2, report.Findings[0].Line)
	report = lintCSR(t, "p.yaml", profile("  - c: US\n", strong), UseCA)
	only(t, report.Findings, RuleSubject)
	assert.Equal(t, "the subject of a CA has no organization (o)", report.Findings[0].Message)
	report = lintCSR(t, "p.yaml", profile("  - o: Acme\n  - l: WA\n", strong), UseCA)
	only(t, report.Findings, RuleSubject)
	assert.Equal(t, "the subject of a CA has no country (c)", report.Findings[0].Message)
	// the two in two entries of names
	assert.Empty(t, lintCSR(t, "p.yaml", profile("  - o: Acme\n  - c: US\n", strong), UseRoot).Findings)

	// a root: its key
	for key, say := range map[string]string{
		"  algo: RSA\n  size: 2048\n":  "an RSA key of 2048 bits is small for a root",
		"  algo: ecdsa\n  size: 256\n": "an ECDSA P-256 key is small for a root",
	} {
		report := lintCSR(t, "p.yaml", profile(full, key), UseRoot)
		only(t, report.Findings, RuleRootKey)
		assert.Equal(t, Warning, report.Findings[0].Severity)
		assert.Equal(t, say, report.Findings[0].Message)
		assert.Equal(t, 5, report.Findings[0].Line)
		// the same key is no matter for another CA
		assert.Empty(t, lintCSR(t, "p.yaml", profile(full, key), UseCA).Findings)
	}
	for _, key := range []string{
		"  algo: RSA\n  size: 3072\n", "  algo: ECDSA\n  size: 384\n", "  algo: ML-DSA\n  size: 44\n",
	} {
		assert.Empty(t, lintCSR(t, "p.yaml", profile(full, key), UseRoot).Findings, key)
	}

	assert.Equal(t, "a root", UseRoot.String())
	assert.Equal(t, "a CA", UseCA.String())
	assert.Equal(t, "a leaf certificate", UseLeaf.String())
	assert.Equal(t, "unknown", UseUnknown.String())
}

func TestCSRProfileRefused(t *testing.T) {
	t.Parallel()
	good := "common_name: x\nkey:\n  algo: ECDSA\n  size: 256\n"

	// not YAML, not JSON, empty
	report := lintCSR(t, "p.yaml", "common_name: [\n", UseUnknown)
	only(t, report.Findings, RuleSyntax)
	assert.True(t, report.Refused)
	assert.Nil(t, report.Request)
	report = lintCSR(t, "p.json", "{", UseUnknown)
	only(t, report.Findings, RuleSyntax)
	report = lintCSR(t, "p.yaml", "# nothing\n", UseUnknown)
	only(t, report.Findings, RuleSyntax)
	assert.Equal(t, "the file is empty", report.Findings[0].Message)
	assert.True(t, report.Refused)

	// a second document, which the library refuses and the keys do not show
	report = lintCSR(t, "p.yaml", good+"---\ncommon_name: y\n", UseUnknown)
	only(t, report.Findings, RuleRejected)
	assert.True(t, report.Refused)
	assert.Equal(t, 6, report.Findings[0].Line)
	assert.Contains(t, report.Findings[0].Message, "a CSR profile has one YAML document")
	// an empty one at the end is no matter
	assert.Empty(t, lintCSR(t, "p.yaml", good+"---\n", UseUnknown).Findings)

	// a value of another type: one finding, with its line
	report = lintCSR(t, "p.yaml", "common_name: x\nsan: localhost\nkey:\n  algo: ECDSA\n  size: 256\n", UseUnknown)
	only(t, report.Findings, RuleRejected)
	assert.True(t, report.Refused)
	assert.Equal(t, 2, report.Findings[0].Line)
	assert.Nil(t, report.Request)

	// an unknown key and a wrong type together: each is said once
	report = lintCSR(t, "p.yaml", "Common_Name: x\nsan: localhost\n", UseUnknown)
	require.Len(t, report.Findings, 2, text(report.Findings))
	assert.Len(t, report.Findings.Of(RuleUnknownKey), 1)
	assert.Len(t, report.Findings.Of(RuleRejected), 1)
	assert.Equal(t, `write "common_name": the keys of a YAML file are matched with their case`, report.Findings.Of(RuleUnknownKey)[0].Suggestion)

	// a key that is not near any other
	report = lintCSR(t, "p.yaml", good+"hosts:\n  - a\n", UseUnknown)
	only(t, report.Findings, RuleUnknownKey)
	assert.Contains(t, report.Findings[0].Suggestion, "the keys are: ")
	assert.True(t, report.Refused)

	// JSON: the keys match without their case, an unknown one is refused
	report = lintCSR(t, "p.json", `{"Common_Name": "x", "names": [{"C": "US", "O": "Acme"}], "key": {"algo": "ECDSA", "size": 256}}`, UseCA)
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.False(t, report.Refused)
	assert.Equal(t, "US", report.Request.Names[0].Country)
	report = lintCSR(t, "p.json", "{\n \"common_name\": \"x\",\n \"hosts\": [],\n \"key\": {\"algo\": \"ECDSA\", \"size\": 256, \"bits\": 1}\n}", UseUnknown)
	require.Len(t, report.Findings, 2, text(report.Findings))
	assert.Len(t, report.Findings.Of(RuleUnknownKey), 2, "the decoder of JSON names the first only")
	assert.Equal(t, 3, report.Findings[0].Line)
	assert.Equal(t, 4, report.Findings[1].Line)
	assert.True(t, report.Refused)
	// text after the value
	report = lintCSR(t, "p.json", `{"common_name": "x"} {}`, UseUnknown)
	only(t, report.Findings, RuleSyntax)

	// a file that cannot be read
	_, err := LintCSRProfile(filepath.Join(t.TempDir(), "none.yaml"), CSROptions{})
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = LintCAConfig(t.TempDir(), CAOptions{})
	require.ErrorIs(t, err, ErrNotRegular)
}

// lintCA checks a CA configuration with the given content.
func lintCA(t *testing.T, name, content string, opts CAOptions) *CAConfigReport {
	t.Helper()
	report, err := LintCAConfig(write(t, t.TempDir(), name, content, 0o600), opts)
	require.NoError(t, err)
	return report
}

const caProfiles = `profiles:
  server:
    expiry: 720h
    usages:
      - signing
      - server auth
  ca:
    expiry: 8760h
    usages:
      - cert sign
      - crl sign
    ca_constraint:
      is_ca: true
      max_path_len: 0
`

func TestCAConfigKeys(t *testing.T) {
	t.Parallel()
	report := lintCA(t, "ca.yaml", caProfiles, CAOptions{})
	assert.Empty(t, report.Findings, text(report.Findings))
	require.NotNil(t, report.Config)
	require.Len(t, report.Profiles, 2)
	assert.Equal(t, "ca", report.Profiles[0].Name)
	assert.Equal(t, 7, report.Profiles[0].Line)
	assert.Equal(t, "server", report.Profiles[1].Name)

	// keys the library does not know, at every depth: it ignores them
	report = lintCA(t, "ca.yaml", `Profiles: {}
profiles:
  server:
    Expiry: 1h
    expiry: 720h
    usage:
      - signing
    usages:
      - signing
    ca_constraint:
      isCA: true
    allowed_fields:
      Subject: true
    policies:
      - oid: 1.2.3
        qualifier: []
authority:
  issuer: []
  issuers:
    - label: one
      aia:
        ocspurl: x
`, CAOptions{})
	unknown := report.Findings.Of(RuleUnknownKey)
	var lines []int
	for _, f := range unknown {
		lines = append(lines, f.Line)
		assert.Equal(t, Error, f.Severity)
		assert.Contains(t, f.Message, "the library ignores it")
	}
	assert.Equal(t, []int{1, 4, 6, 11, 13, 16, 18, 22}, lines, text(report.Findings))
	assert.Equal(t, `write "profiles": the keys of a YAML file are matched with their case`, unknown[0].Suggestion)
	assert.Equal(t, `write "usages"`, unknown[2].Suggestion)
	assert.Equal(t, `write "is_ca"`, unknown[3].Suggestion)
	assert.Equal(t, `write "ocsp_url"`, unknown[7].Suggestion)

	// the library loads this file, and ignores every one of them
	_, err := authority.LoadConfig(report.Path)
	require.NoError(t, err)

	// the same in JSON, where a key matches without its case
	report = lintCA(t, "ca.json", `{
 "Profiles": {
  "server": {"expiry": "720h", "usages": ["signing"], "usage": ["x"]}
 }
}`, CAOptions{})
	only(t, report.Findings, RuleUnknownKey)
	assert.Equal(t, 3, report.Findings[0].Line)
	require.NotNil(t, report.Config)
}

func TestCAConfigRefused(t *testing.T) {
	t.Parallel()
	// every profile the library refuses is named, in the order of their
	// names, whatever the library meets first
	content := `profiles:
  zeta:
    usages:
      - signing
  alpha:
    expiry: 1h
    usages:
      - sining
  good:
    expiry: 1h
    usages:
      - signing
  rule:
    expiry: 1h
    usages:
      - signing
    allowed_names: "("
  algo:
    expiry: 1h
    usages:
      - signing
    allowed_key_algorithms:
      - dsa
`
	for range 5 {
		report := lintCA(t, "ca.yaml", content, CAOptions{})
		require.Len(t, report.Findings, 4, text(report.Findings))
		assert.Nil(t, report.Config)
		assert.Len(t, report.Profiles, 5)
		got := map[int]string{}
		for _, f := range report.Findings {
			assert.Equal(t, RuleRejected, f.Rule)
			assert.Equal(t, Error, f.Severity)
			got[f.Line] = f.Message
		}
		assert.Equal(t, map[int]string{
			2:  `the library refuses profile "zeta": no expiry set`,
			5:  `the library refuses profile "alpha": unknown usage: sining`,
			13: got[13],
			18: `the library refuses profile "algo": unknown key algorithm: dsa`,
		}, got)
		assert.Contains(t, got[13], `the library refuses profile "rule": failed to compile AllowedNames`)
	}
	_, err := authority.LoadConfig(write(t, t.TempDir(), "ca.yaml", content, 0o600))
	require.Error(t, err)

	for name, tc := range map[string]struct {
		content string
		say     string
		line    int
	}{
		"no profiles": {
			content: "authority:\n  issuers: []\n",
			say:     `the library refuses the file: no "profiles" configuration present`,
		},
		"an issuer that is not there": {
			content: caProfiles + "authority:\n  issuers:\n    - label: one\n    - label: two\n",
			say:     "profile has no issuer label",
		},
		"two issuers of one label": {
			content: "profiles:\n  p:\n    issuer_label: one\n    expiry: 1h\n    usages: [signing]\nauthority:\n  issuers:\n    - label: one\n    - label: one\n",
			say:     "duplicate issuer configuration found: one",
		},
		"a label without an issuer": {
			content: "profiles:\n  p:\n    issuer_label: other\n    expiry: 1h\n    usages: [signing]\nauthority:\n  issuers:\n    - label: one\n",
			say:     `"other" issuer not found for "p" profile`,
		},
		"a value of another type": {
			content: "profiles:\n  p:\n    expiry: 1h\n    usages: signing\n",
			say:     "the library refuses the file: ",
			line:    4,
		},
		"a profile without content": {
			content: "profiles:\n  p:\n  q:\n    expiry: 1h\n    usages: [signing]\n",
			say:     `profile "p" is empty`,
			line:    2,
		},
	} {
		report := lintCA(t, "ca.yaml", tc.content, CAOptions{})
		only(t, report.Findings, RuleRejected)
		f := report.Findings[0]
		assert.Contains(t, f.Message, tc.say, name)
		assert.Equal(t, tc.line, f.Line, name)
		assert.Nil(t, report.Config, name)
		assert.NotContains(t, f.Message, os.TempDir(), "%s: the copy the library read is not named", name)
	}

	// not YAML, and empty
	report := lintCA(t, "ca.yaml", "profiles: [\n", CAOptions{})
	only(t, report.Findings, RuleSyntax)
	report = lintCA(t, "ca.yaml", "", CAOptions{})
	only(t, report.Findings, RuleSyntax)

}

// TestParseCAConfig reads a CA configuration from its content: what the
// library would take from another place is refused, and that place is not
// read.
func TestParseCAConfig(t *testing.T) {
	const (
		config = "profiles:\n  p:\n    description: %s\n    expiry: 1h\n    usages: [signing]\n"
		kept   = "KEPT-OUT-OF-THE-CONFIGURATION"
	)
	other := write(t, t.TempDir(), "other.txt", kept, 0o600)
	t.Setenv("XPKITUI_TEST_VALUE", "from the environment")
	t.Setenv("XPKITUI_TEST_FILE", "file://"+other)

	parse := func(value string) (*authority.Config, error) {
		return ParseCAConfig("ca.yaml", []byte(strings.Replace(config, "%s", value, 1)))
	}
	for value, outside := range map[string]string{
		"file://" + other:                          "file://" + other,
		`"${XPKITUI_NOT_SET}file://` + other + `"`: "file://" + other,
		`"${file://` + other + `}"`:                "file://" + other,
		`"${XPKITUI_TEST_FILE}"`:                   "file://" + other,
		"secret://ca/description":                  "secret://ca/description",
		`"${secret://ca/description}"`:             "secret://ca/description",
	} {
		cfg, err := parse(value)
		assert.Nil(t, cfg, value)
		var refused *OutsideValueError
		require.ErrorAs(t, err, &refused, value)
		assert.Equal(t, outside, refused.Value, value)
		assert.Equal(t, `the value "`+outside+`" is taken from another place than this file`, err.Error(), value)
		assert.NotContains(t, err.Error(), kept, value)
	}

	for value, description := range map[string]string{
		"plain":                      "plain",
		`"${XPKITUI_TEST_VALUE}"`:    "from the environment",
		`"env://XPKITUI_TEST_VALUE"`: "from the environment",
		`"$XPKITUI_TEST_VALUE"`:      "$XPKITUI_TEST_VALUE",
	} {
		cfg, err := parse(value)
		require.NoError(t, err, value)
		assert.Equal(t, description, cfg.Profiles["p"].Description, value)
	}

	// the name says the format, and is not read
	cfg, err := ParseCAConfig(filepath.Join(t.TempDir(), "missing.json"),
		[]byte(`{"profiles":{"p":{"expiry":"1h","usages":["signing"]}}}`))
	require.NoError(t, err)
	assert.Contains(t, cfg.Profiles, "p")
	_, err = ParseCAConfig("ca.json", []byte(strings.Replace(config, "%s", "plain", 1)))
	require.Error(t, err, "YAML is not JSON")

	for _, content := range []string{
		"profiles:\n  p:\n",
		"authority:\n  issuers:\n    - label: ca\nprofiles:\n  ca:\n",
		"",
	} {
		assert.NotPanics(t, func() {
			cfg, err := ParseCAConfig("ca.yaml", []byte(content))
			require.Error(t, err, content)
			assert.Nil(t, cfg, content)
		})
	}
}

func TestCAConfigRules(t *testing.T) {
	t.Parallel()
	// a profile for ML-DSA keys only, with a usage such a key cannot have
	report := lintCA(t, "ca.yaml", `profiles:
  pq:
    expiry: 1h
    usages:
      - signing
      - key encipherment
      - key agreement
    allowed_key_algorithms:
      - ML-DSA
  both:
    expiry: 1h
    allowed_key_algorithms: [rsa, mldsa]
    usages:
      - key encipherment
  classic:
    expiry: 1h
    usages:
      - signing
      - key encipherment
  rsa:
    expiry: 1h
    usages: [key encipherment]
    allowed_key_algorithms: [rsa]
`, CAOptions{})
	mldsa := report.Findings.Of(RuleMLDSAUsage)
	require.Len(t, mldsa, 2, text(report.Findings))
	assert.Len(t, report.Findings, 2)
	assert.Equal(t, Error, mldsa[0].Severity)
	assert.Equal(t, 4, mldsa[0].Line)
	assert.Contains(t, mldsa[0].Message, `profile "pq" allows only ML-DSA keys`)
	assert.Contains(t, mldsa[0].Message, "key encipherment, key agreement")
	assert.Equal(t, Warning, mldsa[1].Severity)
	assert.Equal(t, 13, mldsa[1].Line)
	assert.Contains(t, mldsa[1].Message, `profile "both" allows ML-DSA keys`)
	require.NotNil(t, report.Config, "the library loads the file: it refuses the request")

	// the certificate of a CA without the usage of one
	report = lintCA(t, "ca.yaml", "profiles:\n  ca:\n    expiry: 1h\n    usages:\n      - signing\n    ca_constraint:\n      is_ca: true\n", CAOptions{})
	only(t, report.Findings, RuleCAProfile)
	assert.Equal(t, Warning, report.Findings[0].Severity)
	assert.Equal(t, 4, report.Findings[0].Line)

	// key usages in an extension count in place of usages
	report = lintCA(t, "ca.yaml", `profiles:
  pq:
    expiry: 1h
    usages: [signing]
    allowed_key_algorithms: [mldsa]
    extensions:
      - id: 2.5.29.15
        critical: true
        value: hex:03020520
  ca:
    expiry: 1h
    usages: [signing]
    ca_constraint:
      is_ca: true
    extensions:
      - id: 2.5.29.15
        value: hex:03020106
  leaf:
    expiry: 1h
    usages: [cert sign]
    ca_constraint:
      is_ca: true
    extensions:
      - id: 2.5.29.15
        value: hex:03020780
  odd:
    expiry: 1h
    usages: [key encipherment]
    allowed_key_algorithms: [mldsa]
    extensions:
      - id: 2.5.29.15
        value: hex:0500
`, CAOptions{})
	require.Len(t, report.Findings, 3, text(report.Findings))
	f := only(t, report.Findings, RuleCAProfile)
	assert.Equal(t, 23, f.Line, "the extension of leaf has digital signature only")
	mldsa = report.Findings.Of(RuleMLDSAUsage)
	require.Len(t, mldsa, 2)
	assert.Equal(t, 6, mldsa[0].Line, "the extension of pq has key encipherment")
	assert.Equal(t, 30, mldsa[1].Line, "an extension that is no key usage leaves the usages of odd")
	assert.Empty(t, report.Pair(Pairing{Profile: "ca", Use: UseCA}, time.Time{}))
	f = only(t, report.Pair(Pairing{Profile: "leaf", Use: UseCA}, time.Time{}), RuleCAProfile)
	assert.Equal(t, Error, f.Severity)

	// the issuers of a plan
	labelled := "profiles:\n  p:\n    issuer_label: L1_CA\n    expiry: 1h\n    usages: [signing]\n  any:\n    issuer_label: \"*\"\n    expiry: 1h\n    usages: [signing]\n  none:\n    expiry: 1h\n    usages: [signing]\n"
	assert.Empty(t, lintCA(t, "ca.yaml", labelled, CAOptions{}).Findings, "without a plan a label is not checked")
	assert.Empty(t, lintCA(t, "ca.yaml", labelled, CAOptions{Issuers: []string{"ROOT", "L1_CA"}}).Findings)
	report = lintCA(t, "ca.yaml", labelled, CAOptions{Issuers: []string{"ROOT", "l1_ca"}})
	only(t, report.Findings, RuleIssuerLabel)
	assert.Equal(t, Warning, report.Findings[0].Severity)
	assert.Equal(t, 3, report.Findings[0].Line)
	assert.Equal(t, `write "l1_ca"`, report.Findings[0].Suggestion)
	report = lintCA(t, "ca.yaml", labelled, CAOptions{Issuers: []string{"ROOT"}})
	only(t, report.Findings, RuleIssuerLabel)
	assert.Equal(t, "the issuers are: ROOT", report.Findings[0].Suggestion)
}

// TestCAConfigOutsideValue changes the environment: it is not parallel.
//
// The loader of the library would read the file a value names. The check
// reads no such file, and what is in it is in no finding.
func TestCAConfigOutsideValue(t *testing.T) {
	dir := t.TempDir()
	const secret = "content-of-another-file"
	other := write(t, dir, "other.txt", secret, 0o600)
	t.Setenv("XPKITUI_LINT_SOURCE", "file://"+other)

	for name, tc := range map[string]struct {
		value string
		line  int
	}{
		"a file":                  {value: "file://" + other, line: 3},
		"a secret":                {value: "secret://store/name", line: 3},
		"a file in a variable":    {value: "${XPKITUI_LINT_SOURCE}", line: 3},
		"a file after other text": {value: "x file://" + other, line: 3},
	} {
		content := "profiles:\n  p:\n    issuer_label: \"" + tc.value + "\"\n    expiry: 1h\n    usages: [signing]\n" +
			"authority:\n  issuers:\n    - label: one\n"
		report := lintCA(t, "ca.yaml", content, CAOptions{})
		f := only(t, report.Findings, RuleOutsideValue)
		assert.Len(t, report.Findings, 1, name)
		assert.Equal(t, Error, f.Severity, name)
		assert.Equal(t, tc.line, f.Line, name)
		assert.Contains(t, f.Message, "is taken from another place than this file", name)
		assert.NotContains(t, text(report.Findings), secret, name)
		assert.Nil(t, report.Config, name)
		assert.Empty(t, report.Profiles, name)

		// what the library does with the file: the label of the profile
		// is the content of the other file, or it fails for the store
		cfg, err := authority.LoadConfig(report.Path)
		if err != nil {
			continue
		}
		assert.Contains(t, cfg.Profiles["p"].IssuerLabel, secret, name)
	}

	// a key, and a value at another depth; an unknown key is still said
	report := lintCA(t, "ca.yaml", "Profiles: {}\nprofiles:\n  \"file://"+other+"\":\n    expiry: 1h\n    usages:\n      - signing\n      - secret://a\n", CAOptions{})
	require.Len(t, report.Findings, 3, text(report.Findings))
	assert.Len(t, report.Findings.Of(RuleUnknownKey), 1)
	outside := report.Findings.Of(RuleOutsideValue)
	require.Len(t, outside, 2)
	assert.Equal(t, 3, outside[0].Line)
	assert.Equal(t, 7, outside[1].Line)
	assert.NotContains(t, text(report.Findings), secret)

	// a value from the environment itself is taken, as the library does
	t.Setenv("XPKITUI_LINT_LABEL", "one")
	report = lintCA(t, "ca.yaml", "profiles:\n  p:\n    issuer_label: ${XPKITUI_LINT_LABEL}\n    expiry: 1h\n    usages: [signing]\nauthority:\n  issuers:\n    - label: one\n", CAOptions{})
	assert.Empty(t, report.Findings, text(report.Findings))
	require.NotNil(t, report.Config)
	assert.Equal(t, "one", report.Config.Profiles["p"].IssuerLabel)
}

// TestCAConfigAIATemplate changes the environment: it is not parallel.
func TestCAConfigAIATemplate(t *testing.T) {
	t.Setenv("ISSUER_ID", "from-the-environment")
	content := `profiles:
  p:
    expiry: 1h
    usages: [signing]
authority:
  issuers:
    - label: one
      aia:
        issuer_url: http://ca.example.com/v1/cert/${ISSUER_ID}
        ocsp_url: http://ca.example.com/v1/ocsp
        crl_url: "http://ca.example.com/v1/crl/${ISSUER_ID}"
    - label: two
      aia:
        issuer_url: http://ca.example.com/v1/cert/:ISSUER_ID
`
	report := lintCA(t, "ca.yaml", strings.ReplaceAll(content, "  p:\n", "  p:\n    issuer_label: \"*\"\n"), CAOptions{})
	aia := report.Findings.Of(RuleAIATemplate)
	require.Len(t, aia, 2, text(report.Findings))
	assert.Len(t, report.Findings, 2)
	assert.Equal(t, Warning, aia[0].Severity)
	assert.Equal(t, 10, aia[0].Line)
	assert.Contains(t, aia[0].Message, "issuer_url has ${...}")
	assert.Equal(t, "write :ISSUER_ID where the identifier of the issuer belongs", aia[0].Suggestion)
	assert.Equal(t, 12, aia[1].Line)
	assert.Contains(t, aia[1].Message, "crl_url has ${...}")

	// what the warning is about: the library has put the variable of the
	// environment where the issuer was meant
	require.NotNil(t, report.Config)
	issuers := report.Config.Authority.Issuers
	assert.Equal(t, "http://ca.example.com/v1/cert/from-the-environment", issuers[0].AIA.AiaURL)
	assert.Equal(t, "http://ca.example.com/v1/cert/:ISSUER_ID", issuers[1].AIA.AiaURL)
}

func TestIssuerInfo(t *testing.T) {
	t.Parallel()
	end := time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)
	cert := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "Root"},
		NotAfter:              end,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            -1,
	}
	info := IssuerOf(cert)
	assert.Equal(t, "CN=Root", info.Name)
	assert.Equal(t, end, info.NotAfter)
	assert.Negative(t, info.PathLen)

	cert.MaxPathLen = 2
	assert.Equal(t, 2, IssuerOf(cert).PathLen)
	cert.MaxPathLen, cert.MaxPathLenZero = 0, true
	assert.Equal(t, 0, IssuerOf(cert).PathLen)
	// zero without the flag is "not set", as crypto/x509 has it
	cert.MaxPathLenZero = false
	assert.Negative(t, IssuerOf(cert).PathLen)

	ca, err := LintCAConfig(trustyCAConfig, CAOptions{})
	require.NoError(t, err)
	now := time.Date(2026, 12, 10, 12, 0, 30, 0, time.UTC)
	l1, ok := ca.Profile("L1_CA")
	require.True(t, ok)
	info = IssuerOfProfile("L1_CA", l1.Profile, now)
	assert.Equal(t, "L1_CA", info.Name)
	assert.Equal(t, l1.Profile.CAConstraint.MaxPathLen, info.PathLen)
	// rounded to the minute, less the backdate, plus the expiry
	want := now.Round(time.Minute).Add(-l1.Profile.Backdate.TimeDuration()).Add(l1.Profile.Expiry.TimeDuration())
	assert.Equal(t, want, info.NotAfter)

	// a profile that makes no CA has no limit to give, and no profile
	// gives nothing
	server, ok := ca.Profile("server")
	require.True(t, ok)
	assert.Negative(t, IssuerOfProfile("server", server.Profile, now).PathLen)
	info = IssuerOfProfile("none", nil, now)
	assert.Negative(t, info.PathLen)
	assert.True(t, info.NotAfter.IsZero())
}

func TestPair(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	report := lintCA(t, "ca.yaml", `profiles:
  server:
    expiry: 720h
    usages:
      - signing
      - key encipherment
      - server auth
  ca:
    expiry: 8760h
    backdate: 1h
    usages:
      - cert sign
      - crl sign
    ca_constraint:
      is_ca: true
      max_path_len: 0
    allowed_key_algorithms:
      - ECDSA
      - mldsa
  nosign:
    expiry: 8760h
    usages:
      - signing
    ca_constraint:
      is_ca: true
`, CAOptions{})
	require.NotNil(t, report.Config, text(report.Findings))
	far := &IssuerInfo{
		Name:     "Root",
		PathLen:  1,
		NotAfter: now.AddDate(10, 0, 0),
	}

	// nothing to say
	assert.Empty(t, report.Pair(Pairing{Profile: "server"}, now))
	assert.Empty(t, report.Pair(Pairing{Profile: "server", Use: UseLeaf, KeyAlgo: "RSA", Issuer: far}, now))
	assert.Empty(t, report.Pair(Pairing{Profile: "ca", Use: UseCA, KeyAlgo: "ecdsa", Issuer: far}, now))
	assert.Empty(t, report.Pair(Pairing{Profile: "ca", Use: UseRoot, KeyAlgo: "ML-DSA"}, now))

	// a profile that is not there
	f := only(t, report.Pair(Pairing{Profile: "Server"}, now), RuleNoProfile)
	assert.Equal(t, Error, f.Severity)
	assert.Equal(t, report.Path, f.File)
	assert.Equal(t, `the CA configuration has no profile "Server"`, f.Message)
	assert.Equal(t, `write "server"`, f.Suggestion)
	f = only(t, report.Pair(Pairing{Profile: "intermediate"}, now), RuleNoProfile)
	assert.Equal(t, "the profiles are: ca, nosign, server", f.Suggestion)

	// a CA made with a profile that makes none
	list := report.Pair(Pairing{Profile: "server", Use: UseCA}, now)
	f = only(t, list, RuleCAProfile)
	assert.Len(t, list, 1)
	assert.Equal(t, Error, f.Severity)
	assert.Equal(t, 2, f.Line)
	assert.Contains(t, f.Message, `profile "server" is used for a CA and has no ca_constraint.is_ca`)
	f = only(t, report.Pair(Pairing{Profile: "nosign", Use: UseRoot}, now), RuleCAProfile)
	assert.Contains(t, f.Message, `profile "nosign" is used for a root and lacks the usage "cert sign"`)
	assert.Equal(t, 20, f.Line)

	// the key of the request
	f = only(t, report.Pair(Pairing{Profile: "ca", Use: UseCA, KeyAlgo: "rsa"}, now), RuleKeyAlgorithm)
	assert.Equal(t, Error, f.Severity)
	assert.Equal(t, `profile "ca" does not allow a key of RSA: allowed_key_algorithms is ECDSA, mldsa`, f.Message)
	list = report.Pair(Pairing{Profile: "server", Use: UseLeaf, KeyAlgo: "mldsa"}, now)
	f = only(t, list, RuleMLDSAUsage)
	assert.Len(t, list, 1)
	assert.Equal(t, Error, f.Severity)
	assert.Contains(t, f.Message, "key encipherment")

	// an issuer that may sign no CA
	leafOnly := &IssuerInfo{
		Name:     "L2",
		PathLen:  0,
		NotAfter: far.NotAfter,
	}
	f = only(t, report.Pair(Pairing{Profile: "ca", Use: UseCA, Issuer: leafOnly}, now), RulePathLength)
	assert.Equal(t, Error, f.Severity)
	assert.Contains(t, f.Message, "its issuer L2 has the path length 0")
	// it signs a leaf, and a root has no issuer
	assert.Empty(t, report.Pair(Pairing{Profile: "server", Use: UseLeaf, Issuer: leafOnly}, now))
	assert.Empty(t, report.Pair(Pairing{Profile: "ca", Use: UseRoot, Issuer: leafOnly}, now))
	unlimited := &IssuerInfo{
		Name:    "Root",
		PathLen: -1,
	}
	assert.Empty(t, report.Pair(Pairing{Profile: "ca", Use: UseCA, Issuer: unlimited}, now), "no end of validity is known")

	// a validity that ends after the issuer
	short := &IssuerInfo{
		Name:     "Root",
		PathLen:  1,
		NotAfter: now.Add(8759*time.Hour - time.Second),
	}
	f = only(t, report.Pair(Pairing{Profile: "ca", Use: UseCA, Issuer: short}, now), RuleExpiry)
	assert.Equal(t, Warning, f.Severity)
	assert.Contains(t, f.Message, `profile "ca": an expiry of 8760h0m0s ends on 2027-12-10, after the certificate of its issuer Root (2027-12-10)`)
	// the backdate counts: the validity starts an hour before now
	short.NotAfter = now.Add(8759 * time.Hour)
	assert.Empty(t, report.Pair(Pairing{Profile: "ca", Use: UseCA, Issuer: short}, now))
}

// TestPairTrustyCA pairs the steps of the bootstrap of trustyca with its
// profiles: the chain it makes has nothing wrong.
func TestPairTrustyCA(t *testing.T) {
	t.Parallel()
	ca, err := LintCAConfig(trustyCAConfig, CAOptions{})
	require.NoError(t, err)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	profile := func(name string) *authority.CertProfile {
		info, ok := ca.Profile(name)
		require.True(t, ok, name)
		return info.Profile
	}

	root := IssuerOfProfile("ROOT", profile("ROOT"), now)
	l1 := IssuerOfProfile("L1_CA", profile("L1_CA"), now)
	l2 := IssuerOfProfile("L2_CA", profile("L2_CA"), now)
	assert.Empty(t, ca.Pair(Pairing{Profile: "ROOT", Use: UseRoot, KeyAlgo: "ML-DSA"}, now))
	assert.Empty(t, ca.Pair(Pairing{Profile: "L1_CA", Use: UseCA, KeyAlgo: "ML-DSA", Issuer: root}, now))
	assert.Empty(t, ca.Pair(Pairing{Profile: "L2_CA", Use: UseCA, KeyAlgo: "ML-DSA", Issuer: l1}, now))
	assert.Empty(t, ca.Pair(Pairing{Profile: "server", Use: UseLeaf, KeyAlgo: "ML-DSA", Issuer: l2}, now))

	// a third level under the last CA of the chain is refused
	f := only(t, ca.Pair(Pairing{Profile: "L2_CA", Use: UseCA, Issuer: l2}, now), RulePathLength)
	assert.Equal(t, Error, f.Severity)
}

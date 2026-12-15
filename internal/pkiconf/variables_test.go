package pkiconf

import (
	"os"
	"strings"
	"testing"

	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// variableProfile is a CSR profile with variables; the one of the comment is
// not a value.
const variableProfile = `# the CA of ${NOBODY}
common_name: "${ORG} Root CA"
names:
  - c: US
    o: ${ORG}
key:
  algo: ECDSA
  size: ${CA_SIZE}
`

// lookupOf is the environment of a test.
func lookupOf(values map[string]string) Lookup {
	return func(name string) (string, bool) {
		value, ok := values[name]
		return value, ok
	}
}

func TestCSRProfileVariables(t *testing.T) {
	t.Parallel()
	env := lookupOf(map[string]string{
		"ORG":     "Acme: Keys",
		"CA_SIZE": "384",
		"OTHER":   "not in the file",
	})
	r := LintCSRProfileData("p.yaml", []byte(variableProfile), CSROptions{Use: UseRoot, Lookup: env})
	require.Empty(t, r.Findings, text(r.Findings))
	require.NotNil(t, r.Request)
	assert.Equal(t, "Acme: Keys Root CA", r.Request.CommonName)
	assert.Equal(t, "Acme: Keys", r.Request.Names[0].Organization)
	assert.Equal(t, 384, r.Request.KeyRequest.Size())
	assert.Equal(t, []Variable{
		{Name: "ORG", Value: "Acme: Keys", Line: 2},
		{Name: "CA_SIZE", Value: "384", Line: 8},
	}, r.Variables)
	assert.Contains(t, string(r.Content), "# the CA of ${NOBODY}\n")
	assert.Equal(t, strings.Count(variableProfile, "\n"), strings.Count(string(r.Content), "\n"))

	// the content has the values: it needs no environment
	again := LintCSRProfileData("p.yaml", r.Content, CSROptions{Use: UseRoot, Lookup: lookupOf(nil)})
	assert.Empty(t, again.Findings, text(again.Findings))
	assert.Empty(t, again.Variables)
	assert.Equal(t, r.Content, again.Content)
	assert.Equal(t, r.Request.CommonName, again.Request.CommonName)

	// a finding about a value is at its line in the file
	r = LintCSRProfileData("p.yaml", []byte(variableProfile), CSROptions{Lookup: lookupOf(map[string]string{
		"ORG":     "Acme",
		"CA_SIZE": "100",
	})})
	require.NotEmpty(t, r.Findings)
	assert.True(t, r.Findings.HasErrors())

	// JSON has its variables in quotes
	r = LintCSRProfileData("p.json", []byte(`{"common_name":"${ORG}",
"names":[{"c":"US","o":"${ORG}"}],
"key":{"algo":"ECDSA","size":"${CA_SIZE}"}}`), CSROptions{Lookup: env})
	require.Empty(t, r.Findings, text(r.Findings))
	assert.Equal(t, 384, r.Request.KeyRequest.Size())
	assert.Equal(t, 3, r.Variables[1].Line)
}

// TestEscapedVariables: a variable whose text is escaped in the file is one,
// as it is for an operation.
func TestEscapedVariables(t *testing.T) {
	t.Parallel()
	env := lookupOf(map[string]string{"ORG": "Acme"})
	for name, content := range map[string]string{
		"p.json": `{"common_name":"\u0024{ORG}","key":{"algo":"ECDSA","size":256}}`,
		"p.yaml": `common_name: "\x24{ORG}"` + "\nkey: {algo: ECDSA, size: 256}\n",
		"q.yaml": `common_name: "$\u007bORG}"` + "\nkey: {algo: ECDSA, size: 256}\n",
	} {
		r := LintCSRProfileData(name, []byte(content), CSROptions{Lookup: env})
		require.NotNil(t, r.Request, name, text(r.Findings))
		assert.Equal(t, "Acme", r.Request.CommonName, name)
		assert.Equal(t, []Variable{{Name: "ORG", Value: "Acme", Line: 1}}, r.Variables, name)
		assert.Contains(t, string(r.Content), "Acme", name)
		r = LintCSRProfileData(name, []byte(content), CSROptions{Lookup: lookupOf(nil)})
		assert.Equal(t, 1, only(t, r.Findings, RuleVariable).Line, name)
	}
	for name, content := range map[string]string{
		"ca.json": `{"profiles":{"p":{"description":"\u0024{ORG}","expiry":"1h","usages":["signing"]}}}`,
		"ca.yaml": "profiles:\n  p:\n    description: \"\\u0024{ORG}\"\n    expiry: 1h\n    usages: [signing]\n",
	} {
		r := LintCAConfigData(name, []byte(content), CAOptions{Lookup: env, Plan: true})
		require.NotNil(t, r.Config, name, text(r.Findings))
		assert.Equal(t, "Acme", r.Config.Profiles["p"].Description, name)
		assert.Len(t, r.Variables, 1, name)
		r = LintCAConfigData(name, []byte(content), CAOptions{Lookup: lookupOf(nil), Plan: true})
		only(t, r.Findings, RuleVariable)
	}
}

func TestVariablesNotSet(t *testing.T) {
	t.Parallel()
	r := LintCSRProfileData("p.yaml", []byte(variableProfile), CSROptions{Lookup: lookupOf(nil)})
	require.Len(t, r.Findings, 2, text(r.Findings))
	assert.True(t, r.Refused)
	assert.Nil(t, r.Request)
	assert.Nil(t, r.Content)
	for i, want := range []struct {
		name string
		line int
	}{
		{"ORG", 2},
		{"CA_SIZE", 8},
	} {
		f := r.Findings[i]
		assert.Equal(t, RuleVariable, f.Rule)
		assert.Equal(t, Error, f.Severity)
		assert.Equal(t, want.line, f.Line)
		assert.Contains(t, f.Message, "the variable "+want.name+" is not set")
		assert.Contains(t, f.Suggestion, "set "+want.name+" in the environment")
	}

	ca := LintCAConfigData("ca.yaml", []byte("profiles:\n  ca:\n    expiry: ${CA_EXPIRY}\n    usages: [cert sign]\n"),
		CAOptions{Lookup: lookupOf(nil)})
	f := only(t, ca.Findings, RuleVariable)
	assert.Equal(t, 3, f.Line)
	assert.Nil(t, ca.Config)
	assert.Nil(t, ca.Content)
}

// TestVariableValues: a value cannot add a key or a line, and one that is
// refused is in no finding.
func TestVariableValues(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"a line":      "Acme\nkey: {algo: RSA}",
		"an escape":   "Acme\x1b[2J",
		"a variable":  "${OTHER}",
		"not text":    "Acme\xff",
		"a zero byte": "Acme\u0000",
	} {
		r := LintCSRProfileData("p.yaml", []byte(variableProfile), CSROptions{Lookup: lookupOf(map[string]string{
			"ORG":     value,
			"CA_SIZE": "384",
		})})
		f := only(t, r.Findings, RuleVariable)
		assert.Contains(t, f.Message, "ORG", name)
		assert.Equal(t, 2, f.Line, name)
		assert.NotContains(t, f.Message, "Acme", name)
		assert.Nil(t, r.Request, name)
	}
	r := LintCSRProfileData("p.yaml", []byte(variableProfile), CSROptions{Lookup: lookupOf(map[string]string{
		"ORG":     `Acme" , key: {size: 1}`,
		"CA_SIZE": "384",
	})})
	require.Empty(t, r.Findings, text(r.Findings))
	assert.Equal(t, `Acme" , key: {size: 1} Root CA`, r.Request.CommonName)

	// a name that is none
	r = LintCSRProfileData("p.yaml", []byte("common_name: ${env://ORG}\nkey: {algo: ECDSA, size: 256}\n"), CSROptions{Lookup: lookupOf(nil)})
	assert.Equal(t, 1, only(t, r.Findings, RuleVariable).Line)
}

func TestCAConfigVariables(t *testing.T) {
	t.Parallel()
	const content = `profiles:
  L1_CA:
    description: ${WHAT}
    expiry: ${CA_EXPIRY}
    usages: [cert sign, crl sign]
    ca_constraint:
      is_ca: true
      max_path_len: ${CA_PATH}
`
	env := lookupOf(map[string]string{
		"WHAT":      "a CA",
		"CA_EXPIRY": "87600h",
		"CA_PATH":   "1",
	})
	r := LintCAConfigData("ca.yaml", []byte(content), CAOptions{Lookup: env, Plan: true})
	require.Empty(t, r.Findings, text(r.Findings))
	require.Len(t, r.Profiles, 1)
	assert.Equal(t, 2, r.Profiles[0].Line)
	assert.Equal(t, "87600h0m0s", r.Profiles[0].Profile.Expiry.TimeDuration().String())
	assert.Equal(t, 1, r.Profiles[0].Profile.CAConstraint.MaxPathLen)
	assert.Len(t, r.Variables, 3)
	require.NotNil(t, r.Config)
	cfg, err := ParseCAConfig("ca.yaml", r.Content)
	require.NoError(t, err)
	assert.Equal(t, "a CA", cfg.Profiles["L1_CA"].Description)
}

// TestPlanTakesNothingLater: what the loader takes from the environment
// when a file is used is refused in a plan, and taken elsewhere.
func TestPlanTakesNothingLater(t *testing.T) {
	t.Setenv("XPKITUI_LATER", "later")
	const value = "profiles:\n  p:\n    description: env://XPKITUI_LATER\n    expiry: 1h\n    usages: [signing]\n"
	r := lintCA(t, "ca.yaml", value, CAOptions{})
	assert.Empty(t, r.Findings, text(r.Findings))
	assert.Equal(t, "later", r.Config.Profiles["p"].Description)
	r = lintCA(t, "ca.yaml", value, CAOptions{Plan: true})
	f := only(t, r.Findings, RuleVariable)
	assert.Equal(t, 3, f.Line)
	assert.Equal(t, Error, f.Severity)
	assert.Contains(t, f.Message, "env://XPKITUI_LATER")
	assert.NotContains(t, text(r.Findings), "later,")

	// a variable in a key is not replaced by the check
	r = lintCA(t, "ca.yaml", "profiles:\n  p${XPKITUI_LATER}:\n    expiry: 1h\n    usages: [signing]\n", CAOptions{Plan: true})
	assert.NotEmpty(t, r.Findings.Of(RuleVariable), text(r.Findings))
}

func TestDecodeCSRProfile(t *testing.T) {
	t.Setenv("ORG", "Acme")
	t.Setenv("CA_SIZE", "256")
	var req csr.CertificateRequest
	require.NoError(t, DecodeCSRProfile("p.yaml", []byte(variableProfile), &req))
	assert.Equal(t, "Acme Root CA", req.CommonName)
	assert.Equal(t, 256, req.KeyRequest.Size())

	// nothing was set up for it
	require.NoError(t, os.Unsetenv("CA_SIZE"))
	assert.ErrorContains(t, DecodeCSRProfile("p.yaml", []byte(variableProfile), &req), "CA_SIZE")
}

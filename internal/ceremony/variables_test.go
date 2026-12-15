package ceremony

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// environment is the one the plans of a test are checked in.
type environment map[string]string

func (e environment) options() LintOptions {
	return LintOptions{
		Lookup: func(name string) (string, bool) {
			value, ok := e[name]
			return value, ok
		},
	}
}

// withVariables gives the plan of an engine variables, and checks it with
// env.
func withVariables(t *testing.T, e *engine, env environment) {
	t.Helper()
	e.write("csr/root.yaml", csrProfile("${ORG} Root CA", "ECDSA", "${ROOT_SIZE}"))
	e.write("ca-config.yaml", strings.Replace(baseCA, "43800h", "${ROOT_EXPIRY}", 1))
	var err error
	e.report, err = Lint(filepath.Join(e.planDir, PlanFile), env.options())
	require.NoError(t, err)
}

// TestPlanVariables: the plan is what its variables make of it. Another
// value is another plan, whose rehearsal is stale, and a session that is
// sealed has the values and needs no environment.
func TestPlanVariables(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	env := environment{
		"ORG":         "Acme",
		"ROOT_SIZE":   "384",
		"ROOT_EXPIRY": "43800h",
	}
	withVariables(t, e, env)
	require.Empty(t, e.report.Findings, text(e.report.Findings))
	assert.Equal(t, []Variable{
		{File: "ca-config.yaml", Variable: pkiconf.Variable{Name: "ROOT_EXPIRY", Value: "43800h", Line: 10}},
		{File: "csr/root.yaml", Variable: pkiconf.Variable{Name: "ORG", Value: "Acme", Line: 1}},
		{File: "csr/root.yaml", Variable: pkiconf.Variable{Name: "ROOT_SIZE", Value: "384", Line: 7}},
	}, e.report.Variables)
	for _, f := range e.report.Files {
		assert.NotContains(t, string(f.Data), "${", f.Path)
	}
	before := e.report
	e.rehearse()
	_, err := ReadRehearsal(before, e.output)
	require.NoError(t, err)

	// the files are the same, and the plan is not
	changed := environment{
		"ORG":         "Other",
		"ROOT_SIZE":   "384",
		"ROOT_EXPIRY": "43800h",
	}
	other, err := Recheck(before, changed.options())
	require.ErrorIs(t, err, ErrPlanChanged)
	assert.NotEqual(t, before.Digest, other.Digest)
	_, err = ReadRehearsal(other, e.output)
	require.Error(t, err, "the rehearsal is of the other value")
	same, err := Recheck(before, env.options())
	require.NoError(t, err)
	assert.Equal(t, before.Digest, same.Digest)
	// a value of the CA configuration is in the digest as well
	changed["ORG"], changed["ROOT_EXPIRY"] = "Acme", "50000h"
	_, err = Recheck(before, changed.options())
	require.ErrorIs(t, err, ErrPlanChanged)

	// the sessions run with what was checked: none of the variables is in
	// the environment of the test
	for name := range env {
		_, set := os.LookupEnv(name)
		require.False(t, set, name)
	}
	req := e.request()
	all(t, req)
	_, err = req.Close(e.ctx)
	require.NoError(t, err)
	sign := e.signing(req.Dir())
	all(t, sign)
	_, err = sign.Close(e.ctx)
	require.NoError(t, err)
	root := cert(t, filepath.Join(req.Dir(), evidence.OutFolder, "t_root.pem"))
	assert.Equal(t, "Acme Root CA", root[0].Subject.CommonName)

	for _, dir := range []string{req.Dir(), sign.Dir()} {
		copied, err := os.ReadFile(filepath.Join(dir, evidence.PlanFolder, "csr", "root.yaml"))
		require.NoError(t, err)
		assert.Contains(t, string(copied), "Acme Root CA")
		sealed, err := Lint(filepath.Join(dir, evidence.PlanFolder, PlanFile), environment{}.options())
		require.NoError(t, err)
		assert.Equal(t, before.Digest, sealed.Digest, "the digest of the copy, without the environment")
		assert.Empty(t, sealed.Variables)
	}
	for _, v := range evidence.Verify(e.ctx, evidence.VerifyOptions{
		Dirs:           []string{req.Dir(), sign.Dir()},
		ApprovalDigest: ApprovalDigest,
	}) {
		assert.Empty(t, v.Findings, v.Dir)
		assert.Equal(t, evidence.OutcomeClosed, v.Result)
	}
}

// TestPlanVariableNotSet: a variable without a value is a finding of its
// file, at its line, and stops a rehearsal and a session.
func TestPlanVariableNotSet(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	withVariables(t, e, environment{"ROOT_SIZE": "384"})
	assert.True(t, e.report.BlocksRehearsal())
	assert.True(t, e.report.BlocksSession())
	found := e.report.Findings.Of(pkiconf.RuleVariable)
	require.Len(t, found, 2, text(e.report.Findings))
	assert.Equal(t, 10, found[0].Line)
	assert.Contains(t, found[0].Message, "ROOT_EXPIRY")
	assert.Equal(t, filepath.Join(e.planDir, "csr", "root.yaml"), found[1].File)
	assert.Equal(t, 1, found[1].Line)
	assert.Contains(t, found[1].Message, "ORG")
	assert.Empty(t, e.report.Variables, "none of a file that has no values")
}

// TestPlanIssuerID: the identifier of the issuer, which no variable has, is
// in the files of the plan in the form the environment does not change.
func TestPlanIssuerID(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.write("ca-config.yaml", baseCA+`authority:
  issuers:
    - label: one
      aia:
        issuer_url: http://ca.example.com/${ISSUER_ID}
`)
	report, err := Lint(filepath.Join(e.planDir, PlanFile), environment{}.options())
	require.NoError(t, err)
	assert.Empty(t, report.Findings.Of(pkiconf.RuleVariable), text(report.Findings))
	assert.Empty(t, report.Variables)
	for _, f := range report.Files {
		assert.NotContains(t, string(f.Data), "${ISSUER_ID}", f.Path)
	}
}

// TestPlanFromTheEnvironment: a CA configuration of a plan takes nothing
// from the environment after its check.
func TestPlanFromTheEnvironment(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.write("ca-config.yaml", strings.Replace(baseCA, "43800h", "env://ROOT_EXPIRY", 1))
	report, err := Lint(filepath.Join(e.planDir, PlanFile), environment{"ROOT_EXPIRY": "43800h"}.options())
	require.NoError(t, err)
	assert.NotEmpty(t, report.Findings.Of(pkiconf.RuleVariable), text(report.Findings))
	assert.True(t, report.BlocksRehearsal())
}

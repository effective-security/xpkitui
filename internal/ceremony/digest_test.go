package ceremony

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// paths returns the paths of the files of a report.
func paths(report *Report) []string {
	list := make([]string, len(report.Files))
	for i, file := range report.Files {
		list[i] = file.Path
	}
	return list
}

// TestDigest: the digest of a plan is of the plan file and of every file
// it names, and of no other file of its folder.
func TestDigest(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	report := f.lint()
	named := []string{
		caFile, PlanFile, cryptoFile, l1Profile, l2Profile, rootProfile, awsFile, gcpFile, softHSMFile,
	}
	assert.Equal(t, named, paths(report))
	for _, file := range report.Files {
		assert.Equal(t, f.read(file.Path), string(file.Data), file.Path)
		assert.False(t, file.Redacted, file.Path)
	}
	require.NotEmpty(t, report.Digest)
	assert.Equal(t, evidence.Digest(report.Files), report.Digest)
	assert.Len(t, report.Digest, hex.EncodedLen(sha256.Size))

	// a file the plan does not name is no part of it: the CSR profile of
	// a server, a copy an editor left, a file of the rehearsal
	f.write(leafProfile, f.read(leafProfile)+"# changed\n")
	f.write("ceremony.yaml.bak", "version: 0\n")
	f.write("rehearsal/expect.json", "{}\n")
	assert.Equal(t, report.Digest, f.lint().Digest)

	// every file it names is
	for _, name := range named {
		before := f.read(name)
		f.write(name, before+"# changed\n")
		changed := f.lint()
		assert.Empty(t, changed.Findings, text(changed.Findings))
		assert.NotEqual(t, report.Digest, changed.Digest, name)
		f.write(name, before)
	}
	assert.Equal(t, report.Digest, f.lint().Digest)

	// the same file under another name of the path is the same file
	f.plan("ca_config: ca-config.yaml", "ca_config: ./csr_profile/../ca-config.yaml")
	other := f.lint()
	assert.Equal(t, named, paths(other))
	assert.NotEqual(t, report.Digest, other.Digest, "the plan file is another")
}

// TestDigestWithoutThePIN: a PIN that is written in a token configuration
// is in no file of a report, and the digest is the one of the copies.
func TestDigestWithoutThePIN(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	without := f.lint().Digest

	token := f.read(softHSMFile)
	f.write(softHSMFile, token+"pin: "+literalPIN+" # the PIN\n")
	report := f.lint()
	finding := only(t, report.Findings, pkiconf.RulePINLiteral)
	assert.Equal(t, pkiconf.Warning, finding.Severity)
	assert.Len(t, report.Findings, 1, text(report.Findings))
	assert.Contains(t, f.redacted, literalPIN, "the redactor of the log gets the PIN")

	require.NotEmpty(t, report.Digest)
	assert.NotEqual(t, without, report.Digest)
	for _, file := range report.Files {
		if file.Path != softHSMFile {
			assert.False(t, file.Redacted, file.Path)
			continue
		}
		assert.True(t, file.Redacted)
		// the line of the PIN and no other
		assert.Equal(t, token+"pin: "+pkiconf.PINRedacted+" # the PIN\n", string(file.Data))
	}

	// the digest says nothing about the PIN
	f.write(softHSMFile, token+"pin: another-"+literalPIN+" # the PIN\n")
	assert.Equal(t, report.Digest, f.lint().Digest)

	// The copy a session keeps has the digest of the plan it was made of.
	copied := &fixture{
		t:    t,
		dir:  filepath.Join(t.TempDir(), "plan"),
		name: PlanFile,
		now:  f.now,
	}
	for _, file := range report.Files {
		copied.write(file.Path, string(file.Data))
	}
	again := copied.lint()
	assert.Equal(t, report.Digest, again.Digest)
	assert.Equal(t, paths(report), paths(again))
	for _, file := range again.Files {
		assert.False(t, file.Redacted, "%s: nothing is left to take out", file.Path)
	}
}

// TestPINFile: the file of a PIN is named by a plan and is no part of it.
func TestPINFile(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	f.write("tokens/pin.txt", literalPIN+"\n")
	f.write(softHSMFile, f.read(softHSMFile)+"pin: file:pin.txt\n")
	report := f.lint()
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.NotContains(t, paths(report), "tokens/pin.txt")
	assert.Empty(t, f.redacted, "the file of a PIN is not read")
	for _, file := range report.Files {
		assert.False(t, file.Redacted, file.Path)
	}

	// another PIN in the file is the same plan
	f.write("tokens/pin.txt", "another-"+literalPIN+"\n")
	assert.Equal(t, report.Digest, f.lint().Digest)
}

// TestNoDigest: a plan with a file that is not read, or not in its
// folder, has no digest: what a session would copy is not known.
func TestNoDigest(t *testing.T) {
	t.Parallel()
	cases := map[string]func(f *fixture){
		"a file that is not there": func(f *fixture) {
			require.NoError(f.t, os.Remove(f.path(l2Profile)))
		},
		"a token configuration that is not there": func(f *fixture) {
			require.NoError(f.t, os.Remove(f.path(gcpFile)))
		},
		"a token configuration outside the folder": func(f *fixture) {
			outside := filepath.Join(f.dir, "..", "gcpkms.yaml")
			require.NoError(f.t, os.Rename(f.path(gcpFile), outside))
			f.edit(cryptoFile, gcpFile, outside)
		},
		"a token configuration that is not YAML": func(f *fixture) {
			f.write(awsFile, "manufacturer: [\n")
		},
		"a PIN that is not taken out": func(f *fixture) {
			// the PIN is written once and used in two places
			f.write(softHSMFile, strings.Replace(f.read(softHSMFile), "token_label: ceremony\n",
				"token_label: &pin "+literalPIN+"\npin: *pin\n", 1))
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newPlan(t)
			change(f)
			report := f.lint()
			assert.True(t, report.Findings.HasErrors(), text(report.Findings))
			assert.True(t, report.BlocksSession())
			assert.Empty(t, paths(report))
			assert.Empty(t, report.Digest)
		})
	}
}

// TestPINThatIsNotTakenOut: the finding says what to do, and has nothing
// of the PIN.
func TestPINThatIsNotTakenOut(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	f.write(softHSMFile, strings.Replace(f.read(softHSMFile), "token_label: ceremony\n",
		"token_label: &pin "+literalPIN+"\npin: *pin\n", 1))
	report := f.lint()
	finding := only(t, report.Findings, RuleFile)
	assert.Equal(t, pkiconf.Error, finding.Severity)
	assert.Equal(t, f.path(softHSMFile), finding.File)
	assert.Contains(t, finding.Message, "cannot be taken out of the copy")
	assert.Contains(t, finding.Suggestion, "file:<path>")
	assert.Contains(t, f.redacted, literalPIN)
}

// TestRecheck: a check again of a plan whose files are the same passes,
// and one whose token configuration, crypto configuration or plan file
// changed since is ErrPlanChanged, with the new report.
func TestRecheck(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	report := f.lint()
	require.NotEmpty(t, report.Digest)
	opts := LintOptions{Now: f.now}

	again, err := Recheck(report, opts)
	require.NoError(t, err)
	assert.Equal(t, report.Digest, again.Digest)

	for _, name := range []string{softHSMFile, cryptoFile, PlanFile} {
		before := f.read(name)
		f.write(name, before+"# changed\n")
		changed, err := Recheck(report, opts)
		require.ErrorIs(t, err, ErrPlanChanged, name)
		require.NotNil(t, changed)
		assert.NotEqual(t, report.Digest, changed.Digest, name)
		f.write(name, before)
	}

	// a report without a digest holds for no files
	blank := *report
	blank.Digest = ""
	_, err = Recheck(&blank, opts)
	require.ErrorIs(t, err, ErrPlanChanged)

	// no report is no plan
	_, err = Recheck(nil, opts)
	require.ErrorIs(t, err, ErrPlanBlocked)

	// a plan file that is gone is the error of the check
	require.NoError(t, os.Remove(f.path(PlanFile)))
	_, err = Recheck(report, opts)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrPlanChanged)
}

package ceremony

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// outsideText is in a file that is not in the folder of the plan: it is
// in no finding and in no file of a report.
const outsideText = "common_name: a-file-of-another-place"

// link makes a symbolic link of the plan: name leads to target.
func (f *fixture) link(name, target string) {
	f.t.Helper()
	path := f.path(name)
	require.NoError(f.t, os.RemoveAll(path))
	require.NoError(f.t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(f.t, os.Symlink(target, path))
}

// outside writes a file next to the folder of the plan and returns its
// path.
func (f *fixture) outside(name, content string) string {
	f.t.Helper()
	path := filepath.Join(filepath.Dir(f.dir), filepath.FromSlash(name))
	require.NoError(f.t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(f.t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// TestLinkOutOfThePlan: a file of a plan whose path is in the folder and
// that is a symbolic link to another place is not read. A session copies
// the files of a plan into evidence that others get: a plan from somebody
// else would make it copy any file the operator may read.
func TestLinkOutOfThePlan(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		// change makes the link, and returns the text of the plan on the
		// line of the finding.
		change  func(f *fixture) string
		message string
	}{
		{
			name: "a file that is a link",
			change: func(f *fixture) string {
				f.outside("root.yaml", outsideText+"\n")
				f.link(rootProfile, "../../root.yaml")
				return "csr_profile: csr_profile/root.yaml"
			},
			message: `csr_profile "csr_profile/root.yaml": a symbolic link leads out of the folder of the plan`,
		},
		{
			name: "a link with an absolute path",
			change: func(f *fixture) string {
				f.link(caFile, f.outside("ca.yaml", baseCA+"# "+outsideText+"\n"))
				return "ca_config: ca-config.yaml"
			},
			message: `ca_config "ca-config.yaml": a symbolic link leads out of the folder of the plan`,
		},
		{
			// a link to a file of the folder by its whole path is refused
			// as well: it leads somewhere else when the folder is copied
			name: "a link with an absolute path into the folder",
			change: func(f *fixture) string {
				f.write("ca.yaml", baseCA)
				f.link(caFile, f.path("ca.yaml"))
				return "ca_config: ca-config.yaml"
			},
			message: "a symbolic link leads out of the folder of the plan",
		},
		{
			name: "a folder that is a link",
			change: func(f *fixture) string {
				f.outside("profiles/root.yaml", outsideText+"\n")
				f.outside("profiles/l1_ca.yaml", outsideText+"\n")
				f.outside("profiles/l2_ca.yaml", outsideText+"\n")
				f.link("csr_profile", "../profiles")
				return "csr_profile: csr_profile/root.yaml"
			},
			message: `csr_profile "csr_profile/root.yaml": a symbolic link leads out of the folder of the plan`,
		},
		{
			name: "a token configuration that is a link",
			change: func(f *fixture) string {
				f.outside("aws.yaml", "manufacturer: AWSKMS\nmodel: trustyca\npin: "+literalPIN+"\n# "+outsideText+"\n")
				f.link(awsFile, "../../aws.yaml")
				return "crypto: crypto.yaml"
			},
			message: "awskms.yaml, which crypto.yaml names: a symbolic link leads out of the folder of the plan",
		},
		{
			name: "a crypto configuration that is a link",
			change: func(f *fixture) string {
				f.outside("crypto.yaml", "default: plan/tokens/softhsm.yaml\n# "+outsideText+"\n")
				f.link(cryptoFile, "../crypto.yaml")
				return "crypto: crypto.yaml"
			},
			message: `crypto "crypto.yaml": a symbolic link leads out of the folder of the plan`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newPlan(t)
			at := c.change(f)
			report := f.lint()

			var found pkiconf.Findings
			for _, finding := range report.Findings.Of(RuleFile) {
				if finding.File == f.path(f.name) && finding.Line == f.line(at) {
					found = append(found, finding)
				}
			}
			require.NotEmpty(t, found, text(report.Findings))
			assert.Equal(t, pkiconf.Error, found[0].Severity)
			assert.Contains(t, found[0].Message, c.message)
			assert.Contains(t, found[0].Suggestion, "into the folder of the plan")

			assert.True(t, report.BlocksSession())
			assert.True(t, report.BlocksRehearsal())
			assert.Empty(t, paths(report), "a plan with a file from another place has no files")
			assert.Empty(t, report.Digest)
			assert.NotContains(t, text(report.Findings), outsideText)
			assert.Empty(t, f.redacted, "a PIN of a file that is not read is not known")
		})
	}
}

// TestPlanFileIsALink: the file of a plan that leads out of its folder is
// not read at all.
func TestPlanFileIsALink(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	f.link(PlanFile, f.outside("ceremony.yaml", basePlan))
	for _, path := range []string{f.path(PlanFile), f.dir} {
		report, err := Lint(path, LintOptions{Now: f.now})
		require.ErrorIs(t, err, pkiconf.ErrOutside)
		assert.Nil(t, report)
	}

	// a folder that is not there
	_, err := Lint(filepath.Join(f.dir, "none", PlanFile), LintOptions{})
	require.ErrorIs(t, err, os.ErrNotExist)
}

// TestLinkInThePlan: a link that stays in the folder is a file of the
// plan under the name the plan gives it, with the content it leads to.
func TestLinkInThePlan(t *testing.T) {
	t.Parallel()
	f := newPlan(t)
	plain := f.lint()
	require.Empty(t, plain.Findings, text(plain.Findings))

	// the folder of the plan is itself reached through a link
	linked := filepath.Join(filepath.Dir(f.dir), "current")
	require.NoError(t, os.Symlink(f.dir, linked))
	through, err := Lint(linked, LintOptions{Now: f.now})
	require.NoError(t, err)
	assert.Empty(t, through.Findings, text(through.Findings))
	assert.Equal(t, plain.Digest, through.Digest)

	f.write("shared/ca.yaml", baseCA)
	f.link(caFile, "shared/ca.yaml")
	f.write("profiles/root.yaml", f.read(rootProfile))
	f.write("profiles/l1_ca.yaml", f.read(l1Profile))
	f.write("profiles/l2_ca.yaml", f.read(l2Profile))
	f.link("csr_profile", "profiles")
	report := f.lint()
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.Equal(t, paths(plain), paths(report), "the names of the plan, not what they lead to")
	assert.Equal(t, plain.Digest, report.Digest, "the same contents under the same names")

	// what a link leads to is what is checked
	f.write("shared/ca.yaml", baseCA+"# changed\n")
	assert.NotEqual(t, plain.Digest, f.lint().Digest)
}

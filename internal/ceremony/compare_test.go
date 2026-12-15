package ceremony

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFindRehearsal finds the rehearsal of a plan: none, of the plan as
// it is, of an earlier version, and one that cannot be read.
func TestFindRehearsal(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	found, err := FindRehearsal(e.report, e.output)
	require.NoError(t, err)
	assert.Nil(t, found, "no rehearsal")
	found, err = FindRehearsal(nil, e.output)
	require.NoError(t, err)
	assert.Nil(t, found)

	out := e.rehearse()
	found, err = FindRehearsal(e.report, e.output)
	require.NoError(t, err)
	require.NotNil(t, found)
	assert.True(t, found.Current)
	assert.False(t, found.Stale)
	assert.Empty(t, found.Problem)
	asJSON := func(x *Expect) string {
		data, err := json.Marshal(x)
		require.NoError(t, err)
		return string(data)
	}
	assert.JSONEq(t, asJSON(out.Expect), asJSON(found.Expect))
	dir := RehearsalPath(e.output, e.report)
	assert.Equal(t, map[string]string{
		"root":     filepath.Join(dir, "t_root.pem"),
		"l1":       filepath.Join(dir, "t_l1.pem"),
		"l2":       filepath.Join(dir, "t_l2.pem"),
		"cabundle": filepath.Join(dir, "t_cabundle.pem"),
	}, found.Certificates, "the certificates of the roots, the signings and the bundles")

	// the plan changed since: the rehearsal is of an earlier version
	e.write("csr/l1.yaml", csrProfile("Test Level 1 CA, changed", "ECDSA", "256"))
	changed, err := Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	found, err = FindRehearsal(changed, e.output)
	require.NoError(t, err)
	require.NotNil(t, found)
	assert.False(t, found.Current)
	assert.True(t, found.Stale)
	assert.Contains(t, found.Problem, "the plan changed since its rehearsal")
	assert.JSONEq(t, asJSON(out.Expect), asJSON(found.Expect), "what the earlier version made is read")

	// the prefix of the files changed since: the certificates are found
	// with the prefix the rehearsal was written with
	text, err := os.ReadFile(filepath.Join(e.planDir, PlanFile))
	require.NoError(t, err)
	e.write(PlanFile, strings.Replace(string(text), "prefix: t_", "prefix: n_", 1))
	renamed, err := Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	require.Equal(t, "n_", renamed.Plan.Output.Prefix)
	found, err = FindRehearsal(renamed, e.output)
	require.NoError(t, err)
	require.NotNil(t, found)
	assert.True(t, found.Stale)
	assert.Equal(t, filepath.Join(dir, "t_root.pem"), found.Certificates["root"])
	assert.Equal(t, filepath.Join(dir, "t_cabundle.pem"), found.Certificates["cabundle"])
	assert.Len(t, found.Certificates, 4)
	e.write(PlanFile, string(text))

	// a certificate that is gone is not one of them
	require.NoError(t, os.Remove(filepath.Join(dir, "t_l2.pem")))
	found, err = FindRehearsal(e.report, e.output)
	require.NoError(t, err)
	assert.NotContains(t, found.Certificates, "l2")
	assert.Contains(t, found.Certificates, "root")

	// an expectation of another version of the program
	expect := filepath.Join(dir, ExpectFile)
	require.NoError(t, os.WriteFile(expect, []byte(`{"version":2}`), 0o600))
	found, err = FindRehearsal(e.report, e.output)
	require.NoError(t, err)
	require.NotNil(t, found)
	assert.Nil(t, found.Expect)
	assert.False(t, found.Current)
	assert.False(t, found.Stale)
	assert.Contains(t, found.Problem, "version 2")
	assert.Len(t, found.Certificates, 3, "the certificates of the plan, with its prefix")

	// a link out of the output folder is not followed
	outside := filepath.Join(e.dir, "expect.json")
	require.NoError(t, os.WriteFile(outside, []byte(`{}`), 0o600))
	require.NoError(t, os.Remove(expect))
	require.NoError(t, os.Symlink(outside, expect))
	_, err = FindRehearsal(e.report, e.output)
	require.Error(t, err)

	// no output folder, and one that is gone or is a file
	for _, output := range []string{"", filepath.Join(e.dir, "gone")} {
		found, err = FindRehearsal(e.report, output)
		require.NoError(t, err)
		assert.Nil(t, found)
		_, err = ReadRehearsal(e.report, output)
		require.ErrorIs(t, err, ErrNotRehearsed)
	}
	_, err = FindRehearsal(e.report, outside)
	require.Error(t, err)
}

// TestCompareRehearsals compares two rehearsals entry by entry.
func TestCompareRehearsals(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	before := e.rehearse().Expect
	assert.Nil(t, CompareRehearsals(nil, before), "no earlier rehearsal")
	assert.Nil(t, CompareRehearsals(before, nil))

	// a rehearsal of the same plan makes the same, whatever the keys and
	// the dates
	again := e.rehearse().Expect
	assert.Empty(t, CompareRehearsals(before, again))

	// another subject and key of the Level 1 CA: its request and its
	// certificate change, and the issuer of the Level 2 CA
	e.write("csr/l1.yaml", csrProfile("Test Level 1 CA, changed", "ECDSA", "384"))
	changed, err := Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	e.report = changed
	after := e.rehearse().Expect
	got := CompareRehearsals(before, after)
	require.Len(t, got, 3)
	assert.Equal(t, []string{"request l1", "signing l1", "signing l2"}, []string{
		got[0].Kind + " " + got[0].ID,
		got[1].Kind + " " + got[1].ID,
		got[2].Kind + " " + got[2].ID,
	})
	for _, c := range got {
		assert.Equal(t, ChangeChanged, c.State)
	}
	assert.Contains(t, got[0].Differences, "request key: was `{\"algorithm\":\"ECDSA\",\"size\":256}`, is `{\"algorithm\":\"ECDSA\",\"size\":384}`")
	assert.Contains(t, got[0].Differences, "request subject: was `\"C=US, O=TrustyCA, CN=Test Level 1 CA\"`, is `\"C=US, O=TrustyCA, CN=Test Level 1 CA, changed\"`")
	assert.Len(t, got[2].Differences, 1)
	assert.Contains(t, got[2].Differences[0], "certificate issuer: was")

	// an entry only one of them has
	fewer := *after
	fewer.Entries = fewer.Entries[1:]
	got = CompareRehearsals(&fewer, after)
	require.Len(t, got, 1)
	assert.Equal(t, Change{ID: "root", Kind: KindRoot, State: ChangeNew}, got[0])
	got = CompareRehearsals(after, &fewer)
	require.Len(t, got, 1)
	assert.Equal(t, Change{ID: "root", Kind: KindRoot, State: ChangeGone}, got[0])
}

// TestExtensionName names an extension as the library registers it.
func TestExtensionName(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "Key Usage", ExtensionShape{ID: "2.5.29.15"}.Name())
	assert.Equal(t, "1.2.3.4.5", ExtensionShape{ID: "1.2.3.4.5"}.Name(), "not registered")
	assert.Equal(t, "not an id", ExtensionShape{ID: "not an id"}.Name())
}

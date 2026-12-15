package ceremony

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// TestPlanVariables changes the environment: it is not parallel. The page of
// a plan shows what its variables are, and a value is drawn as text from
// outside.
func TestPlanVariables(t *testing.T) {
	f := newFixture(t)
	w := f.made()
	assert.NotContains(t, f.view(w), "Variables:")

	path := filepath.Join(f.dir, planName, "csr_profile", "root.yaml")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	content := strings.Replace(string(data), "o: Example", "o: ${XPKITUI_TEST_ORG}", 1)
	require.NotEqual(t, string(data), content)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	w, _ = f.press(w, "r")
	assert.True(t, w.(Model).report.BlocksRehearsal())
	lines, _ := w.(Model).planLines(120)
	assert.Contains(t, strings.Join(lines, "\n"), "the variable XPKITUI_TEST_ORG is not set")

	const mark = "\U0000202e"
	t.Setenv("XPKITUI_TEST_ORG", "Acme"+mark+" Inc")
	w, _ = f.press(w, "r")
	m := w.(Model)
	require.False(t, m.report.BlocksRehearsal(), "%v", m.report.Findings)
	assert.Empty(t, m.report.Findings.Of(pkiconf.RuleVariable))
	lines, _ = m.planLines(120)
	view := strings.Join(lines, "\n")
	assert.Contains(t, view, "Variables: their values are in the plan and its digest")
	assert.Contains(t, view, "XPKITUI_TEST_ORG")
	assert.Contains(t, view, "Acme")
	assert.Contains(t, view, "csr_profile/root.yaml:")
	assert.NotContains(t, view, mark)
}

// TestVariablesAreReached changes the environment: it is not parallel. On a
// small terminal the cursor goes over the variables of a plan without a
// finding, so every one is seen, and enter opens its file at its line.
func TestVariablesAreReached(t *testing.T) {
	f := newFixture(t)
	f.size = tea.WindowSizeMsg{Width: 80, Height: 14}
	w := f.made()
	var last string
	for _, name := range []string{"root", "l1_ca", "l2_ca"} {
		path := filepath.Join(f.dir, planName, "csr_profile", name+".yaml")
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		last = "XPKITUI_TEST_" + strings.ToUpper(name)
		t.Setenv(last, "Org of "+name)
		content := strings.Replace(string(data), "o: Example", "o: ${"+last+"}", 1)
		require.NotEqual(t, string(data), content)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	w, _ = f.press(w, "r")
	m := w.(Model)
	require.Len(t, m.report.Variables, 3)

	// the findings are after the variables
	require.NotEmpty(t, m.report.Findings)
	lines, at := f.at(w, m.firstFinding()).(Model).planLines(80)
	assert.Regexp(t, "^ >.*"+m.report.Findings[0].Severity.String(), lines[at])

	// and without them the variables are the end of the list
	report := *m.report
	report.Findings = nil
	m.report = &report
	w = m
	assert.NotContains(t, f.view(w), last)

	for range m.rows {
		w, _ = f.press(w, "down")
	}
	for i, v := range m.report.Variables {
		if i > 0 {
			w, _ = f.press(w, "down")
		}
		got, ok := w.(Model).variable()
		require.True(t, ok)
		assert.Equal(t, v, got)
		assert.Contains(t, f.view(w), "> "+v.Name)
		assert.Contains(t, f.view(w), v.Value)
		assert.Contains(t, w.(Model).planHint(), "in Profiles, at "+v.Name)
	}
	w, _ = f.press(w, "down", "down")
	assert.Equal(t, m.items()-1, w.(Model).cursor, "the last variable is the end of the list")
	w, _ = f.press(w, "pgup", "pgdown")
	assert.Contains(t, f.view(w), last)

	_, msgs := f.pressed(w, "enter")
	profile := f.view(f.inProfiles(shown(t, msgs, "Profiles")))
	assert.Contains(t, profile, "with "+last+"=")
}

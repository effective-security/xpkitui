package ceremony

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

func TestPlanHelp(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	// from the start page, and back to it
	w := f.workspace()
	w, texts := f.press(w, "i")
	assert.Empty(t, texts)
	require.Equal(t, stageHelp, w.(Model).stage)
	assert.Equal(t, []string{"esc", "up/down"}, helps(w.Keys()))
	assert.False(t, w.(Model).Typing())
	f.golden("help", w)

	// every field of the example is on the page, with what it is
	help, err := plan.Help()
	require.NoError(t, err)
	all := tuitest.Plain(strings.Join(w.(Model).helpLines(large.Width), "\n"))
	for _, field := range help.Fields {
		assert.Regexp(t, `(?m)^ `+regexp.QuoteMeta(field.Path)+`(  |$)`, all, field.Path)
	}
	assert.Contains(t, all, " requests[].plain_key  "+unusedText)
	assert.Contains(t, all, " roots[].provider  default\n     Where the key is created:")
	assert.Contains(t, strings.Join(strings.Fields(all), " "), `the template "The example, with a comment on each field" of New plan`)

	// it scrolls to its end, and back
	for range 30 {
		w, _ = f.press(w, "pgdown")
	}
	end := f.view(w)
	assert.Contains(t, end, "esc goes back.")
	assert.Contains(t, end, "bundles[].certs")
	w, _ = f.press(w, "pgup", "up")
	assert.Positive(t, w.(Model).planHelp.scroll)
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageStart, w.(Model).stage)

	// from an open plan, the list of templates and a draft, each back to
	// where it was; the page starts at its top each time
	planned := f.made()
	w, _ = f.press(planned, "i")
	require.Equal(t, stageHelp, w.(Model).stage)
	assert.Zero(t, w.(Model).planHelp.scroll)
	// the plan under the page is checked again when the workspace is
	// shown, and the page stays
	profile := filepath.Join(f.dir, planName, "csr_profile", "l1_ca.yaml")
	data, err := os.ReadFile(profile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(profile, append(data, []byte("bogus: 1\n")...), 0o600))
	w, _ = screentest.Drive(t, w, kit.ShownMsg{})
	require.Equal(t, stageHelp, w.(Model).stage)
	assert.NotEmpty(t, w.(Model).report.Findings, "checked again")
	w, _ = f.press(w, "esc")
	assert.Equal(t, stagePlan, w.(Model).stage)
	assert.Contains(t, f.view(w), "csr_profile/l1_ca.yaml:")

	w, _ = f.press(f.workspace(), "n", "i")
	require.Equal(t, stageHelp, w.(Model).stage)
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageTemplate, w.(Model).stage)

	// a plan of that name is written: the draft is of another fixture
	other := newFixture(t)
	w = other.drafted(plan.TemplateHierarchy, other.answers(plan.TemplateHierarchy))
	w, _ = other.press(w, "i")
	require.Equal(t, stageHelp, w.(Model).stage)
	w, _ = other.press(w, "esc")
	assert.Equal(t, stageDraft, w.(Model).stage)
	assert.NotNil(t, w.(Model).wizard.draft)

	// not offered where keys do something else: the start of a session
	w, _ = f.press(planned, "s")
	require.Equal(t, stageSetup, w.(Model).stage)
	w, _ = f.press(w, "i")
	assert.Equal(t, stageSetup, w.(Model).stage)
}

// wrapped keeps to its width, hangs the lines of an item under its text,
// and escapes what is not text.
func TestWrapped(t *testing.T) {
	t.Parallel()
	text := "a first line of words that is longer than the width\n- an item of a list that wraps onto a second line\n\nhostile \x1b[2J and \U0000202e"
	lines := wrapped(text, "  ", 30)
	for _, line := range lines {
		assert.LessOrEqual(t, ansi.StringWidth(line), 30, line)
		assert.NotContains(t, line, "\x1b")
		assert.NotContains(t, line, "\U0000202e")
	}
	all := strings.Join(lines, "\n")
	assert.Contains(t, all, "\n  - an item of a list that\n    wraps")
	assert.Contains(t, all, "\n\n  hostile")
	// a width smaller than the indent still gives every word
	assert.NotEmpty(t, wrapped("word", helpIndent, 3))
}

// TestWizardExample: the template of the example asks for its names,
// where the keys are and the provider of each key, and writes the example.
func TestWizardExample(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	templates := plan.Templates()
	info := templates[len(templates)-1]
	require.True(t, info.Example)

	// the list says what it makes
	w := f.workspace()
	w, _ = f.press(w, "n")
	for range templates {
		w, _ = f.press(w, "down")
	}
	assert.Contains(t, f.view(w), "> "+info.Title)
	assert.Contains(t, f.view(w), "a comment on each field that says what it is")
	w, _ = f.press(w, "enter")
	require.Equal(t, stageForm, w.(Model).stage)
	assert.Equal(t, info, w.(Model).wizard.info)
	view := f.view(w)
	assert.Contains(t, view, "Empty: the one of the example.")
	assert.NotContains(t, view, "Prefix of the files")

	// no prefix, subject or key: they are the example's, and an answer
	// for one is refused, not dropped
	values := f.answers(info.Template)
	delete(values, fieldOrganization)
	delete(values, fieldCountry)
	req, err := planRequest(info, values)
	require.NoError(t, err)
	require.NoError(t, req.Validate())
	assert.Equal(t, provider.InMemory, req.Crypto)
	assert.Empty(t, req.Prefix)
	assert.Empty(t, req.Organization)
	values[fieldPrefix] = "ignored_"
	req, err = planRequest(info, values)
	require.NoError(t, err)
	assert.ErrorContains(t, req.Validate(), "the example has its own")
	values[caField(1, partProvider)] = "AWSKMS/kms1"
	req, err = planRequest(info, values)
	require.NoError(t, err)
	assert.Equal(t, "AWSKMS/kms1", req.CAs[1].Provider)

	// the providers are on a page of their own
	m := f.wizardAt(info.Template, f.answers(info.Template)).(Model)
	for range 3 {
		var ws kit.Workspace = m
		ws, _ = screentest.Drive(t, ws, screentest.Keys("tab", "tab", "tab")...)
		m = ws.(Model)
	}
	assert.Contains(t, f.view(m), "the provider of each key")

	// the draft is the example, and it is written and opened
	w = f.drafted(info.Template, f.answers(info.Template))
	draft := w.(Model).wizard.draft
	assert.False(t, draft.Report.Findings.HasErrors(), "%v", draft.Report.Findings)
	view = f.view(w)
	assert.Contains(t, view, `"example": the example of xpkitui, with a comment on each field.`)
	w, texts := f.press(w, "enter")
	require.Equal(t, stagePlan, w.(Model).stage, texts)
	var ids []string
	for _, r := range w.(Model).rows {
		ids = append(ids, r.id)
	}
	assert.Equal(t, []string{"root", "l1", "l2", "l1", "l2", "cabundle", "root_crl"}, ids)
}

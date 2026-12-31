package ceremony

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// rehearsalDir is the folder of the rehearsal of the plan the fixture
// makes.
func (f *fixture) rehearsalDir() string {
	return filepath.Join(f.dir, plan.RehearsalFolder, planName)
}

// rehearsed returns the workspace after h and the confirmation of the
// folder, with the notices of the rehearsal; the operation runs to its end.
func (f *fixture) rehearsed(w kit.Workspace) (kit.Workspace, []string) {
	f.t.Helper()
	w, texts := f.press(w, "h")
	require.Equal(f.t, stagePlace, w.(Model).stage, texts)
	w, texts = f.press(w, "enter")
	require.Equal(f.t, stageRehearsal, w.(Model).stage, texts)
	return w, texts
}

// TestRehearsal rehearses a new plan, shows the preview of each step, and
// opens a certificate in Inspect.
func TestRehearsal(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	assert.Contains(t, f.view(w), "Rehearsal  none")
	assert.Equal(t, []string{"enter", "h", "s", "l", "up/down", "c", "r", "i", "esc"}, helps(w.Keys()))
	_, texts := f.press(w, "v")
	assert.Equal(t, []string{noRehearsal}, texts)

	w, texts = f.rehearsed(w)
	assert.Equal(t, []string{rehearsedText}, texts)
	m := w.(Model)
	assert.True(t, m.rehearsal.ran)
	assert.Nil(t, m.rehearsal.earlier)
	assert.Nil(t, m.rehearsal.err)
	assert.Empty(t, m.busy)
	assert.FileExists(t, filepath.Join(f.rehearsalDir(), plan.ExpectFile))
	list, err := os.ReadDir(f.scratch)
	require.NoError(t, err)
	assert.Empty(t, list, "the sessions of the rehearsal are removed")
	f.golden("rehearsal", w)
	assert.Equal(t, []string{"enter", "h", "up/down", "esc"}, helps(w.Keys()))

	// enter hands the certificate of the root to Inspect
	w, msgs := f.pressed(w, "enter")
	require.NotNil(t, shown(t, msgs, "Inspect"))

	// a request has no certificate: the preview is its request
	w, _ = f.press(w, "down")
	view := f.view(w)
	assert.Contains(t, view, `request "l1_ca"`)
	assert.Contains(t, view, "The request session makes the key and this request")
	assert.NotContains(t, helps(w.Keys()), "enter")
	_, texts = f.press(w, "enter")
	assert.Equal(t, []string{notInspected}, texts)

	// a signing, then the bundle, which is a file of certificates
	w, _ = f.press(w, "down", "down")
	view = f.view(w)
	assert.Contains(t, view, `signing "l1_ca"`)
	assert.Contains(t, view, "yes, path length 1")
	assert.Contains(t, view, "CN=Example Root CA")
	w, _ = f.press(w, "down", "down", "down")
	assert.Contains(t, f.view(w), `bundle "cabundle"`)
	assert.Contains(t, f.view(w), "A bundle is the certificates of its CAs")
	assert.Equal(t, 5, w.(Model).rehearsal.cursor, "the cursor stops at the last step")

	// esc goes back to the plan, which says it is rehearsed
	w, _ = f.press(w, "esc")
	assert.Equal(t, stagePlan, w.(Model).stage)
	assert.Contains(t, f.view(w), "Rehearsal  of this plan")
	assert.Equal(t, []string{"enter", "h", "v", "s", "l", "up/down", "c", "r", "i", "esc"}, helps(w.Keys()))

	// v shows the rehearsal that is there, without a comparison
	w, _ = f.press(w, "v")
	assert.Equal(t, stageRehearsal, w.(Model).stage)
	assert.False(t, w.(Model).rehearsal.ran)
	assert.NotContains(t, f.view(w), "Earlier")
	assert.NotContains(t, f.view(w), "Since the earlier")
}

// A plan that changed after its rehearsal says so; the rehearsal again is
// compared with the one before, entry by entry.
func TestRehearsalChanges(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w, _ := f.rehearsed(f.made())
	w, _ = f.press(w, "esc")

	// the profile of the Level 1 CA is changed in another workspace
	profile := filepath.Join(f.dir, planName, "csr_profile", "l1_ca.yaml")
	text, err := os.ReadFile(profile)
	require.NoError(t, err)
	changed := strings.Replace(string(text), "Example Level 1 CA", "Example Level 1 CA, changed", 1)
	require.NotEqual(t, string(text), changed)
	require.NoError(t, os.WriteFile(profile, []byte(changed), 0o600))
	w, _ = screentest.Drive(t, w, kit.ShownMsg{})
	assert.Contains(t, f.view(w), "Rehearsal  of an earlier version of the plan: it changed since")

	// what is there is not of the plan as it is
	w, _ = f.press(w, "v")
	assert.Contains(t, f.view(w), "of an earlier version of the plan")
	assert.Contains(t, f.view(w), "The rehearsal is not of the plan as it is")
	w, _ = f.press(w, "esc")

	// the rehearsal again: what differs from the one before
	w, _ = f.rehearsed(w)
	m := w.(Model)
	require.NotNil(t, m.rehearsal.earlier)
	var states []string
	for _, c := range m.rehearsal.changes {
		states = append(states, c.Kind+" "+c.ID+" "+c.State)
	}
	assert.Equal(t, []string{"request l1_ca changed", "signing l1_ca changed", "signing l2_ca changed"}, states)
	assert.Contains(t, f.view(w), "3 entries differ")
	w, _ = f.press(w, "down")
	view := f.view(w)
	assert.Contains(t, view, "Since the earlier rehearsal")
	assert.Contains(t, view, "Example Level 1 CA, changed")
	f.golden("rehearsal_changes", w)

	// the same plan again makes the same
	w, _ = f.rehearsed(w)
	assert.Empty(t, w.(Model).rehearsal.changes)
	assert.Contains(t, f.view(w), "the same certificates, requests and CRLs")

	// a change while the page is open is seen when the workspace is shown
	// again: the page stays, and says the plan changed
	changed = strings.Replace(changed, "Example Level 1 CA, changed", "Example Level 1 CA, again", 1)
	require.NoError(t, os.WriteFile(profile, []byte(changed), 0o600))
	w, _ = screentest.Drive(t, w, kit.ShownMsg{})
	assert.Equal(t, stageRehearsal, w.(Model).stage)
	assert.Equal(t, 1, w.(Model).rehearsal.cursor)
	assert.Contains(t, f.view(w), "State      of an earlier version of the plan")
	assert.Contains(t, f.view(w), "The rehearsal is not of the plan as it is")
	w, _ = f.press(w, "esc")
	assert.Contains(t, f.view(w), "Rehearsal  of an earlier version of the plan")

	// a rehearsal that is gone takes the workspace back to the plan
	w, _ = f.press(w, "v")
	require.NoError(t, os.RemoveAll(f.rehearsalDir()))
	w, _ = screentest.Drive(t, w, kit.ShownMsg{})
	assert.Equal(t, stagePlan, w.(Model).stage)
	assert.Contains(t, f.view(w), "Rehearsal  none")
}

// A plan with an error is not rehearsed, a run that fails is said, and a
// run can be cancelled.
func TestRehearsalFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()

	// a run that fails: another operation runs
	w, _ = f.press(w, "h")
	w, cmd := w.Update(tuitest.Key("enter"))
	m := w.(Model)
	assert.NotEmpty(t, m.busy)
	assert.Equal(t, []string{"esc"}, helps(m.Keys()))
	assert.Contains(t, f.view(w), rehearsingTxt)
	msgs := tuitest.Run(cmd)
	require.Len(t, msgs, 2)
	// the header says that a rehearsal runs, and the operation starts
	assert.Equal(t, kit.SessionMsg{Marker: kit.MarkerRehearsal, Name: planName, Seq: 1}, msgs[0])
	start, ok := msgs[1].(kit.StartOperationMsg)
	require.True(t, ok, "%T", msgs[1])
	assert.Equal(t, "Rehearse the plan "+planName, start.Operation.Title)

	// keys wait, and esc cancels the operation
	same, none := w.Update(tuitest.Key("v"))
	assert.Nil(t, none)
	assert.Equal(t, stagePlace, same.(Model).stage)
	_, cancel := w.Update(tuitest.Key("esc"))
	assert.Equal(t, []tea.Msg{kit.CancelOperationMsg{}}, tuitest.Run(cancel))

	// a late result changes nothing
	late, _ := w.Update(rehearsedMsg{seq: m.seq - 1, err: kit.ErrBusy})
	assert.NotEmpty(t, late.(Model).busy)

	w, msgs = screentest.Drive(t, w, start.Operation.Failed(kit.ErrBusy))
	texts, failed := screentest.Notices(msgs)
	assert.True(t, failed, texts)
	assert.Contains(t, msgs, tea.Msg(kit.SessionMsg{Seq: 2}), "no rehearsal runs: the header has no marker")
	assert.Equal(t, stageRehearsal, w.(Model).stage)
	view := f.view(w)
	assert.Contains(t, view, "The rehearsal failed.")
	assert.Contains(t, view, kit.ErrBusy.Error())
	assert.NoDirExists(t, f.rehearsalDir())
	assert.Equal(t, []string{"h", "esc"}, helps(w.Keys()))

	// a plan with an error a rehearsal meets
	w, _ = f.press(w, "esc")
	profile := filepath.Join(f.dir, planName, "csr_profile", "l1_ca.yaml")
	f.write(filepath.Join(planName, "csr_profile", "l1_ca.yaml"), "bogus: 1\n")
	require.FileExists(t, profile)
	w, _ = f.press(w, "r")
	require.True(t, w.(Model).report.BlocksRehearsal())
	assert.NotContains(t, helps(w.Keys()), "h")
	w, texts = f.press(w, "h")
	assert.Equal(t, []string{blockedText}, texts)
	assert.Equal(t, stagePlan, w.(Model).stage)
	assert.Empty(t, w.(Model).busy)
}

// The plan is checked again when it is rehearsed: a file that was broken
// after the check is found then, and the rehearsal does not run. A plan
// that is gone is said too.
func TestRehearsalChecksAgain(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w, _ := f.rehearsed(f.made())
	w, _ = f.press(w, "esc")
	before, err := os.ReadFile(filepath.Join(f.rehearsalDir(), plan.ExpectFile))
	require.NoError(t, err)

	f.write(filepath.Join(planName, "csr_profile", "l1_ca.yaml"), "bogus: 1\n")
	w, texts := f.rehearsed(w)
	m := w.(Model)
	require.Error(t, m.rehearsal.err, texts)
	assert.ErrorIs(t, m.rehearsal.err, plan.ErrPlanBlocked)
	assert.True(t, m.report.BlocksRehearsal(), "the plan as it was checked for the run")
	assert.True(t, m.found.Stale, "the rehearsal that is there is of the plan before")
	after, err := os.ReadFile(filepath.Join(f.rehearsalDir(), plan.ExpectFile))
	require.NoError(t, err)
	assert.Equal(t, before, after, "the rehearsal that was there is kept")
	assert.Contains(t, f.view(w), "A rehearsal that was there before is kept as it was")

	// back on the plan, its error is in its findings
	w, _ = f.press(w, "esc")
	assert.Contains(t, f.view(w), `unknown key "bogus"`)
	assert.Contains(t, f.view(w), "Rehearsal  of an earlier version of the plan")

	// a plan that is gone
	m = w.(Model)
	gone := m.report.Path + ".gone"
	m.report.Path = gone
	_, msgs := screentest.Drive(t, m, tuitest.Key("h"))
	texts, failed := screentest.Notices(msgs)
	assert.Equal(t, []string{blockedText}, texts, "the open plan has an error")
	assert.False(t, failed)
	msg := rehearsalJob{path: gone, output: f.dir, now: f.options().Now}.run(t.Context(), 1)
	assert.Error(t, msg.(rehearsedMsg).err)
	assert.Nil(t, msg.(rehearsedMsg).report)
}

// A plan that is gone while the page of its rehearsal is open leads to the
// start page; a rehearsal that is not there after a run is a failure, not
// a page without it.
func TestRehearsalGone(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w, _ := f.rehearsed(f.made())

	// the page of a rehearsal that was not found
	m := w.(Model)
	m.rehearsal = rehearsal{ran: true}
	view := f.view(m)
	assert.Contains(t, view, "The rehearsal failed.")
	assert.Contains(t, view, noRehearsal)
	assert.Equal(t, []string{"h", "esc"}, helps(m.Keys()))

	// the plan is gone while the page is open
	require.NoError(t, os.Remove(f.planPath()))
	w, msgs := screentest.Drive(t, w, kit.ShownMsg{})
	_, failed := screentest.Notices(msgs)
	assert.True(t, failed)
	m = w.(Model)
	assert.Equal(t, stageStart, m.stage)
	assert.Nil(t, m.report)
	assert.Nil(t, m.found)
	assert.Nil(t, m.rehearsal.found)
}

// What comes from a rehearsal is drawn escaped.
func TestRehearsalHostile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	m := w.(Model)
	m.found = &plan.Found{Problem: "expect.json \x1b[2Jcannot\U0000202e be read"}
	raw := m.View(f.size.Width, f.size.Height)
	assert.NotContains(t, raw, "\x1b[2J")
	assert.NotContains(t, raw, "\U0000202e")
	assert.Contains(t, raw, `\x1b[2J`)

	m.stage = stageRehearsal
	m.rehearsal = rehearsal{
		found: &plan.Found{
			Expect: &plan.Expect{Entries: []plan.Expectation{{
				ID:   "root",
				Kind: plan.KindRoot,
				Certificate: &plan.CertShape{
					Subject: "CN=evil\x1b[31m\U0000202e",
					Issuer:  "CN=evil\x1b[31m\U0000202e",
				},
			}}},
		},
		ran: true,
		changes: []plan.Change{{
			ID:          "root",
			Kind:        plan.KindRoot,
			State:       plan.ChangeChanged,
			Differences: []string{"certificate subject: was `\x1b[31m`, is `\U0000202e`"},
		}},
		err: nil,
	}
	m.rehearsal.earlier = m.rehearsal.found
	raw = m.View(f.size.Width, 200)
	assert.NotContains(t, raw, "\x1b[31m")
	assert.NotContains(t, raw, "\U0000202e")
	assert.Contains(t, raw, `\x1b[31m`)

	// the kind of an entry the plan does not have any more is a text of the
	// earlier expect.json
	gone := plan.Expectation{ID: "gone", Kind: "evil\x1b[31m"}
	m.rehearsal.earlier = &plan.Found{Expect: &plan.Expect{Entries: []plan.Expectation{gone}}}
	m.rehearsal.changes = []plan.Change{{
		ID:    gone.ID,
		Kind:  gone.Kind,
		State: plan.ChangeGone,
	}}
	for m.rehearsal.cursor = range 7 {
		raw = m.View(f.size.Width, 200)
		assert.NotContains(t, raw, "\x1b[31m")
	}
	assert.Contains(t, raw, `evil\x1b[31m "gone"`, "the preview of the step has its kind")

	m.rehearsal = rehearsal{err: os.ErrInvalid, found: m.found}
	m.rehearsal.err = &os.PathError{Op: "open", Path: "evil\x1b[31m", Err: os.ErrNotExist}
	raw = m.View(f.size.Width, f.size.Height)
	assert.NotContains(t, raw, "\x1b[31m")
	assert.Contains(t, raw, `\x1b[31m`)
}

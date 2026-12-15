package ceremony

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// TestRehearsalPlace: before a rehearsal, its folder is shown: one that is
// created, then one whose rehearsal is replaced. Nothing is written before
// enter, and nothing is ever written to the folder of the plan.
func TestRehearsalPlace(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	before := files(t, filepath.Join(f.dir, planName))

	w, _ = f.press(w, "h")
	f.golden("place_new", placeView(w))
	assert.Equal(t, []string{"enter", "f", "esc"}, helps(w.Keys()))
	assert.Contains(t, f.view(w), "The folder has no rehearsal")
	w, _ = f.press(w, "esc")
	assert.Equal(t, stagePlan, w.(Model).stage)
	assert.NoDirExists(t, filepath.Join(f.dir, plan.RehearsalFolder), "esc writes nothing")

	w, _ = f.rehearsed(w)
	assert.Equal(t, before, files(t, filepath.Join(f.dir, planName)), "the folder of the plan is as it was")

	// again: the rehearsal that is there is said, with its plan and date
	expect := filepath.Join(f.rehearsalDir(), plan.ExpectFile)
	made := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	require.NoError(t, os.Chtimes(expect, made, made))
	w, _ = f.press(w, "h")
	f.golden("place_replace", placeView(w))
	view := f.view(w)
	assert.Contains(t, view, "The folder has a rehearsal, which is replaced")
	assert.Contains(t, view, "2026-03-04 05:06:07 UTC")
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageRehearsal, w.(Model).stage, "esc goes back to the page h was pressed on")
	info, err := os.Stat(expect)
	require.NoError(t, err)
	assert.True(t, info.ModTime().Equal(made), "esc replaces nothing")

	// a rehearsal that is gone meanwhile has no page to go back to
	require.NoError(t, os.RemoveAll(f.rehearsalDir()))
	w, _ = f.press(w, "h", "esc")
	assert.Equal(t, stagePlan, w.(Model).stage)
}

// A folder with something else is refused, and so is an output folder that
// is gone: another one is picked, and it is the one of Home then.
func TestRehearsalPlaceRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	notes := f.write(filepath.Join(plan.RehearsalFolder, planName, "notes.txt"), "mine")

	w, _ = f.press(w, "h")
	view := f.view(w)
	assert.Contains(t, view, "The rehearsal cannot be written there.")
	assert.Contains(t, view, `"notes.txt"`)
	assert.Contains(t, view, "A folder that is not one of a rehearsal is never replaced.")
	assert.Equal(t, []string{"f", "esc"}, helps(w.Keys()))
	w, _ = f.press(w, "enter")
	assert.Equal(t, stagePlace, w.(Model).stage)
	assert.Empty(t, w.(Model).busy)
	assert.FileExists(t, notes)

	// another output folder
	other := filepath.Join(filepath.Dir(f.dir), "other")
	require.NoError(t, os.Mkdir(other, 0o700))
	w, _ = f.press(w, "f")
	require.Equal(t, stageBrowse, w.(Model).stage)
	w, _ = f.press(w, "esc")
	assert.Equal(t, stagePlace, w.(Model).stage, "esc goes back to the question")
	w, _ = f.press(w, "f")
	w, _ = screentest.Drive(t, w, kit.PickedMsg{ID: outputID, Path: other})
	assert.Equal(t, other, f.store.Selected(state.KindOutput))
	assert.Equal(t, filepath.Join(other, plan.RehearsalFolder, planName), w.(Model).placement.place.Dir)
	w, texts := f.press(w, "enter")
	assert.Equal(t, []string{rehearsedText}, texts)
	assert.True(t, w.(Model).found.Current)
	assert.FileExists(t, filepath.Join(other, plan.RehearsalFolder, planName, plan.ExpectFile))

	// the output folder is gone
	w, _ = f.press(w, "esc")
	require.NoError(t, os.RemoveAll(other))
	w, _ = f.press(w, "h")
	assert.Contains(t, f.view(w), "The rehearsal cannot be written there.")
	assert.NoDirExists(t, other)
}

// Without an output folder, h asks for one first.
func TestRehearsalAsksForOutput(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	f.store.Deselect(state.KindOutput)
	w, _ = f.press(w, "h")
	require.Equal(t, stageBrowse, w.(Model).stage)
	assert.Contains(t, f.view(w), "Pick the output folder")
	w, _ = f.press(w, "esc")
	assert.Equal(t, stagePlan, w.(Model).stage)

	w, _ = f.press(w, "h")
	w, _ = screentest.Drive(t, w, kit.PickedMsg{ID: outputID, Path: f.dir})
	assert.Equal(t, stagePlace, w.(Model).stage)
	assert.Equal(t, f.dir, f.store.Selected(state.KindOutput))

	// a late look changes nothing
	m := w.(Model)
	late, _ := w.Update(placedMsg{seq: m.seq - 1})
	assert.NotNil(t, late.(Model).placement.place)
}

// A plan that got another name after the question is not rehearsed into a
// folder the operator did not see.
func TestRehearsalRenamed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	w, _ = f.press(w, "h")
	text, err := os.ReadFile(f.planPath())
	require.NoError(t, err)
	f.write(filepath.Join(planName, plan.PlanFile), renamed(t, string(text), "another"))
	w, _ = f.press(w, "enter")
	require.ErrorIs(t, w.(Model).rehearsal.err, errPlanRenamed)
	assert.NoDirExists(t, filepath.Join(f.dir, plan.RehearsalFolder))
	w, _ = f.press(w, "h")
	assert.Equal(t, filepath.Join(f.dir, plan.RehearsalFolder, "another"), w.(Model).placement.place.Dir)
}

// What an error and a rehearsal say is drawn escaped.
func TestRehearsalPlaceHostile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	m := f.made().(Model)
	m.stage = stagePlace
	for _, p := range []placement{
		{output: "evil\x1b[2J\U0000202e", err: os.ErrInvalid},
		{output: "o", err: &os.PathError{Op: "open", Path: "evil\x1b[2J\U0000202e", Err: os.ErrNotExist}},
		{output: "o", place: &plan.Place{Dir: "evil\x1b[2J\U0000202e"}},
		{output: "o", place: &plan.Place{Dir: "d", There: true, Plan: "evil\x1b[2J\U0000202e"}},
	} {
		m.placement = p
		raw := m.View(f.size.Width, f.size.Height)
		assert.NotContains(t, raw, "\x1b[2J")
		assert.NotContains(t, raw, "\U0000202e")
		assert.Contains(t, tuitest.Plain(raw), "evil")
	}
}

// placeView is the question with short paths: where a line of a golden file
// is cut does not depend on the folder of the test.
func placeView(w kit.Workspace) kit.Workspace {
	m := w.(Model)
	place := *m.placement.place
	m.placement.output = "<output>"
	place.Dir = filepath.Join("<output>", plan.RehearsalFolder, planName)
	m.placement.place = &place
	return m
}

// files are the files under a folder, with their content.
func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		out[path] = string(data)
		return err
	}))
	return out
}

// renamed is the text of a plan with another name.
func renamed(t *testing.T, text, name string) string {
	t.Helper()
	const was = "name: " + planName
	require.Contains(t, text, was)
	return strings.Replace(text, was, "name: "+name, 1)
}

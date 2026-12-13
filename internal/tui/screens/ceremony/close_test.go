package ceremony

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// allSteps runs every step of the open session from the screen: a step a
// key signs with the word, a bundle with enter.
func (f *fixture) allSteps(w kit.Workspace) kit.Workspace {
	f.t.Helper()
	for range 10 {
		if w.(Model).allDone() {
			return w
		}
		w, _ = f.press(w, "enter")
		m := w.(Model)
		require.Equal(f.t, stageStep, m.stage)
		var msgs []tea.Msg
		if m.start.steps.review.Request() == nil {
			w, msgs = f.pressed(w, "enter")
		} else {
			w, msgs = f.typeWord(w, ops.ApprovalWord)
		}
		texts, failed := screentest.Notices(msgs)
		require.False(f.t, failed, texts)
	}
	require.True(f.t, w.(Model).allDone())
	return w
}

// kept returns the lines the workspace gave to keep after the screen
// since it was called last.
func (f *fixture) kept() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.keptLines
	f.keptLines = nil
	return out
}

// closed runs the steps of a session and closes it from the screen; it
// returns the workspace on the page of the seal and the messages of the
// close.
func (f *fixture) closed(sign bool) (kit.Workspace, []tea.Msg) {
	f.t.Helper()
	w := f.allSteps(f.passedSession(sign))
	w, _ = f.press(w, "esc")
	require.Equal(f.t, stageChecks, w.(Model).stage)
	w, _ = f.press(w, "enter")
	require.Equal(f.t, stageClose, w.(Model).stage)
	w, msgs := f.pressed(w, "enter")
	texts, failed := screentest.Notices(msgs)
	require.False(f.t, failed, texts)
	require.Equal(f.t, stageSealed, w.(Model).stage)
	return w, msgs
}

// TestClose closes a request session from the screen: the page of the
// close says what it checks, the log is detached before the seal, and the
// head of the transcript and the digest of the manifest on the screen and
// printed after it are those of the manifest.
func TestClose(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var detached int
	var dir string
	f.tweak = func(opts *Options) {
		opts.Attach = func(io.Writer, *os.File, *os.File) (func(), error) {
			return func() {
				detached++
				assert.NoFileExists(t, filepath.Join(dir, evidence.ManifestFile), "the log is detached before the seal")
			}, nil
		}
	}
	w := f.allSteps(f.passedSession(false))
	m := w.(Model)
	dir = m.start.session.Dir()
	w, _ = f.press(w, "esc")
	w, _ = f.press(w, "enter")
	require.Equal(t, stageClose, w.(Model).stage)
	assert.Equal(t, []string{"enter", "esc"}, helps(w.Keys()))
	view := f.view(w)
	assert.Contains(t, view, "Close the request session of "+planName)
	assert.Contains(t, view, "read back from its provider")
	f.goldenStable("close", w)
	// esc goes back; enter on the page of the session asks again
	w, _ = f.press(w, "esc")
	require.Equal(t, stageChecks, w.(Model).stage)
	w, _ = f.press(w, "enter")

	w, msgs := f.pressed(w, "enter")
	texts, failed := screentest.Notices(msgs)
	require.False(t, failed, texts)
	m = w.(Model)
	require.Equal(t, stageSealed, m.stage)
	assert.Equal(t, 1, detached)
	assert.Nil(t, m.start.session)
	mark, ok := screentest.Session(msgs)
	require.True(t, ok)
	assert.Empty(t, mark.Marker, "the header has no marker")
	assert.Equal(t, []string{"v", "esc", "up/down"}, helps(w.Keys()))
	// the notice names the session, and the page has its whole folder
	require.Len(t, texts, 1)
	assert.Equal(t, "The session "+filepath.Base(m.start.sealed.dir)+" was closed and sealed.", texts[0])
	wide := tuitest.Plain(w.View(400, large.Height))
	assert.Contains(t, wide, "Folder       "+m.start.sealed.dir)
	f.goldenSealed("sealed_closed", w)

	// a long folder pushes the values the witnesses keep below the body:
	// the page scrolls to them, and back
	long := *m.start.sealed
	long.dir = strings.Repeat("/a-long-folder-of-sessions", 40) + "/" + filepath.Base(long.dir)
	m.start.sealed = &long
	lw, _ := screentest.Drive(t, m, small)
	assert.NotContains(t, f.viewAt(lw, small), "Manifest")
	lw, _ = f.press(lw, "pgdown", "pgdown", "pgdown")
	view = f.viewAt(lw, small)
	assert.Contains(t, view, "Manifest")
	assert.Contains(t, view, long.seal.ManifestDigest[:32])
	assert.Contains(t, view, "back to the plan.", "the end of the page")
	lw, _ = f.press(lw, "up", "pgup", "pgup", "pgup")
	assert.Contains(t, f.viewAt(lw, small), "The session is sealed: closed")

	// the values on the screen and printed after it are those of the
	// manifest, as Verify reads them
	results := evidence.Verify(t.Context(), evidence.VerifyOptions{Dirs: []string{dir}})
	require.Len(t, results, 1)
	require.True(t, results[0].OK(), results[0].Findings)
	assert.Equal(t, evidence.OutcomeClosed, results[0].Result)
	want := results[0].Seal
	assert.Equal(t, want, m.start.sealed.seal)
	view = strings.ReplaceAll(f.viewAt(w, tea.WindowSizeMsg{Width: 200, Height: 40}), " ", "")
	assert.Contains(t, view, want.TranscriptHead)
	assert.Contains(t, view, want.ManifestDigest)
	assert.Equal(t, []string{
		"The request session of " + planName + " was closed and sealed: " + dir,
		"  Transcript head: " + want.TranscriptHead,
		"  Manifest digest: " + want.ManifestDigest,
	}, f.kept())

	// v verifies it on the screen
	w, msgs = f.pressed(w, "v")
	texts, failed = screentest.Notices(msgs)
	require.False(t, failed, texts)
	m = w.(Model)
	require.Equal(t, stageVerified, m.stage)
	view = f.view(w)
	assert.Contains(t, view, filepath.Base(dir)+": verified")
	assert.Contains(t, view, "the keys were not read back")
	assert.Equal(t, []string{"esc", "up/down"}, helps(w.Keys()))
	f.goldenStable("verified", w)
	w, _ = f.press(w, "esc")
	require.Equal(t, stageSealed, w.(Model).stage)
	w, _ = f.press(w, "esc")
	require.Equal(t, stagePlan, w.(Model).stage)
}

// TestCloseSigning closes a signing session, and verifies it with the
// request session it took from.
func TestCloseSigning(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w, msgs := f.closed(true)
	m := w.(Model)
	require.Len(t, m.start.inputs, 1)
	lines := f.kept()
	require.Len(t, lines, 3)
	assert.Contains(t, lines[0], "The signing session of "+planName+" was closed and sealed")

	w, _ = f.pressed(w, "v")
	m = w.(Model)
	require.Equal(t, stageVerified, m.stage)
	require.Len(t, m.verification.results, 2)
	for _, v := range m.verification.results {
		assert.True(t, v.OK(), v.Findings)
	}
	view := f.view(w)
	assert.Contains(t, view, "Taken from "+filepath.Base(m.start.inputs[0])+": verified")

	// a byte of the report of the session it took from changes: the
	// verification fails, also when the signing session is shown first
	report := filepath.Join(m.start.inputs[0], evidence.ReportFile)
	data, err := os.ReadFile(report)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(report, append(data, '\n'), 0o600))
	w, _ = f.press(w, "esc")
	w, msgs = f.pressed(w, "v")
	notices, failed := screentest.Notices(msgs)
	require.True(t, failed)
	assert.Contains(t, notices[0], "a session does not verify")
	m = w.(Model)
	require.Len(t, m.verification.results, 2)
	assert.False(t, m.verification.results[1].OK())
	assert.Contains(t, f.view(w), "Taken from "+filepath.Base(m.start.inputs[0])+": NOT VERIFIED")
}

// TestCloseSealFails closes a session whose folder cannot be written: the
// close is recorded and its seal fails, the session runs no step, and
// enter seals it again.
func TestCloseSealFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.allSteps(f.passedSession(false))
	dir := w.(Model).start.session.Dir()
	w, _ = f.press(w, "esc", "enter")
	require.Equal(t, stageClose, w.(Model).stage)
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	w, msgs := f.pressed(w, "enter")
	notices, failed := screentest.Notices(msgs)
	require.True(t, failed)
	assert.Contains(t, notices[0], "The session is closed, and its seal failed")
	assert.Empty(t, f.kept())
	m := w.(Model)
	require.Equal(t, stageChecks, m.stage)
	require.NotNil(t, m.start.ending)
	assert.Equal(t, evidence.OutcomeClosed, m.start.ending.outcome)
	assert.Equal(t, []string{"enter", "esc", "up/down"}, helps(w.Keys()))
	// the page of the session is shown again, not the preflight
	w, _ = f.press(w, "esc", "s")
	assert.Equal(t, stageChecks, w.(Model).stage)

	require.NoError(t, os.Chmod(dir, 0o700))
	w, msgs = f.pressed(w, "enter")
	notices, failed = screentest.Notices(msgs)
	require.False(t, failed, notices)
	m = w.(Model)
	require.Equal(t, stageSealed, m.stage)
	assert.Equal(t, evidence.OutcomeClosed, m.start.sealed.outcome)
	assert.Len(t, f.kept(), 3)
	g, err := evidence.Look(dir)
	require.NoError(t, err)
	assert.True(t, g.Sealed)
	assert.Equal(t, evidence.OutcomeClosed, g.Ended)
}

// TestVerifyList verifies a sealed session from the list of the sessions,
// and finds a file that was changed after the seal.
func TestVerifyList(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w, _ := f.closed(false)
	dir := w.(Model).start.sealed.dir
	w, _ = f.press(w, "esc", "l")
	m := w.(Model)
	require.Equal(t, stageSessions, m.stage)
	require.Len(t, m.list.items, 1)
	assert.Equal(t, []string{"v", "f", "r", "esc"}, helps(w.Keys()))

	// a byte of its report changes after the seal
	report := filepath.Join(dir, evidence.ReportFile)
	data, err := os.ReadFile(report)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(report, append(data, '\n'), 0o600))
	w, msgs := f.pressed(w, "v")
	notices, failed := screentest.Notices(msgs)
	require.True(t, failed)
	assert.Contains(t, notices[0], "a session does not verify")
	m = w.(Model)
	require.Equal(t, stageVerified, m.stage)
	assert.Contains(t, f.view(w), "NOT VERIFIED")
	assert.Contains(t, f.view(w), "FAIL")
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageSessions, w.(Model).stage)
}

// TestCloseCheckFails closes a session whose request was changed after its
// step: the check fails and is recorded, the session stays open with its
// log attached again, and it can still be aborted.
func TestCloseCheckFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var attached, detached int
	f.tweak = func(opts *Options) {
		opts.Attach = func(io.Writer, *os.File, *os.File) (func(), error) {
			attached++
			return func() { detached++ }, nil
		}
	}
	w := f.allSteps(f.passedSession(false))
	dir := w.(Model).start.session.Dir()
	requests, err := filepath.Glob(filepath.Join(dir, evidence.OutFolder, "*"+ops.ExtRequest))
	require.NoError(t, err)
	require.NotEmpty(t, requests)
	require.NoError(t, os.WriteFile(requests[0], []byte("not a request\n"), 0o600))

	w, _ = f.press(w, "esc", "enter")
	require.Equal(t, stageClose, w.(Model).stage)
	w, msgs := f.pressed(w, "enter")
	notices, failed := screentest.Notices(msgs)
	require.True(t, failed)
	assert.Contains(t, notices[0], "the session was not closed")
	assert.Empty(t, f.kept())
	m := w.(Model)
	assert.Equal(t, stageChecks, m.stage)
	assert.NotNil(t, m.start.session)
	assert.Nil(t, m.start.ending)
	assert.NotNil(t, m.start.detach)
	assert.Equal(t, 2, attached, "the log is pointed at the session again")
	assert.Equal(t, 1, detached)
	assert.Equal(t, []string{"enter", "a", "esc", "up/down"}, helps(w.Keys()))
	assert.Contains(t, transcript(t, w), `"name":"key read back","result":"fail"`, "the failed check is recorded")
	_, err = os.Stat(filepath.Join(dir, evidence.ManifestFile))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

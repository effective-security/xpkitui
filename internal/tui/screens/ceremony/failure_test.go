package ceremony

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// errFault is what a point of a step that a test arms fails with.
var errFault = errors.New("the test fails here")

// stopped is the panic of a step that a test stops where it is, as a
// program that is killed leaves it.
type stopped struct{}

// faults are the points of the engine a test fails a step at
// (plan.Options.Fault): each fails as many times as it is armed, and one
// that is armed to stop panics.
type faults struct {
	mu   sync.Mutex
	left map[string]int
	stop string
}

func (f *faults) arm(point string, times int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.left == nil {
		f.left = make(map[string]int)
	}
	f.left[point] = times
}

func (f *faults) stopAt(point string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stop = point
}

func (f *faults) fail(point string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if point == f.stop {
		f.stop = ""
		panic(stopped{})
	}
	if f.left[point] > 0 {
		f.left[point]--
		return errors.Wrapf(errFault, "%s", point)
	}
	return nil
}

// faulty makes the sessions of the fixture fail where f is armed.
func (f *fixture) faulty() *faults {
	armed := &faults{}
	before := f.tweak
	f.tweak = func(opts *Options) {
		if before != nil {
			before(opts)
		}
		opts.fault = armed.fail
	}
	return armed
}

// approved reviews the next step and approves it with the word.
func (f *fixture) approved(w kit.Workspace) (kit.Workspace, []string) {
	f.t.Helper()
	w, _ = f.press(w, "enter")
	require.Equal(f.t, stageStep, w.(Model).stage)
	w, msgs := f.typeWord(w, ops.ApprovalWord)
	texts, _ := screentest.Notices(msgs)
	return w, texts
}

// records are the types of the records of the transcript of a session.
func records(t *testing.T, dir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, evidence.TranscriptFile))
	require.NoError(t, err)
	var out []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		_, rest, _ := strings.Cut(line, `"type":"`)
		typ, _, _ := strings.Cut(rest, `"`)
		out = append(out, typ)
	}
	return out
}

// TestFaultRetry fails the root step after its key was made: the result
// lists the key it left over, the step runs again with a new approval and
// a new key, and the left-over key is destroyed when its label is typed.
func TestFaultRetry(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	armed := f.faulty()
	w := f.passedSession(false)
	dir := w.(Model).start.session.Dir()

	armed.arm(plan.PointFiles, 1)
	w, texts := f.approved(w)
	require.Len(t, texts, 1)
	assert.Contains(t, texts[0], "the step failed")
	m := w.(Model)
	require.Equal(t, stageResult, m.stage)
	require.Len(t, m.start.leftOver, 1)
	left := m.start.leftOver[0]
	assert.Equal(t, []string{"enter", "a", "d", "esc", "ctrl+l", "up/down"}, helps(w.Keys()))
	view := f.view(w)
	assert.Contains(t, view, "Step 1 of 3: root root  FAILED")
	assert.Contains(t, view, "d destroys a key the session")

	// enter reviews the step again: it says that it failed, and makes a
	// new key with a new approval
	w, _ = f.press(w, "enter")
	require.Equal(t, stageStep, w.(Model).stage)
	assert.Contains(t, f.view(w), "It ran once and failed")
	w, msgs := f.typeWord(w, ops.ApprovalWord)
	notices, failed := screentest.Notices(msgs)
	require.False(t, failed, notices)
	m = w.(Model)
	assert.Equal(t, evidence.StepDone, m.start.steps.list[0].State)
	assert.Equal(t, []evidence.Key{left}, m.start.leftOver, "the first key is still left over")

	// the checks page lists it, and d asks for its label
	w, _ = f.press(w, "esc")
	require.Equal(t, stageChecks, w.(Model).stage)
	view = f.view(w)
	assert.Contains(t, view, "Keys left over")
	assert.Contains(t, view, left.Label)
	w, _ = f.press(w, "d")
	require.Equal(t, stageDestroy, w.(Model).stage)
	assert.True(t, w.(Model).Typing(), "the label is typed: tab and the digits are text")
	assert.Equal(t, []string{"enter", "esc"}, helps(w.Keys()))
	view = f.view(w)
	assert.Contains(t, view, "Destroy a key the session left over")
	assert.Contains(t, view, "It cannot be undone.")

	// another label destroys nothing
	w, _ = f.typeWord(w, "another label")
	require.Equal(t, stageDestroy, w.(Model).stage)
	assert.Contains(t, f.view(w), notLabelText)
	assert.NotContains(t, records(t, dir), string(evidence.TypeKeyDestroyed))
	// esc goes back, and nothing is destroyed
	w, _ = f.press(w, "esc")
	require.Equal(t, stageChecks, w.(Model).stage)

	w, _ = f.press(w, "d")
	w, msgs = f.typeWord(w, left.Label)
	notices, failed = screentest.Notices(msgs)
	require.False(t, failed, notices)
	assert.Equal(t, []string{"The key " + left.Label + " was destroyed, and the session recorded it."}, notices)
	m = w.(Model)
	assert.Equal(t, stageChecks, m.stage)
	assert.Empty(t, m.start.leftOver)
	assert.NotContains(t, f.view(w), "Keys left over")
	assert.NotContains(t, helps(w.Keys()), "d")
	assert.Contains(t, records(t, dir), string(evidence.TypeKeyDestroyed))
	w, texts = f.press(w, "d")
	assert.Empty(t, texts, "d is not a key of the page any more")
	assert.Equal(t, stageChecks, w.(Model).stage)
}

// TestFaultEveryPoint fails a request step once at each point of the
// engine: the result says why, and the step runs again to its end.
func TestFaultEveryPoint(t *testing.T) {
	t.Parallel()
	for _, point := range []string{
		plan.PointApproval, plan.PointStart, plan.PointRun,
		plan.PointFiles, plan.PointChecks, plan.PointFinish,
	} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			armed := f.faulty()
			w := f.passedSession(false)
			armed.arm(point, 1)
			w, texts := f.approved(w)
			require.Len(t, texts, 1)
			assert.Contains(t, texts[0], errFault.Error())
			m := w.(Model)
			require.Equal(t, stageResult, m.stage)
			assert.Contains(t, f.view(w), errFault.Error())
			w, texts = f.approved(w)
			assert.Equal(t, []string{"The step root is done: its checks passed. " + nextStepText}, texts)
			assert.Equal(t, evidence.StepDone, w.(Model).start.steps.list[0].State)
		})
	}
}

// TestAbort aborts a session with a reason: it is sealed, the log is
// pointed back at the run first, and the header has no marker.
func TestAbort(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var detached int
	var dir string
	f.tweak = func(opts *Options) {
		opts.Attach = func(io.Writer, *os.File, *os.File) (func(), error) {
			return func() {
				detached++
				_, err := os.Stat(filepath.Join(dir, evidence.ManifestFile))
				assert.ErrorIs(t, err, os.ErrNotExist, "the log is detached before the seal")
			}, nil
		}
	}
	w := f.passedSession(false)
	dir = w.(Model).start.session.Dir()

	w, _ = f.press(w, "a")
	m := w.(Model)
	require.Equal(t, stageAbort, m.stage)
	assert.True(t, m.Typing())
	assert.Contains(t, f.view(w), "Abort the session")
	// no reason, no abort
	w, _ = f.typeWord(w, "  ")
	assert.Equal(t, stageAbort, w.(Model).stage)
	assert.Contains(t, f.view(w), noReasonText)
	// esc goes back to the session
	w, _ = f.press(w, "esc")
	require.Equal(t, stageChecks, w.(Model).stage)
	assert.Zero(t, detached)

	w, _ = f.press(w, "a")
	w, msgs := f.typeWord(w, "the HSM does not answer")
	notices, failed := screentest.Notices(msgs)
	require.False(t, failed, notices)
	assert.Equal(t, []string{"The session " + filepath.Base(dir) + " was aborted and sealed."}, notices)
	mark, ok := screentest.Session(msgs)
	require.True(t, ok)
	assert.Empty(t, mark.Marker, "the header has no session")
	m = w.(Model)
	assert.Equal(t, stageSealed, m.stage)
	assert.Nil(t, m.start.session)
	assert.Equal(t, 1, detached)
	assert.Equal(t, []string{"v", "esc", "up/down"}, helps(w.Keys()))
	view := f.view(w)
	assert.Contains(t, view, "The session is sealed: aborted")
	assert.Contains(t, view, "the HSM does not answer")
	assert.Contains(t, view, m.start.sealed.seal.ManifestDigest)
	f.goldenSealed("sealed_aborted", w)

	g, err := evidence.Look(dir)
	require.NoError(t, err)
	assert.True(t, g.Sealed)
	assert.Equal(t, evidence.OutcomeAborted, g.Ended)
	_, err = os.Stat(filepath.Join(dir, evidence.ManifestFile))
	require.NoError(t, err)

	// the plan, and s starts another session
	w, _ = f.press(w, "esc")
	require.Equal(t, stagePlan, w.(Model).stage)
	w, _ = f.press(w, "s")
	assert.Equal(t, stageSetup, w.(Model).stage)
}

// TestResume stops a session while a step runs, as a program that is
// killed leaves it: the list of the sessions shows it, enter resumes it
// with its providers, the interrupted step is failed, the preflight runs
// again, and the steps go on.
func TestResume(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	armed := f.faulty()
	w := f.passedSession(false)
	w, texts := f.approved(w)
	require.Equal(t, []string{"The step root is done: its checks passed. " + nextStepText}, texts)
	s := w.(Model).start.session.(session)
	dir := s.Dir()

	// the request step stops after its key was made
	armed.stopAt(plan.PointChecks)
	review, err := s.Review(context.Background())
	require.NoError(t, err)
	a, err := ops.Approve(review.Request(), ops.ApprovalWord)
	require.NoError(t, err)
	func() {
		defer func() {
			require.IsType(t, stopped{}, recover())
		}()
		_, _ = s.Run(context.Background(), review, a)
	}()

	// another run of the program, with the plan in use
	w = f.workspace()
	w, texts = f.press(w, "enter")
	require.Equal(t, stagePlan, w.(Model).stage, texts)
	w, _ = f.press(w, "l")
	m := w.(Model)
	require.Equal(t, stageSessions, m.stage)
	require.True(t, m.list.read)
	require.Len(t, m.list.items, 1)
	assert.Equal(t, []string{"enter", "f", "r", "esc"}, helps(w.Keys()))
	view := f.view(w)
	assert.Contains(t, view, "can go on")
	assert.Contains(t, view, "1 of 3")
	f.goldenStable("sessions", w)

	w, _ = f.press(w, "enter")
	require.Equal(t, stageSetup, w.(Model).stage)
	assert.Contains(t, f.view(w), "Resume the request session of "+planName)
	f.golden("resume", w)
	assert.Equal(t, []string{"enter", "esc"}, helps(w.Keys()))
	w, msgs := f.pressed(w, "enter")
	notices, failed := screentest.Notices(msgs)
	require.False(t, failed, notices)
	assert.Equal(t, []string{"Resumed the session " + filepath.Base(dir) + ": its preflight runs again."}, notices)
	m = w.(Model)
	require.NotNil(t, m.start.resumed)
	assert.Equal(t, "l1_ca", m.start.resumed.Interrupted)
	require.Len(t, m.start.leftOver, 1, "the key the interrupted step made")
	w, _ = f.submit(w, preflightValues(answerYes))
	require.True(t, w.(Model).passed())
	view = f.view(w)
	assert.Contains(t, view, "Resumed")
	assert.Contains(t, view, "the step l1_ca ran when the program stopped")

	// the step runs again: the provider in memory of this run does not have
	// the key the step made, so it makes another, and the first stays left
	// over
	w, texts = f.approved(w)
	assert.Equal(t, []string{"The step l1_ca is done: its checks passed. " + nextStepText}, texts)
	assert.Contains(t, records(t, dir), string(evidence.TypeResume))
	assert.Len(t, w.(Model).start.leftOver, 1)

	// a sealed session does not go on
	w, _ = f.press(w, "a")
	w, _ = f.typeWord(w, "the test is over")
	require.Equal(t, stageSealed, w.(Model).stage)
	w, _ = f.press(w, "esc", "l")
	require.Len(t, w.(Model).list.items, 1)
	assert.Contains(t, f.view(w), "sealed, aborted")
	assert.NotContains(t, helps(w.Keys()), "enter")
	_, texts = f.press(w, "enter")
	assert.Empty(t, texts)
}

// TestSessionsList lists a folder without a session of the plan, with a
// folder whose transcript cannot be read and a session of another plan,
// and another folder picked in the browser.
func TestSessionsList(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	empty := t.TempDir()
	broken := filepath.Join(empty, "request-broken\x1b[2J")
	require.NoError(t, os.Mkdir(broken, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(broken, evidence.TranscriptFile), []byte("{}\n"), 0o600))

	w, _ = f.press(w, "l")
	m := w.(Model)
	require.Equal(t, stageSessions, m.stage)
	assert.Contains(t, f.view(w), noSessionsText)
	assert.Equal(t, []string{"f", "r", "esc"}, helps(w.Keys()))
	_, texts := f.press(w, "enter")
	assert.Empty(t, texts)

	// f picks another folder; esc in the browser comes back
	w, _ = f.press(w, "f")
	require.Equal(t, stageBrowse, w.(Model).stage)
	w, _ = screentest.Drive(t, w, kit.BrowserClosedMsg{ID: listID})
	require.Equal(t, stageSessions, w.(Model).stage)
	w, _ = f.press(w, "f")
	w, _ = screentest.Drive(t, w, kit.PickedMsg{ID: listID, Path: empty})
	m = w.(Model)
	require.Equal(t, stageSessions, m.stage)
	assert.Equal(t, empty, m.list.folder)
	view := f.view(w)
	assert.Contains(t, view, "Folders whose transcript cannot be read")
	assert.Contains(t, view, `request-broken\x1b[2J`, "a hostile name comes out escaped")

	// a late list is dropped
	w, _ = screentest.Drive(t, w, sessionsMsg{seq: m.list.seq - 1, folder: "late"})
	assert.Equal(t, empty, w.(Model).list.folder)
	// r reads it again; esc goes back to the plan
	w, _ = f.press(w, "r")
	assert.Equal(t, empty, w.(Model).list.folder)
	w, _ = f.press(w, "esc")
	assert.Equal(t, stagePlan, w.(Model).stage)
}

// TestAbortSealFails aborts a session whose folder cannot be written: the
// abort is recorded and its seal fails, the session runs no step, and
// enter seals it again with the reason it recorded, without asking.
func TestAbortSealFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var attached int
	f.tweak = func(opts *Options) {
		opts.Attach = func(io.Writer, *os.File, *os.File) (func(), error) {
			attached++
			return func() {}, nil
		}
	}
	w := f.passedSession(false)
	dir := w.(Model).start.session.Dir()
	require.Equal(t, 1, attached)

	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	w, _ = f.press(w, "a")
	w, msgs := f.typeWord(w, "the first reason")
	notices, failed := screentest.Notices(msgs)
	require.True(t, failed)
	require.Len(t, notices, 1)
	assert.Contains(t, notices[0], "The session is aborted, and its seal failed")
	m := w.(Model)
	assert.Equal(t, stageChecks, m.stage)
	require.NotNil(t, m.start.ending)
	assert.Equal(t, ending{outcome: evidence.OutcomeAborted, reason: "the first reason"}, *m.start.ending)
	assert.Equal(t, 1, attached, "the closed files of the session are not attached again")
	assert.Equal(t, []string{"enter", "esc", "up/down"}, helps(w.Keys()), "no step, no abort")
	assert.Contains(t, f.view(w), "enter seals it again")
	_, texts := f.press(w, "a")
	assert.Empty(t, texts)

	require.NoError(t, os.Chmod(dir, 0o700))
	w, msgs = f.pressed(w, "enter")
	notices, failed = screentest.Notices(msgs)
	require.False(t, failed, notices)
	m = w.(Model)
	require.Equal(t, stageSealed, m.stage, "no reason is asked again")
	assert.Equal(t, "the first reason", m.start.sealed.reason)
	g, err := evidence.Look(dir)
	require.NoError(t, err)
	assert.True(t, g.Sealed)
}

// TestDestroyChoice leaves two keys over: up and down choose the key to
// destroy, each with a prompt of its own.
func TestDestroyChoice(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	armed := f.faulty()
	w := f.passedSession(false)
	armed.arm(plan.PointFiles, 2)
	w, _ = f.approved(w)
	w, _ = f.approved(w)
	m := w.(Model)
	require.Len(t, m.start.leftOver, 2)
	first, second := m.start.leftOver[0], m.start.leftOver[1]

	w, _ = f.press(w, "d")
	m = w.(Model)
	require.Equal(t, stageDestroy, m.stage)
	assert.Equal(t, first, m.start.target)
	id := m.start.ask.ID()
	assert.Contains(t, f.view(w), "Key 1 of 2 the session can destroy")
	w, _ = f.press(w, "down")
	m = w.(Model)
	assert.Equal(t, second, m.start.target)
	assert.NotEqual(t, id, m.start.ask.ID(), "a prompt of its own")
	assert.Contains(t, f.view(w), "Key 2 of 2")
	// the label typed for the first key is not taken for the second
	w, _ = screentest.Drive(t, w, kit.PromptMsg{ID: id, Text: first.Label})
	assert.Equal(t, stageDestroy, w.(Model).stage)
	w, msgs := f.typeWord(w, second.Label)
	notices, failed := screentest.Notices(msgs)
	require.False(t, failed, notices)
	assert.Equal(t, []evidence.Key{first}, w.(Model).start.leftOver)
}

// TestResumeInputs: the start of a signing session that goes on lists
// its inputs only, and an input that is added gets the cursor.
func TestResumeInputs(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	m := w.(Model)
	m.start = start{
		typ:     evidence.SessionSigning,
		skipped: map[string]bool{},
		inputs:  []string{"/a"},
		resume:  &evidence.Glance{Type: evidence.SessionSigning, Name: planName, Inputs: []evidence.Input{{Session: "a"}, {Session: "b"}}},
	}
	m.stage = stageBrowse
	m.browser = kit.NewBrowser(m.theme, kit.BrowserOptions{ID: inputsID})
	sealedRequest := f.sealedRequest()
	w, _ = screentest.Drive(t, m, kit.PickedMsg{ID: inputsID, Path: sealedRequest, Info: describeSession(sealedRequest)})
	m = w.(Model)
	require.Equal(t, stageSetup, m.stage)
	assert.Equal(t, 1, m.start.cursor, "the second input")
	assert.Contains(t, f.view(w), "> <dir>/request-", "the cursor is on the input that was added")
	assert.Equal(t, []string{"enter", "a", "d", "up/down", "esc"}, helps(w.Keys()))
	w, _ = f.press(w, "d")
	assert.Equal(t, []string{"/a"}, w.(Model).start.inputs)
}

// TestInputsNextTo resolves the inputs a session recorded: names only,
// next to it, each once.
func TestInputsNextTo(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	for _, name := range []string{"a", "b"} {
		require.NoError(t, os.Mkdir(filepath.Join(folder, name), 0o700))
	}
	g := &evidence.Glance{
		Dir: filepath.Join(folder, "signing"),
		Inputs: []evidence.Input{
			{Session: "a"}, {Session: "a"}, {Session: ""}, {Session: "."}, {Session: ".."},
			{Session: "../b"}, {Session: "gone"},
		},
	}
	assert.Equal(t, []string{filepath.Join(folder, "a"), filepath.Join(folder, "b")}, inputsNextTo(g))
}

// panicky is a session whose abort panics.
type panicky struct{ session }

func (panicky) Abort(string) (evidence.Seal, error) { panic("abort") }

// TestAbortPanics: an abort that panics after it detached the log points
// it at the session again, and the model keeps the detach of that one.
func TestAbortPanics(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var attached, detached []int
	f.tweak = func(opts *Options) {
		opts.Attach = func(io.Writer, *os.File, *os.File) (func(), error) {
			n := len(attached)
			attached = append(attached, n)
			return func() { detached = append(detached, n) }, nil
		}
	}
	w := f.passedSession(false)
	m := w.(Model)
	m.start.session = panicky{m.start.session.(session)}
	w, _ = f.press(m, "a")
	w, _ = screentest.Drive(t, w, tuitest.Text("a reason")...)
	// the root model recovers the panic and gives the error to Failed
	w, cmd := w.Update(tuitest.Key("enter"))
	msgs := tuitest.Run(cmd)
	require.Len(t, msgs, 1)
	// the reason arrives; the operation it starts is run here
	w, cmd = w.Update(msgs[0])
	msgs = tuitest.Run(cmd)
	require.Len(t, msgs, 1)
	start, ok := msgs[0].(kit.StartOperationMsg)
	require.True(t, ok)
	func() {
		defer func() { assert.Equal(t, "abort", recover()) }()
		start.Operation.Run(t.Context())
	}()
	w, _ = w.Update(start.Operation.Failed(errors.New("panic: abort")))
	m = w.(Model)
	assert.Equal(t, stageChecks, m.stage)
	require.NotNil(t, m.start.session)
	require.NotNil(t, m.start.detach)
	assert.Equal(t, []int{0, 1}, attached, "attached again after the panic")
	assert.Equal(t, []int{0}, detached)
	m.start.detach()
	assert.Equal(t, []int{0, 1}, detached, "the detach of the second attach is kept")
}

// TestResumeErr says that a session is sealed only when its seal worked.
func TestResumeErr(t *testing.T) {
	t.Parallel()
	assert.Contains(t, resumeErr(errors.Wrap(plan.ErrEnded, "x")).Error(), "it is sealed now")
	notSealed := resumeErr(errors.Wrap(plan.ErrNotSealed, "x")).Error()
	assert.Contains(t, notSealed, "its seal failed")
	assert.NotContains(t, notSealed, "sealed now")
	assert.Contains(t, resumeErr(errFault).Error(), "it was not changed")
}

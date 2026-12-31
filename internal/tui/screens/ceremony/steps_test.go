package ceremony

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// What differs from run to run in the pages of a step: the dates of the
// certificates, which are of the clock of the machine, the random part of
// a label, key IDs, serial numbers and digests.
var (
	stepTime   = regexp.MustCompile(`\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC`)
	stepDated  = regexp.MustCompile(`(Issued|Expires): .*`)
	stepLabel  = regexp.MustCompile(`(_\d{14}_)[0-9a-f]{8}\b`)
	stepID     = regexp.MustCompile(`\b[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\b`)
	stepSerial = regexp.MustCompile(`Serial(:?\s+)\d+`)
	stepHex    = regexp.MustCompile(`\b[0-9a-f]{8,}\b`)
	// the rest of a digest that is wrapped: a line of hex only
	stepRest = regexp.MustCompile(`(?m)^(\s+)[0-9a-f]+$`)
)

// stable takes out of a page what differs from run to run.
func stable(text string) string {
	text = stepTime.ReplaceAllString(text, "<time>")
	text = stepDated.ReplaceAllString(text, "${1}: <time>")
	text = stepLabel.ReplaceAllString(text, "${1}<random>")
	text = stepID.ReplaceAllString(text, "<id>")
	text = stepSerial.ReplaceAllString(text, "Serial${1}<serial>")
	text = stepHex.ReplaceAllString(text, "<hex>")
	text = stepRest.ReplaceAllString(text, "${1}<hex>")
	return spaces.ReplaceAllString(text, "")
}

// goldenStable compares the view, without what differs from run to run,
// with a golden file at both sizes.
func (f *fixture) goldenStable(name string, w kit.Workspace) {
	f.t.Helper()
	for _, size := range []tea.WindowSizeMsg{small, large} {
		sized, _ := screentest.Drive(f.t, w, size)
		tuitest.Golden(f.t, name+"_"+goldenSize(size), stable(f.viewAt(sized, size)))
	}
}

// sealedDir is the folder of a sealed session in its golden files.
const sealedDir = "/ceremony/sessions"

// goldenSealed compares the page of a sealed session with a golden file
// at both sizes. The page draws the whole folder of the session, on as many
// lines as it needs: the folder of the test, whose length differs from
// machine to machine, is put in its place before it is drawn.
func (f *fixture) goldenSealed(name string, w kit.Workspace) {
	f.t.Helper()
	m := w.(Model)
	require.NotNil(f.t, m.start.sealed)
	sealed := *m.start.sealed
	sealed.dir = sealedDir + "/" + filepath.Base(sealed.dir)
	m.start.sealed = &sealed
	f.goldenStable(name, m)
}

// passedSession opens a session on the plan of the fixture and passes its
// preflight: a request session, or a signing session that takes a request
// session of the plan, run to its seal before.
func (f *fixture) passedSession(sign bool) kit.Workspace {
	f.t.Helper()
	w := f.made()
	w, _ = f.press(w, "s")
	if sign {
		signing := f.sealedRequest()
		w, _ = f.press(w, "t", "a")
		w, _ = screentest.Drive(f.t, w, kit.PickedMsg{ID: inputsID, Path: signing, Info: describeSession(signing)})
	}
	w, msgs := f.pressed(w, "enter")
	texts, failed := screentest.Notices(msgs)
	require.False(f.t, failed, texts)
	w, _ = f.submit(w, preflightValues(answerYes))
	require.True(f.t, w.(Model).passed())
	return w
}

// transcript is the transcript of the open session.
func transcript(t *testing.T, w kit.Workspace) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(w.(Model).start.session.Dir(), "transcript.jsonl"))
	require.NoError(t, err)
	return string(data)
}

// typeWord types a word into the prompt and confirms it, each key when
// the one before has had its effect.
func (f *fixture) typeWord(w kit.Workspace, word string) (kit.Workspace, []tea.Msg) {
	f.t.Helper()
	keys := append(tuitest.Text(word), tuitest.Key("enter"))
	return screentest.Drive(f.t, w, keys...)
}

// TestStepsRequest runs the steps of a request session from the screen: a
// step starts only with the typed word, for its own review; its result
// has its checks and what it made; the header follows the steps.
func TestStepsRequest(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.passedSession(false)
	m := w.(Model)
	assert.Equal(t, []string{"enter", "a", "esc", "up/down"}, helps(w.Keys()))
	assert.Contains(t, f.view(w), "> root")
	ids := []string{}
	for _, st := range m.start.steps.list {
		ids = append(ids, st.ID)
	}
	require.Len(t, ids, 3)

	// enter reviews the root: what it makes, and the prompt
	w, msgs := f.pressed(w, "enter")
	texts, failed := screentest.Notices(msgs)
	require.False(t, failed, texts)
	m = w.(Model)
	require.Equal(t, stageStep, m.stage)
	require.NotNil(t, m.start.steps.review.Root)
	assert.True(t, m.Typing(), "the word is typed: tab and the digits are text")
	assert.Equal(t, []string{"enter", "esc", "up/down"}, helps(w.Keys()))
	view := f.view(w)
	assert.Contains(t, view, "Step 1 of 3: root root")
	assert.Contains(t, view, "Type approve to create the key and sign its own certificate with it:")
	f.goldenStable("step_review", inSession(w))

	// a word that is not the word runs nothing, and its refusal is
	// recorded without what was typed
	w, _ = f.typeWord(w, "approved")
	m = w.(Model)
	assert.Equal(t, stageStep, m.stage)
	assert.Contains(t, f.view(w), refusedText)
	assert.NotContains(t, transcript(t, w), `"type":"approval"`)
	// a paste is not typing
	w, _ = screentest.Drive(t, w, tea.PasteMsg{Content: ops.ApprovalWord}, tuitest.Key("enter"))
	assert.Equal(t, stageStep, w.(Model).stage)
	assert.NotContains(t, transcript(t, w), `"type":"approval"`)

	// esc goes back to the session, and the step is reviewed again
	earlier := w.(Model).start.steps.prompt.ID()
	w, _ = f.press(w, "esc")
	require.Equal(t, stageChecks, w.(Model).stage)
	assert.Nil(t, w.(Model).start.steps.review)
	w, _ = f.press(w, "enter")
	require.Equal(t, stageStep, w.(Model).stage)

	// the word of the earlier review, which arrives late, approves nothing
	late := kit.PromptMsg{ID: earlier, Text: ops.ApprovalWord}
	require.NotEqual(t, late.ID, w.(Model).start.steps.prompt.ID())
	w, _ = screentest.Drive(t, w, late)
	assert.Equal(t, stageStep, w.(Model).stage)
	assert.NotContains(t, transcript(t, w), `"type":"approval"`)

	// the word, in any case, runs the step
	w, msgs = f.typeWord(w, "Approve")
	texts, failed = screentest.Notices(msgs)
	require.False(t, failed, texts)
	assert.Equal(t, []string{"The step root is done: its checks passed. " + nextStepText}, texts)
	mark, ok := screentest.Session(msgs)
	require.True(t, ok)
	assert.Equal(t, kit.MarkerRequest, mark.Marker)
	assert.Equal(t, planName, mark.Name)
	assert.Equal(t, "step 2 of 3", mark.Step)
	m = w.(Model)
	require.Equal(t, stageResult, m.stage)
	require.NotNil(t, m.start.steps.result)
	assert.Equal(t, evidence.StepDone, m.start.steps.result.Step.State)
	assert.False(t, m.Typing())
	assert.Equal(t, []string{"enter", "a", "esc", "ctrl+l", "up/down"}, helps(w.Keys()))
	view = f.view(w)
	assert.Contains(t, view, "Step 1 of 3: root root  done")
	assert.Contains(t, view, "pass  self-signed")
	assert.Contains(t, view, "What the step made")
	f.goldenStable("step_result", w)
	record := transcript(t, w)
	assert.Equal(t, 1, strings.Count(record, `"type":"approval"`))
	assert.Contains(t, record, `"type":"step.finish"`)

	// ctrl+l hides the log and shows it again
	w, _ = f.press(w, "ctrl+l")
	assert.NotContains(t, f.view(w), "The log")
	w, _ = f.press(w, "ctrl+l")
	assert.Contains(t, f.view(w), "The log")

	// the requests sign with the keys they create; each is its own
	// approval
	for i, id := range ids[1:] {
		w, _ = f.press(w, "enter")
		m = w.(Model)
		require.Equal(t, stageStep, m.stage, id)
		require.NotNil(t, m.start.steps.review.CSR, id)
		assert.Contains(t, f.view(w), "Type approve to create the key and sign the request with it:")
		w, msgs = f.typeWord(w, ops.ApprovalWord)
		texts, failed = screentest.Notices(msgs)
		require.False(t, failed, texts)
		require.Equal(t, stageResult, w.(Model).stage)
		mark, _ = screentest.Session(msgs)
		next := nextStepText
		if i == len(ids)-2 {
			assert.Equal(t, "every step done", mark.Step)
			next = closeNextText
		}
		// the notice is in the place of the keys: it says the one that
		// goes on
		assert.Equal(t, []string{"The step " + id + " is done: its checks passed. " + next}, texts)
	}
	assert.Equal(t, 3, strings.Count(transcript(t, w), `"type":"approval"`))
	assert.Equal(t, []string{"enter", "a", "esc", "ctrl+l", "up/down"}, helps(w.Keys()))
	assert.Contains(t, f.view(w), "Every step is done. enter closes the session")

	// the page of the session has every step done: enter closes it
	w, _ = f.press(w, "esc")
	require.Equal(t, stageChecks, w.(Model).stage)
	assert.Equal(t, []string{"enter", "a", "esc", "up/down"}, helps(w.Keys()))
	assert.Contains(t, f.view(w), allDoneText)
	w, texts = f.press(w, "enter")
	assert.Empty(t, texts)
	assert.Equal(t, stageClose, w.(Model).stage)
}

// TestStepScroll: the review and the result of a step that are longer than
// the screen move with up, down, pgup and pgdown, as the footer says. They
// did not move before M7.4: the walk-through of the operator guide at 100 by
// 32 could not read the certificate of the root in full.
func TestStepScroll(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.passedSession(false)
	w, _ = f.press(w, "enter")
	require.Equal(t, stageStep, w.(Model).stage)
	width, height := kit.BodySize(100, 32)
	size := tea.WindowSizeMsg{Width: width, Height: height}
	w, _ = screentest.Drive(t, w, size)
	m := w.(Model)
	total, room := len(m.reviewBody(width)), m.reviewRoom(width, height)
	require.Greater(t, total, room, "the review is longer than the screen")
	top := f.viewAt(w, size)
	assert.NotContains(t, top, "Subject Key Identifier")

	w, _ = f.press(w, "down", "down")
	assert.Equal(t, 2, w.(Model).start.scroll)
	assert.NotEqual(t, top, f.viewAt(w, size))
	w, _ = f.press(w, "up", "up", "up")
	assert.Equal(t, 0, w.(Model).start.scroll, "not above the top")
	assert.Equal(t, top, f.viewAt(w, size))
	for range total / room {
		w, _ = f.press(w, "pgdown")
	}
	w, _ = f.press(w, "pgdown")
	assert.Equal(t, total-room, w.(Model).start.scroll, "not below the end")
	bottom := f.viewAt(w, size)
	assert.Contains(t, bottom, "Subject Key Identifier", "the end of the certificate in full")
	assert.Contains(t, bottom, "Type approve", "the prompt stays")

	// the result scrolls too, from its top
	w, _ = f.typeWord(w, "approve")
	require.Equal(t, stageResult, w.(Model).stage)
	m = w.(Model)
	require.Greater(t, len(m.resultBody(width)), m.resultRoom(height), "the result is longer than the screen")
	before := f.viewAt(w, size)
	w, _ = f.press(w, "pgdown")
	assert.Positive(t, w.(Model).start.scroll)
	assert.NotEqual(t, before, f.viewAt(w, size))
}

// TestStepsSigning runs a signing session from the screen: the signature
// is approved with the word, and the bundle, which no key signs, with
// enter.
func TestStepsSigning(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.passedSession(true)
	mark := w.(Model)
	require.IsType(t, &plan.SigningSession{}, mark.start.session)

	for range 8 {
		m := w.(Model)
		if _, more := m.start.steps.next(); !more {
			break
		}
		w, _ = f.press(w, "enter")
		m = w.(Model)
		require.Equal(t, stageStep, m.stage)
		var msgs []tea.Msg
		if m.start.steps.review.Bundle != nil {
			assert.Equal(t, []string{"enter", "esc", "up/down"}, helps(w.Keys()))
			assert.False(t, m.Typing(), "no word is typed for a bundle")
			f.goldenStable("step_bundle", inSession(w))
			w, msgs = f.pressed(w, "enter")
		} else {
			require.NotNil(t, m.start.steps.review.Sign)
			assert.Contains(t, f.view(w), "Type approve to sign with this key:")
			w, msgs = f.typeWord(w, ops.ApprovalWord)
		}
		texts, failed := screentest.Notices(msgs)
		require.False(t, failed, texts)
		require.Equal(t, stageResult, w.(Model).stage)
		session, ok := screentest.Session(msgs)
		require.True(t, ok)
		assert.Equal(t, kit.MarkerSigning, session.Marker)
	}
	_, more := w.(Model).start.steps.next()
	assert.False(t, more)
	record := transcript(t, w)
	assert.Contains(t, record, `"operation":"write a bundle"`)
	assert.Equal(t, strings.Count(record, `"kind":"signing"`), strings.Count(record, `"type":"approval"`),
		"an approval for each signing, none for the bundle")
}

// inSession is the workspace with the folder of the session in the paths
// of its review as <session>: a path that is cut at the left would keep a
// part of the temporary folder of the test, whose length differs.
func inSession(w kit.Workspace) kit.Workspace {
	m := w.(Model)
	dir := m.start.session.Dir()
	in := func(paths []string) []string {
		out := slices.Clone(paths)
		for i, p := range out {
			out[i] = strings.Replace(p, dir, "<session>", 1)
		}
		return out
	}
	r := *m.start.steps.review
	switch {
	case r.Root != nil:
		root := *r.Root
		root.Writes = in(root.Writes)
		r.Root = &root
	case r.CSR != nil:
		csr := *r.CSR
		csr.Writes = in(csr.Writes)
		r.CSR = &csr
	case r.Sign != nil:
		sign := *r.Sign
		sign.Writes = in(sign.Writes)
		r.Sign = &sign
	case r.CRL != nil:
		crl := *r.CRL
		crl.Writes = in(crl.Writes)
		crl.Key.File = in([]string{crl.Key.File})[0]
		r.CRL = &crl
	case r.Bundle != nil:
		b := *r.Bundle
		b.Certs = in(b.Certs)
		b.Output = in([]string{b.Output})[0]
		r.Bundle = &b
	}
	m.start.steps.review = &r
	return m
}

// fakeSteps is a session whose run fails as a test says.
type fakeSteps struct {
	review *plan.Review
	result *plan.Result
	err    error
}

func (s fakeSteps) Review(context.Context) (*plan.Review, error) { return s.review, nil }

func (s fakeSteps) Run(context.Context, *plan.Review, ops.Approval) (*plan.Result, error) {
	return s.result, s.err
}

// TestStepFails shows a step that failed, with its checks and the key it
// left over, and one that did not run: enter reviews it again.
func TestStepFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.passedSession(false)
	w, _ = f.press(w, "enter")
	m := w.(Model)
	require.Equal(t, stageStep, m.stage)
	rev := m.start.steps.review
	step := rev.Step

	failed := plan.Step{ID: step.ID, Kind: step.Kind, State: evidence.StepFailed, Attempts: 1}
	m.start.stepper = fakeSteps{
		review: rev,
		result: &plan.Result{
			Step: failed,
			Checks: []evidence.Check{
				{Name: "request", Result: evidence.CheckPassed, Details: "sha256 0011"},
				{Name: "certificate signature", Result: evidence.CheckFailed, Details: "the signature does not verify\x1b[2J"},
			},
			// a key reference: nothing is printed of it
			Files: []string{"out/test-ca_root.key"},
			LeftOver: []evidence.Key{{
				Provider: "inmem",
				KeyID:    "key-1",
				Label:    "test-ca_root\U0000202e",
			}},
		},
		err: plan.ErrCheck,
	}
	w, msgs := f.typeWord(m, ops.ApprovalWord)
	texts, bad := screentest.Notices(msgs)
	assert.True(t, bad)
	assert.Equal(t, []string{"the step failed: " + plan.ErrCheck.Error()}, texts)
	m = w.(Model)
	require.Equal(t, stageResult, m.stage)
	assert.Equal(t, []string{"enter", "a", "esc", "ctrl+l", "up/down"}, helps(w.Keys()))
	view := f.view(w)
	assert.Contains(t, view, "Step 1 of 3: root root  FAILED")
	assert.Contains(t, view, "FAIL  certificate signature the signature does not verify\\x1b[2J")
	assert.Contains(t, view, `test-ca_root\u202e`)
	assert.Contains(t, view, "enter reviews the step again")
	f.golden("step_failed", w)

	// while the next review is read, the page has room for its line
	busy := m
	busy.busy = reviewingText
	assert.Contains(t, f.view(busy), reviewingText)

	// a run that the session refuses did not start; the review says that
	// the step failed before
	again := *rev
	again.Step = failed
	m.start.stepper = fakeSteps{review: &again, err: ops.ErrNotApproved}
	w, _ = f.press(m, "enter")
	m = w.(Model)
	require.Equal(t, stageStep, m.stage, "enter reviews it again")
	assert.Contains(t, f.view(w), "It ran once and failed")
	assert.Equal(t, "It ran 2 times and failed: this is a new run, with a new approval.", attemptsText(2))
	w, msgs = f.typeWord(m, ops.ApprovalWord)
	texts, _ = screentest.Notices(msgs)
	assert.Equal(t, []string{"the step did not run: " + ops.ErrNotApproved.Error()}, texts)
	view = f.view(w)
	assert.Contains(t, view, "did not run")
	assert.Contains(t, view, "The step did not start.")
}

// TestStepRunning draws a step while it runs: its log under its title,
// and esc cancels it.
func TestStepRunning(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.passedSession(false)
	w, _ = f.press(w, "enter")
	w, _ = screentest.Drive(t, w, tuitest.Text(ops.ApprovalWord)...)
	m := w.(Model)

	// the word is confirmed: the step starts and runs
	w, cmd := m.Update(tuitest.Key("enter"))
	msgs := tuitest.Run(cmd)
	require.Len(t, msgs, 1)
	// the word arrives; the operation it starts is not run here
	w, cmd = w.Update(msgs[0])
	msgs = tuitest.Run(cmd)
	require.Len(t, msgs, 1)
	assert.IsType(t, kit.StartOperationMsg{}, msgs[0])
	m = w.(Model)
	require.Equal(t, stageStep, m.stage)
	require.Equal(t, runningText, m.busy)
	assert.Equal(t, []string{"esc"}, helps(w.Keys()))
	assert.False(t, m.Typing())

	// the lines of the log of the session
	m.logSource = fakeLog{}
	gen := m.start.steps.logGen
	w, _ = screentest.Drive(t, m, logMsg{gen: gen, entries: logEntries(1, 3)})
	w, _ = screentest.Drive(t, w, logMsg{gen: gen + 1, entries: logEntries(9, 1)})
	m = w.(Model)
	assert.Len(t, m.start.steps.log, 3, "the lines for another session are dropped")
	assert.Equal(t, uint64(3), m.start.steps.logAfter)
	f.golden("step_running", w)

	_, cancel := w.Update(tuitest.Key("esc"))
	assert.Equal(t, []tea.Msg{kit.CancelOperationMsg{}}, tuitest.Run(cancel))
}

// TestStepLog keeps the last lines of the log of a session.
func TestStepLog(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.passedSession(false)
	m := w.(Model)
	gen := m.start.steps.logGen
	w, _ = screentest.Drive(t, m, logMsg{gen: gen, entries: logEntries(1, maxLogEntries+5)})
	m = w.(Model)
	require.Len(t, m.start.steps.log, maxLogEntries)
	assert.Equal(t, uint64(6), m.start.steps.log[0].Seq)
	assert.Equal(t, uint64(maxLogEntries+5), m.start.steps.logAfter)

	// without a source nothing waits
	assert.Nil(t, m.waitLog())
	m.logSource, m.ctx = fakeLog{more: true}, t.Context()
	assert.Equal(t, logMsg{gen: gen, entries: logEntries(maxLogEntries+6, 1)}, m.waitLog()())

	// the session ended: nothing waits
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m.ctx = ctx
	assert.Nil(t, m.waitLog()())
}

// fakeLog has one line; with more, a line after every line, and without
// it Next waits until its context ends.
type fakeLog struct {
	more bool
}

func (fakeLog) Since(after uint64) []logcapture.Entry { return logEntries(after+1, 1) }

func (l fakeLog) Next(ctx context.Context, after uint64) []logcapture.Entry {
	if !l.more {
		<-ctx.Done()
		return nil
	}
	return logEntries(after+1, 1)
}

// logEntries are n lines of a log from the number first on.
func logEntries(first uint64, n int) []logcapture.Entry {
	var out []logcapture.Entry
	for i := range uint64(n) {
		out = append(out, logcapture.Entry{
			Seq:     first + i,
			Time:    "2026-12-12T12:00:0" + string(rune('0'+i%10)) + "Z",
			Level:   "I",
			Package: "ceremony",
			Message: "line\x1b[2J",
		})
	}
	return out
}

// TestAttach points the log of the program at the session when it opens.
func TestAttach(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var attached, detached int
	f.tweak = func(opts *Options) {
		opts.Attach = func(log io.Writer, stdout, stderr *os.File) (func(), error) {
			attached++
			assert.NotNil(t, log)
			assert.NotNil(t, stdout)
			assert.NotNil(t, stderr)
			return func() { detached++ }, errors.New("streams refused")
		}
		// the program has ended its context: nothing waits for a line
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		opts.Log, opts.Context = fakeLog{}, ended
	}
	w := f.made()
	w, _ = f.press(w, "s")
	w, msgs := f.pressed(w, "enter")
	texts, failed := screentest.Notices(msgs)
	assert.True(t, failed)
	require.Len(t, texts, 1)
	assert.Contains(t, texts[0], "streams refused")
	m := w.(Model)
	require.NotNil(t, m.start.session)
	assert.Equal(t, 1, attached)
	assert.Zero(t, detached, "the session is open")
	require.NotNil(t, m.start.detach)
	m.start.detach()
	assert.Equal(t, 1, detached)
	assert.Equal(t, uint64(1), m.start.steps.logAfter, "the pane starts after the last line")
}

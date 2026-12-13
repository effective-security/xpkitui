package ceremony

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// decision is a decision record of a transcript: its step, prompt and
// answer.
type decision struct {
	step, prompt, answer string
}

// record is a record of a transcript: its type and, for a decision, what
// was decided.
type record struct {
	typ string
	decision
}

// transcriptRecords returns the records of the transcript of a session, in order.
func transcriptRecords(t *testing.T, dir string) []record {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, evidence.TranscriptFile))
	require.NoError(t, err)
	var out []record
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		var rec struct {
			Type string `json:"type"`
			Step string `json:"step"`
			Data struct {
				Prompt string `json:"prompt"`
				Answer string `json:"answer"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		out = append(out, record{rec.Type, decision{rec.Step, rec.Data.Prompt, rec.Data.Answer}})
	}
	return out
}

// screenPrompts are the prompts of the decisions of the screen: not those
// of the preflight.
var screenPrompts = []string{promptResult, promptApproval, promptBundle, promptAbort, promptDestroy, promptClose}

// decisions returns the decisions of the screen a session recorded, in
// their order.
func decisions(t *testing.T, dir string) []decision {
	t.Helper()
	var out []decision
	for _, r := range transcriptRecords(t, dir) {
		first, _, _ := strings.Cut(r.prompt, " ")
		if r.typ == string(evidence.TypeDecision) && slices.Contains(screenPrompts, first) {
			out = append(out, r.decision)
		}
	}
	return out
}

// indexOf returns the index of the first record of a type and step, and
// for a decision of a prompt; -1 without one.
func indexOf(list []record, typ evidence.RecordType, step, prompt string) int {
	return slices.IndexFunc(list, func(r record) bool {
		return r.typ == string(typ) && r.step == step && r.prompt == prompt
	})
}

// TestDecisions runs a request session from the screen through every
// confirmation the operator makes between its steps: each has a decision
// record, in its order, before what it started, and none has what the
// operator typed.
func TestDecisions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	armed := f.faulty()
	w := f.passedSession(false)
	dir := w.(Model).start.session.Dir()

	// the root: a word that is not the word, then esc, then approved
	w, _ = f.press(w, "enter")
	w, _ = f.typeWord(w, "the PIN 1234")
	w, _ = f.press(w, "esc")
	w, _ = f.approved(w)
	require.Empty(t, w.(Model).start.steps.failure)
	// the request of l1_ca fails after its key was made: a key left over
	w, _ = f.press(w, "enter")
	armed.arm(plan.PointFiles, 1)
	w, msgs := f.typeWord(w, ops.ApprovalWord)
	_, failed := screentest.Notices(msgs)
	require.True(t, failed)
	require.NotEmpty(t, w.(Model).start.leftOver)
	label := w.(Model).start.leftOver[0].Label

	// an abort and a destroy that are not made
	w, _ = f.press(w, "a")
	w, _ = screentest.Drive(t, w, tuitest.Text("a reason not given")...)
	w, _ = f.press(w, "esc", "d")
	w, _ = f.typeWord(w, "some other label")
	w, _ = f.press(w, "esc")
	require.Equal(t, stageResult, w.(Model).stage)
	// the step again, and the last one
	w, _ = f.approved(w)
	require.Empty(t, w.(Model).start.steps.failure)
	w, _ = f.approved(w)
	require.Empty(t, w.(Model).start.steps.failure)
	// the close: not now, then closed
	w, _ = f.press(w, "enter")
	require.Equal(t, stageClose, w.(Model).stage)
	w, _ = f.press(w, "esc", "enter")
	w, msgs = f.pressed(w, "enter")
	texts, failed := screentest.Notices(msgs)
	require.False(t, failed, texts)
	require.Equal(t, stageSealed, w.(Model).stage)

	assert.Equal(t, []decision{
		{"root", promptApproval, answerNotWord},
		{"root", promptApproval, answerDeclined},
		{"root", promptResult, answerConfirmed},
		{"", promptAbort, answerCancelled},
		{"", promptDestroy + " " + label, answerNotLabel},
		{"", promptDestroy + " " + label, answerCancelled},
		{"l1_ca", promptResult, answerAgain},
		{"l1_ca", promptResult, answerConfirmed},
		{"l2_ca", promptResult, answerConfirmed},
		{"", promptClose, answerNotNow},
	}, decisions(t, dir))
	data, err := os.ReadFile(filepath.Join(dir, evidence.TranscriptFile))
	require.NoError(t, err)
	for _, typed := range []string{"the PIN 1234", "a reason not given", "some other label"} {
		assert.NotContains(t, string(data), typed, "what the operator typed is not recorded")
	}
	// a decision is recorded before what it starts
	list := transcriptRecords(t, dir)
	refused := indexOf(list, evidence.TypeDecision, "root", promptApproval)
	require.NotEqual(t, -1, refused)
	assert.Less(t, refused, indexOf(list, evidence.TypeApproval, "root", ""))
	notNow := indexOf(list, evidence.TypeDecision, "", promptClose)
	require.NotEqual(t, -1, notNow)
	assert.Less(t, notNow, indexOf(list, evidence.TypeClose, "", ""))
	confirmed := indexOf(list, evidence.TypeDecision, "root", promptResult)
	require.NotEqual(t, -1, confirmed)
	assert.Less(t, confirmed, indexOf(list, evidence.TypeApproval, "l1_ca", ""))
	last := indexOf(list, evidence.TypeDecision, "l2_ca", promptResult)
	require.NotEqual(t, -1, last)
	assert.Less(t, last, indexOf(list, evidence.TypeClose, "", ""))

	results := evidence.Verify(t.Context(), evidence.VerifyOptions{Dirs: []string{dir}, ApprovalDigest: plan.ApprovalDigest})
	require.Len(t, results, 1)
	assert.True(t, results[0].OK(), results[0].Findings)
}

// TestDecisionBundle declines the review of a bundle, which no key signs.
func TestDecisionBundle(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.passedSession(true)
	dir := w.(Model).start.session.Dir()
	for range 5 {
		w, _ = f.press(w, "enter")
		m := w.(Model)
		require.Equal(t, stageStep, m.stage)
		if m.start.steps.review.Request() == nil {
			break
		}
		w, _ = f.typeWord(w, ops.ApprovalWord)
	}
	id := w.(Model).start.steps.review.Step.ID
	w, _ = f.press(w, "esc")
	require.Equal(t, stageChecks, w.(Model).stage)
	got := decisions(t, dir)
	require.NotEmpty(t, got)
	assert.Equal(t, decision{id, promptBundle, answerDeclined}, got[len(got)-1])
}

// TestDecisionNotRecorded: a confirmation whose record failed stops the
// review or the page of the close, and the next one records it again; a
// late record changes nothing.
func TestDecisionNotRecorded(t *testing.T) {
	t.Parallel()
	m := Model{seq: 3}
	m.start.steps.confirmed = true
	m, cmd := m.reviewedStep(reviewedStepMsg{seq: 3, err: errors.New("disk full"), unconfirmed: true})
	assert.False(t, m.start.steps.confirmed)
	assert.Nil(t, m.start.steps.review)
	require.NotNil(t, cmd)

	m.start.steps.confirmed = true
	m.stage = stageResult
	m, cmd = m.decided(decidedMsg{seq: 3, err: errors.New("disk full"), close: true})
	assert.False(t, m.start.steps.confirmed)
	assert.Equal(t, stageResult, m.stage)
	require.NotNil(t, cmd)
	m, _ = m.decided(decidedMsg{seq: 3, close: true})
	assert.Equal(t, stageClose, m.stage)
	m.stage = stageResult
	m, cmd = m.decided(decidedMsg{seq: 2, close: true})
	assert.Equal(t, stageResult, m.stage, "a late record")
	assert.Nil(t, cmd)

	assert.Equal(t, answerConfirmed, resultAnswer(evidence.StepDone))
	assert.Equal(t, answerAgain, resultAnswer(evidence.StepFailed))
	assert.Equal(t, answerNotRun, resultAnswer(evidence.StepNotStarted))
}

// TestNetworkOff turns the network of the program off while a session of
// a plan without network is open, and on again when it is sealed.
func TestNetworkOff(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	network := &ops.NetworkSwitch{}
	f.tweak = func(opts *Options) {
		opts.Network = network
	}
	runner := ops.New(nil, ops.Options{Network: network})
	assert.False(t, runner.Offline())
	w := f.allSteps(f.passedSession(false))
	assert.True(t, runner.Offline(), "the plan of the fixture has no network")
	w, _ = f.press(w, "esc", "enter")
	w, msgs := f.pressed(w, "enter")
	texts, failed := screentest.Notices(msgs)
	require.False(t, failed, texts)
	require.Equal(t, stageSealed, w.(Model).stage)
	assert.False(t, runner.Offline(), "on again after the seal")

	// an abort seals the session too
	f = newFixture(t)
	f.tweak = func(opts *Options) {
		opts.Network = network
	}
	w = f.passedSession(false)
	assert.True(t, runner.Offline())
	w, _ = f.press(w, "a")
	w, msgs = f.typeWord(w, "the HSM does not answer")
	texts, failed = screentest.Notices(msgs)
	require.False(t, failed, texts)
	require.Equal(t, stageSealed, w.(Model).stage)
	assert.False(t, runner.Offline(), "on again after the abort")
}

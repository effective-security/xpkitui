package ceremony

import (
	"context"

	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The prompts and the answers of the decisions of the operator a session
// records between its steps (evidence.Decision). They are texts of the
// program: what the operator typed is never one, so that a secret typed
// in the wrong field is not recorded.
const (
	promptResult   = "result"
	promptApproval = "approval"
	promptBundle   = "bundle"
	promptAbort    = "abort"
	promptDestroy  = "destroy"
	promptClose    = "close"

	answerConfirmed = "confirmed"
	answerAgain     = "failed, reviewed again"
	answerNotRun    = "did not run, reviewed again"
	answerDeclined  = "declined"
	answerNotWord   = "refused: not the word"
	answerNotLabel  = "refused: not the label"
	answerCancelled = "cancelled"
	answerNotNow    = "not now"
)

// recordingText is the line of the footer while a decision is recorded.
const recordingText = "Recording the decision in the transcript."

// decidedMsg is the record of a decision, or why it was not recorded.
type decidedMsg struct {
	seq int
	err error
	// shown says that the footer has the error already.
	shown bool
	// close says that the page of the close follows the record.
	close bool
}

// recorder returns the function that records a decision of the operator
// in the open session; nil without one, or once the session ended.
func (m Model) recorder(step, prompt, answer string) func() error {
	s, ok := m.start.session.(session)
	if !ok || m.start.ending != nil {
		return nil
	}
	return func() error {
		return s.Decide(step, prompt, answer)
	}
}

// decide records a decision of the operator that starts nothing: a
// question left, a text refused. Nothing is done until it is recorded,
// so that no record of the session comes before it.
func (m Model) decide(step, prompt, answer string) (Model, tea.Cmd) {
	return m.record(m.recorder(step, prompt, answer), false)
}

// record runs a record of a decision in an operation; close shows the
// page of the close once it is recorded. Nil without a record.
func (m Model) record(record func() error, close bool) (Model, tea.Cmd) {
	if record == nil {
		return m, nil
	}
	m.seq++
	m.busy = recordingText
	seq := m.seq
	return m, kit.StartOperation(kit.Operation{
		Title: "Record a decision",
		Run: func(context.Context) tea.Msg {
			return decidedMsg{seq: seq, err: record(), close: close}
		},
		Failed: func(err error) tea.Msg {
			return decidedMsg{seq: seq, err: err, shown: true, close: close}
		},
	})
}

// decided takes the record of a decision: the page of the close follows a
// confirmation, and one that was not recorded is recorded again by the
// next review or close.
func (m Model) decided(msg decidedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	if msg.err != nil {
		if msg.close {
			m.start.steps.confirmed = false
		}
		return m, notifyUnlessShown(errors.WithMessage(msg.err, "the decision was not recorded"), msg.shown)
	}
	if msg.close {
		m.start.back = m.stage
		m.start.scroll = 0
		m.stage = stageClose
	}
	return m, nil
}

// confirmResult marks the result of the step that ran last as confirmed
// and returns the record of it, once: the operator goes on to the next
// step, to the same one again after a failure, or to the close. Nil when
// it was recorded, or no step ran in this program. The review runs the
// record first, so that no review starts without it.
func (m Model) confirmResult() (Model, func() error) {
	s := m.start.steps
	if s.ran.ID == "" || s.confirmed {
		return m, nil
	}
	record := m.recorder(s.ran.ID, promptResult, resultAnswer(s.ran.State))
	if record != nil {
		m.start.steps.confirmed = true
	}
	return m, record
}

// resultAnswer is the answer of the confirmation of a result in a state.
func resultAnswer(state evidence.StepState) string {
	switch state {
	case evidence.StepDone:
		return answerConfirmed
	case evidence.StepFailed:
		return answerAgain
	}
	return answerNotRun
}

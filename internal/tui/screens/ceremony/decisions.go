package ceremony

import (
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

// decidedMsg says that a decision that starts nothing was not recorded.
// It carries no sequence number: it is shown whenever it arrives, and
// changes nothing in the model.
type decidedMsg struct {
	err error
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

// decide returns the command that records a decision that starts nothing:
// a question left, a text refused. Nil without a session.
func (m Model) decide(step, prompt, answer string) tea.Cmd {
	return recordCmd(m.recorder(step, prompt, answer))
}

// recordCmd runs a record in a command; an error is a decidedMsg.
func recordCmd(record func() error) tea.Cmd {
	if record == nil {
		return nil
	}
	return func() tea.Msg {
		if err := record(); err != nil {
			return decidedMsg{err: err}
		}
		return nil
	}
}

// decided shows a decision that was not recorded.
func (m Model) decided(msg decidedMsg) (Model, tea.Cmd) {
	return m, kit.NotifyError(errors.WithMessage(msg.err, "the decision was not recorded"))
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

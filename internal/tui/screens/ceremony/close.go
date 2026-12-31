package ceremony

import (
	"context"
	"fmt"
	"path/filepath"
	"sync/atomic"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/review"
)

// The texts of the close of a session and of its verification.
const (
	closingText   = "Closing and sealing the session: its results are checked. esc cancels the checks, which fail then."
	resealingText = "Sealing the session again."
	abortingText  = "Aborting and sealing the session."
	verifyingText = "Verifying the session: its files are read, and nothing is changed. esc cancels it."
	allDoneText   = "Every step of the session is done. enter closes it: its results are checked, and it is sealed."
	sealFailedFmt = "The session is %s, and its seal failed: it runs no step. enter seals it again."
)

var (
	closeKey     = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "close the session"))
	sealKey      = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "close and seal"))
	sealAgainKey = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "seal the session again"))
	verifyKey    = key.NewBinding(key.WithKeys("v"), key.WithHelp("v", "verify"))
	backKeyEsc   = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back"))
)

// ending is how a session ends: closed, or aborted with a reason.
type ending struct {
	outcome evidence.Outcome
	reason  string
}

// ender is a session that says how it ended: once its last record is
// written, also when its seal failed after it.
type ender interface {
	Ended() evidence.Outcome
}

// sealedMsg is the result of a close or an abort: the seal, or why the
// session is still open, with the function that points the log back at
// the files of the run when it was pointed at the session again.
type sealedMsg struct {
	seq       int
	dir       string
	end       ending
	seal      evidence.Seal
	err       error
	shown     bool
	detach    func()
	attachErr error
	// recorded says that the session ended, and only its seal failed: it
	// is sealed again, as it ended.
	recorded bool
}

// verifiedMsg is what Verify found of a session and of the sessions it
// took from.
type verifiedMsg struct {
	seq     int
	results []*evidence.Verified
	err     error
	shown   bool
}

// verification is the page of a verification: what was found, and the
// page it goes back to.
type verification struct {
	results []*evidence.Verified
	back    stage
	scroll  int
}

// allDone reports a session whose preflight passed and whose steps are
// all done: it is closed next.
func (m Model) allDone() bool {
	if !m.passed() || m.start.ending != nil {
		return false
	}
	_, more := m.start.steps.next()
	return !more && len(m.start.steps.list) > 0
}

// askClose shows what the close of the session does, before it is closed.
func (m Model) askClose() (Model, tea.Cmd) {
	if !m.allDone() {
		return m, nil
	}
	m, record := m.confirmResult()
	if record != nil {
		// the page of the close follows the record of the result
		return m.record(record, true)
	}
	m.start.back = m.stage
	m.start.scroll = 0
	m.stage = stageClose
	return m, nil
}

// closeKeyPressed handles a key of the page of the close.
func (m Model) closeKeyPressed(press tea.KeyPressMsg) (Model, tea.Cmd) {
	bottom := max(len(m.closeLines(m.width))-m.closeRoom(m.height), 0)
	switch {
	case key.Matches(press, sealKey):
		return m.sealSession(ending{outcome: evidence.OutcomeClosed})
	case key.Matches(press, toStepsKey):
		m.start.scroll = 0
		m.stage = m.start.back
		return m.decide("", promptClose, answerNotNow)
	case press.String() == "up":
		m.start.scroll = max(m.start.scroll-1, 0)
	case press.String() == "down":
		m.start.scroll = min(m.start.scroll+1, bottom)
	case press.String() == "pgup":
		m.start.scroll = max(m.start.scroll-draftPage, 0)
	case press.String() == "pgdown":
		m.start.scroll = min(m.start.scroll+draftPage, bottom)
	}
	return m, nil
}

// closeRoom is the number of lines of the page of the close a body of the
// height shows: the line of the operation that runs is under it.
func (m Model) closeRoom(height int) int {
	if m.busy != "" {
		height -= 2
	}
	return max(height, 1)
}

// closeKeys are the keys of the page of the close.
func (m Model) closeKeys() []key.Binding {
	keys := []key.Binding{sealKey, toStepsKey}
	if len(m.closeLines(m.width)) > m.closeRoom(m.height) {
		keys = append(keys, scrollKey)
	}
	return keys
}

// closeLines is the page of the close: the steps, what the close checks,
// and the keys the session left over.
func (m Model) closeLines(width int) []string {
	lines := []string{
		"",
		" " + m.theme.Title.Render(fmt.Sprintf("Close the %s session of %s", m.start.typ, kit.SanitizeLine(m.start.name))),
		"",
		" " + m.theme.Title.Render("Steps"),
	}
	for _, st := range m.start.steps.list {
		lines = append(lines, "   "+kit.SanitizeLine(fmt.Sprintf("%-8s %-10s %s", kindName(st.Kind), st.ID, st.State)))
	}
	lines = append(lines, "")
	check := "Each key a step made is read back from its provider and compared with its request, " +
		"and with its certificate for a root."
	if m.start.typ == evidence.SessionSigning {
		check = "The chain of each certificate the session signed is verified up to a root of the plan, " +
			"or to the certificate of the CA from outside it. A CRL was checked with the certificate of its CA when it was signed."
	}
	lines = append(lines, m.theme.HintLines(check+" The checks are recorded; when one fails, the session stays open. "+
		"Then the report and the manifest are written and the session is sealed: it runs no step after. "+
		"The head of the transcript and the digest of the manifest are shown, and printed again when the program ends.", width)...)
	if n := len(m.start.leftOver); n > 0 {
		lines = append(lines, "")
		lines = append(lines, m.theme.HintLines(fmt.Sprintf("The session left %d keys over: they stay in their providers "+
			"and are listed in its report. "+m.theme.Key.Render("esc")+" goes back, and "+m.theme.Key.Render("d")+" on the page of the session destroys one.", n), width)...)
	}
	lines = append(lines, "")
	return append(lines, m.theme.HintLines(m.theme.Key.Render("enter")+" closes and seals the session. "+m.theme.Key.Render("esc")+" goes back.", width)...)
}

// sealSession points the log back at the files of the run and ends the
// session: closed, after the checks of its results, or aborted with a
// reason. A session that is not sealed stays open, with its log pointed
// at it again; one whose end was recorded and whose seal failed runs no
// step and is sealed again (start.ending).
func (m Model) sealSession(end ending) (Model, tea.Cmd) {
	s, ok := m.start.session.(session)
	if !ok {
		return m, nil
	}
	m.seq++
	m.busy = closingText
	title := "Close the session"
	switch {
	case m.start.ending != nil:
		m.busy, title = resealingText, "Seal the session again"
	case end.outcome == evidence.OutcomeAborted:
		m.busy, title = abortingText, "Abort the session"
	}
	seq := m.seq
	detach, attach, network := m.start.detach, m.attach, m.network
	// what the witnesses keep is kept by the operation, before its result
	// is shown: a quit right after the sealed page loses none of it
	keep, typ, name, outcome := m.keep, m.start.typ, m.start.name, end.outcome
	if m.start.ending != nil {
		outcome = m.start.ending.outcome
	}
	// the job detaches: the model does not call it again
	m.start.detach = nil
	// undo is the detach of a log the job attached again after a panic:
	// Failed gives it to the model in the place of the one that ran
	var undo atomic.Pointer[func()]
	again := func() (func(), error) {
		if attach == nil {
			return nil, nil
		}
		stdout, stderr := s.Streams()
		return attach(s.Log(), stdout, stderr)
	}
	run := func(ctx context.Context) tea.Msg {
		out := sealedMsg{seq: seq, dir: s.Dir(), end: end}
		if detach != nil {
			detach()
		}
		defer func() {
			if r := recover(); r != nil {
				// the session is still open: its log is pointed at it
				// again before the root model reports the panic
				if d, err := again(); err == nil && d != nil {
					undo.Store(&d)
				}
				panic(r)
			}
		}()
		if end.outcome == evidence.OutcomeClosed {
			out.seal, out.err = s.Close(ctx)
		} else {
			out.seal, out.err = s.Abort(end.reason)
		}
		if out.err == nil {
			// the session is sealed: the workspaces fetch again
			network.SetOff(false)
			if keep != nil {
				keep(keptLines(typ, name, outcome, out.dir, out.seal))
			}
			return out
		}
		if e, ok := s.(ender); ok && e.Ended() != "" {
			// the end is recorded and the files of the session are
			// closed: nothing is pointed at them again
			out.recorded = true
			out.end.outcome = e.Ended()
			return out
		}
		out.detach, out.attachErr = again()
		return out
	}
	return m, kit.StartOperation(kit.Operation{
		Title: title,
		Run:   run,
		Failed: func(err error) tea.Msg {
			// the job did not run, and the log is still pointed at the
			// session; or it panicked, and pointed the log at the session
			// again: the model keeps the detach of that
			if d := undo.Load(); d != nil {
				return sealedMsg{seq: seq, end: end, err: err, shown: true, detach: *d}
			}
			return sealedMsg{seq: seq, end: end, err: err, shown: true, detach: detach}
		},
	})
}

// sealedSession takes the result of a close or an abort: the page of the
// seal, or the session that is still open.
func (m Model) sealedSession(msg sealedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	if msg.err != nil && msg.recorded {
		// the session ended: enter seals it again, as it ended
		if m.start.ending == nil {
			end := msg.end
			m.start.ending = &end
		}
		m.start.scroll = 0
		m.stage = stageChecks
		return m, notifyUnlessShown(errors.WithMessagef(msg.err, sealFailedFmt, m.start.ending.outcome), msg.shown)
	}
	if msg.err != nil {
		m.start.detach = msg.detach
		m.stage = m.start.back
		what := "the session was not closed"
		if msg.end.outcome == evidence.OutcomeAborted {
			what = "the session was not aborted"
		}
		err := errors.WithMessage(msg.err, what)
		if msg.attachErr != nil {
			err = errors.Join(err, msg.attachErr)
		}
		return m, notifyUnlessShown(err, msg.shown)
	}
	end := msg.end
	if m.start.ending != nil {
		end = *m.start.ending
	}
	m.start.sealed = &sealed{
		dir:     msg.dir,
		outcome: end.outcome,
		reason:  end.reason,
		seal:    msg.seal,
	}
	m.start.ending = nil
	m.start.session, m.start.stepper = nil, nil
	// the lines of the log of the session are not waited for any more
	m.logGens++
	m.start.scroll = 0
	m.stage = stageSealed
	m, mark := m.marked()
	return m, tea.Batch(mark,
		kit.Notify(fmt.Sprintf("The session %s was %s and sealed.", filepath.Base(msg.dir), end.outcome)))
}

// keptLines are what the program prints of a session it sealed after the
// screen ends: the values the witnesses keep, as ceremony verify prints
// them.
func keptLines(typ evidence.SessionType, name string, outcome evidence.Outcome, dir string, seal evidence.Seal) []string {
	return []string{
		fmt.Sprintf("The %s session of %s was %s and sealed: %s", typ, name, outcome, dir),
		"  Transcript head: " + seal.TranscriptHead,
		"  Manifest digest: " + seal.ManifestDigest,
	}
}

// sealedLines is the page of a session that was sealed: what the
// witnesses keep.
func (m Model) sealedLines(width int) []string {
	s := m.start.sealed
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, review.NameWidth, width)
	}
	lines := []string{"", " " + m.theme.Title.Render("The session is sealed: "+string(s.outcome)), ""}
	lines = append(lines, value("Session", filepath.Base(s.dir))...)
	// the folder the witnesses copy and verify: the notice names it only
	lines = append(lines, value("Folder", s.dir)...)
	if s.reason != "" {
		lines = append(lines, value("Reason", s.reason)...)
	}
	lines = append(lines, value("Transcript", s.seal.TranscriptHead)...)
	lines = append(lines, value("Manifest", s.seal.ManifestDigest)...)
	lines = append(lines, "")
	return append(lines, m.theme.HintLines("The witnesses keep the head of the transcript and the digest of the manifest: "+
		"they are printed again when the program ends, and xpkitui ceremony verify with the folder of the session "+
		"checks it against them. "+m.theme.Key.Render("v")+" verifies it now. "+m.theme.Key.Render("esc")+" goes back to the plan.", width)...)
}

// sealedKeys are the keys of the page of a sealed session.
func (m Model) sealedKeys() []key.Binding {
	return []key.Binding{verifyKey, planKey, scrollKey}
}

// sealedKey handles a key of the page of a sealed session.
func (m Model) sealedKey(press tea.KeyPressMsg) (Model, tea.Cmd) {
	switch {
	case key.Matches(press, verifyKey):
		return m.verify(append([]string{m.start.sealed.dir}, m.start.inputs...))
	case key.Matches(press, planKey):
		m.stage = stagePlan
	default:
		// a long folder can push the values the witnesses keep below the
		// body: the page scrolls
		m.start.scroll = scrolled(m.start.scroll, press.String(), len(m.sealedLines(m.width))-m.height)
	}
	return m, nil
}

// scrolled returns the first line of a page after a key that scrolls it:
// up, down, pgup or pgdown. over is the number of its lines below the
// body when it is at its top.
func scrolled(top int, press string, over int) int {
	bottom := max(over, 0)
	switch press {
	case "up":
		top--
	case "down":
		top++
	case "pgup":
		top -= draftPage
	case "pgdown":
		top += draftPage
	}
	return max(min(top, bottom), 0)
}

// verify verifies sealed sessions in an operation, without a provider:
// the first is the one shown, and the others are the sessions it took
// from, for the links.
func (m Model) verify(dirs []string) (Model, tea.Cmd) {
	m.seq++
	m.busy = verifyingText
	m.verification = verification{back: m.stage}
	seq := m.seq
	return m, kit.StartOperation(kit.Operation{
		Title: "Verify the session",
		Run: func(ctx context.Context) tea.Msg {
			return verifiedMsg{seq: seq, results: evidence.Verify(ctx, evidence.VerifyOptions{
				Dirs:           dirs,
				ApprovalDigest: plan.ApprovalDigest,
			})}
		},
		Failed: func(err error) tea.Msg {
			return verifiedMsg{seq: seq, err: err, shown: true}
		},
	})
}

// verified takes what Verify found.
func (m Model) verified(msg verifiedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	if msg.err != nil {
		return m, notifyUnlessShown(errors.WithMessage(msg.err, "the session was not verified"), msg.shown)
	}
	m.verification.results = msg.results
	m.verification.scroll = 0
	m.stage = stageVerified
	// the session and the sessions it took from: one that fails fails
	// the verification, as ceremony verify exits with an error
	for _, v := range msg.results {
		if !v.OK() {
			return m, kit.NotifyError(errors.New("a session does not verify: the findings are on the page"))
		}
	}
	return m, nil
}

// verifiedLines is what Verify found of each session.
func (m Model) verifiedLines(width int) []string {
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, review.NameWidth, width)
	}
	lines := []string{""}
	for i, v := range m.verification.results {
		result := "verified"
		if !v.OK() {
			result = "NOT VERIFIED"
		}
		head := filepath.Base(v.Dir) + ": " + result
		if i > 0 {
			head = "Taken from " + head
		}
		lines = append(lines, " "+m.theme.Title.Render(kit.SanitizeLine(head)))
		if v.Type != "" {
			lines = append(lines, value("Session", fmt.Sprintf("%s session of %s, %s", v.Type, v.Name, v.Result))...)
		}
		lines = append(lines, value("Transcript", v.Seal.TranscriptHead)...)
		lines = append(lines, value("Manifest", v.Seal.ManifestDigest)...)
		for _, f := range v.Findings {
			lines = append(lines, value("FAIL", f.Check+": "+f.Problem)...)
		}
		for _, n := range v.Notes {
			lines = append(lines, value("Not checked", n)...)
		}
		lines = append(lines, "")
	}
	return append(lines, m.theme.HintLines("Compare the head of the transcript and the digest of the manifest with "+
		"the values the witnesses kept: without them a session that verifies only agrees with itself. "+
		"xpkitui ceremony verify --crypto also reads the keys back from their providers. "+m.theme.Key.Render("esc")+" goes back.", width)...)
}

// verifiedKey handles a key of the page of a verification.
func (m Model) verifiedKey(press tea.KeyPressMsg) (Model, tea.Cmd) {
	bottom := max(len(m.verifiedLines(m.width))-m.height, 0)
	switch {
	case key.Matches(press, backKeyEsc):
		m.stage = m.verification.back
	case press.String() == "up":
		m.verification.scroll = max(m.verification.scroll-1, 0)
	case press.String() == "down":
		m.verification.scroll = min(m.verification.scroll+1, bottom)
	case press.String() == "pgup":
		m.verification.scroll = max(m.verification.scroll-draftPage, 0)
	case press.String() == "pgdown":
		m.verification.scroll = min(m.verification.scroll+draftPage, bottom)
	}
	return m, nil
}

// sealedAgainKeys are the keys of the page of a session whose end is
// recorded and whose seal failed.
func (m Model) sealedAgainKeys() []key.Binding {
	return []key.Binding{sealAgainKey, toPlanKey, scrollKey}
}

// sealAgain seals again a session whose end is recorded.
func (m Model) sealAgain() (Model, tea.Cmd) {
	if m.start.ending == nil {
		return m, nil
	}
	m.start.back = m.stage
	return m.sealSession(*m.start.ending)
}

// endingText says how a session whose end is recorded goes on.
func (m Model) endingText() string {
	return fmt.Sprintf(sealFailedFmt, m.start.ending.outcome)
}

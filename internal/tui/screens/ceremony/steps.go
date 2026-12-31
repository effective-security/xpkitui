package ceremony

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/cockroachdb/errors"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/review"
	"github.com/effective-security/xpkitui/internal/tui/screens/logs"
)

// approvePrefix starts the ID of the prompt of a review: each review has a
// prompt of its own, so a word typed for one approves no other.
const approvePrefix = "ceremony/approve/"

// The texts of the steps of a session.
const (
	reviewingText = "Reviewing the next step: its files are read, and nothing is made. esc cancels it."
	runningText   = "The step runs. esc cancels it: the step is then recorded as failed."
	refusedText   = "That is not the word: nothing ran. Type " + ops.ApprovalWord + ", or esc to go back to the session."
	notPassedText = "The preflight has not passed: the session runs no step until it does."
	// nextStepText and closeNextText end the notice of a step that is
	// done: the footer has the notice and not the keys until the next key.
	nextStepText  = "enter reviews the next step."
	closeNextText = "enter closes the session."
	// printTitle heads what Inspect prints of the file a step made.
	printTitle = "As Inspect prints it"
)

const (
	// logRows is the most lines of the log the pane under a step shows.
	logRows = 8
	// maxLogEntries is the number of lines of the log a session keeps.
	maxLogEntries = 200
	// logBatch is the shortest time between two deliveries of lines, so
	// that a library that logs fast does not keep the screen busy.
	logBatch = 50 * time.Millisecond
	// printIndent is the indent of what Inspect prints.
	printIndent = 3
	// caYes and caNo say whether a certificate is one of a CA.
	caYes = "yes"
	caNo  = "no"
)

var (
	stepKey    = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "review the next step"))
	bundleKey  = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "write the bundle"))
	retryKey   = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "review the step again"))
	logKey     = key.NewBinding(key.WithKeys("ctrl+l"), key.WithHelp("ctrl+l", "log"))
	toStepsKey = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back to the session"))
)

// LogSource has the lines of the log of the program: a logcapture.Capture.
type LogSource interface {
	// Since returns the lines after the line with the given number that
	// are kept; it does not wait.
	Since(after uint64) []logcapture.Entry
	// Next waits for lines after the line with the given number.
	Next(ctx context.Context, after uint64) []logcapture.Entry
}

// stepping is what an open session runs: its steps reviewed and run.
type stepping interface {
	Review(ctx context.Context) (*plan.Review, error)
	Run(ctx context.Context, review *plan.Review, a ops.Approval) (*plan.Result, error)
}

// reviewedStepMsg is the review of the next step of the session.
type reviewedStepMsg struct {
	seq    int
	review *plan.Review
	err    error
	// shown says that the footer has the error already.
	shown bool
	// unconfirmed says that the confirmation of the result before was not
	// recorded: the next review records it again.
	unconfirmed bool
}

// ranStepMsg is the result of a run of a step.
type ranStepMsg struct {
	seq    int
	result *plan.Result
	err    error
	// shown says that the footer has the error already.
	shown bool
	// printed is what Inspect prints of the file the step made, or why it
	// could not.
	printed string
	// steps are the steps of the session after the run, and leftOver the
	// keys it left over; nil when the operation did not run.
	steps    []plan.Step
	leftOver []evidence.Key
}

// logMsg has the lines of the log that arrived for a session.
type logMsg struct {
	gen     int
	entries []logcapture.Entry
}

// steps is what the page of a session knows of its steps.
type steps struct {
	// list is the steps of the session as the last operation left them.
	list []plan.Step
	// review is the step that waits for its approval, and prompt the line
	// the word is typed in.
	review *plan.Review
	prompt kit.Prompt
	// ran is the step of the last run; result is what it made, failure
	// why it failed, and printed what Inspect prints of what it made.
	// result is nil when nothing was recorded.
	ran    plan.Step
	result *plan.Result
	// confirmed says that the result of ran was confirmed, and recorded
	// as a decision (Model.confirmResult).
	confirmed bool
	failure   string
	printed   string

	// log is the log of the program since the session opened, logGen the
	// number of the waiting for it, logAfter the number of its last line,
	// and hideLog says that ctrl+l took the pane away.
	log      []logcapture.Entry
	logGen   int
	logAfter uint64
	hideLog  bool
}

// next returns the index of the step to run next, and false when every
// step is done.
func (s steps) next() (int, bool) {
	i := slices.IndexFunc(s.list, func(st plan.Step) bool { return st.State != evidence.StepDone })
	return i, i >= 0
}

// position says how far the steps came, for the header.
func (s steps) position() string {
	i, ok := s.next()
	if !ok {
		return "every step done"
	}
	return fmt.Sprintf("step %d of %d", i+1, len(s.list))
}

// marked tells the header what the workspace runs: a rehearsal, or a
// session and how far its steps came; nothing when neither.
func (m Model) marked() (Model, tea.Cmd) {
	m.marks++
	msg := kit.SessionMsg{Seq: m.marks}
	switch {
	case m.busy == rehearsingTxt && m.report != nil && m.report.Plan != nil:
		msg.Marker, msg.Name = kit.MarkerRehearsal, m.report.Plan.Name
	case m.start.session != nil:
		msg.Marker = kit.MarkerRequest
		if m.start.typ == evidence.SessionSigning {
			msg.Marker = kit.MarkerSigning
		}
		msg.Name, msg.Step = m.start.name, m.start.steps.position()
	}
	return m, kit.SetSession(msg)
}

// reviewStep starts the review of the next step: what it does, read from
// its files, which creates nothing.
func (m Model) reviewStep() (Model, tea.Cmd) {
	switch {
	case !m.passed():
		return m, kit.Notify(notPassedText)
	case m.start.stepper == nil:
		return m, nil
	}
	if _, ok := m.start.steps.next(); !ok {
		return m.askClose()
	}
	m, record := m.confirmResult()
	s := m.start.stepper
	m.seq++
	m.busy = reviewingText
	seq := m.seq
	return m, kit.StartOperation(kit.Operation{
		Title: "Review the next step",
		Run: func(ctx context.Context) tea.Msg {
			// no review without the record of the result before it
			if record != nil {
				if err := record(); err != nil {
					err = errors.WithMessage(err, "the confirmation of the result was not recorded")
					return reviewedStepMsg{seq: seq, err: err, unconfirmed: true}
				}
			}
			r, err := s.Review(ctx)
			return reviewedStepMsg{seq: seq, review: r, err: err}
		},
		Failed: func(err error) tea.Msg {
			return reviewedStepMsg{seq: seq, err: err, shown: true}
		},
	})
}

// reviewedStep takes the review of a step: its page asks for the word, or,
// for a bundle, in which no key signs, for enter.
func (m Model) reviewedStep(msg reviewedStepMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	if msg.unconfirmed {
		m.start.steps.confirmed = false
	}
	if msg.err == nil && msg.review == nil {
		msg.err = errors.New("the session gave no review")
	}
	if errors.Is(msg.err, plan.ErrLeftOverKey) {
		return m, kit.NotifyError(errors.WithMessage(msg.err, leftOverText))
	}
	if msg.err != nil {
		return m, notifyUnlessShown(errors.WithMessage(msg.err, "the step was not reviewed"), msg.shown)
	}
	m.start.steps.review = msg.review
	m.start.scroll = 0
	if req := msg.review.Request(); req != nil {
		// a prompt of its own for each review
		m.start.steps.prompt = kit.NewPrompt(approvePrefix+strconv.Itoa(msg.seq), review.Ask(req))
	}
	m.stage = stageStep
	return m, nil
}

// waiting reports whether the review of a step waits for its word: the
// prompt with the ID takes it.
func (m Model) waiting(id string) bool {
	r := m.start.steps.review
	return m.stage == stageStep && m.busy == "" && r != nil && r.Request() != nil && id == m.start.steps.prompt.ID()
}

// approveStep gives what was typed to ops, which says whether it approves
// the request of the review on the screen. Only then the step runs, with
// that approval: this is the one place of the workspace that starts a
// step in which a key signs.
func (m Model) approveStep(word string) (Model, tea.Cmd) {
	a, err := ops.Approve(m.start.steps.review.Request(), word)
	if err != nil {
		m.start.steps.prompt = m.start.steps.prompt.Refuse(refusedText)
		return m.decide(m.start.steps.review.Step.ID, promptApproval, answerNotWord)
	}
	return m.runStep(a)
}

// stepJob runs a step; the model is not read on the goroutine of the
// operation.
type stepJob struct {
	session  stepping
	dir      string
	review   *plan.Review
	approval ops.Approval
	list     func() []plan.Step
	leftOver func() []evidence.Key
}

// run runs the step with its approval, and reads what it made as Inspect
// prints it.
func (j stepJob) run(ctx context.Context, seq int) tea.Msg {
	res, err := j.session.Run(ctx, j.review, j.approval)
	msg := ranStepMsg{seq: seq, result: res, err: err, steps: j.list(), leftOver: j.leftOver()}
	if res != nil {
		// a cancel after the run does not take its print away: the print
		// reads a file of the session folder only
		msg.printed = printed(context.WithoutCancel(ctx), j.dir, res.Files)
	}
	return msg
}

// printed is what Inspect prints of the certificate a step made, or of its
// request or its CRL when it made no certificate; empty when it made none
// of them.
func printed(ctx context.Context, dir string, files []string) string {
	var name string
	for _, ext := range []string{ops.ExtCertificate, ops.ExtRequest, ops.ExtCRL} {
		if i := slices.IndexFunc(files, func(f string) bool { return filepath.Ext(f) == ext }); i >= 0 {
			name = files[i]
			break
		}
	}
	if name == "" {
		return ""
	}
	if !filepath.IsAbs(name) {
		name = filepath.Join(dir, filepath.FromSlash(name))
	}
	// Inspect reads a file and loads no key: it needs no provider
	res, err := ops.New(nil, ops.Options{}).Inspect(ctx, &ops.InspectRequest{
		In: ops.Input{Path: name},
	})
	if err != nil {
		return "It could not be read: " + err.Error()
	}
	return res.Text()
}

// runStep runs the step that was reviewed, with its approval; a bundle
// with none. The log pane is open while it runs.
func (m Model) runStep(a ops.Approval) (Model, tea.Cmd) {
	open, ok := m.start.session.(session)
	if !ok {
		return m, nil
	}
	s := m.start.steps
	m.seq++
	m.busy = runningText
	m.start.steps.hideLog = false
	seq := m.seq
	job := stepJob{
		session:  m.start.stepper,
		dir:      open.Dir(),
		review:   s.review,
		approval: a,
		list:     open.Steps,
		leftOver: open.LeftOver,
	}
	step := s.review.Step
	return m, kit.StartOperation(kit.Operation{
		Title: "Run the step " + kit.SanitizeLine(step.ID),
		Run:   func(ctx context.Context) tea.Msg { return job.run(ctx, seq) },
		Failed: func(err error) tea.Msg {
			return ranStepMsg{seq: seq, err: err, shown: true}
		},
	})
}

// ranStep takes the result of a run: the page of the result, with its
// checks, what it made, or why it failed.
func (m Model) ranStep(msg ranStepMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	s := &m.start.steps
	if s.review != nil {
		s.ran = s.review.Step
	}
	// an approval is for one run: the next run is reviewed again
	s.review = nil
	s.result, s.printed, s.failure = msg.result, msg.printed, ""
	s.confirmed = false
	if msg.steps != nil {
		s.list = msg.steps
		m.start.leftOver = msg.leftOver
	}
	if msg.err != nil {
		s.failure = msg.err.Error()
	}
	if msg.result != nil {
		s.ran = msg.result.Step
	}
	m.start.scroll = 0
	m.stage = stageResult
	m, mark := m.marked()
	switch {
	case msg.err == nil:
		// the footer has the notice and not the keys until the next
		// key: the notice says the one that goes on
		next := nextStepText
		if m.allDone() {
			next = closeNextText
		}
		return m, tea.Batch(mark, kit.Notify("The step "+kit.SanitizeLine(s.ran.ID)+" is done: its checks passed. "+next))
	case msg.result == nil:
		return m, tea.Batch(mark, notifyUnlessShown(errors.WithMessage(msg.err, "the step did not run"), msg.shown))
	}
	return m, tea.Batch(mark, notifyUnlessShown(errors.WithMessage(msg.err, "the step failed"), msg.shown))
}

// stepKeyPressed handles a key of the review of a step.
func (m Model) stepKeyPressed(press tea.KeyPressMsg) (Model, tea.Cmd) {
	if moved, ok := m.scrolledPage(press, len(m.reviewBody(m.width)), m.reviewRoom(m.width, m.height)); ok {
		return moved, nil
	}
	r := m.start.steps.review
	if r.Request() == nil {
		// a bundle: no key signs it, and no word is asked
		switch {
		case key.Matches(press, bundleKey):
			return m.runStep(ops.Approval{})
		case key.Matches(press, toStepsKey):
			id := r.Step.ID
			m.start.steps.review = nil
			m.start.scroll = 0
			m.stage = stageChecks
			return m.decide(id, promptBundle, answerDeclined)
		}
		return m, nil
	}
	var cmd tea.Cmd
	m.start.steps.prompt, cmd = m.start.steps.prompt.Update(press)
	return m, cmd
}

// resultKey handles a key of the result of a step.
func (m Model) resultKey(press tea.KeyPressMsg) (Model, tea.Cmd) {
	if moved, ok := m.scrolledPage(press, len(m.resultBody(m.width)), m.resultRoom(m.height)); ok {
		return moved, nil
	}
	if m, cmd, ok := m.failureKey(press); ok {
		return m, cmd
	}
	switch {
	case key.Matches(press, logKey):
		m.start.steps.hideLog = !m.start.steps.hideLog
	case key.Matches(press, toStepsKey):
		m.start.scroll = 0
		m.stage = stageChecks
	case key.Matches(press, stepKey):
		return m.reviewStep()
	}
	return m, nil
}

// scrolledPage moves a page of a step that has total lines in a window of
// room lines, and returns the model that has moved; false for a key that
// does not scroll. (It returned only the bool from M6.4 to M7.4, and the
// page did not move: found by the walk-through of the operator guide.)
func (m Model) scrolledPage(press tea.KeyPressMsg, total, room int) (Model, bool) {
	top := m.start.scroll
	switch press.String() {
	case "up":
		top--
	case "down":
		top++
	case "pgup":
		top -= room
	case "pgdown":
		top += room
	default:
		return m, false
	}
	m.start.scroll = max(min(top, total-room), 0)
	return m, true
}

// waitLog returns the command that delivers the lines of the log after
// the last one the session has. It lets a moment pass first, so that lines
// that follow each other fast arrive together.
func (m Model) waitLog() tea.Cmd {
	source, ctx := m.logSource, m.ctx
	gen, after := m.start.steps.logGen, m.start.steps.logAfter
	if source == nil || ctx == nil {
		return nil
	}
	return func() tea.Msg {
		select {
		case <-time.After(logBatch):
		case <-ctx.Done():
			return nil
		}
		entries := source.Next(ctx, after)
		if len(entries) == 0 {
			return nil
		}
		return logMsg{gen: gen, entries: entries}
	}
}

// logged takes lines of the log for the open session, and waits for the
// next ones.
func (m Model) logged(msg logMsg) (Model, tea.Cmd) {
	s := &m.start.steps
	if m.start.session == nil || msg.gen != s.logGen {
		return m, nil
	}
	log := append(slices.Clone(s.log), msg.entries...)
	s.log = slices.Clone(log[max(len(log)-maxLogEntries, 0):])
	s.logAfter = msg.entries[len(msg.entries)-1].Seq
	return m, m.waitLog()
}

// stepTitle names the step of a page: its place among the steps, its kind
// and its ID.
func (m Model) stepTitle(st plan.Step) string {
	i := slices.IndexFunc(m.start.steps.list, func(s plan.Step) bool { return s.ID == st.ID })
	return fmt.Sprintf("Step %d of %d: %s %s", i+1, len(m.start.steps.list), kindName(st.Kind), kit.SanitizeLine(st.ID))
}

// kindText says what a step of each kind does.
var kindText = map[string]string{
	evidence.KindRoot:    "Creates the key of a root, and the root certificate that key signs itself.",
	evidence.KindRequest: "Creates a key and the certificate request the key signs, for a signing session to sign.",
	evidence.KindSigning: "Signs a request of a request session with the key of its issuer.",
	evidence.KindBundle:  "Writes certificates of the plan into one file. No key signs.",
	evidence.KindCRL:     "Signs the next CRL of a CA with its key: every entry of the last CRL, and the certificates to revoke.",
}

// stepHead is the head of the review of a step.
func (m Model) stepHead(width int) []string {
	st := m.start.steps.review.Step
	lines := []string{"", " " + m.theme.Title.Render(m.stepTitle(st))}
	lines = append(lines, m.theme.HintLines(kindText[st.Kind], width)...)
	if st.Attempts > 0 {
		lines = append(lines, " "+m.theme.Warn.Render(attemptsText(st.Attempts)))
	}
	return append(lines, "")
}

// attemptsText says that a step failed before, and how often.
func attemptsText(attempts int) string {
	times := "once"
	if attempts > 1 {
		times = strconv.Itoa(attempts) + " times"
	}
	return "It ran " + times + " and failed: this is a new run, with a new approval."
}

// reviewBody is what the operator approves, from the review of the
// engine; for a bundle, what it writes.
func (m Model) reviewBody(width int) []string {
	r := m.start.steps.review
	switch {
	case r == nil:
		return nil
	case r.Root != nil:
		return review.Root(m.theme, r.Root, width)
	case r.CSR != nil:
		return review.CSR(m.theme, r.CSR, width)
	case r.Sign != nil:
		return review.Sign(m.theme, r.Sign, width)
	case r.CRL != nil:
		return review.CRL(m.theme, r.CRL, width)
	case r.Bundle != nil:
		return m.bundleLines(r.Bundle, width)
	}
	return nil
}

// bundleLines are the certificates a bundle writes, in their order, and
// its file.
func (m Model) bundleLines(b *plan.BundleReview, width int) []string {
	lines := []string{review.Section(m.theme, "What is written: a bundle of certificates")}
	for i, file := range b.Certs {
		lines = append(lines, m.theme.ValueLines(strconv.Itoa(i+1), b.Subjects[i], review.NameWidth, width)...)
		lines = append(lines, m.theme.ValueLines("", "SHA-256 "+b.Digests[i], review.NameWidth, width)...)
		lines = append(lines, "   "+kit.FitPath(file, max(width-4, 1)))
	}
	lines = append(lines, "", review.Section(m.theme, "File that is written"))
	return append(lines, "   "+kit.FitPath(b.Output, max(width-4, 1)))
}

// reviewFoot is what follows the review: the prompt, or what enter does
// for a bundle.
func (m Model) reviewFoot(width int) []string {
	if m.start.steps.review.Request() == nil {
		return m.theme.HintLines(m.theme.Key.Render("enter")+" writes the bundle: no key signs it. "+m.theme.Key.Render("esc")+" goes back to the session.", width)
	}
	return m.start.steps.prompt.View(m.theme, width)
}

// reviewRoom is the number of lines of the review a body shows.
func (m Model) reviewRoom(width, height int) int {
	if m.start.steps.review == nil {
		return 1
	}
	return max(height-len(m.stepHead(width))-len(m.reviewFoot(width))-1, 1)
}

// stepView is the review of a step with the prompt as its last element,
// or, while the step runs, its log.
func (m Model) stepView(width, height int) []string {
	head := m.stepHead(width)
	if m.busy != "" {
		// the step runs: its log is what changes
		return append(head, m.logPane(width, max(height-len(head)-3, 1))...)
	}
	body := m.reviewBody(width)
	shown, _ := kit.Scroll(body, m.start.scroll, m.reviewRoom(width, height))
	lines := append(head, shown...)
	return append(append(lines, ""), m.reviewFoot(width)...)
}

// logPane is the log of the session: its last lines that fit in rows.
func (m Model) logPane(width, rows int) []string {
	lines := []string{" " + m.theme.Title.Render("The log") + m.theme.Muted.Render("  (in the session folder; all of it in Logs)")}
	log := m.start.steps.log
	if m.logSource == nil || len(log) == 0 {
		return append(lines, " "+m.theme.Muted.Render("No line yet."))
	}
	for _, e := range log[max(len(log)-max(rows-1, 1), 0):] {
		lines = append(lines, logs.Row(m.theme, e, false, width))
	}
	return lines
}

// paneRows is the number of lines of the log pane under a result.
func (m Model) paneRows(height int) int {
	if m.start.steps.hideLog {
		return 0
	}
	return min(logRows, max(height/3, 2))
}

// resultHead is the head of the result of a step.
func (m Model) resultHead() []string {
	s := m.start.steps
	state := m.theme.OK.Render("done")
	switch {
	case s.result == nil:
		state = m.theme.Error.Render("did not run")
	case s.failure != "":
		state = m.theme.Error.Render("FAILED")
	}
	return []string{"", " " + m.theme.Title.Render(m.stepTitle(s.ran)) + "  " + state, ""}
}

// resultBody is what a run made and its checks, or why it failed: a
// failure first, then the keys it left over, the checks, what it made,
// its files, and what Inspect prints of it.
func (m Model) resultBody(width int) []string {
	s := m.start.steps
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, review.NameWidth, width)
	}
	var lines []string
	if s.failure != "" {
		head := "The step failed, and that is recorded with what it left."
		if s.result == nil {
			head = "The step did not start."
		}
		lines = append(lines, " "+m.theme.Error.Render(head))
		lines = append(lines, value("Reason", s.failure)...)
		lines = append(lines, "")
	}
	res := s.result
	if res != nil && len(res.LeftOver) > 0 {
		lines = append(lines, review.Section(m.theme, "Keys the step left over"))
		for _, k := range res.LeftOver {
			lines = append(lines, value("Label", k.Label)...)
			lines = append(lines, value("Provider", k.Provider)...)
			lines = append(lines, value("Key ID", k.KeyID)...)
		}
		lines = append(lines, "")
	}
	if res != nil && len(res.Checks) > 0 {
		lines = append(lines, review.Section(m.theme, "Checks"))
		for _, c := range res.Checks {
			lines = append(lines, m.checkLine(c, checkWidth(res.Checks), width)...)
		}
		lines = append(lines, "")
	}
	if res != nil && s.failure == "" {
		lines = append(lines, m.finishLines(res.Finish, width)...)
	}
	if res != nil && len(res.Files) > 0 {
		lines = append(lines, review.Section(m.theme, "Files"))
		for _, f := range res.Files {
			lines = append(lines, "   "+kit.FitPath(f, max(width-4, 1)))
		}
		lines = append(lines, "")
	}
	if s.printed != "" {
		lines = append(lines, review.Section(m.theme, printTitle))
		room := max(width-printIndent-1, 1)
		indent := strings.Repeat(" ", printIndent)
		for line := range strings.SplitSeq(strings.TrimRight(s.printed, "\n"), "\n") {
			for part := range strings.SplitSeq(ansi.Hardwrap(kit.SanitizeLine(line), room, true), "\n") {
				lines = append(lines, indent+part)
			}
		}
		lines = append(lines, "")
	}
	return append(lines, m.theme.HintLines(m.resultHint(), width)...)
}

// finishLines are what a step that is done made, as the transcript has
// it.
func (m Model) finishLines(f evidence.StepFinish, width int) []string {
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, review.NameWidth, width)
	}
	lines := []string{review.Section(m.theme, "What the step made")}
	if f.Subject != "" {
		lines = append(lines, value("Subject", f.Subject)...)
	}
	if f.Serial != "" {
		lines = append(lines, value("Serial", f.Serial)...)
		lines = append(lines, value("Validity", review.Stamp(f.NotBefore)+" to "+review.Stamp(f.NotAfter))...)
		ca := caNo
		if f.CA {
			ca = caYes
		}
		lines = append(lines, value("CA", ca)...)
	}
	if c := f.CRL; c != nil {
		lines = append(lines, value("CRL number", c.Number)...)
		lines = append(lines, value("Revoked", strconv.Itoa(c.Entries))...)
		lines = append(lines, value("Date", review.Stamp(c.ThisUpdate))...)
		lines = append(lines, value("Next update", "by "+review.Stamp(c.NextUpdate))...)
	}
	if f.SHA256 != "" {
		lines = append(lines, value("SHA-256", f.SHA256)...)
	}
	k := f.Key
	if k.Label != "" || k.URI != "" {
		lines = append(lines, value("Key", strings.TrimSpace(k.Provider+" "+k.Label))...)
		if k.KeyID != "" {
			lines = append(lines, value("Key ID", k.KeyID)...)
		}
		if k.URI != "" {
			lines = append(lines, value("Key URI", k.URI)...)
		}
	}
	return append(lines, "")
}

// resultHint says what the keys of a result do.
func (m Model) resultHint() string {
	s := m.start.steps
	switch {
	case s.failure != "":
		hint := m.theme.Key.Render("enter") + " reviews the step again: a new run needs a new approval. " + m.theme.Key.Render("a") + " aborts the session."
		if _, ok := m.destroyable(); ok {
			hint += " " + m.theme.Key.Render("d") + " destroys a key the session left over."
		}
		return hint + " " + m.theme.Key.Render("esc") + " goes back to the session."
	case m.allDone():
		return "Every step is done. " + m.theme.Key.Render("enter") + " closes the session: its results are checked, and it is sealed. " + m.theme.Key.Render("esc") + " goes back to the session."
	}
	return m.theme.Key.Render("enter") + " reviews the next step. " + m.theme.Key.Render("esc") + " goes back to the session. " + m.theme.Key.Render("ctrl+l") + " shows or hides the log."
}

// resultRoom is the number of lines of the result a body shows.
func (m Model) resultRoom(height int) int {
	rest := height - len(m.resultHead())
	if m.busy != "" {
		// the line of the operation that runs, under the page
		rest -= 2
	}
	if rows := m.paneRows(height); rows > 0 {
		rest -= rows + 1
	}
	return max(rest, 1)
}

// resultView is the result of a step, with the log under it.
func (m Model) resultView(width, height int) []string {
	lines := m.resultHead()
	shown, _ := kit.Scroll(m.resultBody(width), m.start.scroll, m.resultRoom(height))
	lines = append(lines, shown...)
	if rows := m.paneRows(height); rows > 0 {
		lines = append(append(lines, ""), m.logPane(width, rows)...)
	}
	return lines
}

// stepKeys are the keys of the review of a step.
func (m Model) stepKeys() []key.Binding {
	if m.start.steps.review == nil || m.start.steps.review.Request() == nil {
		return []key.Binding{bundleKey, toStepsKey, scrollKey}
	}
	return append(m.start.steps.prompt.Keys(), scrollKey)
}

// resultKeys are the keys of the result of a step.
func (m Model) resultKeys() []key.Binding {
	s := m.start.steps
	var keys []key.Binding
	switch {
	case s.failure != "":
		keys = append(keys, retryKey)
	case m.allDone():
		keys = append(keys, closeKey)
	case slices.ContainsFunc(s.list, func(st plan.Step) bool { return st.State != evidence.StepDone }):
		keys = append(keys, stepKey)
	}
	keys = append(keys, m.failureKeys()...)
	return append(keys, toStepsKey, logKey, scrollKey)
}

package ceremony

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screens/providers"
)

// The IDs of the browsers and of the form of the start of a session.
const (
	inputsID   = "ceremony/inputs"
	sessionsID = "ceremony/sessions"
	providerID = "ceremony/providers"
)

// The fields of the form that loads the providers of a session.
const (
	moduleField = "module"
	pinField    = "pin"
)

// The answers of a question of a form of a session.
const (
	answerYes = "yes"
	answerNo  = "no"
)

// The texts of the start of a session.
const (
	sessionBlockedText = "The plan has an error that stops a session: put it right first."
	noEntryText        = "No entry is ticked: a session runs one at least."
	noTypeText         = "The plan has no entry a session runs."
	noInputText        = "A signing session takes its requests and certificates from sealed sessions: a adds one."
	notSessionText     = "This folder is not a sealed session of a ceremony."
	notConfirmedText   = "A module was not confirmed: nothing was loaded."
	noManagerText      = "The program has no provider manager."
	openingText        = "Loading the providers and opening the session. esc cancels it."
	readingText        = "Reading the providers of the plan. esc cancels it."
	planChangedText    = "A file of the plan changed since its providers were read: nothing was loaded. " +
		"enter reads them again and asks again."
)

var (
	sessionKey = key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "session"))
	startKey   = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open the session"))
	typeKey    = key.NewBinding(key.WithKeys("t"), key.WithHelp("t", "request or signing"))
	tickKey    = key.NewBinding(key.WithKeys("space"), key.WithHelp("space", "run or not"))
	addKey     = key.NewBinding(key.WithKeys("a"), key.WithHelp("a", "add an input"))
	removeKey  = key.NewBinding(key.WithKeys("d"), key.WithHelp("d", "remove the input"))
	folderKey  = key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "folder of the sessions"))
)

// opened is a session that is open, of either type.
type opened interface {
	Dir() string
	Steps() []plan.Step
	Survey(ctx context.Context) (*plan.Survey, error)
	Preflight(ctx context.Context, answers plan.Answers) (*plan.Preflight, error)
}

// session is an open session: its steps run, and it can be aborted.
type session interface {
	opened
	stepping
	Log() io.Writer
	Streams() (stdout, stderr *os.File)
	LeftOver() []evidence.Key
	Abort(reason string) (evidence.Seal, error)
	Close(ctx context.Context) (evidence.Seal, error)
	// Decide records a decision of the operator between the steps.
	Decide(step, prompt, answer string) error
}

// start is a session: what the operator chose for it, and the session once
// it is open.
type start struct {
	// typ is the type of the session.
	typ evidence.SessionType
	// skipped are the entries of the type that do not run, by ID.
	skipped map[string]bool
	// inputs are the sealed sessions a signing session takes from.
	inputs []string
	// folder is the folder the session is made in.
	folder string
	// cursor is on an entry, then on an input.
	cursor int

	// providers is the crypto configuration of the plan as it was read,
	// before it is loaded, and checked the check of the plan it was read
	// between: the providers are loaded only while the plan has its
	// digest (plan.Recheck).
	providers *provider.Plan
	checked   *plan.Report

	// session is the open session, name the name of its plan, survey
	// what its preflight shows, answers what the operator answered last,
	// and result the last run of the preflight.
	session opened
	name    string
	survey  *plan.Survey
	answers form.Values
	result  *plan.Preflight
	// scroll is the first line of the page of the session, or of a step,
	// on the screen.
	scroll int

	// stepper runs the steps of the open session, and steps is what the
	// page knows of them.
	stepper stepping
	steps   steps
	// detach points the log and the streams of the program back at the
	// files of the run; nil when they were not pointed at the session.
	detach func()

	// resume is the session that goes on, as the list read it; nil for a
	// new session. resumed is what its transcript had when it went on.
	resume  *evidence.Glance
	resumed *plan.Resumed
	// leftOver are the keys the session made that no result has and that
	// were not destroyed, as the last operation left them.
	leftOver []evidence.Key
	// ask is the prompt of an abort or of a destroy, target the key it
	// destroys and targetAt its place among those the session can destroy,
	// and back the stage it goes back to.
	ask      kit.Prompt
	target   evidence.Key
	targetAt int
	back     stage
	// ending is the end of a session that is recorded and whose seal
	// failed: the session runs no step, and enter seals it again as it
	// ended.
	ending *ending
	// sealed is the session once it was sealed here.
	sealed *sealed
}

// inspectedMsg is the crypto configuration of the plan, read for a session.
type inspectedMsg struct {
	seq       int
	providers *provider.Plan
	// report is the check of the plan after the read.
	report *plan.Report
	err    error
	// shown says that the footer has the error already: the operation
	// did not run.
	shown bool
}

// openedMsg is the result of opening a session: its providers, the session
// and what its preflight shows.
type openedMsg struct {
	seq int
	// loaded says that the providers of the program changed; header and
	// generation name the ones that are open now, for the header.
	loaded     bool
	header     string
	generation int
	// report is the check of the plan the session was opened with.
	report  *plan.Report
	session session
	survey  *plan.Survey
	// list is the steps of the session, and logAfter the number of the
	// last line of the log of the program when it opened.
	list     []plan.Step
	logAfter uint64
	// resumed is what the transcript of a session that goes on had, and
	// leftOver the keys it left over.
	resumed  *plan.Resumed
	leftOver []evidence.Key
	// detach points the log and the streams back at the files of the run;
	// attachErr says what was not pointed at the session.
	detach    func()
	attachErr error
	err       error
	// shown says that the footer has the error already.
	shown bool
}

// sessionTypes are the types of the sessions the open plan has entries
// for, request first.
func (m Model) sessionTypes() []evidence.SessionType {
	var out []evidence.SessionType
	for _, typ := range []evidence.SessionType{evidence.SessionRequest, evidence.SessionSigning} {
		if len(m.entries(typ)) > 0 {
			out = append(out, typ)
		}
	}
	return out
}

// entries are the entries of the open plan a session of the type runs:
// a session offers no other.
func (m Model) entries(typ evidence.SessionType) []row {
	kinds := plan.KindsOf(typ)
	var out []row
	for _, r := range m.rows {
		if slices.Contains(kinds, r.kind) {
			out = append(out, r)
		}
	}
	return out
}

// chosen are the IDs of the entries the session runs, in the order of the
// plan.
func (m Model) chosen() []string {
	var out []string
	for _, r := range m.entries(m.start.typ) {
		if !m.start.skipped[r.id] {
			out = append(out, r.id)
		}
	}
	return out
}

// needsInput reports whether the entries that were chosen take a file from
// a sealed session.
func (m Model) needsInput() bool {
	return m.start.typ == evidence.SessionSigning && plan.NeedsInput(m.report.Plan, m.chosen())
}

// setup shows the session that is open, or the start of a session of the
// open plan.
func (m Model) setup() (Model, tea.Cmd) {
	switch {
	case m.start.session != nil:
		m.stage = stageChecks
		if m.start.result == nil && m.start.ending == nil {
			// a session whose end is recorded runs nothing more
			return m.preflightForm()
		}
		return m, nil
	case m.report == nil || m.report.Plan == nil:
		return m, kit.Notify(notReadText)
	case m.report.BlocksSession():
		return m, kit.Notify(sessionBlockedText)
	}
	types := m.sessionTypes()
	if len(types) == 0 {
		return m, kit.Notify(noTypeText)
	}
	// the sessions are made where the last one was, or in the output folder
	folder := m.sessionsFolder()
	m.start = start{
		typ:     types[0],
		skipped: map[string]bool{},
		folder:  folder,
	}
	m.stage = stageSetup
	return m, nil
}

// setupItems is the number of the items of the start of a session: the
// entries of its type, then the inputs.
func (m Model) setupItems() int {
	if m.start.resume != nil {
		return len(m.start.inputs)
	}
	return len(m.entries(m.start.typ)) + len(m.start.inputs)
}

// setupKey handles a key of the start of a session.
func (m Model) setupKey(press tea.KeyPressMsg) (Model, tea.Cmd) {
	entries := m.entries(m.start.typ)
	if m.start.resume != nil {
		// a session that goes on has its steps: only its inputs change
		entries = nil
	}
	switch {
	case key.Matches(press, backKey):
		m.stage = stagePlan
		if m.start.resume != nil {
			m.stage = stageSessions
		}
	case m.start.resume != nil && (key.Matches(press, typeKey) || key.Matches(press, tickKey) || key.Matches(press, folderKey)):
		return m, nil
	case press.String() == "up":
		m.start.cursor = max(m.start.cursor-1, 0)
	case press.String() == "down":
		m.start.cursor = max(min(m.start.cursor+1, m.setupItems()-1), 0)
	case key.Matches(press, typeKey):
		if len(m.sessionTypes()) < 2 {
			return m, nil
		}
		next := evidence.SessionSigning
		if m.start.typ == evidence.SessionSigning {
			next = evidence.SessionRequest
		}
		m.start.typ, m.start.cursor = next, 0
		m.start.skipped = map[string]bool{}
	case key.Matches(press, tickKey):
		if m.start.cursor < len(entries) {
			id := entries[m.start.cursor].id
			skipped := maps.Clone(m.start.skipped)
			skipped[id] = !skipped[id]
			m.start.skipped = skipped
		}
	case key.Matches(press, addKey) && m.start.typ == evidence.SessionSigning:
		return m.browseSessions(inputsID)
	case key.Matches(press, removeKey):
		i := m.start.cursor - len(entries)
		if i >= 0 && i < len(m.start.inputs) {
			m.start.inputs = slices.Delete(slices.Clone(m.start.inputs), i, i+1)
			m.start.cursor = max(min(m.start.cursor, m.setupItems()-1), 0)
		}
	case key.Matches(press, folderKey):
		return m.browseSessions(sessionsID)
	case key.Matches(press, startKey):
		return m.inspectProviders()
	}
	return m, nil
}

// describeSession says what a folder is: a sealed session is picked.
func describeSession(path string) kit.FileInfo {
	info := filekind.Describe(path)
	return kit.FileInfo{
		ID:      string(info.Kind),
		Kind:    info.Kind.String(),
		Summary: info.Summary,
		Wanted:  info.Kind == filekind.Session,
	}
}

// browseSessions shows a browser: of the sealed sessions a signing session
// takes from (inputsID), or of the folder sessions are made in
// (sessionsID).
func (m Model) browseSessions(id string) (Model, tea.Cmd) {
	opts := kit.BrowserOptions{
		ID:  id,
		Dir: m.start.folder,
	}
	if id == inputsID {
		opts.Title = "Pick a sealed session the signing session takes from"
		opts.Describe = describeSession
		if n := len(m.start.inputs); n > 0 {
			opts.Dir = filepath.Dir(m.start.inputs[n-1])
		}
	} else {
		opts.Title = "Pick the folder the session is made in"
		opts.Folders = true
	}
	m.browser = kit.NewBrowser(m.theme, opts)
	m.stage = stageBrowse
	return m, m.browser.Init()
}

// pickedSession takes what a browser of the start of a session picked.
func (m Model) pickedSession(msg kit.PickedMsg) (Model, tea.Cmd) {
	m.stage = stageSetup
	if msg.ID == sessionsID {
		m.start.folder = msg.Path
		return m, nil
	}
	if !msg.Info.Wanted {
		return m, kit.Notify(notSessionText)
	}
	if !slices.Contains(m.start.inputs, msg.Path) {
		m.start.inputs = append(slices.Clone(m.start.inputs), msg.Path)
	}
	offset := len(m.entries(m.start.typ))
	if m.start.resume != nil {
		// the start of a session that goes on lists its inputs only
		offset = 0
	}
	m.start.cursor = offset + slices.Index(m.start.inputs, msg.Path)
	return m, nil
}

// inspectProviders checks what the operator chose, and reads the crypto
// configuration of the plan in an operation: its modules are confirmed and
// its PINs typed before anything is loaded.
func (m Model) inspectProviders() (Model, tea.Cmd) {
	switch {
	case m.start.resume == nil && len(m.chosen()) == 0:
		return m, kit.Notify(noEntryText)
	case len(m.start.inputs) == 0 && m.needsInput():
		return m, kit.Notify(noInputText)
	case m.manager == nil:
		return m, kit.Notify(noManagerText)
	}
	source := provider.Source{Config: m.report.Plan.Crypto}
	if source.Config != provider.InMemory {
		source.Config = m.inPlan(source.Config)
	}
	manager, report, lint := m.manager, m.report, m.lintOptions()
	m.seq++
	m.busy = readingText
	m.start.providers, m.start.checked = nil, nil
	seq := m.seq
	return m, kit.StartOperation(kit.Operation{
		Title: "Read the providers of the plan",
		Run: func(ctx context.Context) tea.Msg {
			read, err := manager.Inspect(ctx, source)
			if err != nil {
				return inspectedMsg{seq: seq, err: err}
			}
			// what was read is of the files the plan was checked with
			// before, when they are the same after
			again, err := plan.Recheck(report, lint)
			return inspectedMsg{seq: seq, providers: read, report: again, err: err}
		},
		Failed: func(err error) tea.Msg {
			return inspectedMsg{seq: seq, err: err, shown: true}
		},
	})
}

// inspectedProviders takes the crypto configuration of the plan: the form
// asks for what it needs, the modules confirmed and the PINs, or the
// session is opened at once.
func (m Model) inspectedProviders(msg inspectedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	m = m.rechecked(msg.report)
	switch {
	case errors.Is(msg.err, plan.ErrPlanChanged):
		return m, kit.Notify(planChangedText)
	case msg.err != nil:
		return m, notifyUnlessShown(msg.err, msg.shown)
	}
	m.start.providers, m.start.checked = msg.providers, msg.report
	spec, asks := m.providerSpec(msg.providers)
	if !asks {
		return m.openSession(provider.Answers{})
	}
	m.form = form.New(m.theme, spec, m.width, m.height)
	m.stage = stageForm
	return m, m.form.Init()
}

// rechecked takes a check of the open plan that an operation of a session
// made: the plan as it is then is what is shown.
func (m Model) rechecked(report *plan.Report) Model {
	if report == nil || m.report == nil || report.Path != m.report.Path {
		return m
	}
	m.report, m.rows = report, rowsOf(report)
	m.cursor = max(min(m.cursor, m.items()-1), 0)
	return m
}

// yesNo are the options of a question that is answered with yes.
func yesNo(yes string) func(form.Values) []form.Option {
	return func(form.Values) []form.Option {
		return []form.Option{
			{Value: answerNo, Label: "No"},
			{Value: answerYes, Label: yes},
		}
	}
}

// providerSpec is the form that confirms the PKCS#11 modules of the
// providers of the plan and asks for the PINs of the tokens whose
// configuration has none. It is false when there is nothing to ask.
func (m Model) providerSpec(p *provider.Plan) (form.Spec, bool) {
	var fields []form.Field
	for i, module := range p.Modules() {
		hint := fmt.Sprintf("Owner %s, mode %s, SHA-256 %s. The module runs in this program.",
			cmp.Or(module.Owner, module.UID, "not known"), module.Mode, module.SHA256)
		if module.Resolved != module.Path {
			hint = "A link to " + module.Resolved + ". " + hint
		}
		if module.OthersCanWrite() {
			hint += " Others than its owner can change it: the preflight fails."
		}
		fields = append(fields, form.Field{
			Key:     moduleField + strconv.Itoa(i),
			Title:   kit.SanitizeLine("Load the module " + module.Path),
			Hint:    kit.SanitizeLine(hint),
			Kind:    form.Choice,
			Options: yesNo("Yes, it is the module of the ceremony"),
		})
	}
	for i, t := range p.Tokens {
		if !t.AsksPIN {
			continue
		}
		fields = append(fields, form.Field{
			Key:   pinField + strconv.Itoa(i),
			Title: kit.SanitizeLine("PIN of " + tokenName(t)),
			Hint:  "One login is tried with it: a wrong PIN counts against the token.",
			Kind:  form.Secret,
		})
	}
	if len(fields) == 0 {
		return form.Spec{}, false
	}
	return form.Spec{
		ID:     providerID,
		Title:  "The providers of the " + string(m.start.typ) + " session",
		Action: "load the providers and open the session",
		Pages: []form.Page{{
			Title:  "Modules and PINs",
			Fields: fields,
		}},
		Redact: m.redact,
	}, true
}

// tokenName names the token of a provider.
func tokenName(t provider.Token) string {
	name := t.Manufacturer
	if t.Model != "" {
		name += "/" + t.Model
	}
	return name
}

// submittedProviders takes the answers of the form of the providers.
func (m Model) submittedProviders(values form.Values) (Model, tea.Cmd) {
	// the form goes: its fields have what was typed
	m.form = form.Model{}
	m.stage = stageSetup
	p := m.start.providers
	answers := provider.Answers{
		PINs:    map[int]string{},
		Modules: map[string]string{},
	}
	for i, module := range p.Modules() {
		if values[moduleField+strconv.Itoa(i)] != answerYes {
			return m, kit.Notify(notConfirmedText)
		}
		answers.Modules[module.Path] = module.SHA256
	}
	for i := range p.Tokens {
		if pin := values[pinField+strconv.Itoa(i)]; pin != "" {
			answers.PINs[i] = pin
		}
	}
	return m.openSession(answers)
}

// openSession starts the operation that loads the providers of the plan in
// the place of the ones that are open, and opens the session.
func (m Model) openSession(answers provider.Answers) (Model, tea.Cmd) {
	m.seq++
	m.busy = openingText
	m.stage = stageSetup
	seq := m.seq
	job := openJob{
		checked:   m.start.checked,
		lint:      m.lintOptions(),
		manager:   m.manager,
		machine:   m.machine,
		attach:    m.attach,
		network:   m.network,
		log:       m.logSource,
		providers: m.start.providers,
		output:    m.output(),
		answers:   answers,
		typ:       m.start.typ,
		options: plan.Options{
			Folder:   m.start.folder,
			Steps:    m.chosen(),
			Inputs:   slices.Clone(m.start.inputs),
			Redactor: m.redactor,
			Clock:    m.now,
			Fault:    m.fault,
		},
	}
	title := "Open the " + string(m.start.typ) + " session"
	if m.start.resume != nil {
		job.resume = m.start.resume.Dir
		job.options.Steps = nil
		title = "Resume the " + string(m.start.typ) + " session"
	}
	// what was read goes with the job: it is read again for another try
	m.start.providers, m.start.checked = nil, nil
	return m, kit.StartOperation(kit.Operation{
		Title: title,
		Run:   func(ctx context.Context) tea.Msg { return job.run(ctx, seq) },
		Failed: func(err error) tea.Msg {
			return openedMsg{seq: seq, err: err, shown: true}
		},
	})
}

// openJob opens a session; the model is not read on the goroutine of the
// operation.
type openJob struct {
	// checked is the check of the plan the providers were read with.
	checked   *plan.Report
	lint      plan.LintOptions
	manager   *provider.Manager
	machine   func() (evidence.Tool, evidence.Host, error)
	attach    func(log io.Writer, stdout, stderr *os.File) (func(), error)
	network   *ops.NetworkSwitch
	log       LogSource
	providers *provider.Plan
	answers   provider.Answers
	typ       evidence.SessionType
	options   plan.Options
	// output is the output folder, with the rehearsal of the plan.
	output string
	// resume is the folder of a session that goes on; empty for a new one.
	resume string
}

// run checks the plan again, loads the providers of the plan as they were
// read and confirmed, and opens the session with that check and with the
// rehearsal of the plan when it is current; then it asks the session what
// its preflight shows. A plan whose files changed since its providers
// were read loads nothing: the session records the files the providers
// were read from (plan.Recheck).
func (j openJob) run(ctx context.Context, seq int) tea.Msg {
	msg := openedMsg{seq: seq}
	report, err := plan.Recheck(j.checked, j.lint)
	msg.report = report
	if err != nil {
		clear(j.answers.PINs)
		msg.err = err
		return msg
	}
	if report.BlocksSession() {
		clear(j.answers.PINs)
		msg.err = errors.New(sessionBlockedText)
		return msg
	}

	loaded, err := j.manager.Open(ctx, j.providers, j.answers)
	// the PINs are with the providers now: the job keeps none
	clear(j.answers.PINs)
	// what was open before is closed also when the load fails
	current, generation := j.manager.Current()
	msg.loaded, msg.generation = true, generation
	if current != nil {
		msg.header = providers.Header(current.Providers())
	}
	if err != nil {
		msg.err = err
		return msg
	}

	opts := j.options
	opts.Report = report
	opts.Providers = loaded
	opts.Rehearsal, err = plan.ReadRehearsal(report, j.output)
	if errors.Is(err, plan.ErrNotRehearsed) {
		// the operator acknowledges it in the preflight
		opts.Rehearsal, err = nil, nil
	}
	if err != nil {
		msg.err = err
		return msg
	}
	if opts.Tool, opts.Host, err = j.machine(); err != nil {
		msg.err = err
		return msg
	}

	s, err := j.session(ctx, opts, &msg)
	if err != nil {
		msg.err = err
		return msg
	}
	if !report.Plan.Options.Network {
		// no workspace fetches while the session is open, from now to its
		// seal. The open is never dropped as late: busy keeps the sequence
		// number until it arrives
		j.network.SetOff(true)
	}
	if j.log != nil {
		// the pane of a step shows the lines from here on
		if lines := j.log.Since(0); len(lines) > 0 {
			msg.logAfter = lines[len(lines)-1].Seq
		}
	}
	// the log of the program and the output of the libraries are of the
	// session from now on
	detach := func() {}
	if j.attach != nil {
		var undo func()
		stdout, stderr := s.Streams()
		undo, msg.attachErr = j.attach(s.Log(), stdout, stderr)
		if undo != nil {
			detach = undo
		}
	}
	survey, err := s.Survey(ctx)
	if err != nil {
		// a session whose preflight cannot be shown does not stay open;
		// what follows is not in its evidence
		detach()
		if _, abortErr := s.Abort("the preflight could not be shown: " + err.Error()); abortErr != nil {
			// the session is not sealed: the network stays off
			err = errors.Join(err, abortErr)
		} else {
			j.network.SetOff(false)
		}
		msg.err = err
		return msg
	}
	msg.session, msg.survey = s, survey
	msg.list, msg.detach, msg.leftOver = s.Steps(), detach, s.LeftOver()
	return msg
}

// session opens a new session, or the one that goes on, with what its
// transcript had.
func (j openJob) session(ctx context.Context, opts plan.Options, msg *openedMsg) (session, error) {
	switch {
	case j.resume == "" && j.typ == evidence.SessionRequest:
		return plan.NewRequestSession(opts)
	case j.resume == "":
		return plan.NewSigningSession(opts)
	case j.typ == evidence.SessionRequest:
		s, resumed, err := plan.ResumeRequestSession(ctx, opts, j.resume)
		if err != nil {
			return nil, resumeErr(err)
		}
		msg.resumed = resumed
		return s, nil
	}
	s, resumed, err := plan.ResumeSigningSession(ctx, opts, j.resume)
	if err != nil {
		return nil, resumeErr(err)
	}
	msg.resumed = resumed
	return s, nil
}

// resumeErr says why a session did not go on: one that had ended is
// sealed now.
func resumeErr(err error) error {
	switch {
	case errors.Is(err, plan.ErrNotSealed):
		return errors.WithMessage(err, "the session had ended, and its seal failed: enter on it seals it again")
	case errors.Is(err, plan.ErrEnded):
		return errors.WithMessage(err, "the session had ended, and it is sealed now")
	}
	return errors.WithMessage(err, "the session does not go on, and it was not changed")
}

// openedSession takes the session that was opened: its preflight is asked
// for. The header names the providers that were loaded, also when the
// session was not opened.
func (m Model) openedSession(msg openedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	var cmds []tea.Cmd
	if msg.loaded {
		cmds = append(cmds, kit.SetProvider(msg.header, msg.generation))
	}
	m = m.rechecked(msg.report)
	switch {
	case errors.Is(msg.err, plan.ErrPlanChanged):
		return m, tea.Batch(append(cmds, kit.Notify(planChangedText))...)
	case errors.Is(msg.err, plan.ErrEnded) && m.start.resume != nil:
		// the resume sealed the session: the list shows it sealed
		m, list := m.listSessions(m.list.folder)
		return m, tea.Batch(append(cmds, list, notifyUnlessShown(msg.err, msg.shown))...)
	case msg.err != nil:
		return m, tea.Batch(append(cmds, notifyUnlessShown(msg.err, msg.shown))...)
	}
	m.start.session, m.start.stepper, m.start.survey = msg.session, msg.session, msg.survey
	m.start.name = msg.report.Plan.Name
	m.start.answers, m.start.result = nil, nil
	m.start.detach = msg.detach
	m.start.resumed, m.start.leftOver = msg.resumed, msg.leftOver
	m.logGens++
	m.start.steps = steps{
		list:     msg.list,
		logGen:   m.logGens,
		logAfter: msg.logAfter,
	}
	m.store.SetFolder(state.KindSession, m.start.folder)
	m.store.Select(state.KindSession, msg.session.Dir())
	m, mark := m.marked()
	m, cmd := m.preflightForm()
	// the page shows the whole folder: the notice, one line, names it
	name := filepath.Base(msg.session.Dir())
	notice := kit.Notify("Opened the session " + name + ": its preflight is next.")
	if msg.resumed != nil {
		notice = kit.Notify("Resumed the session " + name + ": its preflight runs again.")
	}
	if msg.attachErr != nil {
		// one notice: two of them would arrive in any order
		notice = kit.NotifyError(errors.WithMessage(msg.attachErr, "opened the session "+name))
	}
	return m, tea.Batch(append(cmds, mark, cmd, m.save, m.waitLog(), notice)...)
}

// notifyUnlessShown says what went wrong, unless the footer has it.
func notifyUnlessShown(err error, shown bool) tea.Cmd {
	if shown {
		return nil
	}
	return kit.NotifyError(err)
}

// sessionText says what each type of session does.
var sessionText = map[evidence.SessionType]string{
	evidence.SessionRequest: "request: makes the keys, their requests, and the roots",
	evidence.SessionSigning: "signing: signs the requests and the CRLs, and makes the bundles",
}

// setupLines are the lines of the start of a session, and the line of the
// cursor.
func (m Model) setupLines(width int) (lines []string, at int) {
	if m.start.resume != nil {
		return m.resumeLines(width)
	}
	s := m.start
	lines = []string{
		"",
		" " + m.theme.Title.Render("A session of "+kit.SanitizeLine(m.report.Plan.Name)),
		"",
		m.labeled("Session", sessionText[s.typ]),
		m.theme.ValueLine("Folder", s.folder, labelWidth, width),
		m.theme.ValueLine("Providers", m.report.Plan.Crypto, labelWidth, width),
		m.labeled("Rehearsal", m.rehearsalState(m.found, m.findErr)),
		"",
		" " + m.theme.Title.Render("Entries"),
	}
	entries := m.entries(s.typ)
	table := kit.Table{
		Theme: m.theme,
		Columns: []kit.Column{
			{Title: "Run", Width: 4},
			{Title: "Kind", Width: 8},
			{Title: "ID", Width: 10},
			{Title: "Where", Max: 50},
		},
		Cursor: -1,
	}
	for _, r := range entries {
		mark := "yes"
		if s.skipped[r.id] {
			mark = "no"
		}
		table.Rows = append(table.Rows, []string{mark, kindName(r.kind), r.id, r.where})
	}
	if s.cursor < len(entries) {
		table.Cursor = s.cursor
		// the head of the table is a line before the rows
		at = len(lines) + 1 + s.cursor
	}
	lines = append(lines, strings.Split(table.View(width, len(entries)+1), "\n")...)

	if s.typ == evidence.SessionSigning {
		lines = append(lines, "", " "+m.theme.Title.Render("Input sessions"))
		switch {
		case len(s.inputs) > 0:
		case m.needsInput():
			lines = append(lines, m.theme.HintLines("None: "+m.theme.Key.Render("a")+" adds a sealed session the requests and the certificates of the issuers come from.", width)...)
		default:
			lines = append(lines, m.theme.HintLines("None, and none is needed: the requests and the issuers of these entries are files of the plan.", width)...)
		}
		for i, path := range s.inputs {
			mark := "  "
			if s.cursor == len(entries)+i {
				mark, at = " >", len(lines)
			}
			lines = append(lines, mark+" "+kit.FitPath(path, max(width-4, 1)))
		}
	}
	lines = append(lines, "")
	hint := m.theme.Key.Render("space") + " says whether an entry runs; a session offers only the entries of its type."
	if len(m.sessionTypes()) > 1 {
		hint += " " + m.theme.Key.Render("t") + " switches between a request session and a signing session."
	}
	if s.typ == evidence.SessionSigning {
		hint += " " + m.theme.Key.Render("a") + " adds an input session, " + m.theme.Key.Render("d") + " removes the one under the cursor."
	}
	hint += " " + m.theme.Key.Render("f") + " picks the folder the session is made in. " + m.theme.Key.Render("enter") + " loads the providers of the plan, " +
		"in the place of the ones the program has open, and opens the session: its preflight is next."
	return append(lines, m.theme.HintLines(hint, width)...), at
}

// setupKeys are the keys of the start of a session.
func (m Model) setupKeys() []key.Binding {
	if m.start.resume != nil {
		keys := []key.Binding{resumeKey}
		if m.start.typ == evidence.SessionSigning {
			keys = append(keys, addKey)
			if len(m.start.inputs) > 0 {
				keys = append(keys, removeKey)
			}
		}
		if len(m.start.inputs) > 1 {
			keys = append(keys, moveKey)
		}
		return append(keys, backKey)
	}
	entries := len(m.entries(m.start.typ))
	keys := []key.Binding{startKey}
	if m.start.cursor < entries {
		keys = append(keys, tickKey)
	}
	if m.start.typ == evidence.SessionSigning {
		keys = append(keys, addKey)
		if m.start.cursor >= entries && len(m.start.inputs) > 0 {
			keys = append(keys, removeKey)
		}
	}
	if len(m.sessionTypes()) > 1 {
		keys = append(keys, typeKey)
	}
	if m.setupItems() > 1 {
		keys = append(keys, moveKey)
	}
	return append(keys, folderKey, backKey)
}

package ceremony

import (
	"cmp"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screens/profiles"
)

// title is the name of the workspace.
const title = "Ceremony"

// The IDs of the browser and of the form of this workspace.
const (
	browseID = "ceremony/browse"
	wizardID = "ceremony/new"
)

// The texts of notices.
const (
	noPlanText    = "No plan is in use: o opens one, n makes one from a template."
	notLinkedText = "The finding is about a file Profiles does not open: change it in your editor, then r reads the plan again."
	noCAText      = "The plan names no CA configuration."
	notReadText   = "The plan is not read: its findings say why."
)

// stage is what the workspace shows.
type stage int

const (
	// stageStart is the plan in use and what can be done.
	stageStart stage = iota
	// stageBrowse is the browser a plan is opened in.
	stageBrowse
	// stagePlan is an open plan: its entries and its findings.
	stagePlan
	// stageTemplate is the list of the templates of a new plan.
	stageTemplate
	// stageForm is the form of the wizard.
	stageForm
	// stageDraft is the new plan before it is written: its files and
	// their check.
	stageDraft
	// stageRehearsal is the rehearsal of the open plan: the preview of
	// each step, and what differs from the rehearsal before.
	stageRehearsal
	// stagePlace asks, before a rehearsal, for the folder it is written
	// to.
	stagePlace
	// stageSetup is the start of a session: its type, the entries it
	// runs, its inputs and its folder.
	stageSetup
	// stageChecks is the open session: the checks of its preflight and
	// its steps.
	stageChecks
	// stageStep is the review of a step, with the prompt of its approval,
	// and the step while it runs, with its log.
	stageStep
	// stageResult is the result of the last run of a step: its checks,
	// what it made, or why it failed.
	stageResult
	// stageAbort asks for the reason of an abort, and stageDestroy for the
	// label of a key the session left over.
	stageAbort
	stageDestroy
	// stageSealed is a session that was sealed: what the witnesses keep.
	stageSealed
	// stageSessions is the list of the sessions of the plan in a folder.
	stageSessions
	// stageClose shows what the close of a session does, before it is
	// closed, and stageVerified what a verification found.
	stageClose
	stageVerified
	// stageHelp says what each field of a plan is.
	stageHelp
)

var (
	openKey     = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "check selected plan"))
	browseKey   = key.NewBinding(key.WithKeys("o"), key.WithHelp("o", "browse plans"))
	newKey      = key.NewBinding(key.WithKeys("n"), key.WithHelp("n", "new plan"))
	linkKey     = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open in Profiles"))
	caKey       = key.NewBinding(key.WithKeys("c"), key.WithHelp("c", "certificate profile"))
	reloadKey   = key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "read again"))
	moveKey     = key.NewBinding(key.WithKeys("up", "down"), key.WithHelp("up/down", "move"))
	scrollKey   = key.NewBinding(key.WithKeys("up", "down", "pgup", "pgdown"), key.WithHelp("up/down", "scroll"))
	chooseKey   = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "choose"))
	writeKey    = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "write the plan"))
	backKey     = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back"))
	formBackKey = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back to the form"))
)

// Options are what the workspace works with.
type Options struct {
	// Store has the plan in use and the folders that were used last.
	Store *state.Store
	// Dir is the folder the run works in, when the program was given one:
	// the browser starts there.
	Dir string
	// Redact gets a PIN that is written in a token configuration of a
	// plan, before anything else is done with the file
	// (logcapture.Redactor.Add).
	Redact func(secret string)
	// Now is the time the validity of the certificates of a plan is
	// checked for, and the clock of a rehearsal: time.Now when nil. A
	// test gives a fixed one.
	Now func() time.Time
	// Redactor has the secrets of the run, which a rehearsal keeps out of
	// what its sessions write (the log of the program). A new one when
	// nil.
	Redactor *logcapture.Redactor
	// Scratch is the folder the sessions of a rehearsal are made in and
	// removed from: the folder of temporary files when empty.
	Scratch string
	// Manager has the providers of the program. A session loads the
	// providers of its plan with it, in the place of the ones that are
	// open; without it no session is opened.
	Manager *provider.Manager
	// Machine returns what the program is and the machine it runs on, for
	// the evidence of a session (evidence.ReadTool, evidence.ReadHost).
	// Without it, a session records neither, and its preflight fails.
	Machine func() (evidence.Tool, evidence.Host, error)
	// Attach points the log of the program at the log of a session, and
	// the standard streams at its files, from its opening on; the function
	// it returns points them back. Without it the session log has what the
	// session writes itself only.
	Attach func(log io.Writer, stdout, stderr *os.File) (detach func(), err error)
	// Log has the lines of the log of the program, for the log pane of a
	// step; Context ends when the program does, and nothing waits for a
	// line then. Without both the pane has no line.
	Log     LogSource
	Context context.Context
	// Keep gets the lines the program prints after the screen ends: the
	// values the witnesses keep of a session that was sealed. The close
	// gives them before its result is shown, so that a quit at once does
	// not lose them. Without it they are only on the screen.
	Keep func(lines []string)
	// Network is the switch of the runner of the program: it is off while
	// a session of a plan without network is open, so that no workspace
	// fetches then (ceremony.md, "Network").
	Network *ops.NetworkSwitch

	// fault, when it is set, fails a step of a session at a point
	// (plan.Options.Fault): a test of a failure.
	fault func(point string) error
}

// lintedMsg is the check of a plan, and its rehearsal as it was found:
// findErr says why it was not read.
type lintedMsg struct {
	seq     int
	path    string
	report  *plan.Report
	found   *plan.Found
	findErr error
	err     error
}

// savedMsg is the result of writing the state file.
type savedMsg struct {
	err error
}

// Model is the Ceremony workspace.
type Model struct {
	theme    kit.Theme
	store    *state.Store
	redact   func(secret string)
	now      func() time.Time
	redactor *logcapture.Redactor
	scratch  string
	manager  *provider.Manager
	machine  func() (evidence.Tool, evidence.Host, error)
	attach   func(log io.Writer, stdout, stderr *os.File) (func(), error)
	network  *ops.NetworkSwitch
	keep     func(lines []string)
	// logSource has the lines of the log, and ctx ends with the program.
	logSource LogSource
	ctx       context.Context
	width     int
	height    int
	// base is the folder the run works in.
	base string

	stage stage
	// inUse is the plan in use, as the state file had it when the
	// workspace was shown or as it chose one.
	inUse string
	// browser picks a plan.
	browser kit.Browser

	// seq is the number of the last thing the workspace started; the
	// result of another one is late. reading is set while a plan is read
	// or written, and busy says what operation of the workspace runs: a
	// rehearsal, or the start of a session.
	seq     int
	reading bool
	busy    string
	// marks is the number of the last change of the header the workspace
	// gave, and logGens the number of the last session whose log it waits
	// for.
	marks   int
	logGens int

	// report is the check of the open plan, rows its entries and cursor
	// the item the keys act on: an entry, then a finding.
	report *plan.Report
	rows   []row
	cursor int
	// found is the rehearsal of the open plan in the output folder, as it
	// was read with its check; findErr says why it was not read.
	found   *plan.Found
	findErr error
	// rehearsal is what the page of the rehearsal shows.
	rehearsal rehearsal
	// placement is the question before a rehearsal.
	placement placement

	// start is the session that is started, and then open.
	start start
	// list is the list of the sessions of the plan in a folder.
	list sessionList
	// verification is what the last verification of a session found.
	verification verification
	// fault fails a step of a session in a test (Options.fault).
	fault func(point string) error

	// wizard is the state of the new plan.
	wizard wizard
	// planHelp is the page of the fields of a plan.
	planHelp planHelp
	// form is the form that is shown: of the wizard, of the providers of
	// a session, or of its preflight.
	form form.Model

	// warned is set when the operator was told that the state is not
	// saved.
	warned bool
}

// New returns the Ceremony workspace. Nothing is read until it is shown.
func New(theme kit.Theme, opts Options) Model {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	redactor := opts.Redactor
	if redactor == nil {
		redactor = &logcapture.Redactor{}
	}
	machine := opts.Machine
	if machine == nil {
		machine = func() (evidence.Tool, evidence.Host, error) {
			return evidence.Tool{}, evidence.Host{}, nil
		}
	}
	return Model{
		theme:     theme,
		store:     opts.Store,
		redact:    opts.Redact,
		now:       now,
		redactor:  redactor,
		scratch:   opts.Scratch,
		manager:   opts.Manager,
		machine:   machine,
		attach:    opts.Attach,
		network:   opts.Network,
		keep:      opts.Keep,
		logSource: opts.Log,
		ctx:       opts.Context,
		base:      opts.Dir,
		fault:     opts.fault,
	}
}

// Title is the name of the workspace.
func (m Model) Title() string {
	return title
}

// Init does nothing: the workspace reads when it is shown.
func (m Model) Init() tea.Cmd {
	return nil
}

// save writes the state file.
func (m Model) save() tea.Msg {
	return savedMsg{err: m.store.Save()}
}

// lintOptions are the options of the check of a plan.
func (m Model) lintOptions() plan.LintOptions {
	return plan.LintOptions{
		Now:    m.now(),
		Redact: m.redact,
	}
}

// lint starts the check of the plan at path, a plan file.
func (m Model) lint(path string) (Model, tea.Cmd) {
	m.seq++
	m.reading = true
	seq, opts, output := m.seq, m.lintOptions(), m.output()
	return m, func() tea.Msg {
		report, err := plan.Lint(path, opts)
		msg := lintedMsg{seq: seq, path: path, report: report, err: err}
		if err == nil {
			msg.found, msg.findErr = plan.FindRehearsal(report, output)
		}
		return msg
	}
}

// describe says what a file is: a plan is picked, and nothing else.
func describe(path string) kit.FileInfo {
	info := filekind.Describe(path)
	return kit.FileInfo{
		ID:      string(info.Kind),
		Kind:    info.Kind.String(),
		Summary: info.Summary,
		Wanted:  info.Kind == filekind.Plan,
	}
}

// browse shows the browser of plans: in the folder the run works in, or
// the one a plan was opened in last, with the cursor on the plan in use
// when it is there.
func (m Model) browse() (Model, tea.Cmd) {
	var inUseDir string
	if m.inUse != "" {
		inUseDir = filepath.Dir(filepath.Dir(m.inUse))
	}
	dir := cmp.Or(m.base, m.store.Folder(state.KindPlan), inUseDir, m.store.Folder(state.KindFolder))
	var focus string
	if m.inUse != "" && filepath.Dir(filepath.Dir(m.inUse)) == dir {
		// a plan is a folder: the cursor is on the folder of the plan
		focus = filepath.Base(filepath.Dir(m.inUse))
	}
	m.browser = kit.NewBrowser(m.theme, kit.BrowserOptions{
		ID:       browseID,
		Title:    "Open a ceremony plan: its " + plan.PlanFile,
		Dir:      dir,
		Focus:    focus,
		Describe: describe,
	})
	m.stage = stageBrowse
	return m, m.browser.Init()
}

// Update handles a message.
func (m Model) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	return m.update(msg)
}

func (m Model) update(msg tea.Msg) (Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		if m.stage == stageForm {
			var cmd tea.Cmd
			m.form, cmd = m.form.Update(msg)
			return m, cmd
		}
		return m, nil

	case kit.WorkDirMsg:
		if msg.Dir != "" {
			m.base = msg.Dir
		}
		return m, nil

	case kit.ShownMsg:
		m.inUse = m.store.Selected(state.KindPlan)
		if m.checkedWhenShown() && !m.reading && m.busy == "" && m.report != nil {
			// a file of the plan may have been changed in another
			// workspace: the plan is checked again each time it is shown
			return m.lint(m.report.Path)
		}
		return m, nil

	case savedMsg:
		if msg.err == nil || m.warned {
			return m, nil
		}
		m.warned = true
		return m, kit.NotifyError(msg.err)

	case lintedMsg:
		return m.linted(msg)

	case placedMsg:
		return m.placed(msg)

	case rehearsedMsg:
		return m.rehearsed(msg)

	case inspectedMsg:
		return m.inspectedProviders(msg)

	case openedMsg:
		return m.openedSession(msg)

	case checkedMsg:
		return m.checked(msg)

	case reviewedStepMsg:
		return m.reviewedStep(msg)

	case ranStepMsg:
		return m.ranStep(msg)

	case logMsg:
		return m.logged(msg)

	case sealedMsg:
		return m.sealedSession(msg)
	case decidedMsg:
		return m.decided(msg)
	case verifiedMsg:
		return m.verified(msg)

	case destroyedMsg:
		return m.destroyed(msg)

	case sessionsMsg:
		return m.listed(msg)

	case kit.PromptMsg:
		if m.asking(msg.ID) {
			return m.answered(msg.Text)
		}
		if !m.waiting(msg.ID) {
			// the word of another review, or one that came late
			return m, nil
		}
		return m.approveStep(msg.Text)

	case kit.PromptCancelledMsg:
		if m.asking(msg.ID) {
			prompt := promptAbort
			if m.stage == stageDestroy {
				prompt = promptDestroy + " " + m.start.target.Label
			}
			m.stage = m.start.back
			return m.decide("", prompt, answerCancelled)
		}
		if !m.waiting(msg.ID) {
			return m, nil
		}
		id := m.start.steps.review.Step.ID
		m.start.steps.review = nil
		m.start.scroll = 0
		m.stage = stageChecks
		return m.decide(id, promptApproval, answerDeclined)

	case draftMsg:
		return m.drafted(msg)

	case writtenMsg:
		return m.written(msg)

	case kit.PickedMsg:
		if m.stage != stageBrowse || msg.ID != m.browser.ID() {
			return m, nil
		}
		switch msg.ID {
		case browseID:
			return m.lint(msg.Path)
		case listID:
			return m.listSessions(msg.Path)
		case outputID:
			return m.pickedOutput(msg.Path)
		}
		return m.pickedSession(msg)

	case kit.BrowserClosedMsg:
		if m.stage != stageBrowse || msg.ID != m.browser.ID() {
			return m, nil
		}
		switch msg.ID {
		case browseID:
			m.stage = stageStart
		case listID:
			m.stage = stageSessions
		case outputID:
			return m.closedOutput(), nil
		default:
			m.stage = stageSetup
		}
		return m, nil

	case form.SubmittedMsg:
		if m.stage != stageForm || msg.ID != m.form.ID() {
			return m, nil
		}
		switch msg.ID {
		case wizardID:
			return m.submitted(msg.Values)
		case providerID:
			return m.submittedProviders(msg.Values)
		case preflightID:
			return m.submittedPreflight(msg.Values)
		}
		return m, nil

	case form.CancelledMsg:
		if m.stage != stageForm || msg.ID != m.form.ID() {
			return m, nil
		}
		// a PIN that was typed and not used goes with the form
		m.form = form.Model{}
		switch msg.ID {
		case wizardID:
			m.stage = stageTemplate
		case providerID:
			m.stage = stageSetup
		case preflightID:
			m.stage = stageChecks
		}
		return m, nil
	}

	switch msg := msg.(type) {
	case tea.KeyPressMsg, tea.PasteMsg:
		return m.typed(msg)
	}
	// the result of a command of the form or of the browser
	switch m.stage {
	case stageForm:
		var cmd tea.Cmd
		m.form, cmd = m.form.Update(msg)
		return m, cmd
	case stageBrowse:
		var cmd tea.Cmd
		m.browser, cmd = m.browser.Update(msg)
		return m, cmd
	}
	return m, nil
}

// linted takes the check of a plan. A plan whose file cannot be read is
// an error, and the workspace stays where it was; a plan that was read is
// the plan in use, whatever its findings say: they are what is shown.
func (m Model) linted(msg lintedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	if m.stage == stageHelp {
		// the plan under the page of the fields was checked again: the
		// page stays, over the plan as it is now
		m.stage = m.planHelp.back
		var cmd tea.Cmd
		m, cmd = m.linted(msg)
		m.planHelp.back, m.stage = m.stage, stageHelp
		return m, cmd
	}
	m.reading = false
	if msg.err != nil {
		if (m.stage == stagePlan || m.stage == stageRehearsal) && m.report != nil && m.report.Path == msg.path {
			// the open plan is gone or cannot be read any more: nothing of
			// it, or of its rehearsal, is shown
			m.stage, m.report, m.rows = stageStart, nil, nil
			m.found, m.findErr, m.rehearsal = nil, nil, rehearsal{}
		}
		return m, kit.NotifyError(msg.err)
	}
	same := (m.stage == stagePlan || m.stage == stageRehearsal) && m.report != nil && m.report.Path == msg.path
	m.report, m.rows = msg.report, rowsOf(msg.report)
	m.found, m.findErr = msg.found, msg.findErr
	if !same {
		m.cursor = 0
	}
	m.cursor = max(min(m.cursor, m.items()-1), 0)
	if same && m.stage == stageRehearsal {
		// the page of the rehearsal stays, with the rehearsal as it is to
		// the plan now
		if m.found == nil || m.rehearsal.err != nil {
			m.stage = stagePlan
		} else {
			m.rehearsal.found = m.found
			m.rehearsal.cursor = max(min(m.rehearsal.cursor, len(m.steps())-1), 0)
		}
	} else {
		m.stage = stagePlan
	}
	m.inUse = msg.path
	m.store.Select(state.KindPlan, msg.path)
	// the folder a plan is in is the one the browser of plans starts in
	m.store.SetFolder(state.KindPlan, filepath.Dir(filepath.Dir(msg.path)))
	return m, m.save
}

// typed handles a key or a paste: it is for what the screen shows.
func (m Model) typed(msg tea.Msg) (Model, tea.Cmd) {
	switch m.stage {
	case stageForm:
		var cmd tea.Cmd
		m.form, cmd = m.form.Update(msg)
		return m, cmd
	case stageBrowse:
		if m.reading {
			// the plan that was picked is being read
			return m, nil
		}
		var cmd tea.Cmd
		m.browser, cmd = m.browser.Update(msg)
		return m, cmd
	}
	press, ok := msg.(tea.KeyPressMsg)
	if !ok || m.reading {
		return m, nil
	}
	if m.busy != "" {
		// the plan is rehearsed, or a session is started: esc cancels
		// it, and nothing else is done
		if key.Matches(press, cancelKey) {
			return m, kit.CancelOperation()
		}
		return m, nil
	}
	if key.Matches(press, fieldsKey) && m.helpOffered() {
		return m.showHelp()
	}
	switch m.stage {
	case stageHelp:
		return m.helpKeyPressed(press)
	case stageStep:
		return m.stepKeyPressed(press)
	case stageResult:
		return m.resultKey(press)
	case stageAbort, stageDestroy:
		if m.stage == stageDestroy && (press.String() == "up" || press.String() == "down") {
			// another key the session can destroy, with a new prompt
			return m.chooseTarget(press.String() == "down"), nil
		}
		var cmd tea.Cmd
		m.start.ask, cmd = m.start.ask.Update(press)
		return m, cmd
	case stageSealed:
		return m.sealedKey(press)
	case stageClose:
		return m.closeKeyPressed(press)
	case stageVerified:
		return m.verifiedKey(press)
	case stageSessions:
		return m.sessionsKey(press)
	case stageSetup:
		return m.setupKey(press)
	case stageChecks:
		return m.checksKey(press)
	case stageRehearsal:
		return m.rehearsalKey(press)
	case stagePlace:
		return m.placeKey(press)
	case stageTemplate:
		return m.templateKey(press)
	case stageDraft:
		return m.draftKey(press)
	case stagePlan:
		return m.planKey(press)
	}
	return m.startKey(press)
}

// startKey handles a key of the start page.
func (m Model) startKey(press tea.KeyPressMsg) (Model, tea.Cmd) {
	switch {
	case key.Matches(press, openKey):
		if m.inUse == "" {
			return m, kit.Notify(noPlanText)
		}
		return m.lint(m.inUse)
	case key.Matches(press, browseKey):
		return m.browse()
	case key.Matches(press, newKey):
		return m.startWizard()
	}
	return m, nil
}

// planKey handles a key of an open plan.
func (m Model) planKey(press tea.KeyPressMsg) (Model, tea.Cmd) {
	switch {
	case key.Matches(press, backKey):
		m.stage = stageStart
		return m, nil
	case press.String() == "up":
		m.cursor = max(m.cursor-1, 0)
	case press.String() == "down":
		m.cursor = max(min(m.cursor+1, m.items()-1), 0)
	case press.String() == "pgup":
		m.cursor = max(m.cursor-pageItems, 0)
	case press.String() == "pgdown":
		m.cursor = max(min(m.cursor+pageItems, m.items()-1), 0)
	case key.Matches(press, reloadKey):
		return m.lint(m.report.Path)
	case key.Matches(press, rehearseKey):
		return m.rehearse()
	case key.Matches(press, viewKey):
		return m.showRehearsal()
	case key.Matches(press, sessionKey):
		return m.setup()
	case key.Matches(press, listKey):
		return m.listSessions(m.sessionsFolder())
	case key.Matches(press, caKey):
		if m.report.Plan == nil {
			return m, kit.Notify(notReadText)
		}
		if m.report.Plan.CAConfig == "" {
			return m, kit.Notify(noCAText)
		}
		return m, m.openCA()
	case key.Matches(press, linkKey):
		return m, m.link()
	}
	return m, nil
}

// pageItems is how far pgup and pgdn move the cursor of a plan.
const pageItems = 10

// items is the number of the items of the open plan, in the order of the
// page: its entries, the variables of its files, then its findings.
func (m Model) items() int {
	if m.report == nil {
		return 0
	}
	return m.firstFinding() + len(m.report.Findings)
}

// firstFinding is the item of the first finding of the open plan.
func (m Model) firstFinding() int { return len(m.rows) + len(m.report.Variables) }

// variable returns the variable under the cursor of the open plan.
func (m Model) variable() (plan.Variable, bool) {
	i := m.cursor - len(m.rows)
	if i < 0 || i >= len(m.report.Variables) {
		return plan.Variable{}, false
	}
	return m.report.Variables[i], true
}

// openCA returns the command that opens the CA configuration of the plan in
// Profiles, at the certificate profile of the entry under the cursor when it
// has one.
func (m Model) openCA() tea.Cmd {
	line := 0
	if m.cursor < len(m.rows) {
		line = m.rows[m.cursor].line
	}
	return profiles.Open(m.inPlan(m.report.Plan.CAConfig), filekind.CAConfig, line, pkiconf.UseUnknown)
}

// link returns the command that opens the file of the item under the
// cursor in Profiles: the CSR profile of a root or a request, the
// certificate profile of a signing in the CA configuration, the file of a
// variable at its line, or the file of a finding when it is one of these. A
// finding of another file is said.
func (m Model) link() tea.Cmd {
	if m.cursor < len(m.rows) {
		r := m.rows[m.cursor]
		switch {
		case r.file != "":
			return profiles.Open(r.file, filekind.CSRProfile, 0, r.use)
		case r.kind == evidence.KindSigning && m.report.Plan.CAConfig == "":
			return kit.Notify(noCAText)
		case r.kind == evidence.KindSigning:
			return m.openCA()
		}
		return nil
	}
	if v, ok := m.variable(); ok {
		if path, kind, use, ok := m.profileFile(m.inPlan(filepath.FromSlash(v.File))); ok {
			return profiles.Open(path, kind, v.Line, use)
		}
		return kit.Notify(notLinkedText)
	}
	i := m.cursor - m.firstFinding()
	if i >= len(m.report.Findings) {
		return nil
	}
	f := m.report.Findings[i]
	if path, kind, use, ok := m.profileFile(f.File); ok {
		return profiles.Open(path, kind, f.Line, use)
	}
	return kit.Notify(notLinkedText)
}

// profileFile returns a file Profiles opens for a file a finding is
// about: a CSR profile of the plan, with what its request is for, or its
// CA configuration. The plan names them; nothing is read.
func (m Model) profileFile(file string) (string, filekind.Kind, pkiconf.Use, bool) {
	p := m.report.Plan
	if p == nil || file == "" {
		return "", filekind.Unknown, pkiconf.UseUnknown, false
	}
	file = filepath.Clean(file)
	if p.CAConfig != "" && m.inPlan(p.CAConfig) == file {
		return file, filekind.CAConfig, pkiconf.UseUnknown, true
	}
	i := slices.IndexFunc(m.rows, func(r row) bool { return r.file == file })
	if i < 0 {
		return "", filekind.Unknown, pkiconf.UseUnknown, false
	}
	return file, filekind.CSRProfile, m.rows[i].use, true
}

// inPlan returns the path of a file a plan names: relative to the folder
// of the plan.
func (m Model) inPlan(name string) string {
	if filepath.IsAbs(name) {
		return filepath.Clean(name)
	}
	return filepath.Join(filepath.Dir(m.report.Path), name)
}

// Typing reports whether keys are text now: in a field of the form, and
// in the line of the browser a location is typed in.
func (m Model) Typing() bool {
	switch m.stage {
	case stageForm:
		return m.form.Typing()
	case stageBrowse:
		return m.browser.Typing()
	case stageStep:
		// the word of an approval is typed
		r := m.start.steps.review
		return m.busy == "" && r != nil && r.Request() != nil
	case stageAbort, stageDestroy:
		// a reason, or the label of a key
		return m.busy == ""
	}
	return false
}

// Modal reports whether the form of the wizard is shown: tab and
// shift+tab move between its fields. The list of templates and the review
// of a draft leave them to the bar of workspaces, as lists do.
func (m Model) Modal() bool {
	return m.stage == stageForm
}

// Keys are the keys of the workspace in its state, the most important
// first: the footer shows what fits.
func (m Model) Keys() []key.Binding {
	switch {
	case m.stage == stageForm:
		return m.form.Keys()
	case m.reading:
		return nil
	case m.busy != "":
		return []key.Binding{cancelKey}
	}
	switch m.stage {
	case stageBrowse:
		return m.browser.Keys()
	case stageTemplate:
		return []key.Binding{chooseKey, moveKey, fieldsKey, backKey}
	case stageDraft:
		if m.wizard.draft == nil {
			return []key.Binding{formBackKey, scrollKey}
		}
		if m.wizard.draft.Report.BlocksRehearsal() {
			return []key.Binding{formBackKey, scrollKey, fieldsKey}
		}
		return []key.Binding{writeKey, formBackKey, scrollKey, fieldsKey}
	case stagePlan:
		keys := []key.Binding{linkKey}
		if m.report.Plan != nil && !m.report.BlocksRehearsal() {
			keys = append(keys, rehearseKey)
		}
		if m.found != nil {
			keys = append(keys, viewKey)
		}
		if m.start.session != nil || (m.report.Plan != nil && !m.report.BlocksSession()) {
			keys = append(keys, sessionKey)
		}
		if m.report.Plan != nil {
			keys = append(keys, listKey)
		}
		return append(keys, moveKey, caKey, reloadKey, fieldsKey, backKey)
	case stagePlace:
		return m.placeKeys()
	case stageSetup:
		return m.setupKeys()
	case stageChecks:
		return m.checksKeys()
	case stageStep:
		return m.stepKeys()
	case stageResult:
		return m.resultKeys()
	case stageAbort, stageDestroy:
		return m.start.ask.Keys()
	case stageSealed:
		return m.sealedKeys()
	case stageClose:
		return m.closeKeys()
	case stageVerified:
		return []key.Binding{backKeyEsc, scrollKey}
	case stageHelp:
		return []key.Binding{backKey, scrollKey}
	case stageSessions:
		return m.sessionsKeys()
	case stageRehearsal:
		var keys []key.Binding
		if steps := m.steps(); m.rehearsal.cursor < len(steps) && steps[m.rehearsal.cursor].file != "" {
			keys = append(keys, inspectKey)
		}
		if m.report != nil && m.report.Plan != nil && !m.report.BlocksRehearsal() {
			keys = append(keys, rehearseKey)
		}
		if len(m.steps()) > 1 {
			keys = append(keys, moveKey)
		}
		return append(keys, planKey)
	}
	if m.inUse == "" {
		return []key.Binding{newKey, browseKey, fieldsKey}
	}
	return []key.Binding{openKey, browseKey, newKey, fieldsKey}
}

// checkedWhenShown reports whether the stage shows a plan that is checked
// again each time the workspace is shown: a plan, its rehearsal, and the
// page of the fields shown from either.
func (m Model) checkedWhenShown() bool {
	at := m.stage
	if at == stageHelp {
		at = m.planHelp.back
	}
	return at == stagePlan || at == stageRehearsal
}

// helpOffered reports whether the page of the fields of a plan is offered
// now: on the start page, an open plan, the list of templates and the
// draft of a new plan, where a plan is read or made.
func (m Model) helpOffered() bool {
	switch m.stage {
	case stageStart, stagePlan, stageTemplate:
		return true
	case stageDraft:
		return m.wizard.draft != nil
	}
	return false
}

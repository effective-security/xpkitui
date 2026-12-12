package certs

import (
	"context"
	"maps"
	"slices"
	"strconv"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The IDs of the forms of this workspace, and what the ID of a prompt
// starts with: the number of its review follows.
const (
	requestID    = "certs/request"
	signID       = "certs/sign"
	issueID      = "certs/issue"
	promptPrefix = "certs/approve/"
)

// The titles of the operations, for the header and the log.
const (
	opReview  = "Read the files"
	opRequest = "Create the request"
	opRoot    = "Create the root"
	opSign    = "Sign the certificate"
)

// title is the name of the workspace.
const title = "Sign"

// noProviderText is said when an action is asked for and no provider is
// open: each action makes or uses a key of a provider.
const noProviderText = "No provider is open. Open one in Providers."

// The texts of the workspace.
const (
	refusedText   = "Nothing was signed: the word is " + ops.ApprovalWord + "."
	changedText   = "The providers changed: what was reviewed is not approved any more."
	unsignedText  = "The certificate was not signed. Sign a request signs the request later."
	notReviewText = "The request exists, and its signature could not be reviewed."
	firstText     = "The first of two approvals. The certificate is approved when the request exists."
	secondText    = "The second of two approvals. The request and its key were created."
)

// action is what the operator does in the workspace.
type action int

const (
	// actionRequest creates a key and its certificate request.
	actionRequest action = iota
	// actionSign signs the certificate of a request.
	actionSign
	// actionIssue creates a key and its certificate in a row.
	actionIssue
)

// entry is an action on the menu.
type entry struct {
	action action
	name   string
	hint   string
}

// menu has the actions, in the order they are shown.
var menu = []entry{
	{
		action: actionRequest,
		name:   "New request",
		hint:   "Creates a key and the certificate request the key signs. The CA signs the request in another step, which may be another day and another machine.",
	},
	{
		action: actionSign,
		name:   "Sign a request",
		hint:   "Signs the certificate of a request with the key of a CA.",
	},
	{
		action: actionIssue,
		name:   "Issue a certificate",
		hint:   "Creates a key and its certificate in a row: a request and its signature by a CA, or a certificate that signs itself, which is the root of a hierarchy.",
	},
}

// stage is what the workspace shows.
type stage int

const (
	// stageMenu lists the actions.
	stageMenu stage = iota
	// stageForm is the form of an action.
	stageForm
	// stageApprove shows what is signed and asks for the word. Before the
	// files were read it says that they are.
	stageApprove
	// stageFailed says why nothing was made.
	stageFailed
	// stageResult shows what was made.
	stageResult
)

// step is an operation in which a key signs.
type step int

const (
	stepRequest step = iota
	stepRoot
	stepSign
)

var (
	openKey     = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open"))
	upKey       = key.NewBinding(key.WithKeys("up"), key.WithHelp("up/down", "move"))
	downKey     = key.NewBinding(key.WithKeys("down"))
	scrollKey   = key.NewBinding(key.WithKeys("up"), key.WithHelp("up/down", "scroll"))
	pageUpKey   = key.NewBinding(key.WithKeys("pgup"), key.WithHelp("pgup/pgdn", "scroll"))
	pageDownKey = key.NewBinding(key.WithKeys("pgdown"))
	homeKey     = key.NewBinding(key.WithKeys("home"))
	endKey      = key.NewBinding(key.WithKeys("end"))
	cancelKey   = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "cancel"))
	formKey     = key.NewBinding(key.WithKeys("enter", "esc"), key.WithHelp("enter", "back to the form"))
	doneKey     = key.NewBinding(key.WithKeys("enter", "esc"), key.WithHelp("enter", "back to the actions"))
)

// Options are what the workspace works with.
type Options struct {
	// Store has the files and the choices that were used last, and the
	// folder for the files that are written.
	Store *state.Store
	// Manager says which providers are open.
	Manager *provider.Manager
	// Runner runs the operations on certificates.
	Runner *ops.Runner
	// Dir is the folder the run works in, when the program was given one:
	// the browsers start there.
	Dir string
}

// pending is the review that waits for the approval: one of the three.
type pending struct {
	csr  *ops.CSRReview
	root *ops.RootReview
	sign *ops.SignReview
}

// empty reports that nothing waits.
func (p pending) empty() bool {
	return p.csr == nil && p.root == nil && p.sign == nil
}

// request returns the request the approval is for, or nil.
func (p pending) request() ops.Signing {
	switch {
	case p.csr != nil:
		return p.csr.Request
	case p.root != nil:
		return p.root.Request
	case p.sign != nil:
		return p.sign.Request
	}
	return nil
}

// outcome is what an action made.
type outcome struct {
	csr  *ops.CreateCSRResult
	root *ops.CreateRootResult
	sign *ops.SignCSRResult
	// warnings say what the operator should know about it.
	warnings []string
	// failure is what went wrong after something was made, and note what
	// was left undone.
	failure string
	note    string
}

// empty reports that nothing was made.
func (o outcome) empty() bool {
	return o.csr == nil && o.root == nil && o.sign == nil
}

// reviewedMsg is the result of reading the files of a request.
type reviewedMsg struct {
	seq     int
	pending pending
	err     error
	// shown says that the footer has the error already.
	shown bool
}

// madeMsg is the result of an operation in which a key signed. It can
// have a result and an error: a key was created, and what followed failed.
type madeMsg struct {
	seq   int
	step  step
	csr   *ops.CreateCSRResult
	root  *ops.CreateRootResult
	sign  *ops.SignCSRResult
	err   error
	shown bool
}

// savedMsg is the result of writing the state file.
type savedMsg struct {
	err error
}

// Model is the Sign workspace.
type Model struct {
	theme   kit.Theme
	store   *state.Store
	manager *provider.Manager
	runner  *ops.Runner
	width   int
	height  int
	// base is the folder the run works in.
	base string

	stage stage
	// seq is the number of the last operation of the workspace; the
	// result of another one is late. busy is its title while it runs.
	seq  int
	busy string

	// infos are the providers that are open, and offered the ones the
	// form of the action was made with: its key store is one of them.
	infos   []provider.Info
	offered []provider.Info
	// cursor is the action of the menu the keys act on, and action the
	// one that was opened.
	cursor int
	action action

	// form is the form of the action. values has, for each action, the
	// values its form was confirmed with, and kept the ones the form of
	// the action is opened with.
	form   form.Model
	values map[action]form.Values
	kept   form.Values

	// pending is what waits for the approval, and prompt the line the
	// word is typed in. stale is set when the providers changed while the
	// files were read: what was read is dropped when it arrives.
	pending pending
	prompt  kit.Prompt
	stale   bool
	// follow is the signature that follows the request of Issue.
	follow *ops.SignCSRRequest

	// made is what the action made, and failure why it made nothing.
	// approved says that the failure is the one of an operation that was
	// approved, and not of the reading of the files: only its reason
	// knows whether something exists.
	made     outcome
	failure  string
	approved bool
	// scroll is the first line shown of a review or a result.
	scroll int

	// warned is set when the operator was told that the state is not
	// saved.
	warned bool
}

// New returns the Sign workspace.
func New(theme kit.Theme, opts Options) Model {
	return Model{
		theme:   theme,
		store:   opts.Store,
		manager: opts.Manager,
		runner:  opts.Runner,
		base:    opts.Dir,
	}
}

// Title is the name of the workspace.
func (m Model) Title() string {
	return title
}

// Init does nothing: the workspace reads nothing before an action.
func (m Model) Init() tea.Cmd {
	return nil
}

// save writes the state file.
func (m Model) save() tea.Msg {
	return savedMsg{err: m.store.Save()}
}

// formID is the ID of the form of an action.
func formID(a action) string {
	switch a {
	case actionSign:
		return signID
	case actionIssue:
		return issueID
	}
	return requestID
}

// lasting are the fields whose values the next form of an action starts
// with: what a CA has for every certificate it signs. The files and the
// profile come from the state, and what differs from one certificate to
// the next, the label of its key and the name of its files, is asked for
// again.
var lasting = []string{fieldAIA, fieldOCSP, fieldCRL, fieldPemInfo}

// open shows the form of an action. again says that the form comes back,
// after a failure or an approval that was not given: it has every value
// it was confirmed with.
func (m Model) open(a action, again bool) (Model, tea.Cmd) {
	m.action, m.stage = a, stageForm
	m.pending, m.follow, m.made, m.failure, m.scroll = pending{}, nil, outcome{}, "", 0
	m.approved = false
	m.offered = slices.Clone(m.infos)
	m.kept = nil
	if last := m.values[a]; last != nil {
		m.kept = maps.Clone(last)
		if !again {
			maps.DeleteFunc(m.kept, func(field, _ string) bool {
				return !slices.Contains(lasting, field)
			})
		}
	}
	switch a {
	case actionSign:
		m.form = m.signForm()
	case actionIssue:
		m.form = m.issueForm()
	default:
		m.form = m.requestForm()
	}
	return m, m.form.Init()
}

// leave shows the menu and drops what an action had.
func (m Model) leave() Model {
	m.stage = stageMenu
	m.pending, m.follow, m.made, m.failure, m.scroll = pending{}, nil, outcome{}, "", 0
	m.approved = false
	return m
}

// providers reads which providers are open now. A review that waits for
// its approval was made with the ones before: it is dropped.
func (m Model) providers() (Model, tea.Cmd) {
	m.infos = nil
	if s := m.manager.Session(); s != nil {
		m.infos = s.Providers()
	}
	if m.stage != stageApprove {
		return m, nil
	}
	switch {
	case m.busy != "" && !m.pending.empty():
		// a key signs: what it made is shown when it arrives
		return m, nil
	case m.busy != "":
		// the files are read: what is read is dropped when it arrives
		m.stale = true
		return m, nil
	}
	return m.drop()
}

// drop drops a review that was made with other providers than the ones
// that are open: nothing is signed. What Issue made before it is shown.
func (m Model) drop() (Model, tea.Cmd) {
	if !m.made.empty() {
		m.pending, m.follow = pending{}, nil
		m.made.note, m.stage, m.scroll = changedText, stageResult, 0
		return m, nil
	}
	return m.leave(), kit.Notify(changedText)
}

// start starts an operation of the workspace. run gets the number of the
// operation, for its message.
func (m Model) start(title string, run func(ctx context.Context, seq int) tea.Msg, failed func(seq int, err error) tea.Msg) (Model, tea.Cmd) {
	m.seq++
	seq := m.seq
	m.busy = title
	return m, kit.StartOperation(kit.Operation{
		Title:  title,
		Run:    func(ctx context.Context) tea.Msg { return run(ctx, seq) },
		Failed: func(err error) tea.Msg { return failed(seq, err) },
	})
}

// review starts the operation that reads the files of a request and
// returns what the operator approves. Nothing is created by it.
func (m Model) review(read func(ctx context.Context) (pending, error)) (Model, tea.Cmd) {
	m.stage, m.pending, m.scroll, m.stale = stageApprove, pending{}, 0, false
	return m.start(opReview,
		func(ctx context.Context, seq int) tea.Msg {
			p, err := read(ctx)
			return reviewedMsg{seq: seq, pending: p, err: err}
		},
		func(seq int, err error) tea.Msg {
			return reviewedMsg{seq: seq, err: err, shown: true}
		})
}

// reviewSign starts the review of a signature.
func (m Model) reviewSign(req ops.SignCSRRequest) (Model, tea.Cmd) {
	runner := m.runner
	return m.review(func(ctx context.Context) (pending, error) {
		r, err := runner.ReviewSign(ctx, &req)
		return pending{sign: r}, err
	})
}

// report returns the command that shows the error of an operation,
// unless the footer has it already.
func report(err error, shown bool) tea.Cmd {
	if err == nil || shown {
		return nil
	}
	return kit.NotifyError(err)
}

// Update handles a message.
func (m Model) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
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
		m.base = msg.Dir
		return m, nil

	case kit.ProviderMsg:
		return m.providers()

	case savedMsg:
		if msg.err == nil || m.warned {
			return m, nil
		}
		m.warned = true
		return m, kit.NotifyError(msg.err)

	case reviewedMsg:
		return m.reviewed(msg)

	case madeMsg:
		return m.finished(msg)

	case form.SubmittedMsg:
		return m.submitted(msg)

	case form.CancelledMsg:
		if m.stage == stageForm && msg.ID == formID(m.action) {
			return m.leave(), nil
		}
		return m, nil

	case kit.PromptMsg:
		if m.asked(msg.ID) {
			return m.approve(msg.Text)
		}
		return m, nil

	case kit.PromptCancelledMsg:
		if m.asked(msg.ID) {
			return m.decline()
		}
		return m, nil
	}

	if m.stage == stageForm {
		var cmd tea.Cmd
		m.form, cmd = m.form.Update(msg)
		return m, cmd
	}
	if press, ok := msg.(tea.KeyPressMsg); ok {
		return m.pressed(press)
	}
	return m, nil
}

// remember keeps the files and the choices of a form for the next one,
// and for the other workspaces.
func (m Model) remember(values form.Values) {
	files := map[string]state.Kind{
		fieldCSRProfile: state.KindCSRProfile,
		fieldCAConfig:   state.KindCAConfig,
		fieldCACert:     state.KindCertificate,
		fieldRequest:    state.KindRequest,
	}
	for field, kind := range files {
		if path := values[field]; path != "" {
			m.store.Use(kind, path)
		}
	}
	if folder := values[fieldFolder]; folder != "" {
		m.store.SetFolder(state.KindOutput, folder)
	}
	if profile := values[fieldProfile]; profile != "" {
		m.store.SetChoice(state.ChoiceProfile, profile)
	}
}

// submitted takes the values of a form: the files it names are read, and
// what is signed is shown for the approval.
func (m Model) submitted(msg form.SubmittedMsg) (kit.Workspace, tea.Cmd) {
	if m.stage != stageForm || msg.ID != formID(m.action) {
		return m, nil
	}
	// the map is shared with the copies of the model
	values := maps.Clone(m.values)
	if values == nil {
		values = make(map[action]form.Values)
	}
	values[m.action] = msg.Values
	m.values = values
	m.remember(msg.Values)

	m, cmd := m.ask(msg.Values)
	return m, tea.Batch(m.save, cmd)
}

// ask starts the review of what a form asks for.
func (m Model) ask(values form.Values) (Model, tea.Cmd) {
	runner, infos := m.runner, m.offered
	fail := func(err error) (Model, tea.Cmd) {
		// the form has checked the values: this is not reached
		m.failure, m.stage = err.Error(), stageFailed
		return m, kit.NotifyError(err)
	}
	switch {
	case m.action == actionSign:
		req, err := signRequest(values)
		if err != nil {
			return fail(err)
		}
		return m.reviewSign(req)

	case m.action == actionIssue && values[fieldSigner] == signerSelf:
		req, err := rootRequest(values, infos)
		if err != nil {
			return fail(err)
		}
		return m.review(func(ctx context.Context) (pending, error) {
			r, err := runner.ReviewRoot(ctx, &req)
			return pending{root: r}, err
		})
	}

	req, err := csrRequest(values, infos)
	if err != nil {
		return fail(err)
	}
	var follow *ops.SignCSRRequest
	if m.action == actionIssue {
		sign, err := followRequest(values)
		if err != nil {
			return fail(err)
		}
		follow = &sign
	}
	m.follow = follow
	return m.review(func(ctx context.Context) (pending, error) {
		var r *ops.CSRReview
		var err error
		if follow != nil {
			// no key is made for a signature that can not follow
			r, err = runner.ReviewIssue(ctx, &req, follow)
		} else {
			r, err = runner.ReviewCSR(ctx, &req)
		}
		if err != nil {
			return pending{}, err
		}
		return pending{csr: r}, nil
	})
}

// reviewed takes what was read of the files of a request.
func (m Model) reviewed(msg reviewedMsg) (kit.Workspace, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	stale := m.stale
	m.stale = false
	if msg.err == nil && stale {
		return m.drop()
	}
	if msg.err != nil {
		if !m.made.empty() {
			// the request of Issue exists, and it is not signed
			m.made.failure, m.made.note = msg.err.Error(), notReviewText
			m.stage, m.scroll = stageResult, 0
			return m, report(msg.err, msg.shown)
		}
		m.failure, m.stage, m.scroll = msg.err.Error(), stageFailed, 0
		return m, report(msg.err, msg.shown)
	}
	m.pending, m.scroll, m.stage = msg.pending, 0, stageApprove
	// a prompt of its own for each review: see asked
	m.prompt = kit.NewPrompt(promptPrefix+strconv.Itoa(msg.seq), m.question())
	return m, nil
}

// asked reports whether the message of a prompt is of the prompt that is
// shown and waits for its word. Each review has a prompt of its own, and
// the message of another one is dropped: a command sends it, so the word
// that was confirmed for one review may arrive when the next one is shown,
// as the second of two enters at the first approval of Issue does. It
// approves nothing there, and an esc declines nothing.
func (m Model) asked(id string) bool {
	return m.stage == stageApprove && m.busy == "" && !m.pending.empty() && id == m.prompt.ID()
}

// question is what the prompt asks.
func (m Model) question() string {
	switch {
	case m.pending.csr != nil:
		return "Type " + ops.ApprovalWord + " to create the key and sign the request with it"
	case m.pending.root != nil:
		return "Type " + ops.ApprovalWord + " to create the key and sign its own certificate with it"
	}
	return "Type " + ops.ApprovalWord + " to sign with this key"
}

// approve gives what was typed to ops, which says whether it approves the
// request that is shown. Only then the operation starts, with the
// approval: this is the one place of the workspace that starts a
// signature.
func (m Model) approve(word string) (kit.Workspace, tea.Cmd) {
	approval, err := ops.Approve(m.pending.request(), word)
	if err != nil {
		m.prompt = m.prompt.Refuse(refusedText)
		return m, nil
	}
	runner, p := m.runner, m.pending
	switch {
	case p.csr != nil:
		return m.start(opRequest,
			func(ctx context.Context, seq int) tea.Msg {
				res, err := runner.CreateCSR(ctx, p.csr.Request, approval)
				return madeMsg{seq: seq, step: stepRequest, csr: res, err: err}
			},
			func(seq int, err error) tea.Msg {
				return madeMsg{seq: seq, step: stepRequest, err: err, shown: true}
			})
	case p.root != nil:
		return m.start(opRoot,
			func(ctx context.Context, seq int) tea.Msg {
				res, err := runner.CreateRoot(ctx, p.root.Request, approval)
				return madeMsg{seq: seq, step: stepRoot, root: res, err: err}
			},
			func(seq int, err error) tea.Msg {
				return madeMsg{seq: seq, step: stepRoot, err: err, shown: true}
			})
	}
	return m.start(opSign,
		func(ctx context.Context, seq int) tea.Msg {
			res, err := runner.SignCSR(ctx, p.sign.Request, approval)
			return madeMsg{seq: seq, step: stepSign, sign: res, err: err}
		},
		func(seq int, err error) tea.Msg {
			return madeMsg{seq: seq, step: stepSign, err: err, shown: true}
		})
}

// decline leaves the prompt without the word: nothing is signed. The
// form comes back, or, when the request of Issue exists already, what was
// made is shown.
func (m Model) decline() (kit.Workspace, tea.Cmd) {
	if !m.made.empty() {
		m.pending, m.follow = pending{}, nil
		m.made.note, m.stage, m.scroll = unsignedText, stageResult, 0
		return m, nil
	}
	return m.open(m.action, true)
}

// finished takes the result of an operation in which a key signed.
func (m Model) finished(msg madeMsg) (kit.Workspace, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	m.pending = pending{}

	nothing := msg.csr == nil && msg.root == nil && msg.sign == nil
	if nothing && m.made.empty() {
		m.follow = nil
		m.failure, m.approved, m.stage, m.scroll = "", true, stageFailed, 0
		if msg.err != nil {
			m.failure = msg.err.Error()
		}
		return m, report(msg.err, msg.shown)
	}

	// something exists, whatever failed after it
	switch msg.step {
	case stepRequest:
		m.made.csr = msg.csr
	case stepRoot:
		m.made.root = msg.root
	default:
		m.made.sign = msg.sign
	}
	m.made.warnings = ops.Warnings(m.made.csr, m.made.root, m.made.sign)
	var cmds []tea.Cmd
	if m.remembered() {
		cmds = append(cmds, m.save)
	}
	if msg.err != nil {
		m.follow = nil
		m.made.failure = msg.err.Error()
		if nothing {
			m.made.note = unsignedText
		}
		m.stage, m.scroll = stageResult, 0
		return m, tea.Batch(append(cmds, report(msg.err, msg.shown))...)
	}
	if msg.step == stepRequest && m.follow != nil {
		// Issue: the signature of the request follows, with its own approval
		follow := *m.follow
		m.follow = nil
		m, cmd := m.reviewSign(follow)
		return m, tea.Batch(append(cmds, cmd)...)
	}
	m.stage, m.scroll = stageResult, 0
	return m, tea.Batch(cmds...)
}

// remembered keeps the files that were written as the ones used last: the
// request for a signature, the certificate for the next one below it. It
// reports whether there was one.
func (m Model) remembered() bool {
	var found bool
	use := func(kind state.Kind, path string) {
		if path != "" {
			m.store.Use(kind, path)
			found = true
		}
	}
	if r := m.made.csr; r != nil {
		use(state.KindRequest, r.RequestFile)
	}
	if r := m.made.root; r != nil {
		use(state.KindCertificate, r.CertificateFile)
	}
	if r := m.made.sign; r != nil {
		use(state.KindCertificate, r.CertificateFile)
	}
	return found
}

// pressed handles a key outside a form.
func (m Model) pressed(press tea.KeyPressMsg) (kit.Workspace, tea.Cmd) {
	if m.busy != "" {
		// the operation still returns, and its result is shown
		if key.Matches(press, cancelKey) {
			return m, kit.CancelOperation()
		}
		return m, nil
	}
	switch m.stage {
	case stageApprove:
		if m.pending.empty() {
			return m, nil
		}
		if m.scrolls(press) {
			m.scroll = m.scrolled(press)
			return m, nil
		}
		var cmd tea.Cmd
		m.prompt, cmd = m.prompt.Update(press)
		return m, cmd

	case stageFailed:
		if key.Matches(press, formKey) {
			return m.open(m.action, true)
		}
		m.scroll = m.scrolled(press)
		return m, nil

	case stageResult:
		if key.Matches(press, doneKey) {
			return m.leave(), nil
		}
		m.scroll = m.scrolled(press)
		return m, nil
	}

	switch {
	case key.Matches(press, openKey):
		if len(m.infos) == 0 {
			return m, kit.Notify(noProviderText)
		}
		return m.open(menu[m.cursor].action, false)
	case key.Matches(press, upKey):
		m.cursor--
	case key.Matches(press, downKey):
		m.cursor++
	case key.Matches(press, homeKey):
		m.cursor = 0
	case key.Matches(press, endKey):
		m.cursor = len(menu) - 1
	}
	m.cursor = max(min(m.cursor, len(menu)-1), 0)
	return m, nil
}

// scrolls reports whether a key moves the text of a page.
func (m Model) scrolls(press tea.KeyPressMsg) bool {
	return key.Matches(press, upKey, downKey, pageUpKey, pageDownKey, homeKey, endKey)
}

// scrolled returns the first line of a review or a result after a key
// that moves it.
func (m Model) scrolled(press tea.KeyPressMsg) int {
	lines := len(m.lines(m.width))
	window := m.window(m.width, m.height)
	top := m.scroll
	switch {
	case key.Matches(press, upKey):
		top--
	case key.Matches(press, downKey):
		top++
	case key.Matches(press, pageUpKey):
		top -= window
	case key.Matches(press, pageDownKey):
		top += window
	case key.Matches(press, homeKey):
		top = 0
	case key.Matches(press, endKey):
		top = lines
	}
	return max(min(top, lines-window), 0)
}

// Typing reports whether keys are text now: the word of an approval or a
// field of a form is typed.
func (m Model) Typing() bool {
	switch m.stage {
	case stageForm:
		return m.form.Typing()
	case stageApprove:
		return m.busy == "" && !m.pending.empty()
	}
	return false
}

// Modal reports whether a form is shown: tab and shift+tab move between
// its fields.
func (m Model) Modal() bool {
	return m.stage == stageForm
}

// Keys are the keys of the workspace in its state.
func (m Model) Keys() []key.Binding {
	if m.stage == stageForm {
		return m.form.Keys()
	}
	if m.busy != "" {
		return []key.Binding{cancelKey}
	}
	// the most important first: the footer shows what fits
	switch m.stage {
	case stageApprove:
		if m.pending.empty() {
			return nil
		}
		return append(m.prompt.Keys(), scrollKey, pageUpKey)
	case stageFailed:
		return []key.Binding{formKey, scrollKey}
	case stageResult:
		return []key.Binding{doneKey, scrollKey, pageUpKey}
	}
	return []key.Binding{openKey, upKey}
}

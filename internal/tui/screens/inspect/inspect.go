package inspect

import (
	"cmp"
	"context"
	"crypto/x509"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The IDs of the browser and of the forms of this workspace.
const (
	browseID   = "inspect/browse"
	filterID   = "inspect/filter"
	validateID = "inspect/validate"
	issuerID   = "inspect/issuer"
	caID       = "inspect/ca"
	saveID     = "inspect/save"
)

// The titles of the operations, for the header and the log.
const (
	opValidate  = "Validate the certificate"
	opFetchCRL  = "Fetch the CRL"
	opFetchOCSP = "Ask the OCSP responder"
)

// title is the name of the workspace.
const title = "Inspect"

// maxPaste is the largest text that is taken from a paste, in bytes. A
// larger one is a file.
const maxPaste = 1 << 20

// previewLines is the number of lines of a file the preview keeps.
const previewLines = 200

// The texts of notices.
const (
	pasteTooLarge = "The pasted text is larger than 1 MiB. Save it to a file and open the file."
	noCRLText     = "The certificate names no CRL distribution point."
	noOCSPText    = "The certificate names no OCSP responder."
	// busyText is said when another workspace hands over a file and the
	// workspace does not take it
	busyText = "Inspect is reading a file, running an operation or asking a question: finish it, then open the file again."
)

// stage is what the workspace shows.
type stage int

const (
	// stageBrowse is the folder, with the kind of every file.
	stageBrowse stage = iota
	// stagePaste waits for a text to be pasted.
	stagePaste
	// stageView shows a certificate, a request, a CRL or a response.
	stageView
	// stageForm is one of the forms: the filter, the validation, a file
	// that is needed, where to save.
	stageForm
	// stageConfirm shows the addresses of a fetch before it is started.
	stageConfirm
	// stageResult shows what a validation or a fetch returned.
	stageResult
)

var (
	pasteKey      = key.NewBinding(key.WithKeys("p"), key.WithHelp("p", "paste"))
	validateKey   = key.NewBinding(key.WithKeys("v"), key.WithHelp("v", "validate"))
	crlKey        = key.NewBinding(key.WithKeys("c"), key.WithHelp("c", "fetch CRL"))
	ocspKey       = key.NewBinding(key.WithKeys("o"), key.WithHelp("o", "ask OCSP"))
	saveKey       = key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "save"))
	filterKey     = key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "filter"))
	extensionsKey = key.NewBinding(key.WithKeys("x"), key.WithHelp("x", "extensions"))
	issuerKey     = key.NewBinding(key.WithKeys("i"), key.WithHelp("i", "issuer"))
	previousKey   = key.NewBinding(key.WithKeys("left"), key.WithHelp("left/right", "certificate"))
	nextKey       = key.NewBinding(key.WithKeys("right"))
	leaveKey      = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back"))
	cancelKey     = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "cancel"))
	fetchKey      = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "ask these addresses"))
	allKey        = key.NewBinding(key.WithKeys("a"), key.WithHelp("a", "every certificate"))
)

// Options are what the workspace works with.
type Options struct {
	// Store has the folders that were used last, and the timeout and the
	// proxy of a request.
	Store *state.Store
	// Runner runs the operations.
	Runner *ops.Runner
	// Dir is the folder the run works in, when the program was given one:
	// the browser starts there.
	Dir string
}

// options are the choices of a view: what cert info and ocsp info take
// besides their input.
type options struct {
	// within and current are the filter of a list of certificates.
	within  string
	current bool
	// extensions shows every extension of a certificate.
	extensions bool
	// issuer is the file an OCSP response is verified with.
	issuer string
}

// openMsg is a file another workspace hands over (Open).
type openMsg struct {
	path string
}

// Open returns the command that opens a file in the Inspect workspace, as
// another workspace hands it over: the Ceremony workspace with a
// certificate of a rehearsal. The file is read as a picked one, and the
// view of the workspace takes its place. The workspace does not take it
// while it reads a file, runs an operation, or shows a form or a question:
// it says so.
func Open(path string) tea.Cmd {
	return kit.Show(title, openMsg{path: path})
}

// openedMsg is the view of an input that was read.
type openedMsg struct {
	seq     int
	input   ops.Input
	options options
	result  *ops.InspectResult
	err     error
}

// previewMsg is what the preview shows of the file under the cursor.
type previewMsg struct {
	seq   int
	path  string
	lines []string
	// problem says why there is no text.
	problem string
}

// validatedMsg is the result of a validation.
type validatedMsg struct {
	seq    int
	result *ops.ValidateCertResult
	err    error
	// shown says that the footer has the error already.
	shown bool
}

// crlMsg is the result of fetching CRLs.
type crlMsg struct {
	seq    int
	result *ops.FetchCRLResult
	err    error
	shown  bool
}

// ocspMsg is the result of asking the OCSP responders.
type ocspMsg struct {
	seq    int
	result *ops.FetchOCSPResult
	err    error
	shown  bool
}

// writtenMsg is the result of saving files. It is always said: the files
// are written whatever the workspace shows by then.
type writtenMsg struct {
	result *ops.SaveResult
	err    error
}

// savedMsg is the result of writing the state file.
type savedMsg struct {
	err error
}

// fetch is a fetch that waits for its confirmation.
type fetch struct {
	// ocsp says which of the two requests is the one.
	ocsp    bool
	crl     ops.FetchCRLRequest
	answers ops.FetchOCSPRequest
}

// targets are the addresses the fetch asks.
func (f fetch) targets() []ops.FetchTarget {
	if f.ocsp {
		return f.answers.Targets()
	}
	return f.crl.Targets()
}

// preview is what is shown of the file under the cursor of the browser.
type preview struct {
	path string
	info kit.FileInfo
	// seq is the number of the last read; the result of another one is
	// late. loading is set while it runs.
	seq     int
	loading bool
	lines   []string
	problem string
}

// Model is the Inspect workspace.
type Model struct {
	theme  kit.Theme
	store  *state.Store
	runner *ops.Runner
	width  int
	height int
	// base is the folder the run works in.
	base string

	stage stage
	// browser lists the folder; started says that it has read one.
	browser kit.Browser
	started bool
	preview preview

	// seq is the number of the last read or operation of the workspace;
	// the result of another one is late. reading is set while a file is
	// read, and busy is the title of an operation while it runs.
	seq     int
	reading bool
	busy    string

	// input is what the view shows, options the choices it was read
	// with, and result the view.
	input   ops.Input
	options options
	result  *ops.InspectResult
	// branches are the certificates of the view as a tree, and cursor is
	// the one whose text is shown.
	branches []ops.Branch
	cursor   int
	viewer   kit.Viewer

	// form is the form that is shown, formID its ID, and back the stage
	// a form, a question or a result returns to.
	form   form.Model
	formID string
	back   stage
	// kept are the values the form of the validation had last.
	kept form.Values

	// asked is the fetch that waits for its confirmation.
	asked fetch

	// outcome is the head of the result page, and report its text.
	outcome outcome
	report  kit.Viewer
	// saving are the documents the save form writes, and named says that
	// the form asks for the name of the one there is.
	saving []ops.Document
	named  bool
	// folder is the folder files were saved to last in this run.
	folder string

	// warned is set when the operator was told that the state is not
	// saved.
	warned bool
}

// New returns the Inspect workspace. No folder is read until the
// workspace is shown.
func New(theme kit.Theme, opts Options) Model {
	return Model{
		theme:  theme,
		store:  opts.Store,
		runner: opts.Runner,
		base:   opts.Dir,
		viewer: kit.NewViewer(theme),
		report: kit.NewViewer(theme),
	}
}

// Title is the name of the workspace.
func (m Model) Title() string {
	return title
}

// Init does nothing: the folder is listed when the workspace is shown.
func (m Model) Init() tea.Cmd {
	return nil
}

// save writes the state file.
func (m Model) save() tea.Msg {
	return savedMsg{err: m.store.Save()}
}

// inspected are the kinds of files the workspace shows.
var inspected = []filekind.Kind{filekind.Certificate, filekind.Request, filekind.CRL, filekind.OCSP}

// kinds has, for a kind of file, the kind its path is remembered as.
var kinds = map[filekind.Kind]state.Kind{
	filekind.Certificate: state.KindCertificate,
	filekind.Request:     state.KindRequest,
	filekind.CRL:         state.KindCRL,
	filekind.OCSP:        state.KindOCSP,
}

// describer returns the function a browser looks at a file with: what the
// file is, and whether it is of a kind that is asked for.
func describer(wanted ...filekind.Kind) func(path string) kit.FileInfo {
	return func(path string) kit.FileInfo {
		info := filekind.Describe(path)
		return kit.FileInfo{
			ID:      string(info.Kind),
			Kind:    info.Kind.String(),
			Summary: info.Summary,
			Wanted:  slices.Contains(wanted, info.Kind),
		}
	}
}

// browse returns the workspace with a browser in a folder, and the
// command that lists it.
func (m Model) browse(dir string) (Model, tea.Cmd) {
	m.browser = kit.NewBrowser(m.theme, kit.BrowserOptions{
		ID:       browseID,
		Title:    "Look at a certificate, a request, a CRL or an OCSP response",
		Dir:      dir,
		Fixed:    true,
		ShowAll:  true,
		Describe: describer(inspected...),
	})
	m.started = true
	m.preview = preview{seq: m.preview.seq}
	return m, m.browser.Init()
}

// open starts reading an input with the choices of a view.
func (m Model) open(input ops.Input, opts options) (Model, tea.Cmd) {
	m.seq++
	m.reading = true
	seq, runner := m.seq, m.runner
	req := ops.InspectRequest{
		In:         input,
		NotAfter:   opts.within,
		NoExpired:  opts.current,
		Extensions: opts.extensions,
		Issuer:     opts.issuer,
	}
	return m, func() tea.Msg {
		result, err := runner.Inspect(context.Background(), &req)
		return openedMsg{seq: seq, input: input, options: opts, result: result, err: err}
	}
}

// pastedLines gives a pasted text the line ends of a file.
var pastedLines = strings.NewReplacer("\r\n", "\n", "\r", "\n")

// pasted takes a text that was pasted as the input of a view.
func (m Model) pasted(text string) (Model, tea.Cmd) {
	if len(text) > maxPaste {
		return m, func() tea.Msg { return kit.NoticeMsg{Text: pasteTooLarge, Error: true} }
	}
	if strings.TrimSpace(text) == "" {
		return m, nil
	}
	// a terminal ends the lines of a paste with a carriage return, which
	// is not a line end of PEM
	return m.open(ops.Input{Text: pastedLines.Replace(text)}, options{})
}

// previewed starts the read for the preview of the entry the cursor of
// the browser is on, when it is another one than the preview has.
func (m Model) previewed() (Model, tea.Cmd) {
	if m.stage != stageBrowse || !m.started || m.width < previewWidth {
		return m, nil
	}
	path, info, ok := m.browser.Selected()
	if !ok {
		path = ""
	}
	if path == m.preview.path {
		return m, nil
	}
	m.preview = preview{path: path, info: info, seq: m.preview.seq + 1}
	if !slices.Contains(inspected, filekind.Kind(info.ID)) {
		return m, nil
	}
	m.preview.loading = true
	seq, runner := m.preview.seq, m.runner
	return m, func() tea.Msg {
		// a preview does not read a large file
		result, err := runner.Inspect(context.Background(), &ops.InspectRequest{
			In:    ops.Input{Path: path},
			Limit: filekind.MaxRead,
		})
		msg := previewMsg{seq: seq, path: path}
		switch {
		case errors.Is(err, ops.ErrTooLarge):
			msg.problem = "The file is larger than 1 MiB: enter reads it."
		case err != nil:
			msg.problem = err.Error()
		default:
			lines := strings.Split(strings.ReplaceAll(kit.Sanitize(result.Text()), "\t", "    "), "\n")
			msg.lines = lines[:min(len(lines), previewLines)]
		}
		return msg
	}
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

// network returns the proxy and the timeout of a request: the settings of
// About.
func (m Model) network() (proxy string, timeout time.Duration) {
	settings := m.store.Settings()
	return settings.Proxy, ops.SettingTimeout(settings.HTTPTimeout)
}

// selected is the certificate whose text is shown, and whether the view
// has one.
func (m Model) selected() (ops.Certificate, bool) {
	if m.result == nil || m.result.Certs == nil || m.cursor >= len(m.branches) {
		return ops.Certificate{}, false
	}
	return m.result.Certs.Certs[m.branches[m.cursor].Index], true
}

// chain returns the certificates of the view with the selected one first:
// what a validation and a fetch work on.
func (m Model) chain(first *x509.Certificate) []*x509.Certificate {
	out := []*x509.Certificate{first}
	for _, c := range m.result.Certs.All {
		if !c.Equal(first) {
			out = append(out, c)
		}
	}
	return out
}

// Update handles a message.
func (m Model) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	m, cmd := m.update(msg)
	// the windows of the texts follow the size and what is above them
	m.viewer = m.viewer.WithSize(m.width, m.viewHeight())
	m.report = m.report.WithSize(m.width, m.reportHeight())
	return m, cmd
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
		return m.previewed()

	case kit.WorkDirMsg:
		if msg.Dir == "" || msg.Dir == m.base {
			return m, nil
		}
		m.base = msg.Dir
		if !m.started {
			return m, nil
		}
		// the folder the run works in is the one that is looked at
		return m.browse(msg.Dir)

	case kit.ShownMsg:
		if m.started {
			return m, nil
		}
		return m.browse(cmp.Or(m.base, m.store.Folder(state.KindFolder)))

	case savedMsg:
		if msg.err == nil || m.warned {
			return m, nil
		}
		m.warned = true
		return m, kit.NotifyError(msg.err)

	case openedMsg:
		return m.opened(msg)

	case openMsg:
		if m.busy != "" || m.reading || m.stage == stageForm || m.stage == stageConfirm {
			return m, kit.Notify(busyText)
		}
		return m.open(ops.Input{Path: msg.path}, options{})

	case previewMsg:
		if msg.seq == m.preview.seq && msg.path == m.preview.path {
			m.preview.loading = false
			m.preview.lines, m.preview.problem = msg.lines, msg.problem
		}
		return m, nil

	case validatedMsg:
		if msg.seq != m.seq {
			return m, nil
		}
		m.busy = ""
		if msg.shown {
			return m, nil
		}
		if msg.err != nil {
			return m.resulted(failure("The certificate is NOT verified", msg.err)), nil
		}
		return m.resulted(validation(msg.result)), nil

	case crlMsg:
		if msg.seq != m.seq {
			return m, nil
		}
		m.busy = ""
		if msg.shown {
			return m, nil
		}
		if msg.err != nil {
			return m.resulted(failure("No CRL was fetched", msg.err)), nil
		}
		return m.resulted(lists(msg.result)), nil

	case ocspMsg:
		if msg.seq != m.seq {
			return m, nil
		}
		m.busy = ""
		if msg.shown {
			return m, nil
		}
		if msg.err != nil {
			return m.resulted(failure("No OCSP responder gave a valid answer", msg.err)), nil
		}
		return m.resulted(answers(msg.result)), nil

	case writtenMsg:
		var cmds []tea.Cmd
		if msg.result != nil && len(msg.result.Files) > 0 {
			cmds = append(cmds, kit.Notify("Written: "+strings.Join(msg.result.Files, ", ")))
		}
		if msg.err != nil {
			// the error is the last word: it is what is left to do
			cmds = append(cmds, kit.NotifyError(msg.err))
		}
		return m, tea.Sequence(cmds...)

	case kit.PickedMsg:
		if msg.ID != browseID || m.stage != stageBrowse || m.reading {
			break
		}
		return m.open(ops.Input{Path: msg.Path}, options{})

	case form.SubmittedMsg:
		if m.stage != stageForm || msg.ID != m.formID {
			return m, nil
		}
		return m.submitted(msg)

	case form.CancelledMsg:
		if m.stage == stageForm && msg.ID == m.formID {
			m.stage = m.back
		}
		return m, nil
	}

	switch msg := msg.(type) {
	case tea.KeyPressMsg, tea.PasteMsg:
		return m.typed(msg)
	}
	// the result of a command: of the form, or of the browser, which
	// reads its folder also while it is not on the screen
	var cmds []tea.Cmd
	if m.stage == stageForm {
		var cmd tea.Cmd
		m.form, cmd = m.form.Update(msg)
		cmds = append(cmds, cmd)
	}
	if m.started {
		var cmd, more tea.Cmd
		m.browser, cmd = m.browser.Update(msg)
		m, more = m.previewed()
		cmds = append(cmds, cmd, more)
	}
	return m, tea.Batch(cmds...)
}

// typed handles a key or a paste: it is for what the screen shows.
func (m Model) typed(msg tea.Msg) (Model, tea.Cmd) {
	switch m.stage {
	case stageForm:
		var cmd tea.Cmd
		m.form, cmd = m.form.Update(msg)
		return m, cmd

	case stageBrowse:
		return m.browsed(msg)
	}

	switch msg := msg.(type) {
	case tea.PasteMsg:
		switch {
		case m.reading || m.busy != "":
		case m.stage == stagePaste:
			return m.pasted(msg.Content)
		case m.stage == stageView:
			m.viewer = m.viewer.Update(msg)
		case m.stage == stageResult:
			m.report = m.report.Update(msg)
		}
	case tea.KeyPressMsg:
		return m.pressed(msg)
	}
	return m, nil
}

// browsed handles a key or a paste while the folder is shown.
func (m Model) browsed(msg tea.Msg) (Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.PasteMsg:
		// a location is pasted into its line, a text is looked at
		if !m.browser.Typing() && !m.reading {
			return m.pasted(msg.Content)
		}
	case tea.KeyPressMsg:
		switch {
		case m.reading:
			if key.Matches(msg, cancelKey) {
				// the file is still read, and its view is not shown
				m.seq++
				m.reading = false
			}
			return m, nil
		case !m.browser.Typing() && key.Matches(msg, pasteKey):
			m.stage = stagePaste
			return m, nil
		}
	}
	var cmd, more tea.Cmd
	m.browser, cmd = m.browser.Update(msg)
	m, more = m.previewed()
	return m, tea.Batch(cmd, more)
}

// opened takes the view of an input that was read.
func (m Model) opened(msg openedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.reading = false
	if msg.err != nil {
		// the view that is shown stays, with the choices it has
		return m, kit.NotifyError(msg.err)
	}
	again := m.stage == stageView && msg.input == m.input
	m.input, m.options, m.result = msg.input, msg.options, msg.result
	m.branches = nil
	if msg.result.Certs != nil {
		m.branches = msg.result.Certs.Tree()
	}
	if !again {
		// the first certificate of a file is the one the file is about:
		// the tree has it under its issuers
		m.cursor = max(slices.IndexFunc(m.branches, func(b ops.Branch) bool { return b.Index == 0 }), 0)
	}
	m.cursor = max(min(m.cursor, len(m.branches)-1), 0)
	m.stage = stageView
	m.viewer = m.viewer.WithText(m.text())
	if again || msg.input.Path == "" {
		return m, nil
	}
	// the file and its folder are where the next browser starts
	m.store.Use(kinds[msg.result.Kind], msg.input.Path)
	m.store.SetFolder(state.KindFolder, filepath.Dir(msg.input.Path))
	return m, m.save
}

// text is the text the view shows: the certificate under the cursor, or
// the whole of another kind.
func (m Model) text() string {
	if m.result == nil {
		return ""
	}
	if m.result.Certs != nil {
		c, _ := m.selected()
		return c.Text
	}
	return m.result.Text()
}

// resulted shows the result of a validation or a fetch.
func (m Model) resulted(head outcome, text string) Model {
	m.outcome = head
	m.report = m.report.WithText(text)
	m.stage, m.back = stageResult, stageView
	return m
}

// submitted takes the values of a form.
func (m Model) submitted(msg form.SubmittedMsg) (Model, tea.Cmd) {
	m.stage = m.back
	switch msg.ID {
	case filterID:
		opts := m.options
		opts.within, opts.current = msg.Values[fieldWithin], msg.Values[fieldExpired] == choiceYes
		return m.open(m.input, opts)

	case issuerID:
		opts := m.options
		opts.issuer = msg.Values[fieldIssuer]
		return m.open(m.input, opts)

	case validateID:
		c, ok := m.selected()
		if !ok {
			return m, nil
		}
		m.kept = msg.Values
		req := validateRequest(msg.Values, m.chain(c.Cert))
		req.Proxy, req.Timeout = m.network()
		runner := m.runner
		return m.start(opValidate,
			func(ctx context.Context, seq int) tea.Msg {
				result, err := runner.ValidateCert(ctx, &req)
				return validatedMsg{seq: seq, result: result, err: err}
			},
			func(seq int, err error) tea.Msg {
				return validatedMsg{seq: seq, err: err, shown: true}
			})

	case caID:
		m.asked.answers.CA = msg.Values[fieldIssuer]
		m.stage = stageConfirm
		return m, nil

	case saveID:
		req := saveRequest(msg.Values, m.saving, m.named)
		m.folder = req.Folder
		m.store.SetFolder(state.KindOutput, req.Folder)
		runner := m.runner
		return m, tea.Batch(m.save, func() tea.Msg {
			result, err := runner.Save(context.Background(), &req)
			return writtenMsg{result: result, err: err}
		})
	}
	return m, nil
}

// ask opens a form.
func (m Model) ask(f form.Model, id string) (Model, tea.Cmd) {
	m.form, m.formID = f, id
	m.back, m.stage = m.stage, stageForm
	return m, m.form.Init()
}

// pressed handles a key outside a form and the folder.
func (m Model) pressed(press tea.KeyPressMsg) (Model, tea.Cmd) {
	switch {
	case m.busy != "":
		// the operation still returns, and its result is shown
		if key.Matches(press, cancelKey) {
			return m, kit.CancelOperation()
		}
		return m, nil
	case m.reading:
		if key.Matches(press, cancelKey) {
			m.seq++
			m.reading = false
		}
		return m, nil
	}
	switch m.stage {
	case stagePaste:
		// every other key is text of a paste the terminal did not mark
		if key.Matches(press, leaveKey) {
			m.stage = stageBrowse
		}
		return m, nil

	case stageConfirm:
		return m.confirmed(press)

	case stageResult:
		switch {
		case m.report.Typing():
			m.report = m.report.Update(press)
		case key.Matches(press, leaveKey):
			m.stage, m.outcome = stageView, outcome{}
			m.report = m.report.WithText("")
		case key.Matches(press, saveKey) && len(m.outcome.docs) > 0:
			m.saving, m.named = m.outcome.docs, m.outcome.named
			return m.ask(m.saveForm(), saveID)
		default:
			m.report = m.report.Update(press)
		}
		return m, nil
	}
	return m.viewed(press)
}

// confirmed handles a key of the question before a fetch.
func (m Model) confirmed(press tea.KeyPressMsg) (Model, tea.Cmd) {
	switch {
	case key.Matches(press, cancelKey):
		m.stage, m.asked = stageView, fetch{}

	case key.Matches(press, allKey) && !m.asked.ocsp && len(m.asked.crl.Certs) > 1:
		m.asked.crl.All = !m.asked.crl.All

	case key.Matches(press, fetchKey):
		asked, runner := m.asked, m.runner
		if len(asked.targets()) == 0 {
			return m, nil
		}
		m.stage, m.asked = stageView, fetch{}
		proxy, timeout := m.network()
		if asked.ocsp {
			req := asked.answers
			req.Proxy, req.Timeout = proxy, timeout
			return m.start(opFetchOCSP,
				func(ctx context.Context, seq int) tea.Msg {
					result, err := runner.FetchOCSP(ctx, &req)
					return ocspMsg{seq: seq, result: result, err: err}
				},
				func(seq int, err error) tea.Msg {
					return ocspMsg{seq: seq, err: err, shown: true}
				})
		}
		req := asked.crl
		req.Proxy, req.Timeout = proxy, timeout
		return m.start(opFetchCRL,
			func(ctx context.Context, seq int) tea.Msg {
				result, err := runner.FetchCRL(ctx, &req)
				return crlMsg{seq: seq, result: result, err: err}
			},
			func(seq int, err error) tea.Msg {
				return crlMsg{seq: seq, err: err, shown: true}
			})
	}
	return m, nil
}

// viewed handles a key of a view.
func (m Model) viewed(press tea.KeyPressMsg) (Model, tea.Cmd) {
	if m.viewer.Typing() {
		m.viewer = m.viewer.Update(press)
		return m, nil
	}
	if key.Matches(press, leaveKey) {
		// what was pasted goes with its view
		m.stage, m.result, m.branches, m.cursor = stageBrowse, nil, nil, 0
		m.input, m.options = ops.Input{}, options{}
		m.viewer = m.viewer.WithText("")
		return m, nil
	}
	switch {
	case m.result == nil:
	case m.result.OCSP != nil && key.Matches(press, issuerKey):
		return m.ask(m.issuerForm(), issuerID)
	case m.result.Certs != nil:
		if m, cmd, ok := m.certificate(press); ok {
			return m, cmd
		}
	}
	m.viewer = m.viewer.Update(press)
	return m, nil
}

// certificate handles a key of a view of certificates; false when the key
// is not one of them.
func (m Model) certificate(press tea.KeyPressMsg) (Model, tea.Cmd, bool) {
	switch {
	case key.Matches(press, filterKey):
		m, cmd := m.ask(m.filterForm(), filterID)
		return m, cmd, true

	case key.Matches(press, extensionsKey):
		opts := m.options
		opts.extensions = !opts.extensions
		m, cmd := m.open(m.input, opts)
		return m, cmd, true
	}
	c, ok := m.selected()
	if !ok {
		return m, nil, false
	}
	switch {
	case key.Matches(press, previousKey), key.Matches(press, nextKey):
		step := 1
		if key.Matches(press, previousKey) {
			step = -1
		}
		if cursor := max(min(m.cursor+step, len(m.branches)-1), 0); cursor != m.cursor {
			m.cursor = cursor
			m.viewer = m.viewer.WithText(m.text())
		}

	case key.Matches(press, validateKey):
		m, cmd := m.ask(m.validateForm(c), validateID)
		return m, cmd, true

	case key.Matches(press, saveKey):
		m.saving, m.named = []ops.Document{m.result.Certs.Document}, true
		m, cmd := m.ask(m.saveForm(), saveID)
		return m, cmd, true

	case key.Matches(press, crlKey):
		m.asked = fetch{crl: ops.FetchCRLRequest{Certs: m.chain(c.Cert)}}
		if len(m.asked.targets()) == 0 {
			return m, kit.Notify(noCRLText), true
		}
		m.stage = stageConfirm

	case key.Matches(press, ocspKey):
		m.asked = fetch{
			ocsp: true,
			answers: ops.FetchOCSPRequest{
				Cert:  c.Cert,
				Chain: m.result.Certs.All,
			},
		}
		if len(m.asked.targets()) == 0 {
			return m, kit.Notify(noOCSPText), true
		}
		if !m.asked.answers.HasIssuer() {
			// the answer is checked with the certificate of the issuer
			m, cmd := m.ask(m.caForm(c), caID)
			return m, cmd, true
		}
		m.stage = stageConfirm

	default:
		return m, nil, false
	}
	return m, nil, true
}

// Typing reports whether keys are text now: a field of a form, a line of
// the browser or a search is typed in, or a paste is waited for.
func (m Model) Typing() bool {
	switch m.stage {
	case stageBrowse:
		return m.browser.Typing()
	case stagePaste:
		return true
	case stageView:
		return m.viewer.Typing()
	case stageResult:
		return m.report.Typing()
	case stageForm:
		return m.form.Typing()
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
	switch {
	case m.stage == stageForm:
		return m.form.Keys()
	case m.busy != "" || m.reading:
		return []key.Binding{cancelKey}
	}
	// the most important first: the footer shows what fits
	switch m.stage {
	case stageBrowse:
		if !m.started {
			return nil
		}
		keys := m.browser.Keys()
		if m.browser.Typing() {
			return keys
		}
		// after the key that opens
		return slices.Insert(slices.Clone(keys), 1, pasteKey)

	case stagePaste:
		return []key.Binding{leaveKey}

	case stageConfirm:
		keys := []key.Binding{fetchKey}
		if !m.asked.ocsp && len(m.asked.crl.Certs) > 1 {
			keys = append(keys, allKey)
		}
		return append(keys, cancelKey)

	case stageResult:
		if m.report.Typing() {
			return m.report.Keys()
		}
		var keys []key.Binding
		if len(m.outcome.docs) > 0 {
			keys = append(keys, saveKey)
		}
		return append(append(keys, leaveKey), m.report.Keys()...)
	}

	if m.viewer.Typing() {
		return m.viewer.Keys()
	}
	var keys []key.Binding
	switch {
	case m.result == nil:
	case m.result.OCSP != nil:
		keys = append(keys, issuerKey)
	case m.result.Certs != nil:
		if _, ok := m.selected(); ok {
			keys = append(keys, validateKey, crlKey, ocspKey, saveKey)
		}
		keys = append(keys, filterKey, extensionsKey)
		if len(m.branches) > 1 {
			keys = append(keys, previousKey)
		}
	}
	return append(append(keys, leaveKey), m.viewer.Keys()...)
}

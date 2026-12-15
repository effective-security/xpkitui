package profiles

import (
	"bytes"
	"cmp"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/textarea"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The IDs of the browser and of the forms of this workspace.
const (
	browseID  = "profiles/browse"
	csrFormID = "profiles/csr"
	caFormID  = "profiles/ca"
	previewID = "profiles/preview"
)

// title is the name of the workspace.
const title = "Profiles"

// opPreview is the title of the preview, for the header and the log.
const opPreview = "Preview the certificate"

// pageLines is how far pgup and pgdn move a text.
const pageLines = 10

// The texts of notices.
const (
	noEditorText   = "No editor is set: set VISUAL or EDITOR in the environment and start again, or change the text with t."
	notTextText    = "The file has tabs or characters that are not text: its text is not changed here. Change its fields (e), or use your editor (ctrl+e)."
	nothingToSave  = "The file is as it was read: there is nothing to save."
	unsavedText    = "The changes are not saved. esc again leaves them; s saves."
	rewrittenText  = "The change could not be made in the text of the file: it is written from its structure. s shows the difference."
	notChangedText = "The form changed nothing."
	tooLargeText   = "The file has more lines than the text area takes. Change its fields (e), or use your editor (ctrl+e)."
	// the texts of a file another workspace hands over and that is not
	// opened
	busyText         = "Profiles is reading a file or running an operation: open the file again when it is done."
	openFormText     = "Profiles has a form, a text or a save open: finish it or leave it with esc, then open the file again."
	unsavedOtherText = "Profiles has changes that are not saved: save them (s) or leave them (esc), then open the file again."
)

// stage is what the workspace shows.
type stage int

const (
	// stageBrowse is the folder, with the kind of every file.
	stageBrowse stage = iota
	// stageFile is the open file: its findings over its text.
	stageFile
	// stageProfile is the list of the certificate profiles of a CA
	// configuration, to choose the one the form changes.
	stageProfile
	// stageForm is a form: the fields of a profile, or the preview.
	stageForm
	// stageSource is the text of the file in a text area.
	stageSource
	// stageSave shows the difference to the file before it is written.
	stageSave
	// stagePreview shows the certificate of a preview.
	stagePreview
)

var (
	editKey    = key.NewBinding(key.WithKeys("e"), key.WithHelp("e", "edit fields"))
	textKey    = key.NewBinding(key.WithKeys("t"), key.WithHelp("t", "edit text"))
	editorKey  = key.NewBinding(key.WithKeys("ctrl+e"), key.WithHelp("ctrl+e", "your editor"))
	previewKey = key.NewBinding(key.WithKeys("p"), key.WithHelp("p", "preview"))
	saveKey    = key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "save"))
	useKey     = key.NewBinding(key.WithKeys("u"), key.WithHelp("u", "used for"))
	kindKey    = key.NewBinding(key.WithKeys("k"), key.WithHelp("k", "kind of file"))
	reloadKey  = key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "read again"))
	moveKey    = key.NewBinding(key.WithKeys("up", "down"), key.WithHelp("up/down", "finding"))
	scrollKey  = key.NewBinding(key.WithKeys("pgup", "pgdown"), key.WithHelp("pgup/pgdn", "scroll"))
	backKey    = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back"))
	cancelKey  = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "cancel"))
	doneKey    = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "done"))
	chooseKey  = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "choose"))
	writeKey   = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "write the file"))
	listKey    = key.NewBinding(key.WithKeys("up", "down"), key.WithHelp("up/down", "move"))
)

// Options are what the workspace works with.
type Options struct {
	// Store has the files and the folders that were used last.
	Store *state.Store
	// Runner prints the certificate of a preview.
	Runner *ops.Runner
	// Dir is the folder the run works in, when the program was given one:
	// the browser starts there.
	Dir string
	// Editor is the command of the editor of the operator, the value of
	// VISUAL or EDITOR: a program and its arguments. Empty when none is
	// set.
	Editor string
	// ReadOnly says why a file must not be changed, or nothing: a file an
	// open ceremony session depends on is not. It is called in a command.
	ReadOnly func(path string) string
	// Exec runs the editor in the terminal and gives done its error:
	// tea.ExecProcess, when it is nil.
	Exec func(cmd *exec.Cmd, done func(error) tea.Msg) tea.Cmd
}

// checked is the result of the check of a content.
type checked struct {
	csr      *pkiconf.CSRProfileReport
	ca       *pkiconf.CAConfigReport
	findings pkiconf.Findings
}

// openedMsg is a file that was read and checked.
type openedMsg struct {
	seq int
	// line is the line whose finding is chosen; 0 for none.
	line int
	// use is what the file was checked for.
	use  pkiconf.Use
	path string
	kind filekind.Kind
	// known says that the content of the file told its kind, and sure that
	// the content or the workspace that handed the file over did.
	known    bool
	sure     bool
	data     []byte
	readOnly string
	checked  checked
	err      error
}

// checkedMsg is the check of the content in memory.
type checkedMsg struct {
	seq     int
	checked checked
}

// editedMsg is the content after the changes of a form.
type editedMsg struct {
	seq     int
	edited  *pkiconf.Edited
	checked checked
	err     error
}

// copiedMsg is the copy of the content the editor of the operator gets.
type copiedMsg struct {
	seq  int
	file string
	err  error
}

// ranMsg says that the editor of the operator has ended.
type ranMsg struct {
	seq  int
	file string
	err  error
}

// returnedMsg is what the editor left in the copy.
type returnedMsg struct {
	seq     int
	data    []byte
	checked checked
	err     error
}

// diffMsg is the difference between the file and the content in memory.
type diffMsg struct {
	seq    int
	edited *pkiconf.Edited
}

// writtenMsg is the result of a save.
type writtenMsg struct {
	seq     int
	content []byte
	err     error
}

// previewedMsg is the certificate of a preview.
type previewedMsg struct {
	seq      int
	text     string
	findings pkiconf.Findings
	err      error
}

// openMsg is a file another workspace hands over (Open).
type openMsg struct {
	path string
	// kind is what the file is when its content does not tell; sure says
	// that it is nothing else, whatever the content is.
	kind filekind.Kind
	sure bool
	line int
	use  pkiconf.Use
}

// Open returns the command that opens a file in the Profiles
// workspace, as another workspace hands it over: the Ceremony workspace
// with a CSR profile or the CA configuration of a plan. kind is what the
// file is, which a file that is broken does not tell. line is the line to
// show, of a finding or of a certificate profile, 0 for none, and use what the certificate of a
// CSR profile is for, which the rules of a CA and of a root need. The
// workspace does not take it while it has changes that are not saved, a
// form or a text open, or something running: it says so.
func Open(path string, kind filekind.Kind, line int, use pkiconf.Use) tea.Cmd {
	return kit.Show(title, openMsg{
		path: path,
		kind: kind,
		sure: true,
		line: line,
		use:  use,
	})
}

// savedMsg is the result of writing the state file.
type savedMsg struct {
	err error
}

// Model is the Profiles workspace.
type Model struct {
	theme    kit.Theme
	store    *state.Store
	runner   *ops.Runner
	editor   string
	readOnly func(path string) string
	exec     func(cmd *exec.Cmd, done func(error) tea.Msg) tea.Cmd
	width    int
	height   int
	// base is the folder the run works in.
	base string

	stage stage
	// browser lists the folder; started says that it has read one.
	browser kit.Browser
	started bool

	// seq is the number of the last thing the workspace started; the
	// result of another one is late. reading is set while a file is read
	// or changed, and busy is the title of an operation while it runs.
	seq     int
	reading bool
	busy    string

	// path is the open file, kind what it is, disk its content when it
	// was read or written last, and content what the workspace has made
	// of it. locked is why the file is not changed here.
	path string
	kind filekind.Kind
	// sure says that the kind is not the choice of the operator: the
	// content of the file told it, or the workspace that handed it over.
	sure    bool
	disk    []byte
	content []byte
	locked  string
	// use is what the certificate of a CSR profile is for, which some
	// rules of the check need.
	use pkiconf.Use
	// checked is the check of content; cursor is the finding that is
	// chosen, and top the first line of the text that is shown.
	checked checked
	cursor  int
	top     int
	// asked is the line another workspace asked for, until a finding is
	// chosen; 0 for none.
	asked int
	// rewritten says that a change was written from the structure of the
	// file, and leaving that esc was pressed once on unsaved changes.
	rewritten bool
	leaving   bool

	// names are the certificate profiles of the list, and choice the one
	// under its cursor.
	names  []string
	choice int

	// form is the form that is shown, formID its ID, and fields the
	// values it started with.
	form   form.Model
	formID string
	fields form.Values
	// profile is the certificate profile the form changes.
	profile string

	// area is the text area of the source view.
	area textarea.Model

	// edited is the difference a save shows, and scroll its first line.
	edited *pkiconf.Edited
	scroll int

	// preview is the text of the certificate of a preview, and noted
	// what the check says about the profiles together.
	preview kit.Viewer
	noted   pkiconf.Findings

	// warned is set when the operator was told that the state is not
	// saved.
	warned bool
}

// New returns the Profiles workspace. No folder is read until the
// workspace is shown.
func New(theme kit.Theme, opts Options) Model {
	run := opts.Exec
	if run == nil {
		run = func(cmd *exec.Cmd, done func(error) tea.Msg) tea.Cmd {
			return tea.ExecProcess(cmd, done)
		}
	}
	return Model{
		theme:    theme,
		store:    opts.Store,
		runner:   opts.Runner,
		editor:   opts.Editor,
		readOnly: opts.ReadOnly,
		exec:     run,
		base:     opts.Dir,
		preview:  kit.NewViewer(theme),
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

// kinds has, for a kind of file, the kind its path is remembered as.
var kinds = map[filekind.Kind]state.Kind{
	filekind.CSRProfile: state.KindCSRProfile,
	filekind.CAConfig:   state.KindCAConfig,
}

// The endings of the names of files that may be a profile the check of
// their content does not recognize: one that is not valid YAML is such a
// file.
var textEndings = []string{".yaml", ".yml", ".json"}

// describe says what a file is and whether it is opened here: a CSR
// profile, a CA configuration, and a YAML or JSON file that is nothing
// else, which is opened as a CSR profile.
func describe(path string) kit.FileInfo {
	info := filekind.Describe(path)
	_, wanted := kinds[info.Kind]
	if info.Kind == filekind.Unknown {
		wanted = slices.Contains(textEndings, strings.ToLower(filepath.Ext(path)))
	}
	return kit.FileInfo{
		ID:      string(info.Kind),
		Kind:    info.Kind.String(),
		Summary: info.Summary,
		Wanted:  wanted,
	}
}

// only returns the function a browser of a form looks at a file with: the
// file is picked when it is of the kind.
func only(kind filekind.Kind) func(path string) kit.FileInfo {
	return func(path string) kit.FileInfo {
		info := filekind.Describe(path)
		return kit.FileInfo{
			ID:      string(info.Kind),
			Kind:    info.Kind.String(),
			Summary: info.Summary,
			Wanted:  info.Kind == kind,
		}
	}
}

// browse returns the workspace with a browser in a folder, and the
// command that lists it.
func (m Model) browse(dir string) (Model, tea.Cmd) {
	m.browser = kit.NewBrowser(m.theme, kit.BrowserOptions{
		ID:       browseID,
		Title:    "Open a CSR profile or a CA configuration",
		Dir:      dir,
		Fixed:    true,
		Describe: describe,
	})
	m.started = true
	return m, m.browser.Init()
}

// check checks a content as a file of a kind.
func check(path string, kind filekind.Kind, data []byte, use pkiconf.Use) checked {
	if kind == filekind.CAConfig {
		report := pkiconf.LintCAConfigData(path, data, pkiconf.CAOptions{})
		return checked{
			ca:       report,
			findings: report.Findings,
		}
	}
	report := pkiconf.LintCSRProfileData(path, data, pkiconf.CSROptions{Use: use})
	return checked{
		csr:      report,
		findings: report.Findings,
	}
}

// open starts reading and checking a file. An empty kind is decided by
// the content of the file.
func (m Model) open(path string) (Model, tea.Cmd) {
	return m.openAt(openMsg{path: path, use: m.use})
}

// openAt is open with what is known of the file: its kind, the line that is
// shown, 0 for none, and the use the file is checked for, which the
// workspace takes when the file is read. What the content of the file tells
// is its kind; the kind that is asked for is the one of a file that does not
// tell.
func (m Model) openAt(req openMsg) (Model, tea.Cmd) {
	m.seq++
	m.reading = true
	seq, readOnly := m.seq, m.readOnly
	return m, func() tea.Msg {
		data, err := pkiconf.ReadFile(req.path)
		if err != nil {
			return openedMsg{seq: seq, path: req.path, err: err}
		}
		kind := filekind.Describe(req.path).Kind
		_, known := kinds[kind]
		if !known {
			kind = cmp.Or(req.kind, filekind.CSRProfile)
		}
		msg := openedMsg{
			seq:     seq,
			line:    req.line,
			use:     req.use,
			path:    req.path,
			kind:    kind,
			known:   known,
			sure:    known || req.sure,
			data:    data,
			checked: check(req.path, kind, data, req.use),
		}
		if readOnly != nil {
			msg.readOnly = readOnly(req.path)
		}
		return msg
	}
}

// recheck starts the check of the content in memory.
func (m Model) recheck() (Model, tea.Cmd) {
	m.seq++
	seq, path, kind, data, use := m.seq, m.path, m.kind, m.content, m.use
	return m, func() tea.Msg {
		return checkedMsg{seq: seq, checked: check(path, kind, data, use)}
	}
}

// changed reports whether the content is another than the file.
func (m Model) changed() bool {
	return !bytes.Equal(m.disk, m.content)
}

// took takes a check: the cursor stays on a finding.
func (m Model) took(c checked) Model {
	m.checked = c
	m.cursor = max(min(m.cursor, len(c.findings)-1), 0)
	m.top = m.follow()
	return m
}

// follow returns the first line of the text for the finding under the
// cursor: its line is in the upper part of the window.
func (m Model) follow() int {
	if m.cursor >= len(m.checked.findings) {
		return 0
	}
	line := m.checked.findings[m.cursor].Line
	return max(line-1-m.sourceHeight()/3, 0)
}

// refuse returns the notice of a change of a file that is not changed
// here, and whether there is one.
func (m Model) refuse() (tea.Cmd, bool) {
	if m.locked == "" {
		return nil, false
	}
	return kit.Notify(kit.SanitizeLine(m.locked) + ": the file is not changed here."), true
}

// Update handles a message.
func (m Model) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	m, cmd := m.update(msg)
	m.preview = m.preview.WithSize(m.width, m.previewHeight())
	return m, cmd
}

func (m Model) update(msg tea.Msg) (Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		if m.stage == stageSource {
			m.area.SetWidth(max(m.width-2, 1))
			m.area.SetHeight(m.areaHeight())
		}
		if m.stage == stageForm {
			var cmd tea.Cmd
			m.form, cmd = m.form.Update(msg)
			return m, cmd
		}
		return m, nil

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
		return m.browse(cmp.Or(m.base, m.store.Folder(state.KindCSRProfile), m.store.Folder(state.KindFolder)))

	case savedMsg:
		if msg.err == nil || m.warned {
			return m, nil
		}
		m.warned = true
		return m, kit.NotifyError(msg.err)

	case openedMsg:
		return m.opened(msg)

	case openMsg:
		return m.handedOver(msg)

	case checkedMsg:
		if msg.seq == m.seq {
			m = m.took(msg.checked)
		}
		return m, nil

	case editedMsg:
		if msg.seq != m.seq {
			return m, nil
		}
		m.reading = false
		switch {
		case msg.err != nil:
			return m, kit.NotifyError(msg.err)
		case !msg.edited.Changed():
			return m, kit.Notify(notChangedText)
		}
		m.content = msg.edited.Content
		m = m.took(msg.checked)
		if msg.edited.Rewritten {
			m.rewritten = true
			return m, kit.Notify(rewrittenText)
		}
		return m, nil

	case copiedMsg:
		if msg.seq != m.seq {
			return m, removeCopy(msg.file)
		}
		if msg.err != nil {
			m.reading = false
			return m, kit.NotifyError(msg.err)
		}
		return m, m.external(msg.file)

	case ranMsg:
		if msg.seq != m.seq {
			return m, removeCopy(msg.file)
		}
		return m, m.readBack(msg.file, msg.err)

	case returnedMsg:
		if msg.seq != m.seq {
			return m, nil
		}
		m.reading = false
		if msg.err != nil {
			return m, kit.NotifyError(msg.err)
		}
		m.content = msg.data
		return m.took(msg.checked), nil

	case diffMsg:
		if msg.seq != m.seq {
			return m, nil
		}
		m.reading = false
		m.edited, m.scroll, m.stage = msg.edited, 0, stageSave
		return m, nil

	case writtenMsg:
		if msg.seq != m.seq {
			return m, nil
		}
		m.reading = false
		if msg.err != nil {
			return m, kit.NotifyError(msg.err)
		}
		m.disk, m.rewritten, m.edited, m.stage = msg.content, false, nil, stageFile
		return m, kit.Notify("Saved " + m.path + ". The file before is kept as " + filepath.Base(m.path) + pkiconf.BackupSuffix + ".")

	case previewedMsg:
		if msg.seq != m.seq {
			return m, nil
		}
		m.busy = ""
		if msg.err != nil {
			return m, kit.NotifyError(msg.err)
		}
		m.noted = msg.findings
		m.stage = stagePreview
		m.preview = m.preview.WithText(msg.text)
		return m, nil

	case kit.PickedMsg:
		if msg.ID == browseID {
			return m.open(msg.Path)
		}

	case form.SubmittedMsg:
		if msg.ID == m.formID && m.stage == stageForm {
			return m.submitted(msg.Values)
		}
		return m, nil

	case form.CancelledMsg:
		if msg.ID == m.formID && m.stage == stageForm {
			m.stage, m.form = stageFile, form.Model{}
		}
		return m, nil
	}

	switch msg := msg.(type) {
	case tea.KeyPressMsg, tea.PasteMsg:
		return m.typed(msg)
	}
	// the result of a command: of the form, of the text area, or of the
	// browser, which reads its folder also while it is not on the screen
	var cmds []tea.Cmd
	switch m.stage {
	case stageForm:
		var cmd tea.Cmd
		m.form, cmd = m.form.Update(msg)
		cmds = append(cmds, cmd)
	case stageSource:
		var cmd tea.Cmd
		m.area, cmd = m.area.Update(msg)
		cmds = append(cmds, cmd)
	}
	if m.started {
		var cmd tea.Cmd
		m.browser, cmd = m.browser.Update(msg)
		cmds = append(cmds, cmd)
	}
	return m, tea.Batch(cmds...)
}

// handedOver opens a file another workspace hands over. What the operator
// has open here is not dropped for it: a form, a text, a difference before
// a save, changes that are not saved, a read or an operation that runs.
func (m Model) handedOver(msg openMsg) (Model, tea.Cmd) {
	switch {
	case m.busy != "" || m.reading:
		return m, kit.Notify(busyText)
	case m.stage == stageForm || m.stage == stageSource || m.stage == stageSave:
		return m, kit.Notify(openFormText)
	case m.stage != stageBrowse && m.changed():
		return m, kit.Notify(unsavedOtherText)
	}
	return m.openAt(msg)
}

// opened takes a file that was read.
func (m Model) opened(msg openedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.reading = false
	if msg.err != nil {
		return m, kit.NotifyError(msg.err)
	}
	m.path, m.kind, m.sure, m.use = msg.path, msg.kind, msg.sure, msg.use
	m.disk, m.content = msg.data, msg.data
	m.locked = msg.readOnly
	m.cursor, m.asked, m.choice, m.rewritten, m.leaving = 0, 0, 0, false, false
	m.stage = stageFile
	m = m.took(msg.checked)
	if msg.line > 0 {
		// the finding of the line another workspace asked for
		if i := slices.IndexFunc(m.checked.findings, func(f pkiconf.Finding) bool { return f.Line == msg.line }); i >= 0 {
			m.cursor = i
			m.top = m.follow()
		} else {
			m.asked = msg.line
			m.top = max(msg.line-1-m.sourceHeight()/3, 0)
		}
		if ca := m.checked.ca; ca != nil {
			// e starts with the certificate profile of the line
			m.choice = max(slices.IndexFunc(ca.Profiles, func(p pkiconf.ProfileInfo) bool { return p.Line == msg.line }), 0)
		}
	}

	// a file is remembered as what its content says it is
	if msg.known {
		m.store.Use(kinds[m.kind], m.path)
	}
	m.store.SetFolder(state.KindCSRProfile, filepath.Dir(m.path))
	return m, m.save
}

// typed handles a key or a paste: it is for what the screen shows.
func (m Model) typed(msg tea.Msg) (Model, tea.Cmd) {
	switch m.stage {
	case stageForm:
		var cmd tea.Cmd
		m.form, cmd = m.form.Update(msg)
		return m, cmd

	case stageSource:
		return m.sourced(msg)

	case stageBrowse:
		if press, ok := msg.(tea.KeyPressMsg); ok && m.reading {
			if key.Matches(press, cancelKey) {
				m.seq++
				m.reading = false
			}
			return m, nil
		}
		var cmd tea.Cmd
		m.browser, cmd = m.browser.Update(msg)
		return m, cmd

	case stagePreview:
		if press, ok := msg.(tea.KeyPressMsg); ok && !m.preview.Typing() && key.Matches(press, backKey) {
			m.stage = stageFile
			return m, nil
		}
		m.preview = m.preview.Update(msg)
		return m, nil
	}

	press, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return m, nil
	}
	switch {
	case m.busy != "":
		if key.Matches(press, cancelKey) {
			return m, kit.CancelOperation()
		}
		return m, nil
	case m.reading:
		return m, nil
	}
	switch m.stage {
	case stageProfile:
		return m.chosen(press)
	case stageSave:
		return m.saving(press)
	}
	return m.pressed(press)
}

// pressed handles a key while the file is shown.
func (m Model) pressed(press tea.KeyPressMsg) (Model, tea.Cmd) {
	if !key.Matches(press, backKey) {
		m.leaving = false
	}
	switch {
	case key.Matches(press, backKey):
		if m.changed() && !m.leaving {
			m.leaving = true
			return m, kit.Notify(unsavedText)
		}
		m.stage, m.leaving = stageBrowse, false
		m.content, m.disk, m.checked = nil, nil, checked{}
		return m, nil

	case press.String() == "up":
		m.cursor, m.asked = max(m.cursor-1, 0), 0
		m.top = m.follow()
	case press.String() == "down":
		m.cursor, m.asked = max(min(m.cursor+1, len(m.checked.findings)-1), 0), 0
		m.top = m.follow()
	case press.String() == "pgup":
		m.top = max(m.top-pageLines, 0)
	case press.String() == "pgdown":
		m.top = max(min(m.top+pageLines, m.lineCount()-m.sourceHeight()), 0)

	case key.Matches(press, useKey):
		if m.kind != filekind.CSRProfile {
			return m, nil
		}
		m.use = (m.use + 1) % (pkiconf.UseRoot + 1)
		return m.recheck()

	case key.Matches(press, kindKey):
		if m.sure {
			// a CA configuration is not checked as a CSR profile
			return m, nil
		}
		if m.kind == filekind.CSRProfile {
			m.kind = filekind.CAConfig
		} else {
			m.kind = filekind.CSRProfile
		}
		m.cursor = 0
		return m.recheck()

	case key.Matches(press, reloadKey):
		return m.openAt(openMsg{
			path: m.path,
			kind: m.kind,
			sure: m.sure,
			use:  m.use,
		})

	case key.Matches(press, editKey):
		if cmd, refused := m.refuse(); refused {
			return m, cmd
		}
		return m.editFields()

	case key.Matches(press, textKey):
		if cmd, refused := m.refuse(); refused {
			return m, cmd
		}
		return m.source()

	case key.Matches(press, editorKey):
		if cmd, refused := m.refuse(); refused {
			return m, cmd
		}
		return m.copyOut()

	case key.Matches(press, previewKey):
		return m.askPreview()

	case key.Matches(press, saveKey):
		if cmd, refused := m.refuse(); refused {
			return m, cmd
		}
		if !m.changed() {
			return m, kit.Notify(nothingToSave)
		}
		m.seq++
		m.reading = true
		seq, path, disk, content, rewritten := m.seq, m.path, m.disk, m.content, m.rewritten
		return m, func() tea.Msg {
			edited := pkiconf.NewContent(path, disk, content)
			edited.Rewritten = rewritten
			return diffMsg{seq: seq, edited: edited}
		}
	}
	return m, nil
}

// saving handles a key while the difference of a save is shown.
func (m Model) saving(press tea.KeyPressMsg) (Model, tea.Cmd) {
	switch {
	case key.Matches(press, backKey):
		m.stage, m.edited = stageFile, nil
	case key.Matches(press, writeKey):
		m.seq++
		m.reading = true
		seq, edited := m.seq, m.edited
		return m, func() tea.Msg {
			return writtenMsg{seq: seq, content: edited.Content, err: edited.Save()}
		}
	case press.String() == "up":
		m.scroll = max(m.scroll-1, 0)
	case press.String() == "down":
		m.scroll++
	case press.String() == "pgup":
		m.scroll = max(m.scroll-pageLines, 0)
	case press.String() == "pgdown":
		m.scroll += pageLines
	}
	return m, nil
}

// chosen handles a key in the list of certificate profiles.
func (m Model) chosen(press tea.KeyPressMsg) (Model, tea.Cmd) {
	switch {
	case key.Matches(press, backKey):
		m.stage = stageFile
	case press.String() == "up":
		m.choice = max(m.choice-1, 0)
	case press.String() == "down":
		m.choice = max(min(m.choice+1, len(m.names)-1), 0)
	case key.Matches(press, chooseKey):
		if m.choice < len(m.names) {
			return m.caForm(m.names[m.choice])
		}
	}
	return m, nil
}

const (
	// maxText is the largest text the text area takes.
	maxText = pkiconf.MaxFile
	// maxLines is the number of lines the text area numbers. It takes no
	// more than ten thousand.
	maxLines = 9999
)

// drawable reports whether a text can be put into the text area as it
// is: it has nothing a terminal would act on.
func drawable(text string) bool {
	return kit.Sanitize(text) == text && !strings.Contains(text, "\t")
}

// source opens the text of the file in the text area.
func (m Model) source() (Model, tea.Cmd) {
	text := string(m.content)
	if !drawable(text) {
		return m, kit.Notify(notTextText)
	}
	area := textarea.New()
	area.ShowLineNumbers = true
	area.Prompt = " "
	area.CharLimit = maxText
	area.MaxHeight = maxLines
	// the terminal pastes; the text area would run a program of the
	// system for the clipboard
	area.KeyMap.Paste = key.NewBinding(key.WithDisabled())
	area.KeyMap.CopySelection = key.NewBinding(key.WithDisabled())
	area.SetVirtualCursor(true)
	area.SetWidth(max(m.width-2, 1))
	area.SetHeight(m.areaHeight())
	area.SetValue(text)
	if area.Value() != text {
		// the text area would leave a part of the file out
		return m, kit.Notify(tooLargeText)
	}
	area.MoveToBegin()
	if m.cursor < len(m.checked.findings) {
		// the line of the finding that is chosen
		for range max(m.checked.findings[m.cursor].Line-1, 0) {
			area.CursorDown()
		}
	}
	m.area = area
	m.stage = stageSource
	return m, m.area.Focus()
}

// tabText is what the tab key types: YAML takes no tab as indentation.
const tabText = "  "

// sourced handles a key or a paste in the text area. What is typed is the
// content at once, and is checked again.
func (m Model) sourced(msg tea.Msg) (Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.PasteMsg:
		// what cannot be drawn is not taken, line by line
		lines := strings.Split(strings.ReplaceAll(msg.Content, "\r\n", "\n"), "\n")
		for i, line := range lines {
			lines[i] = kit.Typed(strings.ReplaceAll(strings.ReplaceAll(line, "\r", ""), "\t", tabText))
		}
		m.area.InsertString(strings.Join(lines, "\n"))
	case tea.KeyPressMsg:
		switch {
		case key.Matches(msg, doneKey):
			m.stage = stageFile
			m.area = textarea.Model{}
			return m, nil
		case msg.String() == "tab":
			m.area.InsertString(tabText)
		case msg.Text != "" && kit.Typed(msg.Text) != msg.Text:
			// a character that cannot be drawn
			return m, nil
		default:
			var cmd tea.Cmd
			m.area, cmd = m.area.Update(msg)
			if text := m.area.Value(); text != string(m.content) {
				m.content = []byte(text)
				var more tea.Cmd
				m, more = m.recheck()
				return m, tea.Batch(cmd, more)
			}
			return m, cmd
		}
	}
	if text := m.area.Value(); text != string(m.content) {
		m.content = []byte(text)
		return m.recheck()
	}
	return m, nil
}

// copyDir is the pattern of the folder the copy for the editor is in.
const copyDir = "xpkitui-edit-*"

// copyOut writes the content to a copy for the editor of the operator.
func (m Model) copyOut() (Model, tea.Cmd) {
	if len(strings.Fields(m.editor)) == 0 {
		return m, kit.Notify(noEditorText)
	}
	m.seq++
	m.reading = true
	seq, name, content := m.seq, filepath.Base(m.path), m.content
	return m, func() tea.Msg {
		dir, err := os.MkdirTemp("", copyDir)
		if err != nil {
			return copiedMsg{seq: seq, err: errors.WithMessage(err, "make a folder for the copy")}
		}
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, content, pkiconf.FileMode); err != nil {
			_ = os.RemoveAll(dir)
			return copiedMsg{seq: seq, err: errors.WithMessage(err, "write the copy")}
		}
		return copiedMsg{seq: seq, file: file}
	}
}

// removeCopy returns the command that removes a copy with its folder.
func removeCopy(file string) tea.Cmd {
	if file == "" {
		return nil
	}
	return func() tea.Msg {
		_ = os.RemoveAll(filepath.Dir(file))
		return nil
	}
}

// external runs the editor of the operator on the copy, in the terminal
// of the program.
func (m Model) external(file string) tea.Cmd {
	words := strings.Fields(m.editor)
	// the copy is one argument, whatever its name is
	cmd := exec.Command(words[0], append(words[1:], file)...) //nolint:gosec // the editor the operator set
	seq := m.seq
	return m.exec(cmd, func(err error) tea.Msg {
		return ranMsg{seq: seq, file: file, err: err}
	})
}

// readBack returns the command that reads the copy the editor had, checks
// it and removes it with its folder. failed is the error of the editor.
func (m Model) readBack(file string, failed error) tea.Cmd {
	name := strings.Fields(m.editor)[0]
	seq, path, kind, use := m.seq, m.path, m.kind, m.use
	return func() tea.Msg {
		defer func() { _ = os.RemoveAll(filepath.Dir(file)) }()
		if failed != nil {
			return returnedMsg{seq: seq, err: errors.WithMessagef(failed, "the editor %s", name)}
		}
		data, err := pkiconf.ReadFile(file)
		if err != nil {
			return returnedMsg{seq: seq, err: errors.WithMessage(err, "read the copy the editor had")}
		}
		return returnedMsg{
			seq:     seq,
			data:    data,
			checked: check(path, kind, data, use),
		}
	}
}

// Typing reports whether keys are text now.
func (m Model) Typing() bool {
	switch m.stage {
	case stageBrowse:
		return m.browser.Typing()
	case stageForm:
		return m.form.Typing()
	case stageSource:
		return true
	case stagePreview:
		return m.preview.Typing()
	}
	return false
}

// Modal reports whether a form, a list or a question is shown: tab and
// shift+tab are for it.
func (m Model) Modal() bool {
	switch m.stage {
	case stageForm, stageProfile, stageSave:
		return true
	}
	return false
}

// Keys are the keys of the workspace in its state, the most important
// first: the footer shows what fits.
func (m Model) Keys() []key.Binding {
	switch {
	case m.stage == stageForm:
		return m.form.Keys()
	case m.busy != "":
		return []key.Binding{cancelKey}
	case m.reading && m.stage == stageBrowse:
		return []key.Binding{cancelKey}
	case m.reading:
		return nil
	}
	switch m.stage {
	case stageBrowse:
		if !m.started {
			return nil
		}
		return m.browser.Keys()
	case stageProfile:
		return []key.Binding{chooseKey, listKey, backKey}
	case stageSource:
		return []key.Binding{doneKey}
	case stageSave:
		return []key.Binding{writeKey, scrollKey, backKey}
	case stagePreview:
		return append(m.preview.Keys(), backKey)
	}
	keys := []key.Binding{editKey, textKey, previewKey, saveKey, moveKey, editorKey}
	if m.kind == filekind.CSRProfile {
		keys = append(keys, useKey)
	}
	keys = append(keys, scrollKey, reloadKey)
	if !m.sure {
		keys = append(keys, kindKey)
	}
	return append(keys, backKey)
}

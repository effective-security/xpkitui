package providers

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xpki/v2/cryptoprov"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The IDs of the browser and of the form of this workspace.
const (
	browserID = "providers"
	formID    = "providers/pin"
)

// pinField is the start of the key of a PIN field: the index of the token
// follows.
const pinField = "pin"

// The titles of the operations, for the header and the log.
const (
	opInspect = "Read the configuration"
	opOpen    = "Open the providers"
	opTokens  = "List the tokens"
	opClose   = "Disconnect"
)

// The titles of the browser.
const (
	askConfig = "Pick a crypto configuration, or the configuration of one token"
	askToken  = "Pick the configuration of another token, to open with the first"
)

// The texts of the screen.
const (
	title       = "Providers"
	memoryText  = "keys in memory, lost when the program ends"
	unknownText = "(unknown)"
	yesText     = "yes"
	noText      = "no"
	defaultText = "default"
	currentText = "in use"
	nameWidth   = 16
	// providerWidth is the most the name of a provider or of a token
	// takes in a table.
	providerWidth = 40
)

// stage is what the workspace shows.
type stage int

const (
	// stageList shows the configuration, or the providers that are open.
	stageList stage = iota
	// stageBrowse picks a configuration.
	stageBrowse
	// stageConfirm asks whether a PKCS#11 module may be loaded.
	stageConfirm
	// stagePIN asks for the PINs the configuration does not have.
	stagePIN
)

var (
	openKey    = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open"))
	pickKey    = key.NewBinding(key.WithKeys("o"), key.WithHelp("o", "pick a configuration"))
	memoryKey  = key.NewBinding(key.WithKeys("m"), key.WithHelp("m", "keys in memory"))
	addKey     = key.NewBinding(key.WithKeys("a"), key.WithHelp("a", "add a token"))
	clearKey   = key.NewBinding(key.WithKeys("x"), key.WithHelp("x", "remove added"))
	closeKey   = key.NewBinding(key.WithKeys("d"), key.WithHelp("d", "disconnect"))
	reloadKey  = key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "list tokens"))
	upKey      = key.NewBinding(key.WithKeys("up"), key.WithHelp("up/down", "move"))
	downKey    = key.NewBinding(key.WithKeys("down"))
	confirmKey = key.NewBinding(key.WithKeys("y"), key.WithHelp("y", "load the module"))
	leaveKey   = key.NewBinding(key.WithKeys("esc", "n"), key.WithHelp("esc", "do not load"))
	cancelKey  = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "cancel"))
)

// Options are what the workspace works with.
type Options struct {
	// Store has the configuration that was used last.
	Store *state.Store
	// Manager opens and closes the providers.
	Manager *provider.Manager
	// Redact is given a PIN that was typed before anything else gets it,
	// so that the log never has it.
	Redact func(secret string)
	// Dir is the folder the run works in, when the program was given one:
	// the browser starts there.
	Dir string
}

// session is what the workspace shows of the providers that are open.
type session struct {
	open   bool
	config string
	infos  []provider.Info
	// tokens has the tokens of every provider that lists them, and
	// problems the reason a list is missing.
	tokens   [][]cryptoprov.TokenInfo
	problems []string
}

// inspectedMsg is the result of reading a configuration.
type inspectedMsg struct {
	seq  int
	plan *provider.Plan
	err  error
	// shown says that the footer has the error already.
	shown bool
}

// sessionMsg is the result of an operation that opens or closes
// providers, or lists their tokens: what is open after it.
type sessionMsg struct {
	seq   int
	state session
	err   error
	// shown says that the footer has the error already, and that the
	// operation did not run to its end: what is open is not known, and
	// the workspace keeps what it shows.
	shown bool
}

// savedMsg is the result of writing the state file.
type savedMsg struct {
	err error
}

// Model is the Providers workspace.
type Model struct {
	theme   kit.Theme
	store   *state.Store
	manager *provider.Manager
	redact  func(secret string)
	width   int
	height  int

	stage stage
	// seq is the number of the last operation of the workspace; the
	// result of another one is late. busy is its title while it runs.
	seq  int
	busy string

	// browser is on the screen in stageBrowse. adding says that it picks
	// another token configuration, not the configuration.
	browser kit.Browser
	adding  bool
	// base is the folder the run works in, and visited the folder the
	// browser of this workspace was left in.
	base    string
	visited string

	// additional are the token configurations that are opened with the
	// configuration. They hold for the run.
	additional []string

	// plan is the configuration that was read and is not open yet.
	// modules are its PKCS#11 modules that wait for a confirmation, and
	// module is the one that is asked about.
	plan    *provider.Plan
	modules []provider.Module
	module  int
	// confirmed has the digest the operator confirmed for the path of a
	// module, in this run.
	confirmed map[string]string

	// form asks for the PINs in stagePIN. It is there only in that
	// stage: it has what was typed, and is dropped when it reports.
	form form.Model

	// session is what is open, and cursor the provider whose details are
	// shown.
	session session
	cursor  int

	// warned is set when the operator was told that the state is not
	// saved.
	warned bool
}

// New returns the Providers workspace. No provider is opened.
func New(theme kit.Theme, opts Options) Model {
	return Model{
		theme:   theme,
		store:   opts.Store,
		manager: opts.Manager,
		redact:  opts.Redact,
		base:    opts.Dir,
	}
}

// Title is the name of the workspace.
func (m Model) Title() string {
	return title
}

// Init does nothing: a remembered configuration is opened when the
// operator asks for it.
func (m Model) Init() tea.Cmd {
	return nil
}

// save writes the state file.
func (m Model) save() tea.Msg {
	return savedMsg{err: m.store.Save()}
}

// look reads what is open, and the tokens of every provider that lists
// them. It may wait for a device: it is called in an operation.
func look(ctx context.Context, manager *provider.Manager) session {
	s := manager.Session()
	if s == nil {
		return session{}
	}
	out := session{
		open:   true,
		config: s.Config(),
		infos:  s.Providers(),
	}
	out.tokens = make([][]cryptoprov.TokenInfo, len(out.infos))
	out.problems = make([]string, len(out.infos))
	for i, info := range out.infos {
		if !info.HasTokens {
			continue
		}
		tokens, err := s.Tokens(ctx, info.Ref)
		if err != nil {
			out.problems[i] = err.Error()
			continue
		}
		out.tokens[i] = tokens
	}
	return out
}

// headerText names the default provider of a session for the header of
// the program: "SoftHSM/ceremony (pkcs11, local) +1".
func headerText(s session) string {
	if !s.open {
		return ""
	}
	var text string
	for _, info := range s.infos {
		if info.Default {
			text = providerName(info.Ref.Manufacturer, info.Ref.Model) + " (" + string(info.Type)
			if info.Region != "" {
				text += ", " + info.Region
			}
			text += ")"
		}
	}
	if more := len(s.infos) - 1; more > 0 {
		text += " +" + strconv.Itoa(more)
	}
	return text
}

// providerName is the name of a provider on the screen: its manufacturer
// and, when it has one, its model.
func providerName(manufacturer, model string) string {
	if model == "" {
		return manufacturer
	}
	return manufacturer + "/" + model
}

// inspect starts the operation that reads a configuration, with the token
// configurations that were added.
func (m Model) inspect(config string) (Model, tea.Cmd) {
	manager := m.manager
	src := provider.Source{
		Config:     config,
		Additional: slices.Clone(m.additional),
	}
	m.seq++
	seq := m.seq
	m.stage, m.busy, m.plan = stageList, opInspect, nil
	return m, kit.StartOperation(kit.Operation{
		Title: opInspect,
		Run: func(ctx context.Context) tea.Msg {
			plan, err := manager.Inspect(ctx, src)
			return inspectedMsg{seq: seq, plan: plan, err: err}
		},
		Failed: func(err error) tea.Msg {
			return inspectedMsg{seq: seq, err: err, shown: true}
		},
	})
}

// run starts an operation that changes or reads what is open. work may be
// nil: the operation then only lists the tokens.
func (m Model) run(title string, work func(ctx context.Context) error) (Model, tea.Cmd) {
	manager := m.manager
	m.seq++
	seq := m.seq
	m.stage, m.busy = stageList, title
	return m, kit.StartOperation(kit.Operation{
		Title: title,
		Run: func(ctx context.Context) tea.Msg {
			var err error
			if work != nil {
				err = work(ctx)
			}
			return sessionMsg{seq: seq, state: look(ctx, manager), err: err}
		},
		Failed: func(err error) tea.Msg {
			return sessionMsg{seq: seq, err: err, shown: true}
		},
	})
}

// connect opens the plan with the PINs that were typed, by the index of
// their tokens. The model does not keep them: the operation has them until
// the providers were opened, and the form that asked is gone.
func (m Model) connect(pins map[int]string) (Model, tea.Cmd) {
	manager, plan := m.manager, m.plan
	answers := provider.Answers{
		PINs:    pins,
		Modules: maps.Clone(m.confirmed),
	}
	m.plan, m.modules = nil, nil
	return m.run(opOpen, func(ctx context.Context) error {
		defer clear(answers.PINs)
		_, err := manager.Open(ctx, plan, answers)
		return err
	})
}

// ask shows the form for the PINs the configuration does not have. With
// none to ask for, the plan is opened.
func (m Model) ask() (Model, tea.Cmd) {
	var fields []form.Field
	for i, t := range m.plan.Tokens {
		if !t.AsksPIN {
			continue
		}
		fields = append(fields, form.Field{
			Key:   pinField + strconv.Itoa(i),
			Title: "PIN of " + kit.SanitizeLine(providerName(t.Manufacturer, t.Model)),
			Hint:  "It is not shown and not stored. One login is tried with it. Leave it empty only for a token without a login.",
			Kind:  form.Secret,
		})
	}
	if len(fields) == 0 {
		return m.connect(nil)
	}
	m.form = form.New(m.theme, form.Spec{
		ID:    formID,
		Title: "Log in to the token",
		Pages: []form.Page{
			{
				Title:  "A wrong PIN is not tried again: the token counts every attempt.",
				Fields: fields,
			},
		},
		Action: "log in",
		Redact: m.redact,
	}, m.width, m.height)
	m.stage = stagePIN
	return m, m.form.Init()
}

// Update handles a message.
func (m Model) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		if m.stage == stagePIN {
			var cmd tea.Cmd
			m.form, cmd = m.form.Update(msg)
			return m, cmd
		}
		return m, nil

	case kit.WorkDirMsg:
		// the folder that was looked at: every file is picked from it
		m.base, m.visited = msg.Dir, ""
		return m, nil

	case savedMsg:
		if msg.err == nil || m.warned {
			return m, nil
		}
		m.warned = true
		return m, kit.NotifyError(msg.err)

	case inspectedMsg:
		return m.inspected(msg)

	case sessionMsg:
		return m.changed(msg)

	case kit.PickedMsg:
		if msg.ID != browserID || m.stage != stageBrowse {
			return m, nil
		}
		return m.picked(msg.Path)

	case kit.BrowserClosedMsg:
		if msg.ID != browserID || m.stage != stageBrowse {
			return m, nil
		}
		m.stage, m.visited = stageList, m.browser.Dir()
		m.store.SetFolder(state.KindCrypto, m.visited)
		return m, m.save

	case form.SubmittedMsg:
		if msg.ID != formID || m.stage != stagePIN {
			return m, nil
		}
		pins := make(map[int]string)
		for i := range m.plan.Tokens {
			if pin := msg.Values[pinField+strconv.Itoa(i)]; pin != "" {
				pins[i] = pin
			}
		}
		// the form goes: its fields have what was typed
		m.form = form.Model{}
		return m.connect(pins)

	case form.CancelledMsg:
		if msg.ID != formID || m.stage != stagePIN {
			return m, nil
		}
		// a PIN that was typed and not used goes with the form
		m.stage, m.plan, m.form = stageList, nil, form.Model{}
		return m, nil
	}

	switch m.stage {
	case stageBrowse:
		var cmd tea.Cmd
		m.browser, cmd = m.browser.Update(msg)
		return m, cmd
	case stagePIN:
		var cmd tea.Cmd
		m.form, cmd = m.form.Update(msg)
		return m, cmd
	}

	press, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return m, nil
	}
	switch {
	case m.busy != "":
		// the operation still returns, and its result is shown
		if key.Matches(press, cancelKey) {
			return m, kit.CancelOperation()
		}
		return m, nil
	case m.stage == stageConfirm:
		return m.confirm(press)
	}
	return m.listKey(press)
}

// inspected takes the configuration that was read: its modules that were
// not confirmed are asked about, then its PINs.
func (m Model) inspected(msg inspectedMsg) (kit.Workspace, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	if msg.err != nil {
		if msg.shown {
			return m, nil
		}
		return m, kit.NotifyError(msg.err)
	}
	m.plan, m.modules, m.module = msg.plan, nil, 0
	for _, module := range msg.plan.Modules() {
		if m.confirmed[module.Path] != module.SHA256 {
			m.modules = append(m.modules, module)
		}
	}
	if len(m.modules) > 0 {
		m.stage = stageConfirm
		return m, nil
	}
	return m.ask()
}

// changed takes what is open after an operation, and tells the header.
func (m Model) changed(msg sessionMsg) (kit.Workspace, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	if msg.shown {
		return m, nil
	}
	m.session = msg.state
	m.cursor = max(min(m.cursor, len(m.session.infos)-1), 0)
	provider := kit.SetProvider(headerText(m.session), m.seq)
	if msg.err != nil {
		return m, tea.Batch(provider, kit.NotifyError(msg.err))
	}
	return m, provider
}

// picked takes the file that was picked in the browser: another token
// configuration is added, and the configuration is remembered and read.
func (m Model) picked(path string) (kit.Workspace, tea.Cmd) {
	m.stage, m.visited = stageList, m.browser.Dir()
	m.store.SetFolder(state.KindCrypto, m.visited)
	if m.adding {
		if !slices.Contains(m.additional, path) {
			// the list is shared with the copies of the model
			m.additional = append(slices.Clone(m.additional), path)
		}
		return m, m.save
	}
	m.store.Select(state.KindCrypto, path)
	m.store.SetFolder(state.KindCrypto, m.visited)
	m, cmd := m.inspect(path)
	return m, tea.Batch(m.save, cmd)
}

// confirm handles a key of the page that asks about a module.
func (m Model) confirm(press tea.KeyPressMsg) (kit.Workspace, tea.Cmd) {
	switch {
	case key.Matches(press, confirmKey):
		module := m.modules[m.module]
		// the map is shared with the copies of the model
		confirmed := maps.Clone(m.confirmed)
		if confirmed == nil {
			confirmed = make(map[string]string)
		}
		confirmed[module.Path] = module.SHA256
		m.confirmed = confirmed
		m.module++
		if m.module < len(m.modules) {
			return m, nil
		}
		return m.ask()
	case key.Matches(press, leaveKey):
		m.stage, m.plan, m.modules = stageList, nil, nil
	}
	return m, nil
}

// listKey handles a key of the list.
func (m Model) listKey(press tea.KeyPressMsg) (kit.Workspace, tea.Cmd) {
	switch {
	case key.Matches(press, openKey):
		if m.session.open {
			return m, nil
		}
		if config := m.store.Selected(state.KindCrypto); config != "" {
			return m.inspect(config)
		}
		return m.browse(false)
	case key.Matches(press, pickKey):
		return m.browse(false)
	case key.Matches(press, addKey):
		return m.browse(true)
	case key.Matches(press, clearKey):
		m.additional = nil
	case key.Matches(press, memoryKey):
		return m.inspect(provider.InMemory)
	case key.Matches(press, closeKey):
		if m.session.open {
			manager := m.manager
			return m.run(opClose, func(context.Context) error { return manager.Close() })
		}
	case key.Matches(press, reloadKey):
		if m.session.open {
			return m.run(opTokens, nil)
		}
	case key.Matches(press, upKey):
		m.cursor = max(m.cursor-1, 0)
	case key.Matches(press, downKey):
		m.cursor = max(min(m.cursor+1, len(m.session.infos)-1), 0)
	}
	return m, nil
}

// browse opens the browser: for the configuration, with the cursor on the
// one in use, or for another token configuration.
func (m Model) browse(adding bool) (kit.Workspace, tea.Cmd) {
	current := m.store.Selected(state.KindCrypto)
	var folder string
	if current != "" {
		folder = filepath.Dir(current)
	}
	dir := cmp.Or(m.visited, m.base, m.store.Folder(state.KindCrypto), folder, m.store.Folder(state.KindFolder))
	opts := kit.BrowserOptions{
		ID:       browserID,
		Title:    askConfig,
		Dir:      dir,
		Describe: describer(filekind.Crypto, filekind.Token),
	}
	switch {
	case adding:
		opts.Title = askToken
		opts.Describe = describer(filekind.Token)
	case folder == dir:
		opts.Focus = filepath.Base(current)
	}
	m.browser = kit.NewBrowser(m.theme, opts)
	m.stage, m.adding = stageBrowse, adding
	return m, m.browser.Init()
}

// describer returns the function the browser looks at a file with: what
// the file is, and whether it is of a kind that is asked for.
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

// Typing reports whether keys are text now: a PIN is typed, or a field
// of the browser.
func (m Model) Typing() bool {
	switch m.stage {
	case stageBrowse:
		return m.browser.Typing()
	case stagePIN:
		return m.form.Typing()
	}
	return false
}

// Modal reports whether the form of the PINs is shown: tab and shift+tab
// move between its fields.
func (m Model) Modal() bool {
	return m.stage == stagePIN
}

// Keys are the keys of the workspace in its state.
func (m Model) Keys() []key.Binding {
	switch {
	case m.busy != "":
		return []key.Binding{cancelKey}
	case m.stage == stageBrowse:
		return m.browser.Keys()
	case m.stage == stagePIN:
		return m.form.Keys()
	case m.stage == stageConfirm:
		return []key.Binding{confirmKey, leaveKey}
	}
	// the most important first: the footer shows what fits
	var keys []key.Binding
	if m.session.open {
		keys = append(keys, closeKey, reloadKey)
		if len(m.session.infos) > 1 {
			keys = append(keys, upKey)
		}
	} else if m.store.Selected(state.KindCrypto) != "" {
		keys = append(keys, openKey)
	}
	keys = append(keys, pickKey, memoryKey, addKey)
	if len(m.additional) > 0 {
		keys = append(keys, clearKey)
	}
	return keys
}

// View draws the workspace.
func (m Model) View(width, height int) string {
	switch m.stage {
	case stageBrowse:
		return m.browser.View(width, height)
	case stagePIN:
		return m.form.View()
	case stageConfirm:
		return m.confirmView(width)
	}
	var lines []string
	if m.session.open {
		lines = m.openView(width, height)
	} else {
		lines = m.closedView(width)
	}
	if m.busy != "" {
		lines = append(lines, "", " "+m.theme.Warn.Render(m.busy+": in progress. esc cancels."))
	}
	return strings.Join(lines, "\n")
}

// added draws the token configurations that are opened with the
// configuration.
func (m Model) added(width int) []string {
	var lines []string
	name := "Added tokens"
	for _, path := range m.additional {
		lines = append(lines, m.theme.ValueLine(name, path, nameWidth, width))
		name = ""
	}
	return lines
}

// closedView is the list while no provider is open: what enter opens.
func (m Model) closedView(width int) []string {
	lines := []string{
		"",
		" " + m.theme.Title.Render(title),
		"",
		" No provider is open.",
		"",
		m.theme.ValueLine("Configuration", m.store.Selected(state.KindCrypto), nameWidth, width),
	}
	lines = append(lines, m.added(width)...)
	lines = append(lines, "")
	text := "Nothing is picked yet. Press o to pick a crypto configuration or the configuration of one token, or m for a provider that keeps its keys in memory."
	if m.store.Selected(state.KindCrypto) != "" {
		text = "enter opens the configuration. The file of a PKCS#11 module is shown before it is loaded, and a PIN the configuration does not have is asked for. Nothing is opened before you ask."
	}
	return append(lines, m.theme.HintLines(text, width)...)
}

// openView is the list of the providers that are open, with the details
// and the tokens of the one under the cursor.
func (m Model) openView(width, height int) []string {
	lines := []string{
		"",
		" " + m.theme.Title.Render(title),
		"",
	}
	config := m.session.config
	if config == provider.InMemory {
		config = memoryText
	}
	lines = append(lines, m.theme.ValueLine("Configuration", config, nameWidth, width))
	lines = append(lines, m.added(width)...)
	lines = append(lines, "")

	table := kit.Table{
		Theme: m.theme,
		Columns: []kit.Column{
			{Title: "Provider", Max: providerWidth},
			{Title: "", Width: len(defaultText)},
			{Title: "Type", Width: 7},
			{Title: "Region", Width: 14},
			{Title: "Key list", Width: 8},
			{Title: "Tokens", Width: 6},
		},
		Cursor: m.cursor,
	}
	for i, info := range m.session.infos {
		mark, keys, tokens := "", noText, "-"
		if info.Default {
			mark = defaultText
		}
		if info.HasKeys {
			keys = yesText
		}
		switch {
		case m.session.problems[i] != "":
			tokens = "error"
		case info.HasTokens:
			tokens = strconv.Itoa(len(m.session.tokens[i]))
		}
		table.Rows = append(table.Rows, []string{
			providerName(info.Ref.Manufacturer, info.Ref.Model),
			mark,
			string(info.Type),
			info.Region,
			keys,
			tokens,
		})
	}
	lines = append(lines, strings.Split(table.View(width, len(table.Rows)+1), "\n")...)
	if m.cursor >= len(m.session.infos) {
		return lines
	}

	info := m.session.infos[m.cursor]
	if info.Location != provider.InMemory {
		lines = append(lines, "", m.theme.ValueLine("Read from", info.Location, nameWidth, width))
	}
	if module := info.Module; module != nil {
		lines = append(lines,
			m.theme.ValueLine("Module", module.Path, nameWidth, width),
			m.theme.ValueLine("SHA-256", module.SHA256, nameWidth, width),
		)
	}
	switch tokens := m.session.tokens[m.cursor]; {
	case m.session.problems[m.cursor] != "":
		lines = append(lines, "", " "+m.theme.Error.Render(kit.FitPath("The tokens were not listed: "+m.session.problems[m.cursor], max(width-2, 0))))
	case !info.HasTokens:
		lines = append(lines, "")
		lines = append(lines, m.theme.HintLines("This provider has no tokens to list.", width)...)
	default:
		list := kit.Table{
			Theme: m.theme,
			Columns: []kit.Column{
				{Title: "Slot", Width: 11},
				{Title: "Token", Max: providerWidth},
				{Title: "Serial", Width: 18},
				{Title: "Model", Width: 14},
				{Title: "", Width: len(currentText)},
			},
			Cursor: -1,
		}
		for _, token := range tokens {
			current := ""
			if token.Current {
				current = currentText
			}
			list.Rows = append(list.Rows, []string{
				strconv.FormatUint(uint64(token.SlotID), 10),
				token.Label,
				token.Serial,
				token.Model,
				current,
			})
		}
		lines = append(lines, "", " "+m.theme.Title.Render(fmt.Sprintf("Tokens of the module (%d)", len(tokens))), "")
		rest := max(height-len(lines), 2)
		if m.busy != "" {
			// the line that says what runs
			rest = max(rest-2, 2)
		}
		lines = append(lines, strings.Split(list.View(width, rest), "\n")...)
	}
	return lines
}

// confirmView asks whether a PKCS#11 module may be loaded: its file, as
// the operator has to see it to decide.
func (m Model) confirmView(width int) string {
	module := m.modules[m.module]
	head := "Load this PKCS#11 module?"
	if len(m.modules) > 1 {
		head += fmt.Sprintf("   (%d of %d)", m.module+1, len(m.modules))
	}
	lines := []string{
		"",
		" " + m.theme.Title.Render(head),
		"",
	}
	lines = append(lines, m.theme.HintLines("A module is code that runs in this program and sees the PIN of the token. Load it only when the file is the one you expect.", width)...)
	lines = append(lines, "")

	var users []string
	for _, t := range m.plan.Tokens {
		if t.Module != nil && t.Module.Path == module.Path {
			users = append(users, providerName(t.Manufacturer, t.Model))
		}
	}
	owner := cmp.Or(module.Owner, unknownText)
	if module.UID != "" {
		owner += " (uid " + module.UID + ")"
	}
	lines = append(lines, m.theme.ValueLines("Path", module.Path, nameWidth, width)...)
	if module.Resolved != module.Path {
		lines = append(lines, m.theme.ValueLines("Links to", module.Resolved, nameWidth, width)...)
	}
	lines = append(lines, m.theme.ValueLines("Owner", owner, nameWidth, width)...)
	lines = append(lines, m.theme.ValueLines("Mode", module.Mode.String(), nameWidth, width)...)
	lines = append(lines, m.theme.ValueLines("Size", strconv.FormatInt(module.Size, 10)+" bytes", nameWidth, width)...)
	lines = append(lines, m.theme.ValueLines("SHA-256", module.SHA256, nameWidth, width)...)
	lines = append(lines, m.theme.ValueLines("Used by", strings.Join(users, ", "), nameWidth, width)...)
	if module.OthersCanWrite() {
		lines = append(lines, "", " "+m.theme.Warn.Render("Warning: others than the owner can write this file."))
	}
	lines = append(lines, "", " y loads the module. esc leaves it, and nothing is opened.")
	return strings.Join(lines, "\n")
}

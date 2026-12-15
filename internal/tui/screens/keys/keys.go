package keys

import (
	"context"
	"maps"
	"slices"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xpki/v2/cryptoprov"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The IDs of the forms of this workspace.
const (
	filterID   = "keys/filter"
	generateID = "keys/generate"
)

// The titles of the operations, for the header and the log.
const (
	opList     = "List the keys"
	opInfo     = "Read the key"
	opGenerate = "Generate the key"
	opDestroy  = "Destroy the key"
)

// title is the name of the workspace.
const title = "Keys"

// noProviderText is said when a key is pressed that needs a provider.
const noProviderText = "No provider is open. Open one in Providers."

// stage is what the workspace shows.
type stage int

const (
	// stageList shows a page of the keys.
	stageList stage = iota
	// stagePrefix is the list while the start of the labels is typed in
	// the filter bar.
	stagePrefix
	// stageFilter is the form with every filter.
	stageFilter
	// stageDetail describes one key.
	stageDetail
	// stageGenerate is the form of a new key.
	stageGenerate
	// stageResult shows the key that was generated.
	stageResult
	// stageDestroy asks for the label of the key that is destroyed.
	stageDestroy
)

var (
	detailKey   = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "details"))
	generateKey = key.NewBinding(key.WithKeys("g"), key.WithHelp("g", "generate"))
	destroyKey  = key.NewBinding(key.WithKeys("d"), key.WithHelp("d", "destroy"))
	prefixKey   = key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "label"))
	filterKey   = key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "filter"))
	reloadKey   = key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "reload"))
	nextKey     = key.NewBinding(key.WithKeys("n"), key.WithHelp("n", "next page"))
	backKey     = key.NewBinding(key.WithKeys("b"), key.WithHelp("b", "page before"))
	providerKey = key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "next provider"))
	upKey       = key.NewBinding(key.WithKeys("up"), key.WithHelp("up/down", "move"))
	downKey     = key.NewBinding(key.WithKeys("down"))
	pageUpKey   = key.NewBinding(key.WithKeys("pgup"), key.WithHelp("pgup/pgdn", "scroll"))
	pageDownKey = key.NewBinding(key.WithKeys("pgdown"))
	homeKey     = key.NewBinding(key.WithKeys("home"))
	endKey      = key.NewBinding(key.WithKeys("end"))
	publicKey   = key.NewBinding(key.WithKeys("p"), key.WithHelp("p", "public key"))
	tagsKey     = key.NewBinding(key.WithKeys("t"), key.WithHelp("t", "tags"))
	leaveKey    = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back"))
	cancelKey   = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "cancel"))
	acceptKey   = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "list"))
	confirmKey  = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "destroy"))
	keepKey     = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "keep the key"))
	eraseKey    = key.NewBinding(key.WithKeys("backspace"))
	doneKey     = key.NewBinding(key.WithKeys("enter", "esc"), key.WithHelp("enter", "back to the list"))
)

// Options are what the workspace works with.
type Options struct {
	// Store has the choices of the form that were made last, and the
	// folder for the files that are written.
	Store *state.Store
	// Manager says which providers are open.
	Manager *provider.Manager
	// Runner runs the operations on keys.
	Runner *ops.Runner
	// Dir is the folder the run works in, when the program was given one:
	// the browser of the output folder starts there.
	Dir string
}

// listedMsg is the result of listing a page.
type listedMsg struct {
	seq    int
	page   int
	result *ops.ListKeysResult
	// tokens are the tokens of the provider, for the form of the filter.
	tokens []cryptoprov.TokenInfo
	err    error
	// shown says that the footer has the error already.
	shown bool
}

// infoMsg is the description of one key.
type infoMsg struct {
	seq    int
	result *ops.KeyInfoResult
	// public and tags say what was asked for.
	public bool
	tags   bool
	err    error
	shown  bool
}

// generatedMsg is the result of generating a key. It can have a result
// and an error: the key was created, and what followed failed.
type generatedMsg struct {
	seq    int
	result *ops.GenerateKeyResult
	err    error
	shown  bool
}

// destroyedMsg is the result of destroying a key.
type destroyedMsg struct {
	seq    int
	result *ops.DestroyKeyResult
	err    error
	shown  bool
}

// savedMsg is the result of writing the state file.
type savedMsg struct {
	err error
}

// Model is the Keys workspace.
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

	// infos are the providers that are open, and current is the one
	// whose keys are shown.
	infos   []provider.Info
	current int

	// filter is the listing that is asked for, without its page, and
	// values are the values of the form it came from.
	filter ops.ListKeysRequest
	values form.Values
	// typed is the line that is typed in stagePrefix and stageDestroy.
	typed string

	// keys are the keys of the page, of the token, and tokens are the
	// tokens of the provider. loaded says that a page was read, and
	// problem why it was not.
	keys    []cryptoprov.KeyInfo
	token   cryptoprov.TokenInfo
	tokens  []cryptoprov.TokenInfo
	loaded  bool
	problem string
	cursor  int
	// marks has, for every page that can be shown, the token that asks
	// for it; page is the one shown, and next the token of the one after
	// it, or empty.
	marks []string
	page  int
	next  string

	// detail is the key that is described, with what was asked for.
	detail *ops.KeyInfoResult
	public bool
	tags   bool
	// scroll is the first line shown of a description or a result.
	scroll int

	// form is the form of the filter or of a new key.
	form form.Model
	// result is the key that was generated, and failure what went wrong
	// after it was created.
	result  *ops.GenerateKeyResult
	failure string

	// victim is the key that is asked to be destroyed, and from the
	// stage the question came from.
	victim cryptoprov.KeyInfo
	from   stage

	// warned is set when the operator was told that the state is not
	// saved.
	warned bool
}

// New returns the Keys workspace. Nothing is read until a provider is
// open and the workspace is shown.
func New(theme kit.Theme, opts Options) Model {
	return Model{
		theme:   theme,
		store:   opts.Store,
		manager: opts.Manager,
		runner:  opts.Runner,
		base:    opts.Dir,
		marks:   []string{""},
	}
}

// Title is the name of the workspace.
func (m Model) Title() string {
	return title
}

// Init does nothing: the keys are listed when the workspace is shown.
func (m Model) Init() tea.Cmd {
	return nil
}

// save writes the state file.
func (m Model) save() tea.Msg {
	return savedMsg{err: m.store.Save()}
}

// ref is the provider whose keys are shown.
func (m Model) ref() provider.Ref {
	if m.current < len(m.infos) {
		return m.infos[m.current].Ref
	}
	return provider.Ref{}
}

// info is the provider whose keys are shown, and whether there is one.
func (m Model) info() (provider.Info, bool) {
	if m.current < len(m.infos) {
		return m.infos[m.current], true
	}
	return provider.Info{}, false
}

// forget drops what was read of a provider: another one is shown, or
// another filter.
func (m Model) forget() Model {
	m.keys, m.tokens, m.token = nil, nil, cryptoprov.TokenInfo{}
	m.loaded, m.problem = false, ""
	m.cursor, m.page, m.next, m.marks = 0, 0, "", []string{""}
	m.detail, m.result = nil, nil
	return m
}

// providers reads which providers are open now. What was shown of the
// ones before is dropped, and so is a filter on a token.
func (m Model) providers() Model {
	m = m.forget()
	m.infos, m.current, m.stage = nil, 0, stageList
	m.filter.Token = ops.TokenRef{}
	if values := maps.Clone(m.values); values != nil {
		delete(values, fieldToken)
		m.values = values
	}
	if s := m.manager.Session(); s != nil {
		m.infos = s.Providers()
	}
	return m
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

// list starts the operation that reads a page: the one marks has the
// token of.
func (m Model) list(page int) (Model, tea.Cmd) {
	info, ok := m.info()
	if !ok {
		return m, kit.Notify(noProviderText)
	}
	req := m.filter
	req.Provider = info.Ref
	req.PageToken = m.marks[page]
	runner, manager := m.runner, m.manager
	m.stage = stageList
	return m.start(opList,
		func(ctx context.Context, seq int) tea.Msg {
			result, err := runner.ListKeys(ctx, &req)
			msg := listedMsg{seq: seq, page: page, result: result, err: err}
			if s := manager.Session(); err == nil && info.HasTokens && s != nil {
				// the form of the filter offers them; the listing does
				// not depend on them
				msg.tokens, _ = s.Tokens(ctx, info.Ref)
			}
			return msg
		},
		func(seq int, err error) tea.Msg {
			return listedMsg{seq: seq, page: page, err: err, shown: true}
		})
}

// relist reads the first page: the filter or the provider has changed.
func (m Model) relist() (Model, tea.Cmd) {
	m = m.forget()
	return m.list(0)
}

// describe starts the operation that reads one key.
func (m Model) describe(id string, public, tags bool) (Model, tea.Cmd) {
	req := ops.KeyInfoRequest{
		Provider: m.ref(),
		Token:    m.filter.Token,
		ID:       id,
		Public:   public,
		Tags:     tags,
	}
	runner := m.runner
	return m.start(opInfo,
		func(ctx context.Context, seq int) tea.Msg {
			result, err := runner.KeyInfo(ctx, &req)
			return infoMsg{seq: seq, result: result, public: public, tags: tags, err: err}
		},
		func(seq int, err error) tea.Msg {
			return infoMsg{seq: seq, err: err, shown: true}
		})
}

// generate starts the operation that makes a key.
func (m Model) generate(req ops.GenerateKeyRequest) (Model, tea.Cmd) {
	runner := m.runner
	m.stage = stageList
	return m.start(opGenerate,
		func(ctx context.Context, seq int) tea.Msg {
			result, err := runner.GenerateKey(ctx, &req)
			return generatedMsg{seq: seq, result: result, err: err}
		},
		func(seq int, err error) tea.Msg {
			return generatedMsg{seq: seq, err: err, shown: true}
		})
}

// destroy starts the operation that destroys the key that was asked
// about, with what was typed: ops compares it with the label.
func (m Model) destroy() (Model, tea.Cmd) {
	req := ops.DestroyKeyRequest{
		Provider: m.ref(),
		Token:    m.filter.Token,
		ID:       m.victim.ID,
		Confirm:  m.typed,
	}
	runner := m.runner
	return m.start(opDestroy,
		func(ctx context.Context, seq int) tea.Msg {
			result, err := runner.DestroyKey(ctx, &req)
			return destroyedMsg{seq: seq, result: result, err: err}
		},
		func(seq int, err error) tea.Msg {
			return destroyedMsg{seq: seq, err: err, shown: true}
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
		if m.inForm() {
			var cmd tea.Cmd
			m.form, cmd = m.form.Update(msg)
			return m, cmd
		}
		return m, nil

	case kit.WorkDirMsg:
		m.base = msg.Dir
		return m, nil

	case kit.ProviderMsg:
		m = m.providers()
		if msg.Active && m.busy == "" && len(m.infos) > 0 {
			return m.list(0)
		}
		return m, nil

	case kit.ShownMsg:
		if m.stage == stageList && m.busy == "" && !m.loaded && len(m.infos) > 0 {
			return m.list(0)
		}
		return m, nil

	case savedMsg:
		if msg.err == nil || m.warned {
			return m, nil
		}
		m.warned = true
		return m, kit.NotifyError(msg.err)

	case listedMsg:
		return m.listed(msg)

	case infoMsg:
		if msg.seq != m.seq {
			return m, nil
		}
		m.busy = ""
		if msg.err != nil {
			return m, report(msg.err, msg.shown)
		}
		if m.stage != stageDetail {
			m.scroll = 0
		}
		m.detail, m.public, m.tags, m.stage = msg.result, msg.public, msg.tags, stageDetail
		return m, nil

	case generatedMsg:
		if msg.seq != m.seq {
			return m, nil
		}
		m.busy = ""
		if msg.result == nil {
			return m, report(msg.err, msg.shown)
		}
		// the key exists, whatever failed after it
		m.result, m.failure, m.scroll, m.stage = msg.result, "", 0, stageResult
		if msg.err != nil {
			m.failure = msg.err.Error()
		}
		return m, report(msg.err, msg.shown)

	case destroyedMsg:
		if msg.seq != m.seq {
			return m, nil
		}
		m.busy = ""
		if msg.err != nil {
			// the question stays: the label can be typed again
			return m, report(msg.err, msg.shown)
		}
		text := "Key " + ops.Confirmation(&msg.result.Key) + ": " + strings.ReplaceAll(string(msg.result.State), "_", " ")
		m.detail, m.typed = nil, ""
		m, cmd := m.list(m.page)
		return m, tea.Batch(kit.Notify(text), cmd)

	case form.SubmittedMsg:
		return m.submitted(msg)

	case form.CancelledMsg:
		if (msg.ID == filterID && m.stage == stageFilter) || (msg.ID == generateID && m.stage == stageGenerate) {
			m.stage = stageList
		}
		return m, nil
	}

	if m.inForm() {
		var cmd tea.Cmd
		m.form, cmd = m.form.Update(msg)
		return m, cmd
	}

	switch msg := msg.(type) {
	case tea.PasteMsg:
		if m.Typing() && m.busy == "" {
			m.typed += kit.Typed(msg.Content)
		}
	case tea.KeyPressMsg:
		return m.pressed(msg)
	}
	return m, nil
}

// inForm reports whether a form is on the screen.
func (m Model) inForm() bool {
	return m.stage == stageFilter || m.stage == stageGenerate
}

// listed takes a page that was read.
func (m Model) listed(msg listedMsg) (kit.Workspace, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	if msg.err != nil {
		// the rows of another filter or page are not left on the screen
		m.keys, m.loaded, m.next, m.problem = nil, false, "", ""
		if !msg.shown {
			m.problem = msg.err.Error()
		}
		return m, report(msg.err, msg.shown)
	}
	if msg.page != m.page {
		m.cursor = 0
	}
	m.keys, m.token, m.tokens = msg.result.Keys, msg.result.Token, msg.tokens
	m.loaded, m.problem = true, ""
	m.page, m.next = msg.page, msg.result.NextPageToken
	// the list is shared with the copies of the model
	m.marks = slices.Clone(m.marks[:msg.page+1])
	if m.next != "" {
		m.marks = append(m.marks, m.next)
	}
	m.cursor = max(min(m.cursor, len(m.keys)-1), 0)
	return m, nil
}

// submitted takes the values of a form: the filter is listed, the key is
// generated.
func (m Model) submitted(msg form.SubmittedMsg) (kit.Workspace, tea.Cmd) {
	switch {
	case msg.ID == filterID && m.stage == stageFilter:
		req, err := filterRequest(msg.Values, m.tokens)
		if err != nil {
			// the form has checked the values: this is not reached
			m.stage = stageList
			return m, kit.NotifyError(err)
		}
		m.filter, m.values = req, msg.Values
		return m.relist()

	case msg.ID == generateID && m.stage == stageGenerate:
		req, err := generateRequest(msg.Values, m.ref())
		if err != nil {
			m.stage = stageList
			return m, kit.NotifyError(err)
		}
		// the choices are the start of the next form
		m.store.SetChoice(state.ChoiceKeyAlgo, msg.Values[fieldAlgo])
		m.store.SetChoice(state.ChoiceKeySize, msg.Values[fieldSize])
		m.store.SetChoice(state.ChoiceKeyUsage, msg.Values[fieldPurpose])
		if folder := msg.Values[fieldFolder]; folder != "" {
			m.store.SetFolder(state.KindOutput, folder)
		}
		m, cmd := m.generate(req)
		return m, tea.Batch(m.save, cmd)
	}
	return m, nil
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
	case stagePrefix:
		switch {
		case key.Matches(press, acceptKey):
			m.filter.Prefix = m.typed
			// the map is shared with the copies of the model
			values := maps.Clone(m.values)
			if values == nil {
				values = form.Values{}
			}
			values[fieldPrefix] = m.typed
			m.values = values
			return m.relist()
		case key.Matches(press, cancelKey):
			m.stage = stageList
		default:
			m.typed = edit(m.typed, press)
		}
		return m, nil

	case stageDestroy:
		switch {
		case key.Matches(press, confirmKey):
			if m.typed != "" {
				return m.destroy()
			}
		case key.Matches(press, keepKey):
			m.stage, m.typed = m.from, ""
		default:
			m.typed = edit(m.typed, press)
		}
		return m, nil

	case stageDetail:
		switch {
		case key.Matches(press, leaveKey):
			m.stage, m.detail = stageList, nil
		case key.Matches(press, publicKey):
			return m.describe(m.detail.Key.ID, true, m.tags)
		case key.Matches(press, tagsKey):
			return m.describe(m.detail.Key.ID, m.public, true)
		case key.Matches(press, destroyKey):
			return m.ask(m.detail.Key), nil
		default:
			m.scroll = m.scrolled(press)
		}
		return m, nil

	case stageResult:
		if key.Matches(press, doneKey) {
			// the new key is in the list
			m.result = nil
			return m.list(m.page)
		}
		m.scroll = m.scrolled(press)
		return m, nil
	}
	return m.listKey(press)
}

// ask shows the question before a key is destroyed.
func (m Model) ask(k cryptoprov.KeyInfo) Model {
	m.victim, m.from, m.typed, m.stage = k, m.stage, "", stageDestroy
	return m
}

// edit applies a key to a line that is typed: a character is added, and
// backspace takes the last one away.
func edit(text string, press tea.KeyPressMsg) string {
	switch {
	case key.Matches(press, eraseKey):
		if r := []rune(text); len(r) > 0 {
			return string(r[:len(r)-1])
		}
	case press.Text != "":
		return text + kit.Typed(press.Text)
	}
	return text
}

// scrolled returns the first line of a description or a result after a
// key that moves it.
func (m Model) scrolled(press tea.KeyPressMsg) int {
	lines := len(m.lines(m.width))
	window := m.window(m.height)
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

// selected is the key under the cursor, and whether there is one.
func (m Model) selected() (cryptoprov.KeyInfo, bool) {
	if m.cursor < len(m.keys) {
		return m.keys[m.cursor], true
	}
	return cryptoprov.KeyInfo{}, false
}

// listKey handles a key of the list.
func (m Model) listKey(press tea.KeyPressMsg) (kit.Workspace, tea.Cmd) {
	rows := kit.Table{}.PageSize(m.tableHeight(m.height))
	switch {
	case key.Matches(press, detailKey):
		if k, ok := m.selected(); ok {
			return m.describe(k.ID, false, false)
		}
	case key.Matches(press, destroyKey):
		if k, ok := m.selected(); ok {
			return m.ask(k), nil
		}
	case key.Matches(press, generateKey):
		info, ok := m.info()
		if !ok {
			return m, kit.Notify(noProviderText)
		}
		m.form = m.generateForm(info)
		m.stage = stageGenerate
		return m, m.form.Init()
	case key.Matches(press, filterKey):
		if _, ok := m.info(); !ok {
			return m, kit.Notify(noProviderText)
		}
		m.form = m.filterForm()
		m.stage = stageFilter
		return m, m.form.Init()
	case key.Matches(press, prefixKey):
		if _, ok := m.info(); !ok {
			return m, kit.Notify(noProviderText)
		}
		m.stage, m.typed = stagePrefix, m.filter.Prefix
	case key.Matches(press, reloadKey):
		return m.list(m.page)
	case key.Matches(press, nextKey):
		if m.next != "" {
			return m.list(m.page + 1)
		}
	case key.Matches(press, backKey):
		if m.page > 0 {
			return m.list(m.page - 1)
		}
	case key.Matches(press, providerKey):
		if len(m.infos) > 1 {
			m.current = (m.current + 1) % len(m.infos)
			m.filter.Token = ops.TokenRef{}
			return m.relist()
		}
	case key.Matches(press, upKey):
		m.cursor--
	case key.Matches(press, downKey):
		m.cursor++
	case key.Matches(press, pageUpKey):
		m.cursor -= rows
	case key.Matches(press, pageDownKey):
		m.cursor += rows
	case key.Matches(press, homeKey):
		m.cursor = 0
	case key.Matches(press, endKey):
		m.cursor = len(m.keys) - 1
	}
	m.cursor = max(min(m.cursor, len(m.keys)-1), 0)
	return m, nil
}

// Typing reports whether keys are text now: a line or a field of a form
// is typed in.
func (m Model) Typing() bool {
	switch m.stage {
	case stagePrefix, stageDestroy:
		return true
	case stageFilter, stageGenerate:
		return m.form.Typing()
	}
	return false
}

// Modal reports whether a form is shown: tab and shift+tab move between
// its fields.
func (m Model) Modal() bool {
	return m.inForm()
}

// Keys are the keys of the workspace in its state.
func (m Model) Keys() []key.Binding {
	if m.inForm() {
		return m.form.Keys()
	}
	if m.busy != "" {
		return []key.Binding{cancelKey}
	}
	// the most important first: the footer shows what fits
	switch m.stage {
	case stagePrefix:
		return []key.Binding{acceptKey, cancelKey}
	case stageDestroy:
		return []key.Binding{confirmKey, keepKey}
	case stageDetail:
		return []key.Binding{publicKey, tagsKey, destroyKey, leaveKey, upKey, pageUpKey}
	case stageResult:
		return []key.Binding{doneKey, upKey, pageUpKey}
	}
	if len(m.infos) == 0 {
		return nil
	}
	var keys []key.Binding
	if len(m.keys) > 0 {
		keys = append(keys, detailKey)
	}
	keys = append(keys, generateKey)
	if len(m.keys) > 0 {
		keys = append(keys, destroyKey)
	}
	keys = append(keys, prefixKey, filterKey, reloadKey)
	if m.next != "" {
		keys = append(keys, nextKey)
	}
	if m.page > 0 {
		keys = append(keys, backKey)
	}
	if len(m.infos) > 1 {
		keys = append(keys, providerKey)
	}
	if len(m.keys) > 1 {
		keys = append(keys, upKey)
	}
	return keys
}

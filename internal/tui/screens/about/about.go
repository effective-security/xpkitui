package about

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// Info is what the workspace shows about the program.
type Info struct {
	// Version is the build version.
	Version string
	// Runtime is the version of Go the program was built with.
	Runtime string
	// Platform is the operating system and architecture.
	Platform string
	// ReleaseKey is the ID of the minisign key that signs the releases,
	// which is compiled into the program (internal/release); empty when it
	// is not known.
	ReleaseKey string
	// Providers are the kinds of key providers the program knows, with
	// whether this build has each.
	Providers []Provider
}

// Provider is a kind of key provider and whether the build has it.
type Provider struct {
	// Name names the kind.
	Name string
	// Excluded is why the build does not have it; empty when it has.
	Excluded string
}

// Options are the parts the workspace is made of.
type Options struct {
	// Info is what the workspace shows about the program.
	Info Info
	// Store is the remembered state.
	Store *state.Store
	// Levels are the names of the levels of the log the operator chooses
	// from. Without them the level cannot be changed here.
	Levels []string
	// Level is the name of the level in use at the start.
	Level string
	// SetLevel changes the level of the log. It is called when the key is
	// pressed, so it does not wait for anything: it sets a value in
	// memory.
	SetLevel func(level string)
	// Timeouts are the timeouts of a request to the network the operator
	// chooses from, in seconds; the first is the one in use when none was
	// chosen. Without them the timeout cannot be changed here.
	Timeouts []int
	// CheckProxy says what is wrong with the address of a proxy, or nil.
	// Without it the proxy cannot be changed here.
	CheckProxy func(address string) error
	// CheckUpdate asks for the latest release with the network settings
	// and says in a sentence how this build compares with it. It is
	// called only when the operator asks, as an operation that esc
	// cancels. Without it updates are not checked here.
	CheckUpdate func(ctx context.Context, settings state.Settings) (string, error)
}

// Model is the About workspace.
type Model struct {
	theme    kit.Theme
	info     Info
	store    *state.Store
	levels   []string
	setLevel func(level string)
	// level is the level of the log in use, and settings are the settings
	// as they were saved last.
	level    string
	settings state.Settings
	// timeouts are the timeouts to choose from, and checkProxy checks the
	// address of a proxy.
	timeouts   []int
	checkProxy func(address string) error
	// checkUpdate asks for the latest release; checking is set while it
	// runs, and checks is the number of the last check, which its result
	// carries.
	checkUpdate func(ctx context.Context, settings state.Settings) (string, error)
	checking    bool
	checks      int
	// confirm is set while the workspace asks whether to forget the state.
	confirm bool
	// typing is set while the address of the proxy is typed, typed is the
	// line, and refused says why the line before was not taken.
	typing  bool
	typed   string
	refused string
	// seq is the number of the last change of the settings or of the
	// state. The result of saving an older one is late and says nothing.
	seq int
}

// checkedMsg is the result of a check for updates: the sentence that
// says what it found, or why it failed. A check that was not started,
// because another operation runs, has neither: the footer has the reason.
type checkedMsg struct {
	seq  int
	text string
	err  error
	// started is false for a check the root model did not start.
	started bool
}

// savedMsg is the result of writing the state file after a change.
type savedMsg struct {
	seq int
	// done says what the change did.
	done string
	// forgot says that the change deleted the remembered state.
	forgot bool
	err    error
}

var (
	levelKey   = key.NewBinding(key.WithKeys("l"), key.WithHelp("l", "log level"))
	bordersKey = key.NewBinding(key.WithKeys("b"), key.WithHelp("b", "borders"))
	timeoutKey = key.NewBinding(key.WithKeys("t"), key.WithHelp("t", "timeout"))
	proxyKey   = key.NewBinding(key.WithKeys("p"), key.WithHelp("p", "proxy"))
	forgetKey  = key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "forget the remembered state"))
	updateKey  = key.NewBinding(key.WithKeys("u"), key.WithHelp("u", "check for updates"))
	stopKey    = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "stop the check"))
	yesKey     = key.NewBinding(key.WithKeys("y"), key.WithHelp("y", "delete"))
	noKey      = key.NewBinding(key.WithKeys("n", "esc"), key.WithHelp("any other key", "keep"))
	setKey     = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "use the proxy"))
	cancelKey  = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "cancel"))
	eraseKey   = key.NewBinding(key.WithKeys("backspace"))
)

// maxProxy is the number of characters the address of a proxy has at
// most.
const maxProxy = 200

// noProxy is said of the proxy when none is set.
const noProxy = "the one of the environment"

// The names of the two kinds of borders.
const (
	bordersBox   = "box drawing"
	bordersASCII = "ASCII"
)

// New returns the About workspace.
func New(theme kit.Theme, opts Options) Model {
	m := Model{
		theme:  theme,
		info:   opts.Info,
		store:  opts.Store,
		level:  opts.Level,
		levels: opts.Levels,
	}
	if opts.SetLevel != nil && len(opts.Levels) > 0 {
		m.setLevel = opts.SetLevel
	}
	m.timeouts, m.checkProxy = opts.Timeouts, opts.CheckProxy
	m.checkUpdate = opts.CheckUpdate
	m.settings = m.store.Settings()
	return m
}

// Title is the name of the workspace.
func (m Model) Title() string {
	return "About"
}

// Init has nothing to load, and asks nothing: updates are checked when
// the operator asks.
func (m Model) Init() tea.Cmd {
	return nil
}

// Update handles a message.
func (m Model) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	switch msg := msg.(type) {
	case savedMsg:
		if msg.seq != m.seq {
			// a later change says what the state is now
			return m, nil
		}
		switch {
		case msg.err != nil && msg.forgot:
			return m, kit.NotifyError(msg.err)
		case msg.err != nil:
			return m, func() tea.Msg {
				return kit.NoticeMsg{Text: msg.done + " It was not saved: " + msg.err.Error(), Error: true}
			}
		}
		return m, kit.Notify(msg.done)

	case checkedMsg:
		if msg.seq != m.checks {
			return m, nil
		}
		m.checking = false
		switch {
		case !msg.started:
			// the footer says why the check did not run
			return m, nil
		case errors.Is(msg.err, context.Canceled):
			return m, kit.Notify("The check for updates was stopped.")
		case msg.err != nil:
			return m, kit.NotifyError(errors.WithMessage(msg.err, "check for updates"))
		}
		return m, kit.Notify(msg.text)

	case tea.PasteMsg:
		// an address can be pasted
		if m.typing {
			m.typed = cut(m.typed + kit.Typed(msg.Content))
			m.refused = ""
		}

	case tea.KeyPressMsg:
		if m.typing {
			return m.typeProxy(msg)
		}
		return m.press(msg)
	}
	return m, nil
}

// cut returns at most as many characters of an address as one has.
func cut(s string) string {
	if utf8.RuneCountInString(s) <= maxProxy {
		return s
	}
	return string([]rune(s)[:maxProxy])
}

// timeout is the timeout of a request in use, in seconds: the one that
// was chosen, or the first of the list.
func (m Model) timeout() int {
	if m.settings.HTTPTimeout > 0 || len(m.timeouts) == 0 {
		return m.settings.HTTPTimeout
	}
	return m.timeouts[0]
}

// typeProxy handles a key while the address of the proxy is typed. An
// address that is not one is not taken, and the line stays to be
// corrected.
func (m Model) typeProxy(press tea.KeyPressMsg) (kit.Workspace, tea.Cmd) {
	switch {
	case key.Matches(press, cancelKey):
		m.typing, m.typed, m.refused = false, "", ""

	case key.Matches(press, setKey):
		if err := m.checkProxy(m.typed); err != nil {
			m.refused = err.Error()
			return m, nil
		}
		m.settings.Proxy = m.typed
		m.typing, m.typed, m.refused = false, "", ""
		m.store.SetSettings(m.settings)
		done := "Requests go through the proxy " + m.settings.Proxy + "."
		if m.settings.Proxy == "" {
			done = "Requests use the proxy of the environment, when it names one."
		}
		return m.save(done, false)

	case key.Matches(press, eraseKey):
		if _, size := utf8.DecodeLastRuneInString(m.typed); size > 0 {
			m.typed = m.typed[:len(m.typed)-size]
		}
		m.refused = ""

	case press.Text != "":
		m.typed = cut(m.typed + kit.Typed(press.Text))
		m.refused = ""
	}
	return m, nil
}

// press handles a key. A change is made here, in the order of the keys:
// the level of the log is set, and the Store gets the settings. Only the
// writing of the file is left to a command, and commands run in any order:
// each writes what the Store has when it runs, so the last one to run
// leaves the last state in the file.
func (m Model) press(press tea.KeyPressMsg) (kit.Workspace, tea.Cmd) {
	if m.confirm {
		m.confirm = false
		if key.Matches(press, yesKey) {
			// the settings go with the file; the level of this run stays
			m.store.Clear()
			m.settings = state.Settings{}
			return m.save("The remembered state was deleted.", true)
		}
		return m, kit.Notify("Nothing was deleted.")
	}
	switch {
	case m.checking && key.Matches(press, stopKey):
		// the operation still returns, and its result is shown
		return m, kit.CancelOperation()

	case key.Matches(press, updateKey) && m.checkUpdate != nil && !m.checking:
		return m.check()

	case key.Matches(press, forgetKey):
		m.confirm = true

	case key.Matches(press, levelKey) && m.setLevel != nil:
		// the level after the one in use; after the last, the first
		m.level = m.levels[(slices.Index(m.levels, m.level)+1)%len(m.levels)]
		m.settings.LogLevel = m.level
		m.setLevel(m.level)
		m.store.SetSettings(m.settings)
		m, cmd := m.save("The level of the log is "+strings.ToUpper(m.level)+".", false)
		return m, tea.Batch(kit.SetLogLevel(m.level, m.seq), cmd)

	case key.Matches(press, bordersKey):
		m.settings.ASCII = !m.settings.ASCII
		m.store.SetSettings(m.settings)
		return m.save("Borders are drawn with "+m.borders(m.settings.ASCII)+" characters from the next start.", false)

	case key.Matches(press, timeoutKey) && len(m.timeouts) > 0:
		// the timeout after the one in use; after the last, the first
		m.settings.HTTPTimeout = m.timeouts[(slices.Index(m.timeouts, m.timeout())+1)%len(m.timeouts)]
		m.store.SetSettings(m.settings)
		return m.save("A request to the network is given up after "+strconv.Itoa(m.settings.HTTPTimeout)+" seconds.", false)

	case key.Matches(press, proxyKey) && m.checkProxy != nil:
		m.typing, m.typed, m.refused = true, m.settings.Proxy, ""
	}
	return m, nil
}

// check starts the check for updates, with the network settings in use.
func (m Model) check() (Model, tea.Cmd) {
	m.checks++
	m.checking = true
	seq, settings, checkUpdate := m.checks, m.settings, m.checkUpdate
	return m, kit.StartOperation(kit.Operation{
		Title: "Check for updates",
		Run: func(ctx context.Context) tea.Msg {
			text, err := checkUpdate(ctx, settings)
			return checkedMsg{seq: seq, text: text, err: err, started: true}
		},
		Failed: func(error) tea.Msg { return checkedMsg{seq: seq} },
	})
}

// Typing reports whether keys are text now: the address of the proxy is
// typed.
func (m Model) Typing() bool {
	return m.typing
}

// save returns the command that writes the state file after a change,
// which the Store has already. A change that could not be written is
// still in use for this run.
func (m Model) save(done string, forgot bool) (Model, tea.Cmd) {
	m.seq++
	store, seq := m.store, m.seq
	return m, func() tea.Msg {
		return savedMsg{seq: seq, done: done, forgot: forgot, err: store.Save()}
	}
}

func (m Model) borders(ascii bool) string {
	if ascii {
		return bordersASCII
	}
	return bordersBox
}

// Modal reports whether the workspace asks its question, which every key
// answers: tab and a digit keep the state as any other key does, and do
// not open another workspace with the question left open.
func (m Model) Modal() bool {
	return m.confirm
}

// Keys are the keys of the workspace.
func (m Model) Keys() []key.Binding {
	switch {
	case m.confirm:
		return []key.Binding{yesKey, noKey}
	case m.typing:
		return []key.Binding{setKey, cancelKey}
	}
	var keys []key.Binding
	switch {
	case m.checking:
		keys = append(keys, stopKey)
	case m.checkUpdate != nil:
		keys = append(keys, updateKey)
	}
	if m.setLevel != nil {
		keys = append(keys, levelKey)
	}
	keys = append(keys, bordersKey)
	if len(m.timeouts) > 0 {
		keys = append(keys, timeoutKey)
	}
	if m.checkProxy != nil {
		keys = append(keys, proxyKey)
	}
	return append(keys, forgetKey)
}

// View draws the workspace.
func (m Model) View(width, _ int) string {
	var b strings.Builder
	_, _ = b.WriteString("\n " + m.theme.Title.Render("xpkitui") + "\n\n")
	version := kit.SanitizeLine(m.info.Version)
	if key := releaseKeyPrefix + kit.SanitizeLine(m.info.ReleaseKey); m.info.ReleaseKey != "" &&
		lipgloss.Width(version+key) <= width-len(indent)-nameWidth {
		// on the row of the version, where it fits: the page is as long
		// as the body of the smallest screen
		version += key
	}
	b.WriteString(m.row("Version", version))
	// one row for the two: the page is as long as the body of the
	// smallest screen
	b.WriteString(m.row("Built with", kit.SanitizeLine(m.info.Runtime)+" for "+kit.SanitizeLine(m.info.Platform)))
	built, left := m.providers()
	if built != "" {
		b.WriteString(m.row("Providers", built))
	}
	if left != "" {
		// a configuration of one of them is not opened
		b.WriteString(m.row("Left out", m.theme.Warn.Render(left)))
	}

	b.WriteString("\n " + m.theme.Title.Render("Settings") + "\n\n")
	if m.level != "" {
		b.WriteString(m.row("Log level", strings.ToUpper(kit.SanitizeLine(m.level))))
	}
	borders := m.borders(m.theme.ASCII)
	if m.settings.ASCII != m.theme.ASCII {
		// --ascii, or a setting that waits for the next start
		borders += " in this run; the setting is " + m.borders(m.settings.ASCII)
	}
	b.WriteString(m.row("Borders", borders))
	b.WriteString(m.row("Requests", m.requests(width-len(indent)-nameWidth-1)))

	b.WriteString("\n " + m.theme.Title.Render("Remembered state") + "\n\n")
	if path := m.store.Path(); path != "" {
		b.WriteString(m.row("File", kit.FitPath(path, width-len(indent)-nameWidth-1)))
	} else {
		b.WriteString(m.row("File", m.theme.Warn.Render("none: nothing is remembered after this run")))
	}
	// a question takes the place of the sentence: the page is as long
	// as the body of the smallest screen
	switch {
	case m.confirm:
		b.WriteString("\n " + m.theme.Warn.Render("Delete the remembered state?") + " Press " + m.theme.Key.Render("y") + " to delete it, any other key to keep it.\n")
	case m.typing:
		line := " " + m.theme.Label.Render("Proxy") + " > " + kit.FitPath(m.typed, max(width-12, 0)) + "_"
		if m.refused != "" {
			line = " " + m.theme.Warn.Render(kit.FitPath(m.refused, max(width-2, 0)))
		}
		b.WriteString("\n" + line + "\n")
	default:
		b.WriteString("\n " + m.theme.Muted.Render("The state has paths and choices only: no PIN and no content of a file.") + "\n")
	}
	return b.String()
}

// requests says how a request to the network is made: the timeout and
// the proxy, which the fetches of Inspect and the check for updates use.
func (m Model) requests(room int) string {
	text := "the default timeout; proxy: "
	if timeout := m.timeout(); timeout > 0 {
		text = "given up after " + strconv.Itoa(timeout) + "s; proxy: "
	}
	if m.settings.Proxy == "" {
		return text + noProxy
	}
	// the address is from the state file, which anyone with access to
	// it can write
	return text + kit.FitPath(m.settings.Proxy, max(room-len(text), 0))
}

// providers names the kinds of providers the build has, and the ones it
// does not have with the reason, each list on one line.
func (m Model) providers() (built, left string) {
	var has, lacks []string
	for _, p := range m.info.Providers {
		name := kit.SanitizeLine(p.Name)
		if p.Excluded == "" {
			has = append(has, name)
		} else {
			lacks = append(lacks, name+" ("+kit.SanitizeLine(p.Excluded)+")")
		}
	}
	return strings.Join(has, ", "), strings.Join(lacks, ", ")
}

// The columns of a row.
const (
	indent    = "   "
	nameWidth = 12
	// releaseKeyPrefix comes before the ID of the key of the releases on
	// the row of the version.
	releaseKeyPrefix = ", release key "
)

// row draws a name and its value. A value that comes from outside the
// program is sanitized by the caller.
func (m Model) row(name, value string) string {
	return indent + m.theme.Label.Render(name) + strings.Repeat(" ", max(nameWidth-len(name), 1)) + value + "\n"
}

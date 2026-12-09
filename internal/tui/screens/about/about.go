package about

import (
	"slices"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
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
	// SetLevel changes the level of the log. A command calls it.
	SetLevel func(level string)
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
	// confirm is set while the workspace asks whether to forget the state.
	confirm bool
}

// forgotMsg is the result of deleting the remembered state.
type forgotMsg struct {
	err error
}

var (
	levelKey   = key.NewBinding(key.WithKeys("l"), key.WithHelp("l", "log level"))
	bordersKey = key.NewBinding(key.WithKeys("b"), key.WithHelp("b", "borders"))
	forgetKey  = key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "forget the remembered state"))
	yesKey     = key.NewBinding(key.WithKeys("y"), key.WithHelp("y", "delete"))
	noKey      = key.NewBinding(key.WithKeys("n", "esc"), key.WithHelp("any other key", "keep"))
)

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
	m.settings = m.store.Settings()
	return m
}

// Title is the name of the workspace.
func (m Model) Title() string {
	return "About"
}

// Init has nothing to load.
func (m Model) Init() tea.Cmd {
	return nil
}

// Update handles a message.
func (m Model) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	switch msg := msg.(type) {
	case forgotMsg:
		if msg.err != nil {
			return m, kit.NotifyError(msg.err)
		}
		// the settings went with the file; the level of this run stays
		m.settings = state.Settings{}
		return m, kit.Notify("The remembered state was deleted.")

	case tea.KeyPressMsg:
		return m.press(msg)
	}
	return m, nil
}

func (m Model) press(press tea.KeyPressMsg) (kit.Workspace, tea.Cmd) {
	if m.confirm {
		m.confirm = false
		if key.Matches(press, yesKey) {
			store := m.store
			return m, func() tea.Msg { return forgotMsg{err: store.Forget()} }
		}
		return m, kit.Notify("Nothing was deleted.")
	}
	switch {
	case key.Matches(press, forgetKey):
		m.confirm = true

	case key.Matches(press, levelKey) && m.setLevel != nil:
		// the level after the one in use; after the last, the first
		m.level = m.levels[(slices.Index(m.levels, m.level)+1)%len(m.levels)]
		m.settings.LogLevel = m.level
		level, set := m.level, m.setLevel
		apply := func() { set(level) }
		return m, tea.Batch(kit.SetLogLevel(level), m.save(apply, "The level of the log is "+strings.ToUpper(level)+"."))

	case key.Matches(press, bordersKey):
		m.settings.ASCII = !m.settings.ASCII
		return m, m.save(nil, "Borders are drawn with "+m.borders(m.settings.ASCII)+" characters from the next start.")
	}
	return m, nil
}

// save returns the command that puts the settings to use and writes them
// to the state file. A setting that could not be written is still in use
// for this run.
func (m Model) save(apply func(), done string) tea.Cmd {
	store, settings := m.store, m.settings
	return func() tea.Msg {
		if apply != nil {
			apply()
		}
		store.SetSettings(settings)
		if err := store.Save(); err != nil {
			return kit.NoticeMsg{Text: done + " It was not saved: " + err.Error(), Error: true}
		}
		return kit.NoticeMsg{Text: done}
	}
}

func (m Model) borders(ascii bool) string {
	if ascii {
		return bordersASCII
	}
	return bordersBox
}

// Keys are the keys of the workspace.
func (m Model) Keys() []key.Binding {
	if m.confirm {
		return []key.Binding{yesKey, noKey}
	}
	keys := []key.Binding{forgetKey, bordersKey}
	if m.setLevel != nil {
		keys = []key.Binding{levelKey, bordersKey, forgetKey}
	}
	return keys
}

// View draws the workspace.
func (m Model) View(width, _ int) string {
	var b strings.Builder
	b.WriteString("\n " + m.theme.Title.Render("xpkitui") + "\n\n")
	b.WriteString(m.row("Version", kit.SanitizeLine(m.info.Version)))
	b.WriteString(m.row("Go", kit.SanitizeLine(m.info.Runtime)))
	b.WriteString(m.row("Platform", kit.SanitizeLine(m.info.Platform)))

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

	b.WriteString("\n " + m.theme.Title.Render("Remembered state") + "\n\n")
	if path := m.store.Path(); path != "" {
		b.WriteString(m.row("File", kit.FitPath(path, width-len(indent)-nameWidth-1)))
	} else {
		b.WriteString(m.row("File", m.theme.Warn.Render("none: nothing is remembered after this run")))
	}
	b.WriteString("\n " + m.theme.Muted.Render("The state has paths and choices only: no PIN and no content of a file.") + "\n")

	if m.confirm {
		b.WriteString("\n " + m.theme.Warn.Render("Delete the remembered state?") + " Press y to delete it, any other key to keep it.\n")
	}
	return b.String()
}

// The columns of a row.
const (
	indent    = "   "
	nameWidth = 12
)

// row draws a name and its value. A value that comes from outside the
// program is sanitized by the caller.
func (m Model) row(name, value string) string {
	return indent + m.theme.Label.Render(name) + strings.Repeat(" ", max(nameWidth-len(name), 1)) + value + "\n"
}

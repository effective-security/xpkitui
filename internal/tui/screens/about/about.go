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
	// seq is the number of the last change of the settings or of the
	// state. The result of saving an older one is late and says nothing.
	seq int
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

	case tea.KeyPressMsg:
		return m.press(msg)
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
	}
	return m, nil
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

	b.WriteString("\n " + m.theme.Title.Render("Remembered state") + "\n\n")
	if path := m.store.Path(); path != "" {
		b.WriteString(m.row("File", kit.FitPath(path, width-len(indent)-nameWidth-1)))
	} else {
		b.WriteString(m.row("File", m.theme.Warn.Render("none: nothing is remembered after this run")))
	}
	// the question takes the place of the sentence: the page is as long
	// as the body of the smallest screen
	if m.confirm {
		b.WriteString("\n " + m.theme.Warn.Render("Delete the remembered state?") + " Press y to delete it, any other key to keep it.\n")
	} else {
		b.WriteString("\n " + m.theme.Muted.Render("The state has paths and choices only: no PIN and no content of a file.") + "\n")
	}
	return b.String()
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
)

// row draws a name and its value. A value that comes from outside the
// program is sanitized by the caller.
func (m Model) row(name, value string) string {
	return indent + m.theme.Label.Render(name) + strings.Repeat(" ", max(nameWidth-len(name), 1)) + value + "\n"
}

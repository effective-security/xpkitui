package tui

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/xpkitui", "tui")

// Options are the parts the root model is made of.
type Options struct {
	// Version is the version of the program, for the header.
	Version string
	// Theme is the look of the program.
	Theme kit.Theme
	// Workspaces are the entries of the workspace bar, in its order. The
	// first is open at the start.
	Workspaces []kit.Workspace
	// Notice is shown in the footer at the start, when it is not empty:
	// what went wrong before the program could draw.
	Notice string
	// Context ends when the program does. The context of an operation is
	// made from it. Without one, operations end only when they are
	// cancelled.
	Context context.Context
	// LogLevel is the name of the level of the log at the start, for the
	// header.
	LogLevel string
	// Clock gives the time for the header. Without it the header has no
	// time.
	Clock func() time.Time
}

// Model is the root model of the program.
type Model struct {
	version    string
	theme      kit.Theme
	keys       kit.KeyMap
	workspaces []kit.Workspace
	active     int
	width      int
	height     int
	notice     kit.NoticeMsg
	// help is set while the list of the keys is shown in place of the
	// workspace.
	help bool

	ctx   context.Context
	level string
	clock func() time.Time
	// now is the time of the header: what the clock said last.
	now time.Time
	// op is the operation that runs, and seq the number of the last one
	// that was started.
	op  running
	seq int
	// quitting is set when the quit key was pressed once while an
	// operation runs: the second press quits.
	quitting bool
}

// running is the operation in progress. Its seq is zero when none runs.
type running struct {
	seq    int
	title  string
	cancel context.CancelFunc
	failed func(err error) tea.Msg
	// cancelled is set when the context was ended and the operation has
	// not returned yet.
	cancelled bool
}

// operationMsg is the end of an operation: its result, or the reason it
// has none.
type operationMsg struct {
	seq    int
	result tea.Msg
	err    error
}

// clockMsg is the time, for the header.
type clockMsg time.Time

// The texts of the header.
const (
	noProvider      = "no provider"
	stateRunning    = "running"
	stateCancelling = "cancelling"
	clockLayout     = "15:04Z"
)

// helpKeyWidth is the width of the column with the keys in the list of
// the keys.
const helpKeyWidth = 14

// helpBack is the footer entry of the list of the keys.
var helpBack = key.NewBinding(key.WithKeys("esc"), key.WithHelp("any key", "back"))

// New returns the root model.
func New(opts Options) Model {
	return Model{
		version:    opts.Version,
		theme:      opts.Theme,
		keys:       kit.DefaultKeyMap(),
		workspaces: opts.Workspaces,
		notice:     kit.NoticeMsg{Text: opts.Notice, Error: opts.Notice != ""},
		ctx:        cmp.Or(opts.Context, context.Background()),
		level:      opts.LogLevel,
		clock:      opts.Clock,
	}
}

// Init starts every workspace, and the clock of the header.
func (m Model) Init() tea.Cmd {
	cmds := make([]tea.Cmd, 0, len(m.workspaces)+1)
	for _, w := range m.workspaces {
		cmds = append(cmds, w.Init())
	}
	if clock := m.clock; clock != nil {
		cmds = append(cmds, func() tea.Msg { return clockMsg(clock()) })
	}
	return tea.Batch(cmds...)
}

// Update handles a message. A key goes to the open workspace, unless it is
// one of the keys that work everywhere. Every other message goes to all
// workspaces: the result of a command belongs to the workspace that started
// it, which may no longer be the open one.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		width, height := kit.BodySize(msg.Width, msg.Height)
		return m.broadcast(tea.WindowSizeMsg{Width: width, Height: height})

	case kit.NoticeMsg:
		m.notice = msg
		return m, nil

	case kit.LogLevelMsg:
		m.level = msg.Level
		return m, nil

	case clockMsg:
		m.now = time.Time(msg)
		return m, m.tick()

	case kit.StartOperationMsg:
		return m.start(msg.Operation)

	case kit.CancelOperationMsg:
		if m.op.seq != 0 && !m.op.cancelled {
			m.op.cancel()
			m.op.cancelled = true
		}
		return m, nil

	case operationMsg:
		return m.finish(msg)

	case tea.KeyPressMsg:
		if key.Matches(msg, m.keys.Quit) {
			if m.op.seq == 0 {
				return m, tea.Quit
			}
			if !m.quitting {
				// a key pressed by mistake does not end what runs
				m.quitting = true
				m.notice = kit.NoticeMsg{
					Text:  m.op.title + " is running. Press ctrl+c again to cancel it and quit.",
					Error: true,
				}
				return m, nil
			}
			m.op.cancel()
			return m, tea.Quit
		}
		m.quitting = false
		m.notice = kit.NoticeMsg{}
		if m.help {
			// any key closes the list, and does nothing else
			m.help = false
			return m, nil
		}
		// a character is text while a field is typed in
		if key.Matches(msg, m.keys.Help) && (msg.Text == "" || !m.typing()) {
			m.help = true
			return m, nil
		}
		for i, binding := range m.keys.Workspaces {
			if i < len(m.workspaces) && key.Matches(msg, binding) {
				m.active = i
				return m, nil
			}
		}
		if len(m.workspaces) == 0 {
			return m, nil
		}
		var cmd tea.Cmd
		m.workspaces = append([]kit.Workspace(nil), m.workspaces...)
		m.workspaces[m.active], cmd = m.workspaces[m.active].Update(msg)
		return m, cmd
	}
	return m.broadcast(msg)
}

// start runs an operation, unless one runs already.
func (m Model) start(op kit.Operation) (tea.Model, tea.Cmd) {
	if op.Run == nil {
		return m, nil
	}
	if m.op.seq != 0 {
		m.notice = kit.NoticeMsg{
			Text:  fmt.Sprintf("%s was not started: %s is still running.", op.Title, m.op.title),
			Error: true,
		}
		if op.Failed == nil {
			return m, nil
		}
		return m.deliver(op.Failed(kit.ErrBusy))
	}
	m.seq++
	ctx, cancel := context.WithCancel(m.ctx)
	m.op = running{
		seq:    m.seq,
		title:  op.Title,
		cancel: cancel,
		failed: op.Failed,
	}
	seq := m.seq
	return m, func() tea.Msg { return run(ctx, seq, op) }
}

// run is the command of an operation. A panic of the operation does not
// end the program: it is logged with its trace, and is the error of the
// message.
func run(ctx context.Context, seq int, op kit.Operation) (msg operationMsg) {
	msg.seq = seq
	started := time.Now()
	logger.KV(xlog.INFO, "status", "started", "operation", op.Title)
	defer func() {
		if r := recover(); r != nil {
			msg.result = nil
			msg.err = errors.Newf("%s failed: panic: %v", op.Title, r)
			logger.KV(xlog.ERROR,
				"reason", "panic",
				"operation", op.Title,
				"err", fmt.Sprintf("%+v", msg.err),
			)
			return
		}
		logger.KV(xlog.INFO,
			"status", "returned",
			"operation", op.Title,
			"elapsed", time.Since(started).Round(time.Millisecond).String(),
		)
	}()
	msg.result = op.Run(ctx)
	return msg
}

// finish takes the end of an operation and gives its result to the
// workspaces.
func (m Model) finish(msg operationMsg) (tea.Model, tea.Cmd) {
	if msg.seq != m.op.seq {
		return m, nil
	}
	op := m.op
	op.cancel()
	m.op = running{}
	m.quitting = false
	result := msg.result
	if msg.err != nil {
		m.notice = kit.NoticeMsg{Text: msg.err.Error(), Error: true}
		if op.failed != nil {
			result = op.failed(msg.err)
		}
	}
	return m.deliver(result)
}

// deliver gives the message of an operation to the model, as if a command
// had returned it.
func (m Model) deliver(msg tea.Msg) (tea.Model, tea.Cmd) {
	if msg == nil {
		return m, nil
	}
	return m.Update(msg)
}

// tick returns the command that reads the clock when the minute of the
// time in the header ends.
func (m Model) tick() tea.Cmd {
	clock := m.clock
	if clock == nil {
		return nil
	}
	rest := time.Minute - time.Duration(m.now.Second())*time.Second - time.Duration(m.now.Nanosecond())
	return tea.Tick(rest, func(time.Time) tea.Msg { return clockMsg(clock()) })
}

func (m Model) broadcast(msg tea.Msg) (tea.Model, tea.Cmd) {
	workspaces := make([]kit.Workspace, len(m.workspaces))
	cmds := make([]tea.Cmd, len(m.workspaces))
	for i, w := range m.workspaces {
		workspaces[i], cmds[i] = w.Update(msg)
	}
	m.workspaces = workspaces
	return m, tea.Batch(cmds...)
}

// View draws the frame around the open workspace.
func (m Model) View() tea.View {
	view := tea.NewView(m.content())
	view.AltScreen = true
	return view
}

func (m Model) content() string {
	if kit.TooSmall(m.width, m.height) {
		return kit.TooSmallView(m.width, m.height)
	}
	frame := kit.Frame{
		Theme:   m.theme,
		Width:   m.width,
		Height:  m.height,
		Title:   "xpkitui " + m.version,
		Context: m.context(),
		Status:  m.status(),
		Active:  m.active,
	}
	for _, w := range m.workspaces {
		frame.Tabs = append(frame.Tabs, w.Title())
	}
	switch {
	case m.help:
		frame.Body = m.helpView()
		frame.Keys = []key.Binding{helpBack}
	case len(m.workspaces) > 0:
		open := m.workspaces[m.active]
		frame.Body = open.View(kit.BodySize(m.width, m.height))
		frame.Keys = open.Keys()
	}
	frame.GlobalKeys = []key.Binding{m.keys.Help, m.workspaceKeys(), m.keys.Quit}
	if m.notice.Text != "" {
		style := m.theme.OK
		if m.notice.Error {
			style = m.theme.Error
		}
		frame.Message = style.Render(kit.SanitizeLine(m.notice.Text))
	}
	return frame.View()
}

// context is the middle of the header: the provider in use, and the
// operation that runs. Its state is a word, not a color.
func (m Model) context() string {
	if m.op.seq == 0 {
		return noProvider
	}
	state := stateRunning
	if m.op.cancelled {
		state = stateCancelling
	}
	return noProvider + "   [" + state + "] " + kit.SanitizeLine(m.op.title)
}

// status is the right part of the header: the level of the log and the
// time in UTC.
func (m Model) status() string {
	var parts []string
	if m.level != "" {
		parts = append(parts, strings.ToUpper(kit.SanitizeLine(m.level)))
	}
	if !m.now.IsZero() {
		parts = append(parts, m.now.UTC().Format(clockLayout))
	}
	return strings.Join(parts, "  ")
}

// typing reports whether the open workspace takes keys as text now.
func (m Model) typing() bool {
	if len(m.workspaces) == 0 {
		return false
	}
	typist, ok := m.workspaces[m.active].(kit.Typist)
	return ok && typist.Typing()
}

// helpView lists the keys: all the keys of the open workspace in its
// state, of which the footer shows the ones that fit, and the keys that
// work everywhere.
func (m Model) helpView() string {
	line := func(keys, action string) string {
		return "   " + m.theme.Key.Render(keys) + strings.Repeat(" ", max(helpKeyWidth-len(keys), 1)) + action
	}
	lines := []string{""}
	if len(m.workspaces) > 0 {
		open := m.workspaces[m.active]
		lines = append(lines, " "+m.theme.Title.Render("Keys of "+open.Title()), "")
		for _, binding := range open.Keys() {
			if help := binding.Help(); help.Key != "" {
				lines = append(lines, line(help.Key, help.Desc))
			}
		}
		lines = append(lines, "")
	}
	lines = append(lines, " "+m.theme.Title.Render("Everywhere"), "")
	if workspaces := m.workspaceKeys(); workspaces.Help().Key != "" {
		titles := make([]string, len(m.workspaces))
		for i, w := range m.workspaces {
			titles[i] = w.Title()
		}
		lines = append(lines, line(workspaces.Help().Key, "workspaces: "+strings.Join(titles, ", ")))
	}
	lines = append(lines,
		line("? or f1", "this list; f1 while a field is typed in"),
		line(m.keys.Quit.Help().Key, m.keys.Quit.Help().Desc),
	)
	return strings.Join(lines, "\n")
}

// workspaceKeys is the footer entry of the function keys of the workspaces.
func (m Model) workspaceKeys() key.Binding {
	if len(m.workspaces) < 2 {
		return key.NewBinding(key.WithDisabled())
	}
	first := m.keys.Workspaces[0].Help().Key
	last := m.keys.Workspaces[min(len(m.workspaces), len(m.keys.Workspaces))-1].Help().Key
	return key.NewBinding(key.WithKeys(first), key.WithHelp(first+"-"+last, "workspaces"))
}

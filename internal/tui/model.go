package tui

import (
	"cmp"
	"context"
	"fmt"
	"slices"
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
	// provider names the default provider, for the header; empty when
	// none is open.
	provider string
	// levelSeq and providerSeq are the numbers of the changes the level
	// and the provider of the header came with: an older one is late.
	levelSeq    int
	providerSeq int
	// session is what the header says about a ceremony.
	session kit.SessionMsg
	// workDirSeq is the number of the working folder the workspaces
	// were told last.
	workDirSeq int
	clock      func() time.Time
	// now is the time of the header: what the clock said last.
	now time.Time
	// op is the operation that runs, and seq the number of the last one
	// that was started.
	op  running
	seq int
	// quitting is set when the quit key was pressed once while an
	// operation runs or a session is open: the second press quits.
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
const helpKeyWidth = 17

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
// one of the keys that work everywhere, and so does what is pasted: it is
// text for the screen that is shown. Every other message goes to all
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
		if msg.Seq >= m.levelSeq {
			m.level, m.levelSeq = msg.Level, msg.Seq
		}
		return m, nil

	case kit.ProviderMsg:
		if msg.Seq >= m.providerSeq {
			m.provider, m.providerSeq = msg.Text, msg.Seq
		}
		// a workspace reads what is open now, whatever the message says
		return m.broadcast(msg)

	case kit.SessionMsg:
		if msg.Seq >= m.session.Seq {
			m.session = msg
		}
		return m, nil

	case kit.WorkDirMsg:
		// The message is the folder: a workspace has nowhere else to
		// read it. One that arrives after a newer one is not given on.
		if msg.Seq < m.workDirSeq {
			return m, nil
		}
		m.workDirSeq = msg.Seq
		return m.broadcast(msg)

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

	case kit.ShowMsg:
		return m.show(msg)

	case tea.KeyPressMsg:
		if key.Matches(msg, m.keys.Quit) {
			question := m.quitQuestion()
			if question == "" {
				return m, tea.Quit
			}
			if !m.quitting {
				// a key pressed by mistake does not end what runs, or
				// the run of a session
				m.quitting = true
				m.notice = kit.NoticeMsg{Text: question, Error: true}
				return m, nil
			}
			if m.op.seq != 0 {
				m.op.cancel()
			}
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
		if i, ok := m.asked(msg); ok {
			if i == m.active {
				return m, nil
			}
			// the workspace that is shown may have something to read
			m.active = i
			var cmd tea.Cmd
			m.workspaces = append([]kit.Workspace(nil), m.workspaces...)
			m.workspaces[i], cmd = m.workspaces[i].Update(kit.ShownMsg{})
			return m, cmd
		}
		if len(m.workspaces) == 0 {
			return m, nil
		}
		return m.toOpen(msg)

	case tea.PasteMsg:
		// what is pasted is for the screen that is shown: a workspace
		// that is not open does not get a text it did not ask for
		if m.help || len(m.workspaces) == 0 {
			return m, nil
		}
		return m.toOpen(msg)
	}
	return m.broadcast(msg)
}

// show opens the workspace a kit.ShowMsg names and gives it the message
// of the request, and no other workspace gets it. The workspace gets
// kit.ShownMsg first when it was not the open one, as it does when a key
// opens it.
func (m Model) show(msg kit.ShowMsg) (tea.Model, tea.Cmd) {
	i := slices.IndexFunc(m.workspaces, func(w kit.Workspace) bool { return w.Title() == msg.Title })
	if i < 0 {
		return m, nil
	}
	m.help = false
	m.workspaces = append([]kit.Workspace(nil), m.workspaces...)
	var shown tea.Cmd
	if i != m.active {
		m.active = i
		m.workspaces[i], shown = m.workspaces[i].Update(kit.ShownMsg{})
	}
	if msg.Msg == nil {
		return m, shown
	}
	var cmd tea.Cmd
	m.workspaces[i], cmd = m.workspaces[i].Update(msg.Msg)
	return m, tea.Batch(shown, cmd)
}

// toOpen gives a message to the open workspace only.
func (m Model) toOpen(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	m.workspaces = append([]kit.Workspace(nil), m.workspaces...)
	m.workspaces[m.active], cmd = m.workspaces[m.active].Update(msg)
	return m, cmd
}

// asked returns the workspace a key asks for. A key that is of the open
// workspace in its state, or that has no workspace, asks for none.
func (m Model) asked(press tea.KeyPressMsg) (int, bool) {
	count := len(m.workspaces)
	// the keys that no workspace keeps
	for i := range min(count, kit.MaxWorkspaces) {
		if key.Matches(press, m.keys.AltPlaces[i], m.keys.Functions[i]) {
			return i, true
		}
	}
	if count < 2 || m.kept() {
		return 0, false
	}
	switch {
	case key.Matches(press, m.keys.Next):
		return (m.active + 1) % count, true
	case key.Matches(press, m.keys.Prev):
		return (m.active + count - 1) % count, true
	}
	for i := range min(count, kit.MaxWorkspaces) {
		if key.Matches(press, m.keys.Places[i]) {
			return i, true
		}
	}
	return 0, false
}

// kept reports whether tab, shift+tab and the digits are keys of the open
// workspace now: a field is typed in, or a form or a question is shown.
func (m Model) kept() bool {
	if m.typing() {
		return true
	}
	if len(m.workspaces) == 0 {
		return false
	}
	modal, ok := m.workspaces[m.active].(kit.Modal)
	return ok && modal.Modal()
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
	// a question asked before is not about this operation: the next
	// press asks again, and names it
	m.quitting = false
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
		delivery := msg
		if change, ok := msg.(kit.ProviderMsg); ok {
			change.Active = i == m.active
			delivery = change
		}
		workspaces[i], cmds[i] = w.Update(delivery)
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
	if m.help {
		frame.GlobalKeys = []key.Binding{m.keys.Quit}
	} else {
		frame.GlobalKeys = []key.Binding{m.keys.Help, m.workspaceKeys(), m.keys.Quit}
	}
	if m.notice.Text != "" {
		style := m.theme.OK
		if m.notice.Error {
			style = m.theme.Error
		}
		frame.Message = style.Render(kit.SanitizeLine(m.notice.Text))
	}
	return frame.View()
}

// context is the middle of the header: the ceremony that runs, the
// provider in use, and the operation that runs. Its state is a word, not a
// color.
func (m Model) context() string {
	provider := noProvider
	if m.provider != "" {
		provider = kit.SanitizeLine(m.provider)
	}
	if s := m.session; s.Marker != "" {
		// a ceremony comes first: it is what cannot be missed
		mark := m.theme.Marker.Render(" "+kit.SanitizeLine(s.Marker)+" ") + " " + kit.SanitizeLine(s.Name)
		if s.Step != "" {
			mark += "  " + kit.SanitizeLine(s.Step)
		}
		provider = mark + "   " + provider
	}
	if m.op.seq == 0 {
		return provider
	}
	state := stateRunning
	if m.op.cancelled {
		state = stateCancelling
	}
	return provider + "   [" + state + "] " + kit.SanitizeLine(m.op.title)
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
		lines = append(lines, " "+m.theme.Title.Render("Shortcuts for "+open.Title()), "")
		for _, binding := range open.Keys() {
			if help := binding.Help(); binding.Enabled() && help.Key != "" {
				lines = append(lines, line(help.Key, help.Desc))
			}
		}
		lines = append(lines, "")
	}
	lines = append(lines, " "+m.theme.Title.Render("Global shortcuts"), "")
	if len(m.workspaces) > 1 {
		if !m.kept() {
			lines = append(lines,
				line(m.keys.Next.Help().Key+", "+m.keys.Prev.Help().Key, "Next or previous workspace"),
				line(m.span(m.keys.Places), "Go to a workspace by number"),
			)
		}
		lines = append(lines, line(m.span(m.keys.AltPlaces)+", "+m.span(m.keys.Functions), "Switch workspaces even while typing"))
	}
	lines = append(lines,
		line("? or f1", "Show shortcuts (use f1 while typing)"),
		line(m.keys.Quit.Help().Key, m.keys.Quit.Help().Desc),
	)
	return strings.Join(lines, "\n")
}

// workspaceKeys is the footer entry of the keys of the workspaces: the key
// that works in the state the open workspace is in.
func (m Model) workspaceKeys() key.Binding {
	if len(m.workspaces) < 2 {
		return key.NewBinding(key.WithDisabled())
	}
	if m.kept() {
		return key.NewBinding(key.WithKeys(m.keys.AltPlaces[0].Keys()...), key.WithHelp(m.span(m.keys.AltPlaces), "workspaces"))
	}
	return m.keys.Next
}

// span names the keys of the workspaces there are by the first and the
// last of them: "1-5", "alt+1-5", "f2-f6".
func (m Model) span(keys []key.Binding) string {
	first := keys[0].Help().Key
	last := keys[min(len(m.workspaces), len(keys))-1].Help().Key
	// a modifier is not said twice
	return first + "-" + last[strings.LastIndex(last, "+")+1:]
}

// quitQuestion is what the first press of the quit key says while
// something would end with the program, or "": an operation that runs is
// cancelled, and an open session stops until it is resumed (DESIGN.md,
// section 5.3).
func (m Model) quitQuestion() string {
	if m.op.seq != 0 {
		return m.op.title + " is running. Press ctrl+c again to cancel it and quit."
	}
	switch m.session.Marker {
	case kit.MarkerRequest, kit.MarkerSigning:
		return "A session is open. Press ctrl+c again to quit: the session can be resumed."
	}
	return ""
}

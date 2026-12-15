package logs

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// Source is where the lines come from: a logcapture.Capture.
type Source interface {
	// Next waits for lines after the line with the given number.
	Next(ctx context.Context, after uint64) []logcapture.Entry
	// Err is the reason the lines are not written to the file.
	Err() error
}

// Options are what the workspace is given.
type Options struct {
	// Context ends when the program stops: nothing waits for a line then.
	Context context.Context
	// Source has the lines.
	Source Source
	// Dir is the directory with the log files of the run, or empty when
	// the log is kept in memory only.
	Dir string
}

const (
	// maxEntries is the number of lines the workspace keeps.
	maxEntries = logcapture.DefaultLines
	// batch is the shortest time between two deliveries of lines, so that
	// a library that logs fast does not keep the screen busy.
	batch = 50 * time.Millisecond
	// page is the number of lines pgup and pgdown move by.
	page = 10
	// headLines are the lines above the list.
	headLines = 2
	// packageWidth is the width of the column with the package.
	packageWidth = 12
	// labelWidth is the width of the names in the view of one record.
	labelWidth = 10
)

// level is a choice of the lines that are shown.
type level struct {
	name string
	// letters are the levels of xlog that are shown; empty means all.
	letters string
}

// levels are the choices, from all lines to errors only.
var levels = []level{
	{name: "all"},
	{name: "info and above", letters: "CEWNI"},
	{name: "warnings and errors", letters: "CEW"},
	{name: "errors", letters: "CE"},
}

// leading are the fields a row shows first, in this order: they say what
// happened. The others follow, sorted by key.
var leading = []string{"status", "reason", "err"}

// levelNames are the names of the levels of xlog by their letter.
var levelNames = map[string]string{
	"C": "CRITICAL",
	"E": "ERROR",
	"W": "WARNING",
	"N": "NOTICE",
	"I": "INFO",
	"T": "TRACE",
	"D": "DEBUG",
}

var (
	upKey     = key.NewBinding(key.WithKeys("up"), key.WithHelp("up/down", "move"))
	downKey   = key.NewBinding(key.WithKeys("down"))
	pgUpKey   = key.NewBinding(key.WithKeys("pgup"))
	pgDownKey = key.NewBinding(key.WithKeys("pgdown"))
	homeKey   = key.NewBinding(key.WithKeys("home"), key.WithHelp("home", "oldest"))
	endKey    = key.NewBinding(key.WithKeys("end"), key.WithHelp("end", "follow"))
	levelKey  = key.NewBinding(key.WithKeys("l"), key.WithHelp("l", "level"))
	openKey   = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "whole record"))
	backKey   = key.NewBinding(key.WithKeys("esc", "enter"), key.WithHelp("esc", "back"))
)

// entriesMsg has the lines that arrived.
type entriesMsg struct {
	entries []logcapture.Entry
	// failure is the reason the lines are not written to the file.
	failure string
}

// Model is the Logs workspace.
type Model struct {
	theme kit.Theme
	opts  Options
	// entries are the last lines, the oldest first. shown are the indexes
	// of the ones that pass the level.
	entries []logcapture.Entry
	shown   []int
	// seq is the number of the last line that arrived.
	seq uint64
	// cursor is an index of shown. With follow it stays on the newest
	// line.
	cursor int
	follow bool
	level  int
	// record is set while one record is shown as a whole.
	record  bool
	failure string
}

// New returns the Logs workspace.
func New(theme kit.Theme, opts Options) Model {
	return Model{theme: theme, opts: opts, follow: true}
}

// Title is the name of the workspace.
func (m Model) Title() string {
	return "Logs"
}

// Init starts to wait for lines.
func (m Model) Init() tea.Cmd {
	return m.wait(false)
}

// wait returns the command that delivers the lines after the last one. It
// waits until there is one. After a delivery it lets a moment pass first,
// so that lines that follow each other fast arrive together.
func (m Model) wait(pause bool) tea.Cmd {
	source, ctx, after := m.opts.Source, m.opts.Context, m.seq
	if source == nil || ctx == nil {
		return nil
	}
	return func() tea.Msg {
		if pause {
			select {
			case <-time.After(batch):
			case <-ctx.Done():
			}
		}
		entries := source.Next(ctx, after)
		if entries == nil {
			return nil
		}
		msg := entriesMsg{entries: entries}
		if err := source.Err(); err != nil {
			msg.failure = err.Error()
		}
		return msg
	}
}

// Update handles a message.
func (m Model) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	switch msg := msg.(type) {
	case entriesMsg:
		return m.add(msg)
	case tea.KeyPressMsg:
		return m.press(msg), nil
	}
	return m, nil
}

// add takes the lines that arrived and waits for the next ones.
func (m Model) add(msg entriesMsg) (kit.Workspace, tea.Cmd) {
	selected := m.selected()
	// the list is shared with the copies of the model
	entries := slices.Clone(m.entries)
	for _, e := range msg.entries {
		if e.Seq > m.seq {
			entries = append(entries, e)
			m.seq = e.Seq
		}
	}
	if len(entries) == len(m.entries) {
		// lines that are here already: the wait that goes on brings the
		// next ones
		return m, nil
	}
	m.entries = entries[max(len(entries)-maxEntries, 0):]
	m.failure = msg.failure
	m.refresh(selected)
	return m, m.wait(true)
}

// selected returns the number of the line under the cursor, or 0.
func (m Model) selected() uint64 {
	if m.cursor < len(m.shown) {
		return m.entries[m.shown[m.cursor]].Seq
	}
	return 0
}

// refresh computes the lines that are shown, and puts the cursor on the
// newest line, or back on the line with the given number.
func (m *Model) refresh(selected uint64) {
	letters := levels[m.level].letters
	shown := make([]int, 0, len(m.entries))
	cursor := 0
	for i, e := range m.entries {
		if letters != "" && e.Level != "" && !strings.Contains(letters, e.Level) {
			continue
		}
		if e.Seq <= selected {
			// the line itself or, when it is gone, the one before it
			cursor = len(shown)
		}
		shown = append(shown, i)
	}
	m.shown = shown
	if m.follow {
		cursor = len(shown) - 1
	}
	m.cursor = max(min(cursor, len(shown)-1), 0)
}

func (m Model) press(msg tea.KeyPressMsg) Model {
	if m.record {
		if key.Matches(msg, backKey) {
			m.record = false
		}
		return m
	}
	last := len(m.shown) - 1
	switch {
	case key.Matches(msg, upKey):
		m.cursor, m.follow = max(m.cursor-1, 0), false
	case key.Matches(msg, pgUpKey):
		m.cursor, m.follow = max(m.cursor-page, 0), false
	case key.Matches(msg, homeKey):
		m.cursor, m.follow = 0, false
	case key.Matches(msg, downKey):
		m.cursor = max(min(m.cursor+1, last), 0)
		m.follow = m.cursor == last
	case key.Matches(msg, pgDownKey):
		m.cursor = max(min(m.cursor+page, last), 0)
		m.follow = m.cursor == last
	case key.Matches(msg, endKey):
		m.cursor, m.follow = max(last, 0), true
	case key.Matches(msg, levelKey):
		selected := m.selected()
		m.level = (m.level + 1) % len(levels)
		m.refresh(selected)
	case key.Matches(msg, openKey):
		m.record = len(m.shown) > 0
	}
	return m
}

// Keys are the keys of the workspace.
func (m Model) Keys() []key.Binding {
	if m.record {
		return []key.Binding{backKey}
	}
	// the most important first: the footer shows what fits
	return []key.Binding{openKey, levelKey, endKey, homeKey, upKey}
}

// View draws the workspace.
func (m Model) View(width, height int) string {
	if m.record && m.cursor < len(m.shown) {
		return m.recordView(m.entries[m.shown[m.cursor]], width, height)
	}

	lines := make([]string, 0, height)
	lines = append(lines, m.head(width), "")
	rows := max(height-headLines-1, 1)
	top := max(min(m.cursor-rows/2, len(m.shown)-rows), 0)
	for i := top; i < len(m.shown) && i < top+rows; i++ {
		lines = append(lines, m.row(m.entries[m.shown[i]], i == m.cursor, width))
	}
	if len(m.shown) == 0 {
		lines = append(lines, " "+m.empty())
	}
	for len(lines) < headLines+rows {
		lines = append(lines, "")
	}
	lines = append(lines, " "+m.theme.Muted.Render(m.status()))
	return strings.Join(lines, "\n")
}

// head says where the log is written.
func (m Model) head(width int) string {
	const label = " Log file  "
	switch {
	case m.failure != "":
		return " " + m.theme.Error.Render(ansi.Truncate("The log file is not written: "+kit.SanitizeLine(m.failure), max(width-2, 0), kit.CutMark))
	case m.opts.Dir == "":
		return " " + m.theme.Muted.Render("The log of this run is kept in memory only.")
	}
	return m.theme.Label.Render(label) + kit.FitPath(filepath.Join(m.opts.Dir, logcapture.LogFile), max(width-len(label)-1, 0))
}

func (m Model) empty() string {
	if len(m.entries) == 0 {
		return m.theme.Muted.Render("Nothing was logged yet.")
	}
	return "No line of this level. Press " + m.theme.Key.Render("l") + " for another level."
}

func (m Model) status() string {
	status := fmt.Sprintf("%d lines", len(m.shown))
	if len(m.shown) == 1 {
		status = "1 line"
	}
	if m.level != 0 {
		status += fmt.Sprintf(" of %d, level: %s", len(m.entries), levels[m.level].name)
	}
	switch {
	case m.follow:
		status += ", following the newest"
	case len(m.shown) > 0:
		status += fmt.Sprintf(", at line %d", m.cursor+1)
	}
	return status
}

// row draws a line of the log on one line of the screen.
func (m Model) row(e logcapture.Entry, selected bool, width int) string {
	return Row(m.theme, e, selected, width)
}

// Row draws a line of the log on one line of the screen: the time of day,
// the level, the package, the message and the fields, each sanitized, cut
// at the width. The Ceremony workspace draws the log of a step with it.
func Row(theme kit.Theme, e logcapture.Entry, selected bool, width int) string {
	cursor := " "
	if selected {
		cursor = ">"
	}
	level := e.Level
	switch {
	case level == "":
		level = " "
	case levelNames[level] == "":
		// not a level of xlog
		level = "?"
	}
	pkg := ansi.Truncate(kit.SanitizeLine(e.Package), packageWidth, kit.CutMark)
	pkg += strings.Repeat(" ", packageWidth-ansi.StringWidth(pkg))

	parts := make([]string, 0, len(e.Fields)+1)
	if e.Message != "" {
		parts = append(parts, kit.SanitizeLine(e.Message))
	}
	for _, f := range ordered(e.Fields) {
		parts = append(parts, kit.SanitizeLine(f.Key)+"="+kit.SanitizeLine(f.Value))
	}
	text := ansi.Truncate(" "+cursor+" "+clock(e.Time)+" "+level+" "+pkg+" "+strings.Join(parts, " "), width, kit.CutMark)
	switch {
	case selected:
		return theme.Title.Render(text)
	case strings.Contains("CE", level):
		return theme.Error.Render(text)
	case level == "W":
		return theme.Warn.Render(text)
	}
	return text
}

// ordered returns the fields with the leading ones first.
func ordered(fields []logcapture.Field) []logcapture.Field {
	out := make([]logcapture.Field, 0, len(fields))
	for _, name := range leading {
		for _, f := range fields {
			if f.Key == name {
				out = append(out, f)
			}
		}
	}
	for _, f := range fields {
		if !slices.Contains(leading, f.Key) {
			out = append(out, f)
		}
	}
	return out
}

// clock returns the time of day of a time as xlog writes it, RFC 3339, or
// spaces of the same width for a text that is not such a time.
func clock(stamp string) string {
	const (
		shape = "2006-01-02T15:04:05"
		blank = "        "
	)
	if len(stamp) < len(shape) {
		return blank
	}
	for i := range len(shape) {
		c, want := stamp[i], shape[i]
		if isDigit := c >= '0' && c <= '9'; isDigit != (want >= '0' && want <= '9') || (!isDigit && c != want) {
			return blank
		}
	}
	return stamp[len("2006-01-02T"):len(shape)]
}

// recordView draws one record as a whole: every field on its own lines.
func (m Model) recordView(e logcapture.Entry, width, height int) string {
	level := e.Level
	if name, ok := levelNames[level]; ok {
		level = name
	}
	fields := []logcapture.Field{
		{Key: "Time", Value: e.Time},
		{Key: "Level", Value: level},
		{Key: "Package", Value: e.Package},
		{Key: "Function", Value: e.Func},
		{Key: "Message", Value: e.Message},
	}
	fields = append(fields, ordered(e.Fields)...)

	lines := []string{" " + m.theme.Title.Render(fmt.Sprintf("Log record %d", e.Seq)), ""}
	room := max(width-labelWidth-3, 1)
	for _, f := range fields {
		if f.Value == "" {
			continue
		}
		name := ansi.Truncate(kit.SanitizeLine(f.Key), labelWidth, kit.CutMark)
		name += strings.Repeat(" ", labelWidth-ansi.StringWidth(name))
		for i, part := range strings.Split(ansi.Wrap(kit.SanitizeLine(f.Value), room, " ,/:"), "\n") {
			if i > 0 {
				name = strings.Repeat(" ", labelWidth)
			}
			lines = append(lines, " "+m.theme.Label.Render(name)+" "+part)
		}
	}
	if len(lines) > height {
		lines = append(lines[:max(height-1, 0)], " "+m.theme.Muted.Render("The record goes on in the log file."))
	}
	return strings.Join(lines, "\n")
}

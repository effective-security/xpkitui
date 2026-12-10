package kit

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// maxViewerQuery is the number of characters of a text that is searched
// for.
const maxViewerQuery = 64

// viewerTab is what a tab of a text is drawn as: a tab has no width of
// its own on a screen.
const viewerTab = "    "

var (
	viewerUp       = key.NewBinding(key.WithKeys("up"), key.WithHelp("up/down", "scroll"))
	viewerDown     = key.NewBinding(key.WithKeys("down"))
	viewerPgUp     = key.NewBinding(key.WithKeys("pgup"), key.WithHelp("pgup/pgdn", "page"))
	viewerPgDown   = key.NewBinding(key.WithKeys("pgdown"))
	viewerHome     = key.NewBinding(key.WithKeys("home"), key.WithHelp("home/end", "start and end"))
	viewerEnd      = key.NewBinding(key.WithKeys("end"))
	viewerSearch   = key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "search"))
	viewerNext     = key.NewBinding(key.WithKeys("n"), key.WithHelp("n/N", "next and previous match"))
	viewerPrevious = key.NewBinding(key.WithKeys("N"))

	viewerFind   = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "search"))
	viewerCancel = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "cancel"))
	viewerErase  = key.NewBinding(key.WithKeys("backspace"))
)

// Viewer shows a text that is longer than its window: the view of a
// certificate, a CRL with thousands of entries. It scrolls, and searches
// for a text in its lines.
//
// The text comes from outside the program: the viewer sanitizes it, so
// what it draws has no style of its own. The lines are made when the text
// or the size changes, in Update of its owner, and View only cuts the
// window out of them.
type Viewer struct {
	theme Theme
	// text is the sanitized text, and lines are its lines for the width.
	text   string
	lines  []string
	width  int
	height int
	top    int

	// typing is set while the text to search for is typed, and typed is
	// the line.
	typing bool
	typed  string
	// query is the text that was searched for, matches are the lines
	// that have it, and match is the one the cursor is on.
	query   string
	matches []int
	match   int
}

// NewViewer returns a viewer without a text. WithSize gives it its
// window.
func NewViewer(theme Theme) Viewer {
	return Viewer{theme: theme}
}

// WithText returns the viewer with another text, at its start and
// without a search.
func (v Viewer) WithText(text string) Viewer {
	v.text = strings.ReplaceAll(Sanitize(strings.TrimRight(text, "\n")), "\t", viewerTab)
	v.top, v.typing, v.typed = 0, false, ""
	v.query, v.matches, v.match = "", nil, 0
	return v.wrap()
}

// WithSize returns the viewer for a window of the given size. Its last
// line is the status: where the window is in the text, and the search.
func (v Viewer) WithSize(width, height int) Viewer {
	if width == v.width && height == v.height {
		return v
	}
	rewrap := width != v.width
	v.width, v.height = width, height
	if rewrap {
		v = v.wrap()
	}
	v.top = v.clamp(v.top)
	return v
}

// room is the number of cells of a line of the text: the window without
// the column of the cursor.
func (v Viewer) room() int {
	return max(v.width-1, 1)
}

// window is the number of lines of the text that are shown.
func (v Viewer) window() int {
	return max(v.height-1, 1)
}

// clamp returns the first line a window can start at that is nearest to
// top.
func (v Viewer) clamp(top int) int {
	return max(min(top, len(v.lines)-v.window()), 0)
}

// wrap makes the lines of the text for the width, and finds the search in
// them again.
func (v Viewer) wrap() Viewer {
	v.lines = nil
	// before the size is known there is nothing to make lines for
	if v.text != "" && v.width > 0 {
		v.lines = strings.Split(ansi.Hardwrap(v.text, v.room(), true), "\n")
	}
	v.top = v.clamp(v.top)
	if v.query != "" {
		v = v.find(v.query)
	}
	return v
}

// find searches for a text, whatever its case, and puts the cursor on the
// first line at or after the top of the window that has it.
func (v Viewer) find(query string) Viewer {
	v.query, v.matches, v.match = query, nil, 0
	if query == "" {
		return v
	}
	lower := strings.ToLower(query)
	for i, line := range v.lines {
		if strings.Contains(strings.ToLower(line), lower) {
			v.matches = append(v.matches, i)
		}
	}
	for i, line := range v.matches {
		if line >= v.top {
			v.match = i
			break
		}
	}
	return v.show()
}

// show moves the window so that it has the line of the cursor of the
// search.
func (v Viewer) show() Viewer {
	if len(v.matches) == 0 {
		return v
	}
	line := v.matches[v.match]
	if line < v.top || line >= v.top+v.window() {
		// some lines above it tell where it is
		v.top = v.clamp(line - v.window()/3)
	}
	return v
}

// Update handles a key or a paste. Every other message changes nothing.
func (v Viewer) Update(msg tea.Msg) Viewer {
	switch msg := msg.(type) {
	case tea.PasteMsg:
		if v.typing {
			v.typed = cut(v.typed+Typed(msg.Content), maxViewerQuery)
		}
	case tea.KeyPressMsg:
		if v.typing {
			return v.typeKey(msg)
		}
		return v.move(msg)
	}
	return v
}

// cut returns at most n characters of s.
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// typeKey handles a key while the text to search for is typed.
func (v Viewer) typeKey(press tea.KeyPressMsg) Viewer {
	switch {
	case key.Matches(press, viewerFind):
		v.typing = false
		return v.find(v.typed)
	case key.Matches(press, viewerCancel):
		v.typing = false
	case key.Matches(press, viewerErase):
		if _, size := utf8.DecodeLastRuneInString(v.typed); size > 0 {
			v.typed = v.typed[:len(v.typed)-size]
		}
	case press.Text != "":
		v.typed = cut(v.typed+Typed(press.Text), maxViewerQuery)
	}
	return v
}

// move handles a key that scrolls or searches.
func (v Viewer) move(press tea.KeyPressMsg) Viewer {
	top := v.top
	switch {
	case key.Matches(press, viewerSearch):
		v.typing, v.typed = true, v.query
		return v
	case key.Matches(press, viewerNext):
		if n := len(v.matches); n > 0 {
			v.match = (v.match + 1) % n
		}
		return v.show()
	case key.Matches(press, viewerPrevious):
		if n := len(v.matches); n > 0 {
			v.match = (v.match + n - 1) % n
		}
		return v.show()
	case key.Matches(press, viewerUp):
		top--
	case key.Matches(press, viewerDown):
		top++
	case key.Matches(press, viewerPgUp):
		top -= v.window()
	case key.Matches(press, viewerPgDown):
		top += v.window()
	case key.Matches(press, viewerHome):
		top = 0
	case key.Matches(press, viewerEnd):
		top = len(v.lines)
	}
	v.top = v.clamp(top)
	return v
}

// Typing reports whether keys are text now: the text to search for is
// typed.
func (v Viewer) Typing() bool {
	return v.typing
}

// Keys are the keys of the viewer in its state.
func (v Viewer) Keys() []key.Binding {
	if v.typing {
		return []key.Binding{viewerFind, viewerCancel}
	}
	keys := []key.Binding{viewerSearch}
	if len(v.matches) > 0 {
		keys = append(keys, viewerNext)
	}
	if len(v.lines) > v.window() {
		keys = append(keys, viewerUp, viewerPgUp, viewerHome)
	}
	return keys
}

// View draws the window: its lines of the text, then the status. The line
// of the cursor of the search has a mark in front of it, so that it is
// found without a color.
func (v Viewer) View() string {
	window := v.window()
	out := make([]string, 0, window+1)
	current := -1
	if len(v.matches) > 0 {
		current = v.matches[v.match]
	}
	for i := v.top; i < len(v.lines) && i < v.top+window; i++ {
		if i == current {
			out = append(out, v.theme.Title.Render(">"+v.lines[i]))
		} else {
			out = append(out, " "+v.lines[i])
		}
	}
	for len(out) < window {
		out = append(out, "")
	}
	if v.height > 1 {
		out = append(out, ansi.Truncate(v.status(), max(v.width, 0), ""))
	}
	return strings.Join(out, "\n")
}

// status says where the window is in the text and what the search found.
func (v Viewer) status() string {
	if v.typing {
		return " " + v.theme.Label.Render("Search for") + " " + SanitizeLine(v.typed) + promptCursor
	}
	// what the search found is first: on a narrow window the end is cut
	var parts []string
	switch {
	case v.query == "":
	case len(v.matches) == 0:
		parts = append(parts, "No line has "+strconv.Quote(v.query)+".")
	default:
		parts = append(parts, "Match "+strconv.Itoa(v.match+1)+" of "+strconv.Itoa(len(v.matches))+" for "+strconv.Quote(v.query)+".")
	}
	if shown := min(v.window(), len(v.lines)-v.top); len(v.lines) > v.window() {
		parts = append(parts, "Lines "+strconv.Itoa(v.top+1)+" to "+strconv.Itoa(v.top+shown)+" of "+strconv.Itoa(len(v.lines))+".")
	}
	if len(parts) == 0 {
		return ""
	}
	return " " + v.theme.Muted.Render(strings.Join(parts, " "))
}

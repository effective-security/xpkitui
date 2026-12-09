package kit

import (
	"strconv"
	"strings"

	"charm.land/bubbles/v2/key"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// The smallest terminal the program draws on.
const (
	MinWidth  = 80
	MinHeight = 24
)

// The lines of a frame that are not the body: the header, the workspace
// bar, the two borders of the body and the footer.
const frameLines = 5

// Frame is the screen around a workspace:
//
//	header          the program, what is loaded, the state
//	workspace bar   the names of the workspaces
//	body            the workspace, in a box
//	footer          the keys, or a message
type Frame struct {
	Theme  Theme
	Width  int
	Height int

	// Title is the left part of the header: the program and its version.
	Title string
	// Context is the middle of the header: the provider or session in use.
	Context string
	// Status is the right part of the header.
	Status string

	// Tabs are the names of the workspaces, and Active is the open one.
	Tabs   []string
	Active int

	// Body is the workspace, drawn for BodySize.
	Body string

	// Keys are the keys of the workspace, the most important first. The
	// footer shows as many of them as fit, each one whole.
	Keys []key.Binding
	// GlobalKeys are the keys that work everywhere. They are always shown,
	// at the end of the footer.
	GlobalKeys []key.Binding
	// Message replaces the keys in the footer when it is not empty.
	Message string
}

// BodySize returns the size of the body of a frame on a terminal of the
// given size: what is left inside the box.
func BodySize(width, height int) (int, int) {
	return max(width-2, 0), max(height-frameLines, 0)
}

// TooSmall reports whether a terminal of the given size is smaller than the
// program needs.
func TooSmall(width, height int) bool {
	return width < MinWidth || height < MinHeight
}

// View draws the frame. Every line is exactly Width cells wide and there
// are exactly Height lines, whatever the content: text that does not fit is
// cut.
func (f Frame) View() string {
	bodyWidth, bodyHeight := BodySize(f.Width, f.Height)
	lines := make([]string, 0, f.Height)
	lines = append(lines, f.header(), f.tabs())

	b := f.Theme.Border
	lines = append(lines, b.TopLeft+strings.Repeat(b.Top, bodyWidth)+b.TopRight)
	body := strings.Split(f.Body, "\n")
	for i := range bodyHeight {
		var line string
		if i < len(body) {
			line = body[i]
		}
		lines = append(lines, b.Left+fit(line, bodyWidth)+b.Right)
	}
	lines = append(lines, b.BottomLeft+strings.Repeat(b.Bottom, bodyWidth)+b.BottomRight)

	lines = append(lines, f.footer())
	return strings.Join(lines, "\n")
}

// header puts the title on the left, the status on the right and the
// context between them.
func (f Frame) header() string {
	left := " " + f.Theme.Header.Render(f.Title)
	right := f.Status + " "
	room := f.Width - lipgloss.Width(left) - lipgloss.Width(right)
	middle := "   " + f.Context
	if room < lipgloss.Width(middle) {
		middle = fit(middle, max(room, 0))
	}
	gap := max(room-lipgloss.Width(middle), 0)
	return fit(left+middle+strings.Repeat(" ", gap)+right, f.Width)
}

func (f Frame) tabs() string {
	var b strings.Builder
	b.WriteString(" ")
	for i, name := range f.Tabs {
		if i > 0 {
			b.WriteString("  ")
		}
		if i < MaxWorkspaces {
			// the digit that opens the workspace
			name = strconv.Itoa(i+1) + " " + name
		}
		if i == f.Active {
			// the brackets carry the state where there is no color
			b.WriteString(f.Theme.TabActive.Render("[" + name + "]"))
		} else {
			b.WriteString(f.Theme.Tab.Render(" " + name + " "))
		}
	}
	return fit(b.String(), f.Width)
}

func (f Frame) footer() string {
	if f.Message != "" {
		return fit(" "+f.Message, f.Width)
	}
	var global strings.Builder
	for _, k := range f.GlobalKeys {
		global.WriteString(f.hint(k))
	}
	room := f.Width - lipgloss.Width(global.String())
	var b strings.Builder
	for _, k := range f.Keys {
		hint := f.hint(k)
		if w := lipgloss.Width(hint); w <= room {
			b.WriteString(hint)
			room -= w
		} else if w > 0 {
			// the rest is less important: it is on the help screen
			break
		}
	}
	return fit(b.String()+global.String(), f.Width)
}

// hint draws a key and what it does, or nothing for a key that is disabled
// or has no help.
func (f Frame) hint(k key.Binding) string {
	help := k.Help()
	if !k.Enabled() || help.Key == "" {
		return ""
	}
	return " " + f.Theme.Key.Render(help.Key) + " " + help.Desc + " "
}

// TooSmallView is what the program shows on a terminal that is smaller
// than it needs. A terminal without a size, which is the state before the
// first size message, gets nothing.
func TooSmallView(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	lines := []string{
		"The terminal is too small.",
		"xpkitui needs 80 columns and 24 lines.",
	}
	for i, line := range lines {
		lines[i] = ansi.Truncate(line, width, "")
	}
	if len(lines) > height {
		lines = lines[:height]
	}
	return strings.Join(lines, "\n")
}

// FitPath returns the path as one line of at most width cells, safe to
// draw. A path that is too long loses its start, not its end: the name of
// the file is the part that tells one path from another.
func FitPath(path string, width int) string {
	const mark = "..."
	path = SanitizeLine(path)
	w := lipgloss.Width(path)
	switch {
	case w <= width:
		return path
	case width <= len(mark):
		return ansi.Truncate(path, max(width, 0), "")
	}
	// a character of two cells at the cut is kept whole: cut one more
	for n := w - width + len(mark); n <= w; n++ {
		if out := ansi.TruncateLeft(path, n, mark); lipgloss.Width(out) <= width {
			return out
		}
	}
	return ""
}

// fit returns s as exactly width cells: cut when it is longer, padded with
// spaces when it is shorter. Styles in s are kept.
func fit(s string, width int) string {
	if w := lipgloss.Width(s); w > width {
		s = ansi.Truncate(s, width, "")
	}
	if w := lipgloss.Width(s); w < width {
		s += strings.Repeat(" ", width-w)
	}
	return s
}

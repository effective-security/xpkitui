package kit

import (
	"strings"

	"github.com/charmbracelet/x/ansi"
)

// valueIndent is the number of cells before the name of a value.
const valueIndent = 3

// noValue is drawn in place of a value that is empty.
const noValue = "(none)"

// label draws the name of a value, padded to the column of the values.
func (t Theme) label(name string, nameWidth int) string {
	return strings.Repeat(" ", valueIndent) + t.Label.Render(name) + strings.Repeat(" ", max(nameWidth-len(name), 1))
}

// ValueLine draws the name of a value and the value on one line of at
// most width cells. The value comes from outside the program: it is
// sanitized, and one that is too long loses its start, as a path does.
func (t Theme) ValueLine(name, value string, nameWidth, width int) string {
	if value == "" {
		return t.label(name, nameWidth) + t.Muted.Render(noValue)
	}
	room := width - valueIndent - max(nameWidth, len(name)+1) - 1
	return t.label(name, nameWidth) + FitPath(value, room)
}

// ValueLines draws the name of a value and the whole value, on as many
// lines as it needs: what the operator confirms or copies is not cut. The
// value is sanitized; its line feeds start new lines.
func (t Theme) ValueLines(name, value string, nameWidth, width int) []string {
	if value == "" {
		return []string{t.label(name, nameWidth) + t.Muted.Render(noValue)}
	}
	indent := valueIndent + max(nameWidth, len(name)+1)
	room := max(width-indent-1, 1)
	var lines []string
	label := t.label(name, nameWidth)
	for part := range strings.SplitSeq(ansi.Hardwrap(Sanitize(value), room, true), "\n") {
		lines = append(lines, label+part)
		label = strings.Repeat(" ", indent)
	}
	return lines
}

// HintLines draws a text of less weight on as many lines as it needs, for
// a body of the given width.
func (t Theme) HintLines(text string, width int) []string {
	var lines []string
	// A hint with inline keys uses normal contrast. Faint applied to the
	// whole string would also dim the keys and end at the first reset.
	styled := strings.Contains(text, "\x1b")
	for line := range strings.SplitSeq(ansi.Wrap(text, max(width-2, 1), ""), "\n") {
		if !styled {
			line = t.Muted.Render(line)
		}
		lines = append(lines, " "+line)
	}
	return lines
}

// Scroll returns the lines of a text that a window of the given height
// shows when it starts at line top, and the top that was used: one that
// leaves no empty line under the text.
func Scroll(lines []string, top, height int) ([]string, int) {
	height = max(height, 1)
	top = max(min(top, len(lines)-height), 0)
	return lines[top:min(top+height, len(lines))], top
}

// Shortcut aligns a keyboard shortcut with its action on a start page.
func (t Theme) Shortcut(keys, action string) string {
	const column = 10
	return "   " + t.Key.Render(keys) + strings.Repeat(" ", max(column-len(keys), 1)) + action
}

// Progress shows an operation and the key that cancels it.
func (t Theme) Progress(title string) string {
	return t.Warn.Render(title+": in progress.") + " " + t.Key.Render("esc") + " cancels."
}

// NeedProvider shows the way to a provider from Keys and Sign.
func (t Theme) NeedProvider(title string) []string {
	return []string{
		"", " " + t.Title.Render(title), "",
		" " + t.Warn.Render("No provider is open."), "",
		t.Shortcut("2", "Open Providers to connect or retry a failed connection."),
		"",
		" In Providers, press " + t.Key.Render("o") + " to browse configurations or " + t.Key.Render("m") + " for temporary keys.",
	}
}

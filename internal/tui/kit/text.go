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
	for line := range strings.SplitSeq(ansi.Wrap(text, max(width-2, 1), ""), "\n") {
		lines = append(lines, " "+t.Muted.Render(line))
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

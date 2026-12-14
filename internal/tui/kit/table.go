package kit

import (
	"strings"

	"github.com/charmbracelet/x/ansi"
)

// The cells of a table row before its first column, and between two
// columns.
const (
	tableIndent = 3
	tableGap    = 2
	// tableMinWidth is the least width of the column that takes the rest
	// of the line.
	tableMinWidth = 4
	// tableCut marks a cell that was cut.
	tableCut = CutMark
)

// Column is one column of a Table.
type Column struct {
	// Title is the head of the column.
	Title string
	// Width is the number of cells of the column. A column without a
	// width takes what the others leave; when there are several, they
	// share it.
	Width int
	// Max is the most a column without a width takes, so that a wide
	// screen does not move the next column far from it. Without it there
	// is no limit.
	Max int
}

// Table draws rows of text in columns, with a head and a cursor. It keeps
// no state: the rows that are shown are the page the cursor is on.
type Table struct {
	Theme   Theme
	Columns []Column
	// Rows has a cell for every column. A cell is sanitized when it is
	// drawn: it may come from a token or a file.
	Rows [][]string
	// Cursor is the index of the row the keys act on. No row is marked
	// when it is not the index of one.
	Cursor int
}

// PageSize returns the number of rows a table of the given height shows.
func (t Table) PageSize(height int) int {
	return max(height-1, 1)
}

// widths returns the width of every column for a line of the given width.
func (t Table) widths(width int) []int {
	out := make([]int, len(t.Columns))
	rest := width - tableIndent - tableGap*max(len(t.Columns)-1, 0)
	open := 0
	for i, c := range t.Columns {
		out[i] = c.Width
		rest -= c.Width
		if c.Width == 0 {
			open++
		}
	}
	for i, c := range t.Columns {
		if c.Width == 0 {
			out[i] = max(rest/open, tableMinWidth)
			if c.Max > 0 {
				out[i] = min(out[i], max(c.Max, tableMinWidth))
			}
		}
	}
	return out
}

// View returns the head and the rows of the page with the cursor: at most
// height lines of at most width cells.
func (t Table) View(width, height int) string {
	widths := t.widths(width)
	titles := make([]string, len(t.Columns))
	for i, c := range t.Columns {
		titles[i] = c.Title
	}
	lines := []string{t.Theme.Label.Render(t.line(false, titles, widths, width))}

	rows := t.PageSize(height)
	top := 0
	if t.Cursor >= 0 && t.Cursor < len(t.Rows) {
		top = t.Cursor / rows * rows
	}
	for i := top; i < len(t.Rows) && i < top+rows; i++ {
		line := t.line(i == t.Cursor, t.Rows[i], widths, width)
		if i == t.Cursor {
			line = t.Theme.Title.Render(line)
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// line draws the cells of one row.
func (t Table) line(cursor bool, cells []string, widths []int, width int) string {
	var b strings.Builder
	if cursor {
		b.WriteString(" > ")
	} else {
		b.WriteString(strings.Repeat(" ", tableIndent))
	}
	for i, w := range widths {
		var cell string
		if i < len(cells) {
			cell = ansi.Truncate(SanitizeLine(cells[i]), w, tableCut)
		}
		if i == len(widths)-1 {
			b.WriteString(cell)
			break
		}
		b.WriteString(fit(cell, w) + strings.Repeat(" ", tableGap))
	}
	return ansi.Truncate(b.String(), max(width, 0), "")
}

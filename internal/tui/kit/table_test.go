package kit

import (
	"fmt"
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/assert"
)

func tableLines(t Table, width, height int) []string {
	lines := strings.Split(ansi.Strip(t.View(width, height)), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " ")
	}
	return lines
}

func TestTable(t *testing.T) {
	t.Parallel()
	table := Table{
		Theme: NewTheme(false),
		Columns: []Column{
			{Title: "ID", Width: 6},
			{Title: "Label"},
			{Title: "Type", Width: 5},
		},
		Rows: [][]string{
			{"0001", "root", "RSA"},
			{"0002-long-id", "a label that does not fit in its column", "ECDSA"},
			{"0003", "hostile\x1b[2J\nlabel", "ML-DSA-too-long"},
			{"0004"},
		},
		Cursor: 1,
	}
	assert.Equal(t, []string{
		"   ID      Label             Type",
		"   0001    root              RSA",
		" > 0002-~  a label that do~  ECDSA",
		"   0003    hostile\\x1b[2J\\~  ML-D~",
		"   0004",
	}, tableLines(table, 34, 10))

	// every line fits, whatever the width
	for _, width := range []int{0, 1, 5, 12, 20, 34, 80, 200} {
		for _, line := range strings.Split(table.View(width, 10), "\n") {
			assert.LessOrEqual(t, lipgloss.Width(line), width, "width %d", width)
			assert.NotContains(t, line, "\x1b[2J")
		}
	}

	// no row is marked without a cursor on one
	table.Cursor = -1
	assert.NotContains(t, strings.Join(tableLines(table, 34, 10), "\n"), ">")
	table.Cursor = len(table.Rows)
	assert.NotContains(t, strings.Join(tableLines(table, 34, 10), "\n"), ">")
}

func TestTablePages(t *testing.T) {
	t.Parallel()
	table := Table{
		Theme:   NewTheme(true),
		Columns: []Column{{Title: "N", Width: 3}, {Title: "A"}, {Title: "B"}},
	}
	for i := range 7 {
		table.Rows = append(table.Rows, []string{fmt.Sprint(i), "a", "b"})
	}
	assert.Equal(t, 3, table.PageSize(4))
	assert.Equal(t, 1, table.PageSize(0))

	// the page the cursor is on
	assert.Equal(t, []string{"   N    A      B", " > 0    a      b", "   1    a      b", "   2    a      b"}, tableLines(table, 20, 4))
	table.Cursor = 2
	assert.Equal(t, " > 2    a      b", tableLines(table, 20, 4)[3])
	table.Cursor = 3
	assert.Equal(t, []string{"   N    A      B", " > 3    a      b", "   4    a      b", "   5    a      b"}, tableLines(table, 20, 4))
	table.Cursor = 6
	assert.Equal(t, []string{"   N    A      B", " > 6    a      b"}, tableLines(table, 20, 4))

	// a column that takes the rest has a limit
	table.Columns[1].Max = 2
	table.Columns[2].Max = 6
	assert.Equal(t, " > 6    a     b", tableLines(table, 40, 4)[1])

	// a table without rows has its head
	table.Rows = nil
	assert.Equal(t, []string{"   N    A     B"}, tableLines(table, 20, 4))
}

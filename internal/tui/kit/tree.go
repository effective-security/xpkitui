package kit

import (
	"strings"

	"github.com/charmbracelet/x/ansi"
)

// The parts of the lines of a tree, with box drawing characters and
// without.
const (
	treeLast      = "\U00002514\U00002500 "
	treeMiddle    = "\U0000251c\U00002500 "
	treeDown      = "\U00002502  "
	treeLastASCII = "`- "
	treeMidASCII  = "|- "
	treeDownASCII = "|  "
	treeNone      = "   "
	treeCursor    = ">"
)

// TreeNode is one line of a tree.
type TreeNode struct {
	// Label is the text of the node. It comes from outside the program
	// and is sanitized when it is drawn.
	Label string
	// Depth is the number of nodes above the node: zero for one that has
	// no parent.
	Depth int
}

// Tree draws nodes as a tree with a cursor: the certificates of a chain,
// each under the one that issued it. The nodes are listed a parent before
// its children, as a tree is read from its top.
type Tree struct {
	Theme Theme
	// Nodes are the lines of the tree.
	Nodes []TreeNode
	// Cursor is the index of the node the cursor is on.
	Cursor int
}

// branches returns, for every node, what is drawn in front of its label:
// the lines that lead to it from the nodes above.
func (t Tree) branches() []string {
	last, middle, down := treeLast, treeMiddle, treeDown
	if t.Theme.ASCII {
		last, middle, down = treeLastASCII, treeMidASCII, treeDownASCII
	}
	out := make([]string, len(t.Nodes))
	// open[d] says that a node of depth d comes after the line that is
	// drawn: the line of its parent goes on through this one
	var open []bool
	for i := len(t.Nodes) - 1; i >= 0; i-- {
		depth := max(t.Nodes[i].Depth, 0)
		for len(open) <= depth {
			open = append(open, false)
		}
		var b strings.Builder
		for d := 1; d < depth; d++ {
			if open[d] {
				b.WriteString(down)
			} else {
				b.WriteString(treeNone)
			}
		}
		if depth > 0 {
			if open[depth] {
				b.WriteString(middle)
			} else {
				b.WriteString(last)
			}
		}
		out[i] = b.String()
		// the nodes above this one see it; what is deeper ended with it
		open[depth] = true
		for d := depth + 1; d < len(open); d++ {
			open[d] = false
		}
	}
	return out
}

// View draws the tree into at most height lines of at most width cells.
// A tree with more nodes shows the ones around the cursor.
func (t Tree) View(width, height int) string {
	height = max(height, 1)
	branches := t.branches()
	top := max(min(t.Cursor-height/2, len(t.Nodes)-height), 0)
	lines := make([]string, 0, height)
	for i := top; i < len(t.Nodes) && i < top+height; i++ {
		cursor := " "
		if i == t.Cursor {
			cursor = treeCursor
		}
		line := ansi.Truncate(" "+cursor+" "+branches[i]+SanitizeLine(t.Nodes[i].Label), max(width, 0), CutMark)
		if i == t.Cursor {
			line = t.Theme.Title.Render(line)
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// Beside draws two blocks next to each other, for a body of the given
// height: left in leftWidth cells, a line of the border, and right. The
// blocks are drawn, with their styles; a line that is too long is cut.
func (t Theme) Beside(left, right string, leftWidth, width, height int) string {
	l, r := strings.Split(left, "\n"), strings.Split(right, "\n")
	rightWidth := max(width-leftWidth-1, 0)
	lines := make([]string, height)
	for i := range lines {
		var a, b string
		if i < len(l) {
			a = l[i]
		}
		if i < len(r) {
			b = ansi.Truncate(r[i], rightWidth, "")
		}
		lines[i] = fit(a, leftWidth) + t.Border.Left + b
	}
	return strings.Join(lines, "\n")
}

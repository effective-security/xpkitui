package kit

import (
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/stretchr/testify/assert"
)

// numbered returns a text of n lines, each with its number.
func numbered(n int) string {
	lines := make([]string, n)
	for i := range lines {
		lines[i] = fmt.Sprintf("line %d", i+1)
	}
	return strings.Join(lines, "\n")
}

// typeIn gives keys to a viewer.
func typeIn(v Viewer, names ...string) Viewer {
	for _, name := range names {
		v = v.Update(tuitest.Key(name))
	}
	return v
}

// shown is the viewer as the operator reads it.
func shown(v Viewer) []string {
	return strings.Split(tuitest.Plain(v.View()), "\n")
}

func TestViewerScroll(t *testing.T) {
	t.Parallel()
	v := NewViewer(NewTheme(false)).WithText(numbered(20))
	// before the size is known nothing is drawn, and nothing fails
	assert.Equal(t, "", v.View())
	assert.Empty(t, typeIn(v, "down", "end").View())

	v = v.WithSize(40, 6)
	requireSize(t, fitAll(v.View(), 40), 40, 6)
	assert.Equal(t, []string{" line 1", " line 2", " line 3", " line 4", " line 5", " Lines 1 to 5 of 20."}, shown(v))
	assert.Equal(t, []string{"/", "up/down", "pgup/pgdn", "home/end"}, helps(v.Keys()))

	v = typeIn(v, "down")
	assert.Equal(t, " line 2", shown(v)[0])
	v = typeIn(v, "pgdown")
	assert.Equal(t, " line 7", shown(v)[0])
	v = typeIn(v, "end")
	assert.Equal(t, []string{" line 16", " line 17", " line 18", " line 19", " line 20", " Lines 16 to 20 of 20."}, shown(v))
	// the text does not leave the window
	v = typeIn(v, "down", "pgdown")
	assert.Equal(t, " line 16", shown(v)[0])
	v = typeIn(v, "pgup")
	assert.Equal(t, " line 11", shown(v)[0])
	v = typeIn(v, "home", "up")
	assert.Equal(t, " line 1", shown(v)[0])

	// a window that is larger has the end of the text in it
	v = typeIn(v, "end").WithSize(40, 12)
	assert.Equal(t, " line 10", shown(v)[0])
	assert.Equal(t, " Lines 10 to 20 of 20.", shown(v)[11])

	// a text that fits has no status and no keys to scroll
	v = v.WithText("one\ntwo\n")
	assert.Equal(t, []string{" one", " two", "", "", "", "", "", "", "", "", "", ""}, shown(v))
	assert.Equal(t, []string{"/"}, helps(v.Keys()))
	// a window of one line has the text and no status
	assert.Equal(t, []string{" one"}, shown(v.WithSize(40, 1)))
	// another message changes nothing
	assert.Equal(t, v, v.Update(tea.WindowSizeMsg{Width: 1, Height: 1}))
}

// fitAll pads every line of a view, as the frame does.
func fitAll(view string, width int) string {
	lines := strings.Split(view, "\n")
	for i, line := range lines {
		lines[i] = fit(line, width)
	}
	return strings.Join(lines, "\n")
}

func TestViewerWraps(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("0123456789", 3)
	v := NewViewer(NewTheme(false)).WithSize(21, 10).WithText("a\tb\n" + long)
	// a line is cut where the window ends, and a tab has a width
	assert.Equal(t, []string{" a    b", " 01234567890123456789", " 0123456789"}, shown(v)[:3])
	for _, line := range strings.Split(v.View(), "\n") {
		assert.LessOrEqual(t, len(line), 21)
	}
	// the lines follow the width, and the window stays in the text
	v = v.WithSize(11, 3).Update(tuitest.Key("end"))
	assert.Equal(t, []string{" 0123456789", " 0123456789", " Lines 3 to 4 of 4."[:11]}, shown(v))
	v = v.WithSize(60, 3)
	assert.Equal(t, []string{" a    b", " " + long, ""}, shown(v))
}

func TestViewerSearch(t *testing.T) {
	t.Parallel()
	text := "Subject: CN=one\nIssuer: CN=root\n" + numbered(20) + "\nsubject again\nthe end"
	v := NewViewer(NewTheme(false)).WithSize(40, 6).WithText(text)

	v = typeIn(v, "/")
	assert.True(t, v.Typing())
	assert.Equal(t, []string{"enter", "esc"}, helps(v.Keys()))
	assert.Equal(t, " Search for _", shown(v)[5])
	// a key that scrolls is text now
	v = typeIn(v, "s", "u", "b", "x", "backspace", "j")
	assert.Equal(t, " Search for subj_", shown(v)[5])
	v = v.Update(tea.PasteMsg{Content: "ect\x1b[2J"})
	assert.Equal(t, " Search for subject[2J_", shown(v)[5], "what cannot be drawn is not taken")
	v = typeIn(v, "backspace", "backspace", "backspace", "enter")
	assert.False(t, v.Typing())

	// the case does not matter; the cursor is on the first line that has
	// the text, and that line has a mark
	assert.Equal(t, ">Subject: CN=one", shown(v)[0])
	assert.Equal(t, ` Match 1 of 2 for "subject". Lines 1 to`, shown(v)[5], "the status is cut at the window")
	assert.Equal(t, []string{"/", "n/N", "up/down", "pgup/pgdn", "home/end"}, helps(v.Keys()))

	// the next one is brought into the window, with lines above it
	v = typeIn(v, "n")
	lines := shown(v)
	assert.Contains(t, lines, ">subject again")
	assert.NotEqual(t, ">subject again", lines[0])
	// after the last comes the first, and before the first the last
	v = typeIn(v, "n")
	assert.Equal(t, ">Subject: CN=one", shown(v)[0])
	v = typeIn(v, "N")
	assert.Contains(t, shown(v), ">subject again")

	// the search starts with the text that was searched for
	v = typeIn(v, "/")
	assert.Equal(t, " Search for subject_", shown(v)[5])
	// esc keeps what was found
	v = typeIn(v, "x", "esc")
	assert.False(t, v.Typing())
	assert.Contains(t, shown(v)[5], "Match 2 of 2")

	// a search from the middle finds the first line after the top
	v = typeIn(v, "home", "down", "/")
	for range "subject" {
		v = typeIn(v, "backspace")
	}
	v = typeIn(v, "backspace", "l", "i", "n", "e", " ", "1", "9", "enter")
	assert.Contains(t, shown(v), ">line 19")
	assert.Contains(t, shown(v)[5], `Match 1 of 1 for "line 19".`)

	// a text that no line has
	v = typeIn(v, "/")
	v = v.Update(tea.PasteMsg{Content: "zzz"})
	v = typeIn(v, "enter")
	assert.Contains(t, shown(v)[5], `No line has "line 19zzz".`)
	assert.Equal(t, v, typeIn(v, "n", "N"), "there is nothing to move to")
	// outside the search line a paste is not taken
	assert.Equal(t, v, v.Update(tea.PasteMsg{Content: "x"}))

	// an empty line ends the search
	v = typeIn(v, "/")
	for range "line 19zzz" {
		v = typeIn(v, "backspace")
	}
	v = typeIn(v, "enter")
	assert.NotContains(t, shown(v)[5], "Match")
	assert.NotContains(t, shown(v)[5], "No line")

	// the search follows the lines when the width changes, and goes with
	// the text
	v = typeIn(v, "/", "e", "n", "d", "enter")
	assert.Contains(t, shown(v), ">the end")
	v = v.WithSize(30, 6)
	assert.Contains(t, shown(v)[5], "Match 1 of 1")
	v = v.WithText("other")
	assert.Equal(t, []string{" other", "", "", "", "", ""}, shown(v))

	// what is searched for is not longer than a line of a screen
	v = typeIn(v, "/")
	v = v.Update(tea.PasteMsg{Content: strings.Repeat("a", 500)})
	assert.Len(t, v.typed, maxViewerQuery)
	v = typeIn(v, "b")
	assert.Len(t, v.typed, maxViewerQuery)
}

// A text from a file is drawn without its escape sequences and without
// the characters that change the direction of text.
func TestViewerHostile(t *testing.T) {
	t.Parallel()
	v := NewViewer(NewTheme(false)).WithSize(60, 5).WithText("Subject: CN=evil\x1b[2J\x1b]0;title\x07\U0000202e\r\nnext")
	view := v.View()
	assert.NotContains(t, view, "\x1b[2J")
	assert.NotContains(t, view, "\x07")
	assert.NotContains(t, view, "\U0000202e")
	assert.NotContains(t, view, "\r")
	assert.Equal(t, " Subject: CN=evil\\x1b[2J\\x1b]0;title\\x07\\u202e\\x0d", shown(v)[0])
	assert.Equal(t, " next", shown(v)[1])
}

func TestTree(t *testing.T) {
	t.Parallel()
	nodes := []TreeNode{
		{Label: "Root A"},
		{Label: "CA 1", Depth: 1},
		{Label: "leaf 1", Depth: 2},
		{Label: "leaf 2", Depth: 2},
		{Label: "CA 2", Depth: 1},
		{Label: "leaf 3", Depth: 2},
		{Label: "Root B"},
		{Label: "alone", Depth: 1},
	}
	tree := Tree{Theme: NewTheme(false), Nodes: nodes, Cursor: 2}
	tuitest.Golden(t, "tree", tree.View(40, 10))

	tree.Theme = NewTheme(true)
	assert.Equal(t, strings.Join([]string{
		"   Root A",
		"   |- CA 1",
		" > |  |- leaf 1",
		"   |  `- leaf 2",
		"   `- CA 2",
		"      `- leaf 3",
		"   Root B",
		"   `- alone",
	}, "\n"), tuitest.Plain(tree.View(40, 10)))

	// a window that is smaller shows the nodes around the cursor
	tree.Cursor = 5
	assert.Equal(t, "   |  `- leaf 2\n   `- CA 2\n >    `- leaf 3\n   Root B", tuitest.Plain(tree.View(40, 4)))
	tree.Cursor = 7
	assert.Equal(t, "   Root B\n > `- alone", tuitest.Plain(tree.View(40, 2)))
	tree.Cursor = 0
	assert.Equal(t, " > Root A", tuitest.Plain(tree.View(40, 0)), "a tree has one line at least")

	// a label is cut, and what it has from a file is escaped
	tree = Tree{Theme: NewTheme(true), Nodes: []TreeNode{
		{Label: "CN=evil\x1b[2J\U0000202e\nsecond line"},
		{Label: strings.Repeat("long ", 20), Depth: 1},
		{Label: "below nothing", Depth: -3},
	}, Cursor: 9}
	view := tree.View(30, 5)
	assert.NotContains(t, view, "\x1b[2J")
	assert.NotContains(t, view, "\U0000202e")
	lines := strings.Split(tuitest.Plain(view), "\n")
	assert.Equal(t, `   CN=evil\x1b[2J\u202e\x0ase~`, lines[0])
	assert.Len(t, lines[0], 30)
	assert.True(t, strings.HasPrefix(lines[1], "   `- long long long "), lines[1])
	assert.True(t, strings.HasSuffix(lines[1], "~"), lines[1])
	assert.Len(t, lines[1], 30)
	assert.Equal(t, "   below nothing", lines[2])
	assert.Empty(t, Tree{}.View(10, 3))
}

func TestBeside(t *testing.T) {
	t.Parallel()
	theme := NewTheme(true)
	view := theme.Beside("left\nsecond line that is too long", " right\n one\n two\n three", 10, 20, 3)
	assert.Equal(t, "left      | right\nsecond lin| one\n          | two", view)
	requireSize(t, fitAll(view, 20), 20, 3)
	// the right block is cut at the width
	assert.Equal(t, "a    |123", theme.Beside("a", "123456", 5, 9, 1))
	assert.Equal(t, "a    |", theme.Beside("a", "123456", 5, 3, 1))
}

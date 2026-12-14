package kit

import (
	"strconv"
	"strings"
	"testing"

	"charm.land/bubbles/v2/key"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requireSize fails unless view has exactly height lines of exactly width
// cells.
func requireSize(t *testing.T, view string, width, height int) {
	t.Helper()
	lines := strings.Split(view, "\n")
	require.Len(t, lines, height)
	for i, line := range lines {
		require.Equal(t, width, lipgloss.Width(line), "line %d: %q", i, ansi.Strip(line))
	}
}

func TestBodySize(t *testing.T) {
	t.Parallel()
	w, h := BodySize(80, 24)
	assert.Equal(t, 78, w)
	assert.Equal(t, 19, h)
	w, h = BodySize(1, 2)
	assert.Zero(t, w)
	assert.Zero(t, h)
}

func TestTooSmall(t *testing.T) {
	t.Parallel()
	assert.False(t, TooSmall(80, 24))
	assert.False(t, TooSmall(200, 60))
	assert.True(t, TooSmall(79, 24))
	assert.True(t, TooSmall(80, 23))
	assert.True(t, TooSmall(0, 0))

	assert.Equal(t, "The terminal is too small.\nxpkitui needs 80 columns and 24 lines.", TooSmallView(79, 24))
	assert.Equal(t, "The termin", TooSmallView(10, 1))
	assert.Empty(t, TooSmallView(0, 0), "nothing is drawn before the size is known")
	assert.Empty(t, TooSmallView(80, 0))
}

func TestFrame(t *testing.T) {
	t.Parallel()
	keys := []key.Binding{
		key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open")),
		key.NewBinding(key.WithKeys("x"), key.WithHelp("x", "hidden"), key.WithDisabled()),
		key.NewBinding(key.WithKeys("y")), // no help: not shown
	}
	long := strings.Repeat("0123456789", 30)

	for _, ascii := range []bool{false, true} {
		for _, size := range [][2]int{{80, 24}, {120, 40}, {100, 30}} {
			width, height := size[0], size[1]
			f := Frame{
				Theme:   NewTheme(ascii),
				Width:   width,
				Height:  height,
				Title:   "xpkitui v0.1.2",
				Context: "SoftHSM/xpki (pkcs11)",
				Status:  "INFO",
				Tabs:    []string{"Home", "Keys", "About"},
				Active:  1,
				Body:    "first line\n" + long + "\nthird",
				Keys:    keys,
				GlobalKeys: []key.Binding{
					key.NewBinding(key.WithKeys("ctrl+c"), key.WithHelp("ctrl+c", "quit")),
				},
			}
			view := f.View()
			requireSize(t, view, width, height)

			plain := strings.Split(ansi.Strip(view), "\n")
			assert.True(t, strings.HasPrefix(plain[0], " xpkitui v0.1.2   SoftHSM/xpki (pkcs11)"), plain[0])
			assert.True(t, strings.HasSuffix(plain[0], "INFO "), plain[0])
			assert.Equal(t, "  1 Home   [2 Keys]   3 About", strings.TrimRight(plain[1], " "), "a workspace has the digit that opens it")
			corner := "┌"
			if ascii {
				corner = "+"
			}
			assert.True(t, strings.HasPrefix(plain[2], corner), plain[2])
			assert.Contains(t, plain[3], "first line")
			// a line that is too long is cut at the border
			assert.Equal(t, long[:width-2], string([]rune(plain[4])[1:width-1]))
			assert.Contains(t, plain[5], "third")
			assert.Equal(t, " enter open  ctrl+c quit", strings.TrimRight(plain[height-1], " "))

			// a message takes the place of the keys
			f.Message = "saved"
			view = f.View()
			requireSize(t, view, width, height)
			plain = strings.Split(ansi.Strip(view), "\n")
			assert.Equal(t, " saved", strings.TrimRight(plain[height-1], " "))
		}
	}
}

func TestFrameOverflow(t *testing.T) {
	t.Parallel()
	body := strings.Repeat("line\n", 100)
	f := Frame{
		Theme:   NewTheme(true),
		Width:   80,
		Height:  24,
		Title:   "xpkitui " + strings.Repeat("v", 100),
		Context: strings.Repeat("c", 100),
		Status:  "status",
		Tabs:    []string{strings.Repeat("t", 50), strings.Repeat("u", 50)},
		Body:    body,
		Message: strings.Repeat("m", 200),
	}
	requireSize(t, f.View(), 80, 24)

	// a context that does not fit is cut, the status stays
	f.Title = "xpkitui v1"
	view := f.View()
	requireSize(t, view, 80, 24)
	assert.True(t, strings.HasSuffix(strings.Split(view, "\n")[0], "status "))
	// and ends with a mark and a space: it does not run into the status
	// (found by the walk-through of the operator guide, M7.4)
	assert.True(t, strings.HasSuffix(strings.Split(view, "\n")[0], "c"+headerCut+" status "), strings.Split(view, "\n")[0])

	// wide characters count as two cells
	f.Body = strings.Repeat("\U000065e5", 100)
	f.Message = ""
	requireSize(t, f.View(), 80, 24)
}

// TestFooterFits checks that the footer shows whole hints: the keys of the
// workspace that do not fit are left out, the global keys are kept.
func TestFooterFits(t *testing.T) {
	t.Parallel()
	hint := func(name, desc string) key.Binding {
		return key.NewBinding(key.WithKeys(name), key.WithHelp(name, desc))
	}
	f := Frame{
		Theme:  NewTheme(true),
		Width:  80,
		Height: 24,
		Keys: []key.Binding{
			hint("enter", "open or pick"),
			hint("esc", "close"),
			hint("left", "parent"),
			key.NewBinding(key.WithKeys("up")), // no help: takes no room
			hint("/", "filter"),
			hint(".", "hidden files"),
			hint("s", "pick this folder"),
		},
		GlobalKeys: []key.Binding{hint("f2-f10", "workspaces"), hint("ctrl+c", "quit")},
	}
	footer := func(f Frame) string {
		lines := strings.Split(ansi.Strip(f.View()), "\n")
		return strings.TrimRight(lines[len(lines)-1], " ")
	}
	// 48 cells are left of the global keys: three hints fit, the fourth
	// does not, and nothing after it is tried
	requireSize(t, f.View(), 80, 24)
	assert.Equal(t, " enter open or pick  esc close  left parent  f2-f10 workspaces  ctrl+c quit", footer(f))

	f.Width = 120
	requireSize(t, f.View(), 120, 24)
	assert.Equal(t, " enter open or pick  esc close  left parent  / filter  . hidden files  f2-f10 workspaces  ctrl+c quit", footer(f))

	f.Width = 124
	assert.Equal(t, " enter open or pick  esc close  left parent  / filter  . hidden files  s pick this folder  f2-f10 workspaces  ctrl+c quit", footer(f))

	// no room for a key of the workspace
	f.Width, f.Keys = 80, []key.Binding{hint("enter", strings.Repeat("long ", 20))}
	assert.Equal(t, " f2-f10 workspaces  ctrl+c quit", footer(f))
}

func TestFit(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "ab   ", fit("ab", 5))
	assert.Equal(t, "abcde", fit("abcdefg", 5))
	assert.Equal(t, "", fit("abc", 0))
	styled := NewTheme(false).Error.Render("abcdefg")
	assert.Equal(t, "abc", ansi.Strip(fit(styled, 3)))
	assert.Equal(t, 3, lipgloss.Width(fit(styled, 3)))
}

func TestFitPath(t *testing.T) {
	t.Parallel()
	const path = "/etc/pki/ceremony/root-ca.yaml"
	assert.Equal(t, path, FitPath(path, 80))
	assert.Equal(t, path, FitPath(path, len(path)))
	assert.Equal(t, ".../ceremony/root-ca.yaml", FitPath(path, 25))
	assert.Equal(t, "...l", FitPath(path, 4))
	assert.Equal(t, "/et", FitPath(path, 3))
	assert.Empty(t, FitPath(path, 0))
	assert.Empty(t, FitPath(path, -1))

	// the escapes of a hostile path count, and none is cut in a way that
	// leaves a control character
	hostile := "/tmp/\x1b[2J/\n/root-ca.yaml"
	for width := range 40 {
		got := FitPath(hostile, width)
		assert.LessOrEqual(t, lipgloss.Width(got), width)
		assert.Equal(t, got, SanitizeLine(got), "width %d", width)
	}
	assert.Equal(t, `/tmp/\x1b[2J/\x0a/root-ca.yaml`, FitPath(hostile, 40))

	// wide characters
	wide := "/tmp/\U000065e5\U0000672c\U000065e5\U0000672c/a.pem"
	for width := range 20 {
		assert.LessOrEqual(t, lipgloss.Width(FitPath(wide, width)), width)
	}
}

// TestFrameTabs checks the bar of a program with more workspaces than
// there are digits.
func TestFrameTabs(t *testing.T) {
	t.Parallel()
	f := Frame{
		Theme:  NewTheme(true),
		Width:  120,
		Height: 24,
		Active: 9,
	}
	for i := range MaxWorkspaces + 2 {
		f.Tabs = append(f.Tabs, string(rune('a'+i)))
	}
	bar := strings.TrimRight(strings.Split(ansi.Strip(f.View()), "\n")[1], " ")
	assert.Equal(t, "  1 a    2 b    3 c    4 d    5 e    6 f    7 g    8 h    9 i   [j]   k", bar, "the tenth has no digit")
}

// bar returns the workspace bar of a frame as the operator reads it.
func bar(f Frame) string {
	return strings.TrimRight(strings.Split(ansi.Strip(f.View()), "\n")[1], " ")
}

// TestFrameTabsWindow checks the bar that is wider than the screen: the
// nine workspaces of the design take 110 cells, and the screen has 80. The
// bar shows the open workspace and its neighbors, each name whole, and
// marks an end that has more.
func TestFrameTabsWindow(t *testing.T) {
	t.Parallel()
	f := Frame{
		Theme:  NewTheme(true),
		Width:  80,
		Height: 24,
		Tabs:   []string{"Home", "Ceremony", "Providers", "Keys", "Inspect", "CSR Profiles", "Sign", "Logs", "About"},
	}
	var bars []string
	for i := range f.Tabs {
		f.Active = i
		view := f.View()
		requireSize(t, view, 80, 24)
		line := bar(f)
		bars = append(bars, line)
		assert.Contains(t, line, "["+strconv.Itoa(i+1)+" "+f.Tabs[i]+"]", "the open workspace is on the bar")
		// its neighbors are too
		if i > 0 {
			assert.Contains(t, line, strconv.Itoa(i)+" "+f.Tabs[i-1])
		}
		if i < len(f.Tabs)-1 {
			assert.Contains(t, line, strconv.Itoa(i+2)+" "+f.Tabs[i+1])
		}
		// a name is whole or not there
		for j, name := range f.Tabs {
			if !strings.Contains(line, strconv.Itoa(j+1)+" "+name) {
				assert.NotContains(t, line, strconv.Itoa(j+1)+" ", "a name is not cut")
			}
		}
		assert.Equal(t, !strings.Contains(line, "1 Home"), strings.HasPrefix(line, "<"), "the mark says that there is more before")
		assert.Equal(t, !strings.Contains(line, "9 About"), strings.HasSuffix(line, ">"), "the mark says that there is more after")
	}
	tuitest.Golden(t, "tabs_80", strings.Join(bars, "\n"))

	// on a screen that has room the whole bar is shown, without a mark
	f.Width, f.Active = 120, 6
	assert.Equal(t, "  1 Home    2 Ceremony    3 Providers    4 Keys    5 Inspect    6 CSR Profiles   [7 Sign]   8 Logs    9 About", bar(f))
	// the bar of the program: eight workspaces
	f.Width, f.Active = 80, 7
	f.Tabs = []string{"Home", "Providers", "Keys", "Inspect", "CSR Profiles", "Sign", "Logs", "About"}
	assert.Equal(t, "< 3 Keys    4 Inspect    5 CSR Profiles    6 Sign    7 Logs   [8 About]", bar(f))

	// a name that is wider than the screen is cut, and the frame keeps
	// its size; an open workspace that is not on the bar changes nothing
	f.Tabs = []string{"a", strings.Repeat("w", 100), "c"}
	f.Active = 1
	requireSize(t, f.View(), 80, 24)
	assert.True(t, strings.HasPrefix(bar(f), "<[2 www"))
	assert.True(t, strings.HasSuffix(bar(f), ">"))
	for _, active := range []int{-1, 7} {
		f.Active = active
		requireSize(t, f.View(), 80, 24)
	}
	f.Tabs = nil
	requireSize(t, f.View(), 80, 24)
}

func TestKeyMap(t *testing.T) {
	t.Parallel()
	km := DefaultKeyMap()
	// every workspace of the bar has a digit, alt with it and a function
	// key; f1 is the list of the keys
	require.Len(t, km.Places, MaxWorkspaces)
	require.Len(t, km.AltPlaces, MaxWorkspaces)
	require.Len(t, km.Functions, MaxWorkspaces)
	assert.Equal(t, []string{"1"}, km.Places[0].Keys())
	assert.Equal(t, []string{"9"}, km.Places[MaxWorkspaces-1].Keys())
	assert.Equal(t, []string{"alt+1"}, km.AltPlaces[0].Keys())
	assert.Equal(t, []string{"alt+9"}, km.AltPlaces[MaxWorkspaces-1].Keys())
	assert.Equal(t, "f2", km.Functions[0].Help().Key)
	assert.Equal(t, "f10", km.Functions[MaxWorkspaces-1].Help().Key)
	assert.Equal(t, []string{"tab"}, km.Next.Keys())
	assert.Equal(t, []string{"shift+tab"}, km.Prev.Keys())
	assert.Equal(t, []string{"ctrl+c"}, km.Quit.Keys())
	assert.Contains(t, km.Help.Keys(), "f1")
}

func TestNotify(t *testing.T) {
	t.Parallel()
	assert.Equal(t, NoticeMsg{Text: "done"}, Notify("done")())
	assert.Equal(t, NoticeMsg{Text: assert.AnError.Error(), Error: true}, NotifyError(assert.AnError)())
}

func TestTheme(t *testing.T) {
	t.Parallel()
	assert.Equal(t, lipgloss.NormalBorder(), NewTheme(false).Border)
	ascii := NewTheme(true)
	assert.True(t, ascii.ASCII)
	assert.Equal(t, lipgloss.ASCIIBorder(), ascii.Border)
}

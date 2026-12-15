package kit

import (
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/assert"
)

func stripped(lines []string) []string {
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = strings.TrimRight(ansi.Strip(line), " ")
	}
	return out
}

func TestValueLines(t *testing.T) {
	t.Parallel()
	theme := NewTheme(false)

	assert.Equal(t, "   ID      (none)", ansi.Strip(theme.ValueLine("ID", "", 8, 40)))
	assert.Equal(t, "   ID      0a1b", ansi.Strip(theme.ValueLine("ID", "0a1b", 8, 40)))
	// a value that is too long loses its start
	assert.Equal(t, "   Path    ...softhsm2.so", ansi.Strip(theme.ValueLine("Path", "/usr/lib/softhsm/libsofthsm2.so", 8, 26)))
	// a name longer than its column still has a space after it
	assert.Equal(t, "   Public key 0a", ansi.Strip(theme.ValueLine("Public key", "0a", 8, 40)))
	assert.Equal(t, `   ID      a\x1b[2Jb\x0ac`, ansi.Strip(theme.ValueLine("ID", "a\x1b[2Jb\nc", 8, 40)))

	assert.Equal(t, []string{"   ID      (none)"}, stripped(theme.ValueLines("ID", "", 8, 40)))
	assert.Equal(t, []string{
		"   URI     pkcs11:man",
		"           ufacturer=",
		"           SoftHSM",
	}, stripped(theme.ValueLines("URI", "pkcs11:manufacturer=SoftHSM", 8, 22)))
	// the lines of a value are kept, and what cannot be drawn is escaped
	assert.Equal(t, []string{
		"   Key     -----BEGIN-----",
		"           AAAA\\x1b[2J",
		"           -----END-----",
	}, stripped(theme.ValueLines("Key", "-----BEGIN-----\nAAAA\x1b[2J\n-----END-----", 8, 40)))
	for _, width := range []int{0, 5, 12, 30} {
		for _, line := range theme.ValueLines("URI", "pkcs11:manufacturer=SoftHSM;model=x", 8, width) {
			assert.LessOrEqual(t, lipgloss.Width(line), max(width, 13), "width %d", width)
		}
	}

	assert.Equal(t, []string{" one two", " three"}, stripped(theme.HintLines("one two three", 10)))
	assert.Equal(t, []string{" a"}, stripped(theme.HintLines("a", 0)))
}

func TestInlineShortcuts(t *testing.T) {
	t.Parallel()
	theme := NewTheme(false)
	key := theme.Key.Render("enter")
	lines := theme.HintLines("Press "+key+" to connect", 14)
	assert.Equal(t, []string{" Press enter", " to connect"}, stripped(lines))
	assert.Contains(t, lines[0], key)
	assert.NotContains(t, lines[0], theme.Muted.Render("Press "+key))
	assert.Contains(t, theme.Progress("Connecting"), theme.Key.Render("esc"))
}

func TestScroll(t *testing.T) {
	t.Parallel()
	lines := []string{"0", "1", "2", "3", "4"}
	shown, top := Scroll(lines, 0, 3)
	assert.Equal(t, []string{"0", "1", "2"}, shown)
	assert.Zero(t, top)
	shown, top = Scroll(lines, 1, 3)
	assert.Equal(t, []string{"1", "2", "3"}, shown)
	assert.Equal(t, 1, top)
	// no empty line under the text
	shown, top = Scroll(lines, 9, 3)
	assert.Equal(t, []string{"2", "3", "4"}, shown)
	assert.Equal(t, 2, top)
	shown, top = Scroll(lines, -4, 3)
	assert.Equal(t, []string{"0", "1", "2"}, shown)
	assert.Zero(t, top)
	// a window larger than the text, and one without a height
	shown, top = Scroll(lines, 2, 9)
	assert.Equal(t, lines, shown)
	assert.Zero(t, top)
	shown, _ = Scroll(lines, 0, 0)
	assert.Equal(t, []string{"0"}, shown)
	shown, top = Scroll(nil, 3, 4)
	assert.Empty(t, shown)
	assert.Zero(t, top)
}

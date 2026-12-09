package tuitest

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKey(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "enter", Key("enter").String())
	assert.Equal(t, "esc", Key("esc").String())
	assert.Equal(t, "f2", Key("f2").String())
	assert.Equal(t, "f10", Key("f10").String())
	assert.Equal(t, "ctrl+c", Key("ctrl+c").String())
	assert.Equal(t, "shift+tab", Key("shift+tab").String())
	assert.Equal(t, "alt+x", Key("alt+x").String())
	assert.Equal(t, "ctrl+alt+up", Key("ctrl+alt+up").String())

	a := Key("a")
	assert.Equal(t, "a", a.String())
	assert.Equal(t, "a", a.Text)
	assert.Empty(t, Key("ctrl+a").Text, "a key with a modifier types nothing")

	assert.Panics(t, func() { Key("nokey") })

	msgs := Text("ab")
	require.Len(t, msgs, 2)
	assert.Equal(t, tea.KeyPressMsg{Code: 'b', Text: "b"}, msgs[1])
}

// counter counts the messages it gets and starts commands of every kind.
type counter struct {
	got []string
}

type (
	startMsg string
	doneMsg  string
)

func (c counter) Init() tea.Cmd { return nil }

func (c counter) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case startMsg:
		c.got = append(c.got, "start "+string(msg))
		one := func() tea.Msg { return doneMsg("one") }
		two := func() tea.Msg { return doneMsg("two") }
		none := func() tea.Msg { return nil }
		slow := func() tea.Msg {
			time.Sleep(10 * commandTimeout)
			return doneMsg("slow")
		}
		switch msg {
		case "batch":
			return c, tea.Batch(one, nil, slow, two)
		case "sequence":
			return c, tea.Sequence(one, none, tea.Batch(two, one))
		case "quit":
			return c, tea.Sequence(one, tea.Quit, two)
		case "loop":
			return c, func() tea.Msg { return startMsg("loop") }
		}
	case doneMsg:
		c.got = append(c.got, string(msg))
	}
	return c, nil
}

func (c counter) View() tea.View { return tea.NewView("") }

func TestDrive(t *testing.T) {
	t.Parallel()

	m := Drive(t, counter{}, startMsg("batch"))
	assert.Equal(t, []string{"start batch", "one", "two"}, m.(counter).got, "the slow command is dropped")

	// what the commands of a message return is given before the next
	// message
	m = Drive(t, counter{}, startMsg("sequence"), startMsg("other"))
	assert.Equal(t, []string{"start sequence", "one", "two", "one", "start other"}, m.(counter).got)

	m = Drive(t, counter{}, startMsg("batch"), startMsg("sequence"))
	assert.Equal(t, []string{"start batch", "one", "two", "start sequence", "one", "two", "one"}, m.(counter).got)

	m = Drive(t, counter{}, startMsg("quit"), startMsg("never"))
	assert.Equal(t, []string{"start quit", "one"}, m.(counter).got, "nothing after the quit is delivered")

	m = Drive(t, counter{})
	assert.Empty(t, m.(counter).got)

	assert.Nil(t, Run(nil))
}

// failer records a failure instead of ending the test.
type failer struct {
	testing.TB
	failed bool
}

func (f *failer) Errorf(string, ...any) { f.failed = true }
func (f *failer) FailNow()              { f.failed = true; panic(f) }
func (f *failer) Helper()               {}

func TestDriveDoesNotRest(t *testing.T) {
	t.Parallel()
	f := &failer{TB: t}
	assert.PanicsWithValue(t, f, func() { Drive(f, counter{}, startMsg("loop")) })
	assert.True(t, f.failed)
}

func TestPlain(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "red\n  two", Plain("\x1b[31mred\x1b[0m   \n  two  "))
}

func TestGolden(t *testing.T) {
	// not parallel: the test changes the directory and the update flag
	dir := t.TempDir()
	t.Chdir(dir)

	f := &failer{TB: t}
	assert.Panics(t, func() { Golden(f, "view", "text") }, "a golden file that does not exist fails the test")

	*update = true
	Golden(t, "view", "\x1b[1mtext\x1b[0m  ")
	*update = false
	raw, err := os.ReadFile(filepath.Join(dir, "testdata", "view.golden"))
	require.NoError(t, err)
	assert.Equal(t, "text\n", string(raw))

	Golden(t, "view", "text")
	f = &failer{TB: t}
	assert.Panics(t, func() { Golden(f, "view", "other") })
	assert.True(t, f.failed)
}

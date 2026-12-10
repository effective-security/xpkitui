package tuitest

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/textinput"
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

// slowCommand is how long a command of the tests works: longer than the
// time a drive once gave a command before it took it for a timer.
const slowCommand = 150 * time.Millisecond

func (c counter) Init() tea.Cmd { return nil }

func (c counter) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case startMsg:
		c.got = append(c.got, "start "+string(msg))
		one := func() tea.Msg { return doneMsg("one") }
		two := func() tea.Msg { return doneMsg("two") }
		none := func() tea.Msg { return nil }
		// a command that works for longer than a key takes
		slow := func() tea.Msg {
			time.Sleep(slowCommand)
			return doneMsg("slow")
		}
		timer := tea.Tick(time.Hour, func(time.Time) tea.Msg { return doneMsg("timer") })
		switch msg {
		case "batch":
			return c, tea.Batch(one, nil, slow, timer, two)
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
	assert.Equal(t, []string{"start batch", "one", "slow", "two"}, m.(counter).got,
		"the slow command is waited for and the timer is dropped")

	// what the commands of a message return is given before the next
	// message
	m = Drive(t, counter{}, startMsg("sequence"), startMsg("other"))
	assert.Equal(t, []string{"start sequence", "one", "two", "one", "start other"}, m.(counter).got)

	m = Drive(t, counter{}, startMsg("batch"), startMsg("sequence"))
	assert.Equal(t, []string{"start batch", "one", "slow", "two", "start sequence", "one", "two", "one"}, m.(counter).got)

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

// TestTimers: the commands of the libraries that wait for a time are known
// as they are made, in every build (make test, covtest, test RACE=true):
// with a new version of a library that makes them elsewhere, this test
// says so, and not a screen test that takes a minute for each key.
func TestTimers(t *testing.T) {
	t.Parallel()
	hour := func(time.Time) tea.Msg { return doneMsg("timer") }
	assert.True(t, IsTimer(tea.Tick(time.Hour, hour)))
	assert.True(t, IsTimer(tea.Every(time.Hour, hour)))

	// a text field blinks from the focus on, and after every blink
	field := textinput.New()
	focus := field.Focus()
	require.NotNil(t, focus)
	assert.True(t, IsTimer(focus), funcName(focus))
	area := textarea.New()
	focus = area.Focus()
	require.NotNil(t, focus)
	assert.True(t, IsTimer(focus), funcName(focus))

	// the tick of a spinner is a tea.Tick
	spin := spinner.New()
	_, tick := spin.Update(spin.Tick())
	require.NotNil(t, tick)
	assert.True(t, IsTimer(tick), funcName(tick))

	assert.False(t, IsTimer(nil))
	assert.False(t, IsTimer(func() tea.Msg { return nil }))
	assert.False(t, IsTimer(tea.Quit))
	assert.False(t, IsTimer(tea.Batch(tea.Tick(time.Hour, hour), tea.Quit)), "a batch is taken apart by Run")

	// none of them is run: an hour does not pass
	assert.Nil(t, Run(tea.Tick(time.Hour, hour)))
	assert.Nil(t, Run(tea.Batch(tea.Every(time.Hour, hour), field.Focus())))
	assert.Equal(t, []tea.Msg{doneMsg("work")},
		Run(tea.Sequence(tea.Tick(time.Hour, hour), func() tea.Msg { return doneMsg("work") })))
}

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

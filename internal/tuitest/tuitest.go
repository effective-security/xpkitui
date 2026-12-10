package tuitest

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/cursor"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
)

var update = flag.Bool("update", false, "write the golden files instead of comparing with them")

// The terminal sizes screens are tested at.
var (
	Small = tea.WindowSizeMsg{Width: 80, Height: 24}
	Large = tea.WindowSizeMsg{Width: 120, Height: 40}
)

// commandLimit is how long Run waits for a command that is no timer. It
// is no part of a test: a command returns when its work is done, however
// busy the machine is, and one that has not returned by then waits for
// something a test does not give.
const commandLimit = time.Minute

// timers are the functions whose commands wait for a time and do no work:
// tea.Tick, tea.Every and the blink of a cursor, which every text field
// starts with each key. Run drops them without running them.
//
// The names are taken from commands the libraries make, so they are the
// ones of the versions in go.mod. A command is known by the function it
// was made in, whatever calls that function: the tick of a spinner is a
// tea.Tick.
var timers = timerNames()

func timerNames() map[string]bool {
	blink := cursor.New()
	blink.SetMode(cursor.CursorBlink)
	names := make(map[string]bool)
	for _, cmd := range []tea.Cmd{
		tea.Tick(time.Nanosecond, nil),
		tea.Every(time.Nanosecond, nil),
		blink.Blink(),
	} {
		if name := funcName(cmd); name != "" {
			names[name] = true
		}
	}
	return names
}

// funcName returns the name of the function a command is, or "".
func funcName(cmd tea.Cmd) string {
	if cmd == nil {
		return ""
	}
	f := runtime.FuncForPC(reflect.ValueOf(cmd).Pointer())
	if f == nil {
		return ""
	}
	return f.Name()
}

// IsTimer reports a command that waits for a time: Run gives no message
// for it.
func IsTimer(cmd tea.Cmd) bool {
	return timers[funcName(cmd)]
}

// maxSteps ends a Drive that does not come to rest.
const maxSteps = 500

// Key returns the message of a key press. name is the name of a key
// ("enter", "esc", "tab", "f2", "up", "ctrl+c", "shift+tab") or one
// character.
func Key(name string) tea.KeyPressMsg {
	var mod tea.KeyMod
	for {
		switch {
		case strings.HasPrefix(name, "ctrl+"):
			mod |= tea.ModCtrl
			name = strings.TrimPrefix(name, "ctrl+")
			continue
		case strings.HasPrefix(name, "shift+"):
			mod |= tea.ModShift
			name = strings.TrimPrefix(name, "shift+")
			continue
		case strings.HasPrefix(name, "alt+"):
			mod |= tea.ModAlt
			name = strings.TrimPrefix(name, "alt+")
			continue
		}
		break
	}
	if code, ok := named[name]; ok {
		return tea.KeyPressMsg{Code: code, Mod: mod}
	}
	runes := []rune(name)
	if len(runes) != 1 {
		panic("tuitest: unknown key " + name)
	}
	msg := tea.KeyPressMsg{Code: runes[0], Mod: mod}
	if mod == 0 {
		msg.Text = name
	}
	return msg
}

var named = map[string]rune{
	"enter":     tea.KeyEnter,
	"esc":       tea.KeyEscape,
	"tab":       tea.KeyTab,
	"space":     tea.KeySpace,
	"backspace": tea.KeyBackspace,
	"up":        tea.KeyUp,
	"down":      tea.KeyDown,
	"left":      tea.KeyLeft,
	"right":     tea.KeyRight,
	"pgup":      tea.KeyPgUp,
	"pgdown":    tea.KeyPgDown,
	"home":      tea.KeyHome,
	"end":       tea.KeyEnd,
	"f1":        tea.KeyF1,
	"f2":        tea.KeyF2,
	"f3":        tea.KeyF3,
	"f4":        tea.KeyF4,
	"f5":        tea.KeyF5,
	"f6":        tea.KeyF6,
	"f7":        tea.KeyF7,
	"f8":        tea.KeyF8,
	"f9":        tea.KeyF9,
	"f10":       tea.KeyF10,
}

// Text returns the key presses that type s.
func Text(s string) []tea.Msg {
	var msgs []tea.Msg
	for _, r := range s {
		msgs = append(msgs, tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	return msgs
}

// Drive gives the messages to the model one after the other. After each it
// runs the commands the model returns and gives their messages back to it,
// until the model is at rest, and only then gives the next: a key is typed
// when the one before has had its effect, as a person types. It is what the
// program loop does, without a terminal and without the time of a clock: a
// timer is dropped (IsTimer), and every other command is run to its end. A
// quit ends the drive: nothing after it is given.
func Drive(t testing.TB, m tea.Model, msgs ...tea.Msg) tea.Model {
	t.Helper()
	steps := 0
	for _, first := range msgs {
		queue := []tea.Msg{first}
		for ; len(queue) > 0; steps++ {
			require.Less(t, steps, maxSteps, "the model does not come to rest")
			msg := queue[0]
			queue = queue[1:]
			if _, ok := msg.(tea.QuitMsg); ok {
				return m
			}
			var cmd tea.Cmd
			m, cmd = m.Update(msg)
			queue = append(queue, Run(cmd)...)
		}
	}
	return m
}

// Run executes a command and returns its messages, with batches and
// sequences taken apart. A timer is not run and gives no message (IsTimer).
//
// Every other command is waited for until it returns: how long that takes
// depends on the machine and on what else runs on it, and is no reason to
// lose the message. A command that has not returned after commandLimit
// panics with its name: it waits for something that does not come in a
// test, and has to end by itself, as a wait for lines does with a context
// that has ended.
func Run(cmd tea.Cmd) []tea.Msg {
	if cmd == nil || IsTimer(cmd) {
		return nil
	}
	ch := make(chan tea.Msg, 1)
	go func() { ch <- cmd() }()
	var msg tea.Msg
	limit := time.NewTimer(commandLimit)
	defer limit.Stop()
	select {
	case msg = <-ch:
	case <-limit.C:
		panic(fmt.Sprintf("tuitest: the command %s has not returned after %s", funcName(cmd), commandLimit))
	}
	switch msg := msg.(type) {
	case nil:
		return nil
	case tea.BatchMsg:
		return runAll(msg)
	default:
		if seq, ok := sequence(msg); ok {
			return runAll(seq)
		}
		return []tea.Msg{msg}
	}
}

func runAll(cmds []tea.Cmd) []tea.Msg {
	var out []tea.Msg
	for _, c := range cmds {
		out = append(out, Run(c)...)
	}
	return out
}

// sequence takes apart the message of tea.Sequence, whose type is not
// exported: a slice of commands.
func sequence(msg tea.Msg) ([]tea.Cmd, bool) {
	v := reflect.ValueOf(msg)
	if v.Kind() != reflect.Slice || v.Type().Elem() != reflect.TypeFor[tea.Cmd]() {
		return nil, false
	}
	out := make([]tea.Cmd, v.Len())
	for i := range out {
		out[i], _ = v.Index(i).Interface().(tea.Cmd)
	}
	return out, true
}

// Plain returns a view as the operator reads it: without colors and other
// escape sequences, and without spaces at the end of a line.
func Plain(view string) string {
	lines := strings.Split(ansi.Strip(view), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " ")
	}
	return strings.Join(lines, "\n")
}

// Golden compares the plain text of a view with testdata/<name>.golden in
// the directory of the test. With -update the file is written instead.
func Golden(t testing.TB, name, view string) {
	t.Helper()
	got := Plain(view) + "\n"
	path := filepath.Join("testdata", name+".golden")
	if *update {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(got), 0o644))
		return
	}
	want, err := os.ReadFile(path)
	require.NoError(t, err, "run the test with -update to create the golden file")
	require.Equal(t, string(want), got, "the view differs from %s; run the test with -update when the change is intended", path)
}

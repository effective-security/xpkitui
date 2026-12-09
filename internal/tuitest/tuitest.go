package tuitest

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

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

// commandTimeout is how long Drive waits for a command. A command that
// takes longer is a timer, such as the blink of a cursor, and is dropped.
const commandTimeout = 50 * time.Millisecond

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
// program loop does, without a terminal and without waiting: a command that
// does not return at once is a timer and is dropped. A quit ends the drive:
// nothing after it is given.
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
// sequences taken apart. A command that does not return within the timeout
// gives no message.
func Run(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	ch := make(chan tea.Msg, 1)
	go func() { ch <- cmd() }()
	var msg tea.Msg
	select {
	case msg = <-ch:
	case <-time.After(commandTimeout):
		return nil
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

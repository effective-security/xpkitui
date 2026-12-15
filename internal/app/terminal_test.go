package app

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	uv "github.com/charmbracelet/ultraviolet"
	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

func TestUTF8Locale(t *testing.T) {
	t.Parallel()
	for env, want := range map[string]bool{
		"":                                 false,
		"LANG=C":                           false,
		"LANG=POSIX":                       false,
		"LANG=en_US.UTF-8":                 true,
		"LANG=C.utf8":                      true,
		"LANG=de_DE.ISO-8859-1":            false,
		"LC_CTYPE=en_US.UTF-8 LANG=C":      true,
		"LC_ALL=C LC_CTYPE=en_US.UTF-8":    false,
		"LC_ALL=en_US.UTF-8 LANG=C":        true,
		"LC_CTYPE= LANG=fr_FR.UTF-8":       true,
		"LC_ALL=C.UTF-8 LC_CTYPE=C LANG=C": true,
	} {
		vars := map[string]string{}
		for kv := range strings.FieldsSeq(env) {
			k, v, _ := strings.Cut(kv, "=")
			vars[k] = v
		}
		assert.Equal(t, want, utf8Locale(func(k string) string { return vars[k] }), env)
	}
}

func TestRewriteKeys(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                    "",
		"plain text":          "plain text",
		"\x1b[A\x1b[21~":      "\x1b[A\x1b[21~",
		"\x1b[[A":             "\x1bOP",
		"\x1b[[E":             "\x1b[15~",
		"a\x1b[[Bb\x1b[[Dc":   "a\x1bOQb\x1bOSc",
		"\x1b\t":              "\x1b[Z",
		"\t":                  "\t",
		"ab\b\b":              "ab\x7f\x7f",
		"\x1b[[":              "\x1b[[",
		"\x1b[[F":             "\x1b[[F",
		"\x1b[200~x\x1b[201~": "\x1b[200~x\x1b[201~",
	} {
		assert.Equal(t, want, string(rewriteKeys([]byte(in))), "%q", in)
	}

	// a read leaves room for what the rewrites add: two thirds of p are
	// read, and the most a rewrite adds is half
	p := make([]byte, 99)
	for from, to := range map[string]string{
		"\x1b\t":  "\x1b[Z",
		"\x1b[[E": "\x1b[15~",
	} {
		in := strings.Repeat(from, 100)
		n, err := (&keyReader{Reader: strings.NewReader(in)}).Read(p)
		require.NoError(t, err)
		// what was read, rewritten; a sequence the end of the read cuts
		// is held for the next
		whole := 66 / len(from)
		assert.Equal(t, strings.Repeat(to, whole), string(p[:n]), "%q", from)
	}
	// a buffer too short for the longest sequence is read as it is
	n, err := (&keyReader{Reader: strings.NewReader("\x1b[[A")}).Read(p[:5])
	require.NoError(t, err)
	assert.Equal(t, "\x1b[[A", string(p[:n]))
}

// TestKeyFileWaiting: the terminal says what is waiting without a wait.
// On a pipe, as on a terminal, a full read that cuts a sequence holds its
// start while the rest waits, and an escape that ends a full read goes at
// once when nothing does.
func TestKeyFileWaiting(t *testing.T) {
	t.Parallel()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer r.Close()
	defer w.Close()
	f := &keyFile{ttyFile: r}
	p := make([]byte, 99)

	_, err = w.Write([]byte("abc"))
	require.NoError(t, err)
	n, known := waiting(r.Fd())
	if !known {
		t.Skip("this system does not say what a file has waiting")
	}
	assert.Equal(t, 3, n)
	n, err = f.Read(p)
	require.NoError(t, err)
	assert.Equal(t, "abc", string(p[:n]))

	text := strings.Repeat("x", 65)
	_, err = w.Write([]byte(text + linuxF1))
	require.NoError(t, err)
	n, err = f.Read(p)
	require.NoError(t, err)
	assert.Equal(t, text, string(p[:n]), "the escape is held: the rest waits")
	n, err = f.Read(p)
	require.NoError(t, err)
	assert.Equal(t, "\x1bOP", string(p[:n]))

	_, err = w.Write([]byte(text + "\x1b"))
	require.NoError(t, err)
	n, err = f.Read(p)
	require.NoError(t, err)
	assert.Equal(t, text+"\x1b", string(p[:n]), "nothing waits: the escape goes")
}

// readAll reads r with reads of p bytes until its end.
func readAll(t *testing.T, r io.Reader, size int) string {
	t.Helper()
	var out strings.Builder
	p := make([]byte, size)
	for range 100 {
		n, err := r.Read(p)
		out.Write(p[:n])
		if errors.Is(err, io.EOF) {
			return out.String()
		}
		require.NoError(t, err)
	}
	require.Fail(t, "the reader did not end")
	return ""
}

// TestRewriteKeysSplit: a read that fills its room and cuts a sequence
// holds its start for the next read, at every place a sequence can be cut;
// a read that does not fill it holds nothing.
func TestRewriteKeysSplit(t *testing.T) {
	t.Parallel()
	const room = 66 // of a read of 99 bytes
	for _, r := range keyRewrites {
		for cut := 1; cut < len(r.from); cut++ {
			text := strings.Repeat("x", room-cut)
			in := text + r.from + "y"
			assert.Equal(t, text+r.to+"y", readAll(t, &keyReader{Reader: strings.NewReader(in)}, 99), "%q cut after %d", r.from, cut)
		}
	}

	// an escape typed alone, at the end of a read that is not full, is
	// not held
	k := &keyReader{Reader: strings.NewReader("ab\x1b")}
	p := make([]byte, 99)
	n, err := k.Read(p)
	require.NoError(t, err)
	assert.Equal(t, "ab\x1b", string(p[:n]))
	assert.Empty(t, k.keys.held)

	// nor at the end of a full read when nothing is waiting: the
	// terminal has nothing more, and the escape goes now
	text := strings.Repeat("x", room-1) + "\x1b"
	k = &keyReader{Reader: strings.NewReader(text)}
	n, err = k.Read(p)
	require.NoError(t, err)
	assert.Equal(t, text, string(p[:n]))
	assert.Empty(t, k.keys.held)

	// a reader that cannot tell what is waiting holds nothing
	k = &keyReader{Reader: io.MultiReader(strings.NewReader(strings.Repeat("x", room-1) + "\x1b"))}
	n, err = k.Read(p)
	require.NoError(t, err)
	assert.Equal(t, room, n)

	// what ends a full read and starts no sequence is not held
	assert.Equal(t, 66, cutSequence([]byte(strings.Repeat("x", 66))))
	assert.Equal(t, 3, cutSequence([]byte("abc\x1b")))
	assert.Equal(t, 3, cutSequence([]byte("abc\x1b[")))
	assert.Equal(t, 3, cutSequence([]byte("abc\x1b[[")))
	assert.Equal(t, 7, cutSequence([]byte("abc\x1b[[A")), "a whole sequence")
	assert.Equal(t, 6, cutSequence([]byte("abc\x1b[A")), "not a sequence of the rewrites")
}

// keyRecorder keeps the keys a program reads, and quits at q.
type keyRecorder struct {
	keys *[]string
}

func (r keyRecorder) Init() tea.Cmd { return nil }

func (r keyRecorder) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if press, ok := msg.(tea.KeyPressMsg); ok {
		if press.String() == "q" {
			return r, tea.Quit
		}
		*r.keys = append(*r.keys, press.String())
	}
	return r, nil
}

func (r keyRecorder) View() tea.View { return tea.NewView("") }

// terminalKey is a key and the bytes a terminal sends for it.
type terminalKey struct {
	key, bytes string
}

// The keys the program uses, as each terminal sends them: the k
// capabilities of its terminfo entry (ncurses 6.6, infocmp -1 -x), and a
// key without one as the terminal sends it.
var (
	commonKeys = []terminalKey{
		{"tab", "\t"},
		{"enter", "\r"},
		{"alt+2", "\x1b2"},
		{"delete", "\x1b[3~"},
		{"pgup", "\x1b[5~"},
		{"pgdown", "\x1b[6~"},
		{"f6", "\x1b[17~"},
		{"f7", "\x1b[18~"},
		{"f8", "\x1b[19~"},
		{"f9", "\x1b[20~"},
		{"f10", "\x1b[21~"},
		{"ctrl+c", "\x03"},
	}
	// xterm-256color, tmux-256color, screen: the keypad in application
	// mode, as Bubble Tea sets it
	xtermKeys = []terminalKey{
		{"f1", "\x1bOP"},
		{"f2", "\x1bOQ"},
		{"f3", "\x1bOR"},
		{"f4", "\x1bOS"},
		{"f5", "\x1b[15~"},
		{"shift+tab", "\x1b[Z"},
		{"backspace", "\x7f"},
		{"up", "\x1bOA"},
		{"down", "\x1bOB"},
		{"home", "\x1bOH"},
		{"end", "\x1bOF"},
	}
	terminalKeys = map[string][]terminalKey{
		"xterm-256color": xtermKeys,
		"tmux-256color":  xtermKeys,
		"screen": {
			{"f1", "\x1bOP"},
			{"f5", "\x1b[15~"},
			{"shift+tab", "\x1b[Z"},
			{"backspace", "\x7f"},
			{"up", "\x1bOA"},
			{"home", "\x1b[1~"},
			{"end", "\x1b[4~"},
		},
		// the Linux console: f1 to f5 and shift+tab are rewritten
		"linux": {
			{"f1", linuxF1},
			{"f2", "\x1b[[B"},
			{"f3", linuxF3},
			{"f4", "\x1b[[D"},
			{"f5", "\x1b[[E"},
			{"shift+tab", linuxShiftTab},
			{"backspace", "\x7f"},
			{"up", "\x1b[A"},
			{"down", "\x1b[B"},
			{"home", "\x1b[1~"},
			{"end", "\x1b[4~"},
		},
		// a vt220 has no f5 (Break) and no shift+tab; its PF1 to PF4 are
		// f1 to f4; backspace is ctrl+h in terminfo, and is rewritten
		"vt220": {
			{"f1", "\x1bOP"},
			{"f4", "\x1bOS"},
			{"backspace", "\b"},
			{"up", "\x1b[A"},
			{"down", "\x1b[B"},
		},
	}
)

// TestTerminalKeys: the keys of each terminal reach the program as the
// keys, through the input of the program: a file that is read with the
// reader Bubble Tea cancels, as the terminal is.
func TestTerminalKeys(t *testing.T) {
	t.Parallel()
	for term, keys := range terminalKeys {
		t.Run(term, func(t *testing.T) {
			t.Parallel()
			keys = append(append([]terminalKey{}, commonKeys...), keys...)
			r, w, err := os.Pipe()
			require.NoError(t, err)
			defer r.Close()
			in := keyInput(r)
			require.IsType(t, &keyFile{}, in, "a file stays a file")
			// Bubble Tea can cancel a read of it: it does to give the
			// terminal to the editor, and when it quits
			cancel, err := uv.NewCancelReader(in)
			require.NoError(t, err)
			// its own descriptors, not the input
			defer cancel.Close()
			assert.True(t, cancel.Cancel(), "a read of the terminal can be cancelled")

			var got []string
			p := tea.NewProgram(keyRecorder{keys: &got},
				tea.WithInput(in),
				tea.WithOutput(io.Discard),
				tea.WithEnvironment([]string{"TERM=" + term}),
				tea.WithoutSignalHandler(),
			)
			done := make(chan error, 1)
			go func() {
				_, err := p.Run()
				done <- err
			}()
			var want []string
			for _, k := range keys {
				want = append(want, k.key)
				// one write a key, as a terminal writes it
				_, err := w.Write([]byte(k.bytes))
				require.NoError(t, err)
				time.Sleep(5 * time.Millisecond)
			}
			_, err = w.Write([]byte("q"))
			require.NoError(t, err)
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(10 * time.Second):
				p.Kill()
				<-done
				require.Fail(t, "the program did not end", "%q", got)
			}
			require.NoError(t, w.Close())
			assert.Equal(t, want, got)
		})
	}
}

// TestASCIILocale: without a UTF-8 locale the screen is drawn with ASCII,
// as with --ascii.
func TestASCIILocale(t *testing.T) {
	t.Parallel()
	var screen screenBuffer
	input := &operator{screen: &screen, steps: []step{{until: drawn, keys: keyCtrlC}}}
	code := run(config{
		args:   []string{"xpkitui"},
		out:    io.Discard,
		errOut: io.Discard,
		open: func() (terminal, error) {
			return terminal{in: input, out: &screen, release: func() {}}, nil
		},
		harden:      func() error { return nil },
		statePath:   filepath.Join(t.TempDir(), state.FileName),
		logBase:     t.TempDir(),
		asciiLocale: true,
		options:     []tea.ProgramOption{tea.WithWindowSize(80, 24), tea.WithoutSignalHandler()},
	})
	assert.Equal(t, exitOK, code)
	assert.False(t, input.late.Load())
	assert.Contains(t, tuitest.Plain(screen.String()), "+-----")
	assertASCII(t, screen.String())
}

// The keys of the Linux console that Bubble Tea does not read as they are.
const (
	linuxF1       = "\x1b[[A"
	linuxF3       = "\x1b[[C"
	linuxShiftTab = "\x1b\t"
)

// TestProgramASCII: with --ascii, the terminal gets no byte that is not
// ASCII, in a plan, its rehearsal, a form, the help and every workspace;
// the keys are typed as the Linux console sends them. It does not run in
// parallel: a rehearsal, as a session, points the log of the process at
// its folder (TestProgramCeremony).
func TestProgramASCII(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	plans := filepath.Join(base, "plans")
	require.NoError(t, os.Mkdir(plans, 0o700))
	statePath := filepath.Join(base, state.FileName)
	store := state.New(statePath)
	store.Select(state.KindPlan, writePlan(t, plans))
	store.Select(state.KindOutput, plans)
	require.NoError(t, store.Save())

	steps := []step{
		// f3 opens the second workspace
		{until: drawn, keys: linuxF3},
		{until: shows("[2 Providers]"), keys: "7"},
		{until: shows("Check selected plan"), keys: keyEnter},
		{until: onPlan, keys: "h"},
		{until: shows("The folder has no rehearsal"), keys: keyEnter},
		{until: shows("h rehearses the plan again"), keys: keyEscape},
		// a new plan is made from the start page
		{until: onPlan, keys: keyEscape},
		{until: shows("Create a plan from a template"), keys: "n"},
		{until: shows("Which hierarchy is the plan for?"), keys: keyEnter},
		{until: shows("the plan (page 1 of 6)"), keys: keyEscape},
		{until: shows("Which hierarchy is the plan for?"), keys: keyEscape},
		// shift+tab goes to the workspace before, f1 shows the keys
		{until: shows("Create a plan from a template"), keys: "2"},
		{until: shows("[2 Providers]"), keys: linuxShiftTab},
		{until: shows("[1 Home]"), keys: linuxF1},
		{until: shows("Shortcuts for Home"), keys: keyEscape},
		{until: shows("Files in use"), keys: "2"},
	}
	for i := 3; i <= 9; i++ {
		digit := strconv.Itoa(i)
		steps = append(steps, step{until: shows("[" + strconv.Itoa(i-1) + " "), keys: digit})
	}
	steps = append(steps, step{until: shows("[9 About]"), keys: keyCtrlC})
	res := runProgram(t, statePath, steps, "--ascii")
	require.Equal(t, exitOK, res.code, res.errOut)
	assertASCII(t, res.screen)
}

// TestTTYExec: the editor gets the terminal as its input, not the input
// of the screen, which os/exec would give it through a pipe.
func TestTTYExec(t *testing.T) {
	t.Parallel()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer r.Close()
	defer w.Close()
	done := func(error) tea.Msg { return nil }

	e := &ttyExec{in: r}
	cmd := exec.Command("vi")
	assert.NotNil(t, e.run(cmd, done))
	assert.Same(t, r, cmd.Stdin)

	// an input the command has is kept
	cmd = exec.Command("vi")
	cmd.Stdin = strings.NewReader("")
	e.run(cmd, done)
	assert.IsType(t, &strings.Reader{}, cmd.Stdin)

	// a terminal that is not a file, as in a test, gives nothing
	e = &ttyExec{in: strings.NewReader("")}
	cmd = exec.Command("vi")
	e.run(cmd, done)
	assert.Nil(t, cmd.Stdin)
}

// assertASCII fails when the output of the program has a byte that is not
// ASCII: a character a terminal without UTF-8 draws as others.
func assertASCII(t *testing.T, out string) {
	t.Helper()
	for i := range len(out) {
		if out[i] >= 0x80 {
			start := max(i-40, 0)
			require.Failf(t, "a byte that is not ASCII", "at %d: %q", i, out[start:min(i+10, len(out))])
		}
	}
}

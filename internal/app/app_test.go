package app

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/effective-security/xpkitui/internal/version"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// result is what a run of the program left behind.
type result struct {
	code   int
	out    string
	errOut string
	screen string
	// opened and released count the uses of the terminal.
	opened   int
	released int
	// logs is the directory under which the run kept its log files.
	logs string
}

// screenBuffer is the output of a terminal that a test reads while the
// program writes.
type screenBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *screenBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *screenBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// step is a part of what an operator does: wait until something is true,
// then type keys.
type step struct {
	until func(screen string) bool
	keys  string
}

// operator is the input of a terminal: it types the keys of each step when
// the condition of the step holds, as a person who reads the screen does.
type operator struct {
	screen fmt.Stringer
	steps  []step
	// late is set when a condition did not come true in time, or the
	// program ended before it did; typed counts the steps whose keys were
	// typed. The test reads them while the reader may still run.
	late  atomic.Bool
	typed atomic.Int32
	// done is closed when the program has ended: a step stops waiting.
	done chan struct{}
	// patience is how long a step waits for its condition: ten seconds
	// when it is zero.
	patience time.Duration
}

func (o *operator) Read(p []byte) (int, error) {
	if len(o.steps) == 0 {
		return 0, io.EOF
	}
	next := o.steps[0]
	o.steps = o.steps[1:]
	deadline := time.Now().Add(cmp.Or(o.patience, 10*time.Second))
	for next.until != nil && !next.until(o.screen.String()) {
		if time.Now().After(deadline) || o.ended() {
			// quit, so that the test fails and does not hang: the second
			// ctrl+c cancels an operation that runs, which the first asks
			// about
			o.late.Store(true)
			o.steps = nil
			return copy(p, keyCtrlC+keyCtrlC), nil
		}
		time.Sleep(2 * time.Millisecond)
	}
	o.typed.Add(1)
	return copy(p, next.keys), nil
}

// ended tells that the program has ended.
func (o *operator) ended() bool {
	select {
	case <-o.done:
		return true
	default:
		return false
	}
}

// drawn tells that the program has drawn its first frame, the bar of the
// workspaces with it: a frame reaches the terminal in one write.
func drawn(screen string) bool { return shows("[1 Home]")(screen) }

// start runs the program on a terminal that is a buffer, and types the
// keys when the first frame is drawn: a key typed ahead may end the
// program before it draws anything.
func start(t *testing.T, statePath, keys string, args ...string) result {
	t.Helper()
	return startWith(t, func() error { return nil }, statePath, []step{{until: drawn, keys: keys}}, args...)
}

func startWith(t *testing.T, harden func() error, statePath string, steps []step, args ...string) result {
	t.Helper()
	// the program asks nothing unless it is asked to
	return startAt(t, noAPI(t), harden, statePath, steps, args...)
}

// startAt is startWith with the GitHub API at the address api.
func startAt(t *testing.T, api string, harden func() error, statePath string, steps []step, args ...string) result {
	t.Helper()
	// the logs of a test are its own, and its streams stay as they are
	res := result{logs: t.TempDir()}
	var out, errOut bytes.Buffer
	var screen screenBuffer
	input := &operator{screen: &screen, steps: steps}
	defer func() {
		require.False(t, input.late.Load(), "a step waited for the screen in vain:\n%s", tuitest.Plain(screen.String()))
	}()
	res.code = run(config{
		args:   append([]string{"xpkitui"}, args...),
		out:    &out,
		errOut: &errOut,
		open: func() (terminal, error) {
			res.opened++
			return terminal{in: input, out: &screen, release: func() { res.released++ }}, nil
		},
		harden:    harden,
		statePath: statePath,
		logBase:   res.logs,
		options:   []tea.ProgramOption{tea.WithWindowSize(80, 24), tea.WithoutSignalHandler()},
		api:       api,
	})
	res.out, res.errOut, res.screen = out.String(), errOut.String(), screen.String()
	return res
}

func TestVersion(t *testing.T) {
	t.Parallel()
	res := start(t, "", "", "--version")
	assert.Equal(t, exitOK, res.code)
	assert.Equal(t, version.Current().String()+"\n", res.out)
	assert.Empty(t, res.errOut)
	assert.Zero(t, res.opened, "the terminal is not used")
}

func TestHelp(t *testing.T) {
	t.Parallel()
	res := start(t, "", "", "--help")
	assert.Equal(t, exitOK, res.code)
	assert.Contains(t, res.out, "Usage: xpkitui")
	assert.Contains(t, res.out, "--ascii")
	assert.Zero(t, res.opened)
}

func TestCommandLineErrors(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"--nosuchflag"},
		// an input of an operation is picked in the program: there is no
		// flag for it
		{"--cfg", "/etc/pki/hsm.yaml"},
		{"--crypto=/etc/pki/crypto.yaml"},
		{"one", "two"},
	} {
		res := start(t, "", "", args...)
		assert.NotEqual(t, exitOK, res.code, args)
		assert.Contains(t, res.errOut, "xpkitui: error:", args)
		assert.Empty(t, res.out, args)
		assert.Zero(t, res.opened, args)
	}

	// a path that does not exist
	res := start(t, "", "", filepath.Join(t.TempDir(), "gone.yaml"))
	assert.Equal(t, exitError, res.code)
	assert.Contains(t, res.errOut, "gone.yaml: no such file or directory")
	assert.Zero(t, res.opened)
}

// TestPathArgument checks that the program starts in the browser when it
// is given a file or a folder.
func TestPathArgument(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	token := filepath.Join(dir, "softhsm.yaml")
	require.NoError(t, os.WriteFile(token, []byte("manufacturer: SoftHSM\nmodel: v2\npin: 4321-the-pin\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a-notes.txt"), []byte("notes\n"), 0o600))
	statePath := filepath.Join(t.TempDir(), state.FileName)

	listed := func(screen string) bool { return strings.Contains(screen, "softhsm.yaml") }

	// a folder
	res := startWith(t, func() error { return nil }, statePath, []step{{until: listed, keys: keyCtrlC}}, dir)
	assert.Equal(t, exitOK, res.code, res.errOut)
	screen := tuitest.Plain(res.screen)
	assert.Contains(t, screen, "Look at a folder")
	assert.Contains(t, screen, "softhsm.yaml")
	assert.Contains(t, screen, "token config")
	assert.NotContains(t, res.screen, "4321-the-pin")

	// a file: enter picks it, as the cursor is on it
	saved := func(string) bool {
		_, err := os.Stat(statePath)
		return err == nil
	}
	res = startWith(t, func() error { return nil }, statePath, []step{
		{until: listed, keys: "\r"},
		{until: saved, keys: keyCtrlC},
	}, token)
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Contains(t, tuitest.Plain(res.screen), "Files in use")
	store, err := state.Load(statePath)
	require.NoError(t, err)
	assert.Equal(t, token, store.Selected(state.KindCrypto), "the pick was saved")
	assert.Equal(t, dir, store.Folder(state.KindFolder))
	raw, err := os.ReadFile(statePath)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "the-pin")
}

func TestRunAndQuit(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), state.FileName)
	store := state.New(path)
	store.Select(state.KindCrypto, "/etc/pki/crypto-of-the-test.yaml")
	require.NoError(t, store.Save())

	// ctrl+c
	res := start(t, path, keyCtrlC)
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Empty(t, res.out, "the screen is not drawn on the standard output")
	assert.Empty(t, res.errOut)
	assert.Equal(t, 1, res.opened)
	assert.Equal(t, 1, res.released)

	screen := tuitest.Plain(res.screen)
	assert.Contains(t, screen, "xpkitui "+version.Current().Build)
	// nine workspaces do not fit 80 columns: the bar shows the ones
	// around the open one, and a mark where it has more
	assert.Contains(t, screen, " [1 Home]   2 Ceremony    3 Providers    4 Keys    5 Inspect>", "the bar has the workspaces and their digits")
	assert.NotContains(t, screen, "6 CSR Profiles")
	assert.Contains(t, screen, "/etc/pki/crypto-of-the-test.yaml", "the state of the last run is shown")
	assert.Contains(t, screen, "┌")

	// --ascii
	res = start(t, path, keyCtrlC, "--ascii")
	assert.Equal(t, exitOK, res.code, res.errOut)
	screen = tuitest.Plain(res.screen)
	assert.Contains(t, screen, "+-----")
	assert.NotContains(t, screen, "┌")
}

func TestStateProblems(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), state.FileName)
	require.NoError(t, os.WriteFile(path, []byte("version: 99\n"), 0o600))

	res := start(t, path, keyCtrlC)
	assert.Equal(t, exitOK, res.code, "the program runs without its state")
	assert.Contains(t, tuitest.Plain(res.screen), "The remembered state was not loaded")

	// both problems of a start are on the screen
	res = startWith(t, func() error { return errors.New("not permitted") }, path, []step{{until: drawn, keys: keyCtrlC}})
	assert.Equal(t, exitOK, res.code)
	screen := tuitest.Plain(res.screen)
	assert.Contains(t, screen, "Core files are not disabled: not permitted; The remembered state")
}

func TestNoTerminal(t *testing.T) {
	t.Parallel()
	var errOut bytes.Buffer
	code := run(config{
		args:   []string{"xpkitui"},
		out:    io.Discard,
		errOut: &errOut,
		open:   func() (terminal, error) { return terminal{}, errors.New("xpkitui needs a terminal: no tty") },
		harden: func() error { return nil },
		// nothing of the test is read from or written to the folders of
		// the user
		statePath: filepath.Join(t.TempDir(), state.FileName),
		logBase:   t.TempDir(),
	})
	assert.Equal(t, exitError, code)
	assert.Equal(t, "xpkitui needs a terminal: no tty\n", errOut.String())
}

func TestOpenState(t *testing.T) {
	// not parallel: the test changes the environment
	// every variable a system finds the directory with: macOS looks at
	// HOME only, and would read the state of the user that runs the test
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("AppData", dir)
	configDir, err := os.UserConfigDir()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(configDir, dir), "%s is not under %s", configDir, dir)
	store, notice := openState("")
	assert.Empty(t, notice)
	assert.Equal(t, filepath.Join(configDir, "xpkitui", state.FileName), store.Path())

	// no configuration directory: the state is kept for the run
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	t.Setenv("AppData", "")
	store, notice = openState("")
	assert.Contains(t, notice, "Nothing will be remembered")
	assert.Empty(t, store.Path())
}

// TestRunProfiles opens the CSR Profiles workspace of the program: it
// lists the folder the program was started with.
func TestRunProfiles(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "server.yaml"), []byte("common_name: server.test\n"), 0o600))
	statePath := filepath.Join(t.TempDir(), state.FileName)
	res := startWith(t, func() error { return nil }, statePath, []step{
		{until: drawn, keys: "6"},
		{until: shows("CN=server.test"), keys: keyCtrlC},
	}, dir)
	require.Equal(t, exitOK, res.code, res.errOut)
	screen := tuitest.Plain(res.screen)
	assert.Contains(t, screen, "[6 CSR Profiles]")
	assert.Contains(t, screen, "Open a CSR profile or a CA configuration")
}

// TestReadMachine checks that a session records what the program is, with
// the providers of its build, and the machine.
func TestReadMachine(t *testing.T) {
	t.Parallel()
	tool, host, err := readMachine()
	require.NoError(t, err)
	assert.NotEmpty(t, tool.SHA256)
	assert.NotEmpty(t, tool.Go)
	assert.Contains(t, tool.Providers, "inmem")
	assert.NotEmpty(t, host.Hostname)
}

// TestPrintKept prints the lines a workspace kept after the screen, after
// an empty line, each sanitized; nothing when there is none.
func TestPrintKept(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	printKept(&out, nil)
	assert.Empty(t, out.String())
	printKept(&out, []string{"The session was closed: /tmp/a\x1b[2Jb", "  Transcript head: 00ff"})
	assert.Equal(t, "\nThe session was closed: /tmp/a\\x1b[2Jb\n  Transcript head: 00ff\n", out.String())
}

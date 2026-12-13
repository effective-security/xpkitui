//go:build linux || darwin

package app

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// childEnv names the directory for the logs of the test binary when it
// runs as the child of a test, and childPanicEnv says that the child is
// the one whose screen panics.
const (
	childEnv        = "XPKITUI_APP_CHILD"
	childPanicEnv   = "XPKITUI_APP_CHILD_PANIC"
	childSessionEnv = "XPKITUI_APP_CHILD_SESSION"
	// childCeremonyEnv names the run of a ceremony the child makes, with
	// ceremonyChild
	childCeremonyEnv = "XPKITUI_APP_CHILD_CEREMONY"
	screenFile       = "screen.out"
)

// ceremonyChild runs a step of a ceremony on a provider of a fixture as
// the child: it is set by the file of the build that has the provider,
// and nil in a build without it.
var ceremonyChild func(dir, stage string) int

func TestMain(m *testing.M) {
	if dir := os.Getenv(childEnv); dir != "" {
		if os.Getenv(childPanicEnv) != "" {
			os.Exit(panicChild(dir))
		}
		if os.Getenv(childSessionEnv) != "" {
			os.Exit(sessionChild(dir))
		}
		if stage := os.Getenv(childCeremonyEnv); stage != "" && ceremonyChild != nil {
			os.Exit(ceremonyChild(dir, stage))
		}
		os.Exit(child(dir))
	}
	os.Exit(m.Run())
}

// panicChild runs the program as it is started, on a terminal that is a
// buffer, and lets the screen panic at the first key. It leaves what was
// written to the terminal in a file.
func panicChild(dir string) int {
	var screen screenBuffer
	input := &operator{screen: &screen, steps: []step{{until: shows("[1 Home]"), keys: "x"}}}
	code := run(config{
		args:      []string{"xpkitui"},
		out:       os.Stdout,
		errOut:    os.Stderr,
		open:      func() (terminal, error) { return terminal{in: input, out: &screen, release: func() {}}, nil },
		harden:    func() error { return nil },
		statePath: filepath.Join(dir, state.FileName),
		logBase:   filepath.Join(dir, "logs"),
		redirect:  true,
		options: []tea.ProgramOption{
			tea.WithWindowSize(80, 24),
			tea.WithoutSignalHandler(),
			tea.WithFilter(func(_ tea.Model, msg tea.Msg) tea.Msg {
				if _, ok := msg.(tea.KeyPressMsg); ok {
					panic("the screen broke")
				}
				return msg
			}),
		},
	})
	if err := os.WriteFile(filepath.Join(dir, screenFile), []byte(screen.String()), 0o600); err != nil {
		return 9
	}
	return code
}

// TestPanic checks what a panic of the screen leaves: a terminal that can
// be used, the trace in the files of the run, and two lines that say what
// happened and where the trace is.
func TestPanic(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), childEnv+"="+dir, childPanicEnv+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, stderr.String())
	assert.Equal(t, exitError, exit.ExitCode(), stderr.String())

	// the terminal is given back: the last word about the alternate screen
	// leaves it, and the last word about the cursor shows it
	raw, err := os.ReadFile(filepath.Join(dir, screenFile))
	require.NoError(t, err)
	screen := string(raw)
	const (
		enterAltScreen = "\x1b[?1049h"
		leaveAltScreen = "\x1b[?1049l"
		hideCursor     = "\x1b[?25l"
		showCursor     = "\x1b[?25h"
	)
	require.Contains(t, screen, enterAltScreen, "the screen was drawn before the panic")
	assert.Greater(t, strings.LastIndex(screen, leaveAltScreen), strings.LastIndex(screen, enterAltScreen))
	assert.Greater(t, strings.LastIndex(screen, showCursor), strings.LastIndex(screen, hideCursor))

	// the trace is in the file of the standard error stream, not on it
	run := runDir(t, filepath.Join(dir, "logs"))
	trace, err := os.ReadFile(filepath.Join(run, logcapture.StderrFile))
	require.NoError(t, err)
	assert.Contains(t, string(trace), "Caught panic:")
	assert.Contains(t, string(trace), "the screen broke")
	assert.Contains(t, string(trace), "goroutine ")

	assert.Empty(t, stdout.String())
	assert.Equal(t, "xpkitui: program was killed: program experienced a panic\nThe log of the run is in "+run+"\n", stderr.String())

	log, err := os.ReadFile(filepath.Join(run, logcapture.LogFile))
	require.NoError(t, err)
	assert.Contains(t, string(log), `"reason":"screen"`)
}

// child runs the program as it is started, with its standard streams
// redirected. Where the terminal would be opened, a library prints: the
// streams are redirected by then. The start then fails, as it does without
// a terminal.
func child(dir string) int {
	return run(config{
		args:   []string{"xpkitui"},
		out:    os.Stdout,
		errOut: os.Stderr,
		open: func() (terminal, error) {
			// as a library in C does, and as Go code does
			_, _ = unix.Write(stderrFD, []byte("printed by a library to file descriptor 2\n"))
			fmt.Println("printed to the standard output")
			return terminal{}, errors.New("xpkitui needs a terminal: no tty")
		},
		harden:    func() error { return nil },
		statePath: filepath.Join(dir, state.FileName),
		logBase:   filepath.Join(dir, "logs"),
		redirect:  true,
	})
}

// TestStreamsRedirected runs the test binary again as a child that
// redirects its streams, as the program does: the test keeps its own.
func TestStreamsRedirected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), childEnv+"="+dir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, stderr.String())
	assert.Equal(t, exitError, exit.ExitCode())

	// what was printed while the program ran is in the files of the run
	run := runDir(t, filepath.Join(dir, "logs"))
	printed, err := os.ReadFile(filepath.Join(run, logcapture.StderrFile))
	require.NoError(t, err)
	assert.Equal(t, "printed by a library to file descriptor 2\n", string(printed))
	printed, err = os.ReadFile(filepath.Join(run, logcapture.StdoutFile))
	require.NoError(t, err)
	assert.Equal(t, "printed to the standard output\n", string(printed))

	// and what the program says at its end is on its streams again
	assert.Empty(t, stdout.String())
	assert.Equal(t, "xpkitui needs a terminal: no tty\n", stderr.String())
}

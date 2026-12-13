package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/effective-security/xpkitui/internal/version"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The keys of the workspaces, as a terminal sends them. The bar is Home,
// Ceremony, Providers, Keys, Inspect, CSR Profiles, Sign, Logs, About. A
// workspace has several keys, because a terminal may keep some of them for
// itself, and the tests use them all.
const (
	keyLogs         = "8"        // the digit of its place on the bar
	keyLogsAlt      = "\x1b8"    // alt+8
	keyLogsFunction = "\x1b[20~" // f9
	keyAbout        = "9"        // the digit of its place on the bar
	keyNext         = "\t"       // tab: About comes after Logs
	keyBefore       = "\x1b[Z"   // shift+tab: before Home, the first, comes About, the last
)

// shows returns the condition of a step that waits for a text on the
// screen.
func shows(text string) func(string) bool {
	return func(screen string) bool { return strings.Contains(tuitest.Plain(screen), text) }
}

// runDir returns the directory of the one run under base.
func runDir(t *testing.T, base string) string {
	t.Helper()
	list, err := os.ReadDir(base)
	require.NoError(t, err)
	require.Len(t, list, 1, "a run has one directory")
	return filepath.Join(base, list[0].Name())
}

// TestRunLog checks the log of a run: on the screen and in its file. It
// does not run in parallel with the other tests: the formatter of xlog is
// one for the process, and this test reads what was logged.
func TestRunLog(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), state.FileName)
	res := startWith(t, func() error { return nil }, statePath, []step{
		{until: drawn, keys: keyLogs},
		{until: shows("status=started"), keys: keyNext},
		{until: shows("Remembered state"), keys: keyCtrlC},
	})
	require.Equal(t, exitOK, res.code, res.errOut)
	screen := tuitest.Plain(res.screen)
	assert.Contains(t, screen, "[8 Logs]")
	assert.Contains(t, screen, "[9 About]")
	assert.Contains(t, screen, "status=started platform=")
	assert.Contains(t, screen, "tab next workspace")

	dir := runDir(t, res.logs)
	stat, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), stat.Mode().Perm())

	path := filepath.Join(dir, logcapture.LogFile)
	stat, err = os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), stat.Mode().Perm())
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	var statuses []string
	for _, line := range strings.Split(strings.TrimSpace(string(content)), "\n") {
		var record map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &record), line)
		assert.Equal(t, "app", record["pkg"])
		if status, ok := record["status"].(string); ok {
			statuses = append(statuses, status)
		}
		if record["status"] == "started" {
			assert.Equal(t, version.Current().Build, record["version"])
		}
	}
	assert.Equal(t, []string{"started", "stopped"}, statuses)

	// the files of the standard streams are there, and empty: a test keeps
	// its streams
	for _, name := range []string{logcapture.StdoutFile, logcapture.StderrFile} {
		stat, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.Zero(t, stat.Size(), name)
	}

	// what went wrong at the start is in the log too
	require.NoError(t, os.WriteFile(statePath, []byte("version: 99\n"), 0o600))
	res = startWith(t, func() error { return nil }, statePath, []step{
		{until: drawn, keys: keyLogsFunction},
		{until: shows("The remembered state was not loaded"), keys: keyCtrlC},
	})
	require.Equal(t, exitOK, res.code, res.errOut)
	content, err = os.ReadFile(filepath.Join(runDir(t, res.logs), logcapture.LogFile))
	require.NoError(t, err)
	assert.Contains(t, string(content), `"level":"W"`)
	assert.Contains(t, string(content), "The remembered state was not loaded")
}

// TestLogInMemory checks that the program runs when the files of the log
// cannot be created.
func TestLogInMemory(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))

	var out, errOut bytes.Buffer
	var screen screenBuffer
	input := &operator{screen: &screen, steps: []step{
		{until: shows("The log is kept in memory only"), keys: keyLogsAlt},
		{until: shows("status=started"), keys: keyCtrlC},
	}}
	code := run(config{
		args:      []string{"xpkitui"},
		out:       &out,
		errOut:    &errOut,
		open:      func() (terminal, error) { return terminal{in: input, out: &screen, release: func() {}}, nil },
		harden:    func() error { return nil },
		statePath: filepath.Join(t.TempDir(), state.FileName),
		logBase:   filepath.Join(blocker, "logs"),
		options:   []tea.ProgramOption{tea.WithWindowSize(80, 24), tea.WithoutSignalHandler()},
	})
	require.False(t, input.late.Load(), tuitest.Plain(screen.String()))
	assert.Equal(t, exitOK, code, errOut.String())
	assert.Contains(t, tuitest.Plain(screen.String()), "The log of this run is kept in memory only.")
}

// TestScreenFails checks what is printed when the screen ends with an
// error: the error, and where the log is.
func TestScreenFails(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	logBase := t.TempDir()
	var errOut bytes.Buffer
	released := 0
	code := run(config{
		args:   []string{"xpkitui"},
		out:    io.Discard,
		errOut: &errOut,
		open: func() (terminal, error) {
			return terminal{in: &operator{}, out: io.Discard, release: func() { released++ }}, nil
		},
		harden:    func() error { return nil },
		statePath: filepath.Join(t.TempDir(), state.FileName),
		logBase:   logBase,
		options:   []tea.ProgramOption{tea.WithContext(ctx), tea.WithWindowSize(80, 24), tea.WithoutSignalHandler()},
	})
	assert.Equal(t, exitError, code)
	assert.Equal(t, 1, released, "the terminal is given back")
	dir := runDir(t, logBase)
	lines := strings.Split(strings.TrimSpace(errOut.String()), "\n")
	require.Len(t, lines, 2, errOut.String())
	assert.True(t, strings.HasPrefix(lines[0], "xpkitui: "), lines[0])
	assert.Equal(t, "The log of the run is in "+dir, lines[1])

	content, err := os.ReadFile(filepath.Join(dir, logcapture.LogFile))
	require.NoError(t, err)
	assert.Contains(t, string(content), `"reason":"screen"`)
	assert.Contains(t, string(content), `"status":"stopped"`)
}

// TestLogLevelSetting changes the level of the log in About and starts the
// program again. It does not run in parallel with the other tests: it
// reads the level of xlog, which is one for the process.
func TestLogLevelSetting(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), state.FileName)
	// the first step waits for the level in the header: no other text of
	// the first screen has it
	res := startWith(t, func() error { return nil }, statePath, []step{
		{until: shows("INFO"), keys: keyBefore},
		{until: shows("Log level   INFO"), keys: "l"},
		{until: shows("The level of the log is DEBUG."), keys: keyCtrlC},
	})
	require.Equal(t, exitOK, res.code, res.errOut)
	screen := tuitest.Plain(res.screen)
	assert.Regexp(t, `[0-9]{2}:[0-9]{2}Z`, screen, "the header has the time")
	// the terminal gets the cells that change, not the whole line again
	assert.Equal(t, 2, strings.Count(screen, "DEBUG")-strings.Count(screen, "is DEBUG."), "the new level is in the header and in About")
	assert.True(t, logger.LevelAt(xlog.DEBUG), "the level is in use")
	content, err := os.ReadFile(statePath)
	require.NoError(t, err)
	assert.Contains(t, string(content), "log_level: debug\n")

	// the next start has the level, and the level after the last is the
	// first
	res = startWith(t, func() error { return nil }, statePath, []step{
		{until: shows("DEBUG"), keys: keyAbout},
		{until: shows("Log level   DEBUG"), keys: "l"},
		{until: shows("The level of the log is ERROR."), keys: keyCtrlC},
	})
	require.Equal(t, exitOK, res.code, res.errOut)
	assert.NotContains(t, tuitest.Plain(res.screen), "INFO")
	assert.False(t, logger.LevelAt(xlog.WARNING))
	assert.True(t, logger.LevelAt(xlog.ERROR))
	content, err = os.ReadFile(statePath)
	require.NoError(t, err)
	assert.Contains(t, string(content), "log_level: error\n")
	setLevel("")
	assert.True(t, logger.LevelAt(xlog.INFO), "a name that is not a level is the default")
	assert.False(t, logger.LevelAt(xlog.TRACE))
}

func TestLevelNames(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"error", "warning", "info", "debug"}, logLevels)
	for _, name := range logLevels {
		assert.Equal(t, name, levelName(parseLevel(name)), "a name of the list is the name of a level")
	}
	assert.Equal(t, "info", levelName(parseLevel("warn")), "a name xlog does not have is the default")
}

func TestParseLevel(t *testing.T) {
	t.Parallel()
	assert.Equal(t, xlog.INFO, parseLevel(""))
	assert.Equal(t, xlog.INFO, parseLevel("nonsense"))
	assert.Equal(t, xlog.DEBUG, parseLevel("debug"))
	assert.Equal(t, xlog.DEBUG, parseLevel(" DEBUG "))
	assert.Equal(t, xlog.ERROR, parseLevel("Error"))
	assert.Equal(t, xlog.TRACE, parseLevel("trace"))
}

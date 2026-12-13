package app

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

func TestDropTraceEnv(t *testing.T) {
	t.Parallel()
	env := map[string]string{
		"TEA_TRACE": "/tmp/trace",
		"TERM":      "xterm",
	}
	lookup := func(name string) (string, bool) {
		v, ok := env[name]
		return v, ok
	}
	unset := func(name string) error {
		delete(env, name)
		return nil
	}
	dropped, err := dropTraceEnv(lookup, unset)
	require.NoError(t, err)
	assert.Equal(t, []string{"TEA_TRACE"}, dropped)
	assert.Equal(t, map[string]string{"TERM": "xterm"}, env, "only the trace is removed")
	assert.Equal(t, "TEA_TRACE not used: a trace would have what is typed", traceNotice(dropped, err))

	dropped, err = dropTraceEnv(lookup, unset)
	require.NoError(t, err)
	assert.Empty(t, dropped, "nothing is set")
	assert.Empty(t, traceNotice(dropped, err))

	// both, and a removal that fails is reported, the others are tried
	env["TEA_TRACE"], env["TEA_DEBUG"] = "/tmp/trace", "1"
	tried := 0
	dropped, err = dropTraceEnv(lookup, func(string) error {
		tried++
		return errors.New("refused")
	})
	assert.Equal(t, traceEnv, dropped)
	assert.Equal(t, 2, tried)
	require.Error(t, err)
	assert.Equal(t, "A trace of what is typed may be written to a file: unset TEA_TRACE: refused", traceNotice(dropped, err))
}

func TestTraceNotice(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "TEA_TRACE and TEA_DEBUG not used: a trace would have what is typed", traceNotice(traceEnv, nil))
	assert.Equal(t, "TEA_DEBUG not used: a trace would have what is typed", traceNotice([]string{"TEA_DEBUG"}, nil))
}

// TestMainUntraces: Main removes the variables of a trace before anything
// else, a command that opens no terminal too.
func TestMainUntraces(t *testing.T) {
	// not parallel: the environment belongs to the process
	for _, name := range traceEnv {
		t.Setenv(name, "1")
	}
	var out, errOut bytes.Buffer
	assert.Equal(t, exitOK, Main([]string{"xpkitui", "--help"}, &out, &errOut), errOut.String())
	for _, name := range traceEnv {
		_, set := os.LookupEnv(name)
		assert.False(t, set, name)
	}
}

// TestUntraced shows what TEA_TRACE does to a run, and that Main takes it
// away: the program of the screen writes every key typed to the file it
// names, a PIN as well.
func TestUntraced(t *testing.T) {
	// not parallel: the environment belongs to the process
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv("TEA_TRACE", trace)
	t.Setenv("TEA_DEBUG", "true")
	statePath := filepath.Join(t.TempDir(), state.FileName)

	res := start(t, statePath, "1234"+keyCtrlC)
	require.Equal(t, exitOK, res.code, res.errOut)
	data, err := os.ReadFile(trace)
	require.NoError(t, err, "the library reads TEA_TRACE")
	assert.Contains(t, string(data), `input: "1234`, "the keys are in the trace")
	require.NoError(t, os.Remove(trace))

	notice := untraced()
	assert.Equal(t, "TEA_TRACE and TEA_DEBUG not used: a trace would have what is typed", notice)
	for _, name := range traceEnv {
		_, set := os.LookupEnv(name)
		assert.False(t, set, name)
	}

	var screen screenBuffer
	var out, errOut bytes.Buffer
	input := &operator{screen: &screen, steps: []step{{until: drawn, keys: "1234" + keyCtrlC}}}
	code := run(config{
		args:   []string{"xpkitui"},
		out:    &out,
		errOut: &errOut,
		open: func() (terminal, error) {
			return terminal{in: input, out: &screen, release: func() {}}, nil
		},
		harden:    func() error { return nil },
		untraced:  notice,
		statePath: statePath,
		logBase:   t.TempDir(),
		options:   []tea.ProgramOption{tea.WithWindowSize(120, 24), tea.WithoutSignalHandler()},
	})
	require.False(t, input.late.Load(), "the screen was not drawn:\n%s", tuitest.Plain(screen.String()))
	require.Equal(t, exitOK, code, errOut.String())
	assert.NoFileExists(t, trace, "nothing is traced")
	assert.Contains(t, tuitest.Plain(screen.String()), notice, "the notice of the start")
}

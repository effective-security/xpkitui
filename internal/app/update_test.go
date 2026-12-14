package app

import (
	"bytes"
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/effective-security/xpkitui/internal/upgrade"
	"github.com/effective-security/xpkitui/internal/version"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// latestPath is where the GitHub API answers the latest release.
const latestPath = "/repos/effective-security/xpkitui/releases/latest"

// noAPI returns the address of a GitHub API that fails the test when it is
// asked anything.
func noAPI(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("a request to the GitHub API that was not asked for: %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// latestAPI returns the address of a GitHub API whose latest release is
// tag.
func latestAPI(t *testing.T, tag string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != latestPath {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"tag_name":"` + tag + `","published_at":"2026-12-20T10:11:12Z"}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// runCommand runs a command without a screen.
func runCommand(t *testing.T, api, statePath string, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	res := result{}
	res.code = run(config{
		args:   append([]string{"xpkitui"}, args...),
		out:    &out,
		errOut: &errOut,
		open: func() (terminal, error) {
			res.opened++
			return terminal{}, nil
		},
		harden:    func() error { return nil },
		statePath: statePath,
		logBase:   t.TempDir(),
		api:       api,
	})
	res.out, res.errOut = out.String(), errOut.String()
	return res
}

func TestVersionCommand(t *testing.T) {
	t.Parallel()
	statePath := filepath.Join(t.TempDir(), state.FileName)
	build := version.Current().String()

	res := runCommand(t, noAPI(t), statePath, "version")
	assert.Equal(t, exitOK, res.code)
	assert.Equal(t, build+"\n", res.out, "no check unless it is asked for")
	assert.Empty(t, res.errOut)
	assert.Zero(t, res.opened, "the terminal is not used")

	// the version of a test binary is not one of a release
	res = runCommand(t, latestAPI(t, "v0.1.40"), statePath, "version", "--check")
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Equal(t, build+"\n"+
		"This build ("+build+") is not a release; the latest release is v0.1.40, published 2026-12-20.\n"+
		"https://github.com/effective-security/xpkitui/releases/tag/v0.1.40\n", res.out)
	assert.Empty(t, res.errOut)
	assert.Zero(t, res.opened)

	// what GitHub sends is not printed as it is
	res = runCommand(t, latestAPI(t, "v0.1.40\\u001b[2J"), statePath, "version", "--check")
	assert.Equal(t, exitError, res.code)
	assert.Contains(t, res.errOut, "xpkitui: check for updates: the tag of the latest release")
	assert.NotContains(t, res.errOut, "\x1b")
}

func TestVersionCheckSettings(t *testing.T) {
	t.Parallel()
	statePath := filepath.Join(t.TempDir(), state.FileName)
	store := state.New(statePath)
	// the proxy of the settings gets the request: it answers it itself
	store.SetSettings(state.Settings{Proxy: latestAPI(t, "v0.1.40")})
	require.NoError(t, store.Save())
	res := runCommand(t, "http://api.invalid", statePath, "version", "--check")
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Contains(t, res.out, "the latest release is v0.1.40")

	// a proxy the settings cannot have, written to the file by hand
	store.SetSettings(state.Settings{Proxy: "ftp://proxy"})
	require.NoError(t, store.Save())
	res = runCommand(t, noAPI(t), statePath, "version", "--check")
	assert.Equal(t, exitError, res.code)
	assert.Contains(t, res.errOut, "xpkitui: the proxy of the settings: the proxy is a URL")

	// a state file that is not one: the check goes on without it
	bad := filepath.Join(t.TempDir(), state.FileName)
	require.NoError(t, os.WriteFile(bad, []byte("version: 99\n"), 0o600))
	res = runCommand(t, latestAPI(t, "v0.1.40"), bad, "version", "--check")
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Contains(t, res.errOut, "The remembered state was not loaded")
	assert.Contains(t, res.out, "v0.1.40")

	// its error quotes what the file has (a YAML escape for ESC), which
	// comes out escaped
	require.NoError(t, os.WriteFile(bad, []byte("version: \"\\e[31mX\"\n"), 0o600))
	res = runCommand(t, latestAPI(t, "v0.1.40"), bad, "version", "--check")
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Contains(t, res.errOut, "The remembered state was not loaded")
	assert.NotContains(t, res.errOut, "\x1b")
	assert.Contains(t, res.errOut, `\x1b[31mX`)
}

func TestSettingTimeout(t *testing.T) {
	t.Parallel()
	assert.Equal(t, ops.DefaultHTTPTimeout, settingTimeout(0))
	assert.Equal(t, ops.DefaultHTTPTimeout, settingTimeout(-5))
	assert.Equal(t, 30*time.Second, settingTimeout(30))
	// a number the state file may have, which would overflow
	assert.Equal(t, time.Duration(math.MaxInt64), settingTimeout(math.MaxInt))
	assert.Equal(t, time.Duration(math.MaxInt64), settingTimeout(int(math.MaxInt64/int64(time.Second))+1))
}

func TestUpdateClientTimeout(t *testing.T) {
	t.Parallel()
	// no answer: the request ends after the timeout About shows
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	client, err := updateClient(srv.URL, state.Settings{})
	require.NoError(t, err)
	start := time.Now()
	_, err = client.Latest(context.Background())
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	elapsed := time.Since(start)
	assert.GreaterOrEqual(t, elapsed, ops.DefaultHTTPTimeout, "the default of the settings")
	assert.Less(t, elapsed, upgrade.DefaultTimeout)
}

// TestAboutCheck checks for updates in About, on the screen of the
// program: u asks, and the footer says what the check found.
func TestAboutCheck(t *testing.T) {
	t.Parallel()
	statePath := filepath.Join(t.TempDir(), state.FileName)
	about := func(screen string) bool { return strings.Contains(screen, "Remembered state") }
	answered := func(screen string) bool { return strings.Contains(screen, "the latest release is v0.1.40") }
	res := startAt(t, latestAPI(t, "v0.1.40"), func() error { return nil }, statePath, []step{
		{until: drawn, keys: "9"},
		{until: about, keys: "u"},
		{until: answered, keys: keyCtrlC},
	})
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Contains(t, tuitest.Plain(res.screen), "u check for updates")
}

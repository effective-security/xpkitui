package about

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var info = Info{
	Version:    "v0.1.2",
	Runtime:    "go1.27.4",
	Platform:   "linux/amd64",
	ReleaseKey: "0123456789ABCDEF",
	Providers: []Provider{
		{Name: "PKCS#11"},
		{Name: "AWS KMS"},
		{Name: "GCP KMS"},
		{Name: "in memory"},
	},
}

func helps(bindings []key.Binding) []string {
	var out []string
	for _, b := range bindings {
		out = append(out, b.Help().Key)
	}
	return out
}

// drive gives a key to the workspace, runs the commands that follow and
// gives their messages back to it, as the root model does. It returns the
// messages that are for the root model.
func drive(t *testing.T, m kit.Workspace, name string) (kit.Workspace, []tea.Msg) {
	t.Helper()
	var out []tea.Msg
	queue := []tea.Msg{tuitest.Key(name)}
	for len(queue) > 0 {
		msg := queue[0]
		queue = queue[1:]
		switch msg.(type) {
		case kit.NoticeMsg, kit.LogLevelMsg:
			out = append(out, msg)
			continue
		}
		var cmd tea.Cmd
		m, cmd = m.Update(msg)
		queue = append(queue, tuitest.Run(cmd)...)
	}
	return m, out
}

// press is drive for a key that gives a notice for the footer at most.
func press(t *testing.T, m kit.Workspace, name string) (kit.Workspace, *kit.NoticeMsg) {
	t.Helper()
	m, msgs := drive(t, m, name)
	if len(msgs) == 0 {
		return m, nil
	}
	require.Len(t, msgs, 1)
	notice, ok := msgs[0].(kit.NoticeMsg)
	require.True(t, ok)
	return m, &notice
}

// plain is the workspace as the operator reads it.
func plain(m kit.Workspace) string {
	return tuitest.Plain(m.View(78, 19))
}

// levels are the levels of the log in the tests.
var levels = []string{"error", "warning", "info", "debug"}

// timeouts are the timeouts of a request in the tests, in seconds.
var timeouts = []int{3, 10, 30}

// reload reads the settings in the state file.
func reload(t *testing.T, path string) state.Settings {
	t.Helper()
	store, err := state.Load(path)
	require.NoError(t, err)
	return store.Settings()
}

func TestView(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := state.New(filepath.Join(dir, state.FileName))
	var m kit.Workspace = New(kit.NewTheme(false), Options{
		Info:     info,
		Store:    store,
		Levels:   levels,
		Level:    "info",
		SetLevel: func(string) {},
		Timeouts: timeouts,
		CheckProxy: func(string) error {
			return nil
		},
	})
	assert.Equal(t, "About", m.Title())
	assert.Nil(t, m.Init())
	assert.Equal(t, []string{"l", "b", "t", "p", "f"}, helps(m.Keys()))

	text := func(m kit.Workspace) string {
		return strings.ReplaceAll(m.View(78, 19), dir, "/config")
	}
	tuitest.Golden(t, "about", text(m))

	m, notice := press(t, m, "f")
	assert.Nil(t, notice)
	assert.Equal(t, []string{"y", "any other key"}, helps(m.Keys()))
	tuitest.Golden(t, "about_confirm", text(m))
	// the page fits the body of the smallest screen, with the question
	// and with a provider that the build does not have
	assert.LessOrEqual(t, strings.Count(text(m), "\n"), 19)

	// a message that is not a key does not answer the question
	m, cmd := m.Update(tea.WindowSizeMsg{Width: 78, Height: 19})
	assert.Nil(t, cmd)
	assert.Contains(t, m.View(78, 19), "Delete the remembered state?")
}

// TestReleaseKeyWhereItFits checks that the ID of the key of the releases
// is on the row of the version only where the row has room for it, and
// that it is sanitized.
func TestReleaseKeyWhereItFits(t *testing.T) {
	t.Parallel()
	withKey := info
	withKey.ReleaseKey = "0123\x1b[2J4567\U0000202e89ABCDEF"
	m := New(kit.NewTheme(false), Options{
		Info:  withKey,
		Store: state.New(filepath.Join(t.TempDir(), state.FileName)),
	})
	raw := m.View(78, 19)
	assert.NotContains(t, raw, "\x1b[2J")
	assert.NotContains(t, raw, "\U0000202e")
	wide := tuitest.Plain(raw)
	assert.Contains(t, wide, releaseKeyPrefix)
	assert.Contains(t, wide, "89ABCDEF")

	narrow := tuitest.Plain(m.View(40, 19))
	assert.NotContains(t, narrow, releaseKeyPrefix)
	assert.Contains(t, narrow, withKey.Version)
}

// TestProviders checks what About says about the providers of the build.
func TestProviders(t *testing.T) {
	t.Parallel()
	store := state.New(filepath.Join(t.TempDir(), state.FileName))
	reduced := info
	reduced.Providers = []Provider{
		{Name: "PKCS#11", Excluded: "no cgo"},
		{Name: "AWS KMS", Excluded: "build tag"},
		{Name: "GCP KMS", Excluded: "build tag"},
		{Name: "in memory"},
	}
	var m kit.Workspace = New(kit.NewTheme(false), Options{Info: reduced, Store: store})
	text := plain(m)
	assert.Contains(t, text, "   Providers   in memory\n")
	assert.Contains(t, text, "   Left out    PKCS#11 (no cgo), AWS KMS (build tag), GCP KMS (build tag)\n")
	for _, line := range strings.Split(text, "\n") {
		assert.LessOrEqual(t, len([]rune(line)), 78, line)
	}
	m, _ = press(t, m, "f")
	assert.Contains(t, plain(m), "Delete the remembered state?")
	assert.LessOrEqual(t, strings.Count(m.View(78, 19), "\n"), 19, "the question is on the smallest screen")

	// every provider, and a build that says nothing
	m = New(kit.NewTheme(false), Options{Info: info, Store: store})
	assert.Contains(t, plain(m), "   Providers   PKCS#11, AWS KMS, GCP KMS, in memory\n")
	assert.NotContains(t, plain(m), "Left out")
	m = New(kit.NewTheme(false), Options{Info: Info{Version: "v1"}, Store: store})
	// the folder of the test has its name: the row, not the word
	assert.NotContains(t, plain(m), "   Providers ")

	// a name is drawn as text
	reduced.Providers = []Provider{{Name: "evil\x1b[2J", Excluded: "why\x1b[2J"}}
	m = New(kit.NewTheme(false), Options{Info: reduced, Store: store})
	assert.NotContains(t, m.View(78, 19), "\x1b[2J")
	assert.Contains(t, plain(m), `evil\x1b[2J (why\x1b[2J)`)
}

func TestForget(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), state.FileName)
	store := state.New(path)
	store.Select(state.KindCrypto, "/etc/pki/crypto.yaml")
	require.NoError(t, store.Save())
	var m kit.Workspace = New(kit.NewTheme(true), Options{Info: info, Store: store})
	assert.Contains(t, plain(m), "ASCII in this run; the setting is box drawing")

	// any key but y keeps the state, the keys that open another workspace
	// included: the question is not left open behind it
	assert.False(t, m.(kit.Modal).Modal())
	for _, name := range []string{"n", "esc", "enter", "Y", "tab", "shift+tab", "2"} {
		m, _ = press(t, m, "f")
		assert.True(t, m.(kit.Modal).Modal(), "the keys of the bar are answers")
		var notice *kit.NoticeMsg
		m, notice = press(t, m, name)
		require.NotNil(t, notice, name)
		assert.Equal(t, kit.NoticeMsg{Text: "Nothing was deleted."}, *notice, name)
		assert.NotContains(t, m.View(78, 19), "Delete the remembered state?")
		assert.False(t, m.(kit.Modal).Modal(), name)
		assert.Equal(t, "/etc/pki/crypto.yaml", store.Selected(state.KindCrypto))
		assert.FileExists(t, path)
	}

	// y alone does nothing: the question comes first
	m, notice := press(t, m, "y")
	assert.Nil(t, notice)
	assert.FileExists(t, path)

	m, _ = press(t, m, "f")
	m, notice = press(t, m, "y")
	require.NotNil(t, notice)
	assert.Equal(t, kit.NoticeMsg{Text: "The remembered state was deleted."}, *notice)
	assert.Empty(t, store.Selected(state.KindCrypto))
	assert.NoFileExists(t, path)
	assert.Equal(t, []string{"b", "f"}, helps(m.Keys()), "no levels were given: the level cannot be changed")
	m, notice = press(t, m, "l")
	assert.Nil(t, notice)
	assert.NotContains(t, m.View(78, 19), "Log level")
}

func TestLogLevel(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), state.FileName)
	var set []string
	var m kit.Workspace = New(kit.NewTheme(false), Options{
		Info:     info,
		Store:    state.New(path),
		Levels:   levels,
		Level:    "info",
		SetLevel: func(level string) { set = append(set, level) },
	})
	assert.Contains(t, plain(m), "   Log level   INFO\n")

	m, msgs := drive(t, m, "l")
	assert.ElementsMatch(t, []tea.Msg{
		kit.LogLevelMsg{Level: "debug", Seq: 1},
		kit.NoticeMsg{Text: "The level of the log is DEBUG."},
	}, msgs)
	assert.Equal(t, []string{"debug"}, set)
	assert.Contains(t, plain(m), "   Log level   DEBUG\n")
	assert.Equal(t, state.Settings{LogLevel: "debug"}, reload(t, path), "the level is remembered")

	// after the last level comes the first
	m, _ = drive(t, m, "l")
	m, _ = drive(t, m, "l")
	assert.Equal(t, []string{"debug", "error", "warning"}, set)
	assert.Equal(t, state.Settings{LogLevel: "warning"}, reload(t, path))
	assert.Contains(t, plain(m), "   Log level   WARNING\n")
}

func TestLogLevelNotInTheList(t *testing.T) {
	t.Parallel()
	var set []string
	var m kit.Workspace = New(kit.NewTheme(false), Options{
		Info:     info,
		Store:    state.New(""),
		Levels:   levels,
		Level:    "notice\x1b[2J",
		SetLevel: func(level string) { set = append(set, level) },
	})
	text := m.View(78, 19)
	assert.Contains(t, text, `NOTICE\X1B[2J`, "a name is sanitized")
	assert.NotContains(t, text, "\x1b[2J")

	m, msgs := drive(t, m, "l")
	assert.Len(t, msgs, 2)
	assert.Equal(t, "error", set[len(set)-1], "the first of the list")
	assert.Contains(t, plain(m), "   Log level   ERROR\n")
}

func TestBorders(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), state.FileName)
	var m kit.Workspace = New(kit.NewTheme(false), Options{Info: info, Store: state.New(path)})
	assert.Contains(t, plain(m), "   Borders     box drawing\n")

	m, notice := press(t, m, "b")
	require.NotNil(t, notice)
	assert.Equal(t, kit.NoticeMsg{Text: "Borders are drawn with ASCII characters from the next start."}, *notice)
	assert.Contains(t, plain(m), "   Borders     box drawing in this run; the setting is ASCII\n")
	assert.Equal(t, state.Settings{ASCII: true}, reload(t, path))

	// the next start has the setting
	store, err := state.Load(path)
	require.NoError(t, err)
	m = New(kit.NewTheme(store.Settings().ASCII), Options{Info: info, Store: store})
	assert.Contains(t, plain(m), "   Borders     ASCII\n")

	m, notice = press(t, m, "b")
	require.NotNil(t, notice)
	assert.Equal(t, kit.NoticeMsg{Text: "Borders are drawn with box drawing characters from the next start."}, *notice)
	assert.Contains(t, plain(m), "   Borders     ASCII in this run; the setting is box drawing\n")
	assert.Equal(t, state.Settings{}, reload(t, path))
}

func TestSettingNotSaved(t *testing.T) {
	t.Parallel()
	// a file in the place of the directory of the state file
	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	var set []string
	var m kit.Workspace = New(kit.NewTheme(false), Options{
		Info:     info,
		Store:    state.New(filepath.Join(blocker, state.FileName)),
		Levels:   levels,
		Level:    "info",
		SetLevel: func(level string) { set = append(set, level) },
	})
	m, msgs := drive(t, m, "l")
	require.Len(t, msgs, 2)
	assert.Equal(t, []string{"debug"}, set, "the level is in use for this run")
	assert.Contains(t, plain(m), "   Log level   DEBUG\n")
	for _, msg := range msgs {
		if notice, ok := msg.(kit.NoticeMsg); ok {
			assert.True(t, notice.Error)
			assert.Contains(t, notice.Text, "The level of the log is DEBUG. It was not saved: ")
		}
	}
}

func TestForgetTakesTheSettings(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), state.FileName)
	var m kit.Workspace = New(kit.NewTheme(false), Options{
		Info:     info,
		Store:    state.New(path),
		Levels:   levels,
		Level:    "info",
		SetLevel: func(string) {},
	})
	m, _ = press(t, m, "b")
	assert.Equal(t, state.Settings{ASCII: true}, reload(t, path))

	m, _ = press(t, m, "f")
	m, notice := press(t, m, "y")
	require.NotNil(t, notice)
	assert.NoFileExists(t, path)
	assert.Contains(t, plain(m), "   Borders     box drawing\n")
	assert.Contains(t, plain(m), "   Log level   INFO\n", "the level of this run stays")

	// a setting saved later does not bring back the forgotten ones
	_, _ = drive(t, m, "l")
	assert.Equal(t, state.Settings{LogLevel: "debug"}, reload(t, path))
}

func TestForgetFails(t *testing.T) {
	t.Parallel()
	// a directory with content in the place of the state file
	path := filepath.Join(t.TempDir(), state.FileName)
	require.NoError(t, os.MkdirAll(filepath.Join(path, "sub"), 0o700))
	var m kit.Workspace = New(kit.NewTheme(false), Options{Info: info, Store: state.New(path)})

	m, _ = press(t, m, "f")
	_, notice := press(t, m, "y")
	require.NotNil(t, notice)
	assert.True(t, notice.Error)
	assert.Contains(t, notice.Text, "delete state")
}

func TestLongStatePath(t *testing.T) {
	t.Parallel()
	path := "/home/" + strings.Repeat("operator/", 10) + ".config/xpkitui/state.yaml"
	m := New(kit.NewTheme(false), Options{Info: info, Store: state.New(path)})
	text := tuitest.Plain(m.View(78, 19))
	assert.Contains(t, text, "/.config/xpkitui/state.yaml\n", "a long path keeps its end")
	for line := range strings.SplitSeq(text, "\n") {
		assert.LessOrEqual(t, len(line), 77, line)
	}
}

func TestNoStateFile(t *testing.T) {
	t.Parallel()
	m := New(kit.NewTheme(false), Options{Info: Info{Version: "v1\x1b[2J"}, Store: state.New("")})
	text := m.View(78, 19)
	assert.Contains(t, text, "none: nothing is remembered after this run")
	assert.Contains(t, text, `v1\x1b[2J`, "a value is sanitized")
	assert.NotContains(t, text, "\x1b[2J")
}

// TestOrderOfChanges checks that keys pressed faster than their commands
// run leave what the last key asked for: the commands of the program run
// each on its own goroutine, in any order.
func TestOrderOfChanges(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), state.FileName)
	var set []string
	var m kit.Workspace = New(kit.NewTheme(false), Options{
		Info:     info,
		Store:    state.New(path),
		Levels:   levels,
		Level:    "info",
		SetLevel: func(level string) { set = append(set, level) },
	})

	// three presses before any command has run
	var cmds []tea.Cmd
	for range 3 {
		var cmd tea.Cmd
		m, cmd = m.Update(tuitest.Key("l"))
		cmds = append(cmds, cmd)
	}
	assert.Equal(t, []string{"debug", "error", "warning"}, set, "the level is set when the key is pressed")
	assert.Contains(t, plain(m), "   Log level   WARNING\n")

	// the commands return in the opposite order
	var notices []string
	var header kit.LogLevelMsg
	for i := len(cmds) - 1; i >= 0; i-- {
		for _, msg := range tuitest.Run(cmds[i]) {
			if level, ok := msg.(kit.LogLevelMsg); ok {
				// the header keeps the change with the highest number
				if level.Seq >= header.Seq {
					header = level
				}
				continue
			}
			var cmd tea.Cmd
			m, cmd = m.Update(msg)
			for _, out := range tuitest.Run(cmd) {
				notices = append(notices, out.(kit.NoticeMsg).Text)
			}
		}
	}
	assert.Equal(t, "warning", header.Level)
	assert.Equal(t, []string{"The level of the log is WARNING."}, notices, "only the last change says what it did")
	assert.Contains(t, plain(m), "   Log level   WARNING\n")
	assert.Equal(t, state.Settings{LogLevel: "warning"}, reload(t, path))

	// a save that is still to run does not bring back what was forgotten
	m, save := m.Update(tuitest.Key("b"))
	m, _ = m.Update(tuitest.Key("f"))
	m, forget := m.Update(tuitest.Key("y"))
	notices = nil
	for _, cmd := range []tea.Cmd{forget, save} {
		for _, msg := range tuitest.Run(cmd) {
			var next tea.Cmd
			m, next = m.Update(msg)
			for _, out := range tuitest.Run(next) {
				notices = append(notices, out.(kit.NoticeMsg).Text)
			}
		}
	}
	assert.Equal(t, []string{"The remembered state was deleted."}, notices)
	_, err := os.Stat(path)
	require.ErrorIs(t, err, os.ErrNotExist, "the save that ran last wrote what the Store had: nothing")
	assert.Equal(t, state.Settings{}, reload(t, path))
	assert.NotContains(t, plain(m), "the setting is ASCII")

	// a key pressed after the state was forgotten is remembered
	m, save = m.Update(tuitest.Key("b"))
	for _, msg := range tuitest.Run(save) {
		m, _ = m.Update(msg)
	}
	assert.Equal(t, state.Settings{ASCII: true}, reload(t, path))
}

// requests is the row of About that says how a request is made.
func requests(m kit.Workspace) string {
	for line := range strings.SplitSeq(plain(m), "\n") {
		if strings.Contains(line, "Requests") {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "Requests"))
		}
	}
	return ""
}

// TestTimeout changes the timeout of a request: the one after the one in
// use, and after the last the first.
func TestTimeout(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), state.FileName)
	store := state.New(path)
	var m kit.Workspace = New(kit.NewTheme(false), Options{
		Info:     info,
		Store:    store,
		Timeouts: timeouts,
	})
	assert.Equal(t, []string{"b", "t", "f"}, helps(m.Keys()), "no check of a proxy was given: the proxy cannot be changed")
	// nothing was chosen: the first of the list is in use
	assert.Equal(t, "given up after 3s; proxy: the one of the environment", requests(m))

	for _, want := range []int{10, 30, 3, 10} {
		var notice *kit.NoticeMsg
		m, notice = press(t, m, "t")
		require.NotNil(t, notice)
		assert.False(t, notice.Error)
		assert.Contains(t, notice.Text, "is given up after")
		assert.Equal(t, want, store.Settings().HTTPTimeout)
		assert.Equal(t, want, reload(t, path).HTTPTimeout)
	}
	assert.Equal(t, "given up after 10s; proxy: the one of the environment", requests(m))

	// a timeout of the state file that is not in the list is shown, and
	// the key goes to the first of the list
	store.SetSettings(state.Settings{HTTPTimeout: 7})
	m = New(kit.NewTheme(false), Options{Info: info, Store: store, Timeouts: timeouts})
	assert.Contains(t, requests(m), "given up after 7s")
	_, _ = press(t, m, "t")
	assert.Equal(t, 3, store.Settings().HTTPTimeout)

	// without a list there is no key
	m = New(kit.NewTheme(false), Options{Info: info, Store: store})
	m, notice := press(t, m, "t")
	assert.Nil(t, notice)
	m, _ = press(t, m, "p")
	assert.False(t, m.(kit.Typist).Typing())
}

// TestProxy types the address of the proxy: one that is not an address is
// not taken, and the line stays.
func TestProxy(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), state.FileName)
	store := state.New(path)
	refused := "the proxy is a URL such as http://host:3128"
	var m kit.Workspace = New(kit.NewTheme(false), Options{
		Info:  info,
		Store: store,
		CheckProxy: func(address string) error {
			if address != "" && !strings.HasPrefix(address, "http://") {
				return errors.New(refused)
			}
			return nil
		},
	})
	typist := func() bool { return m.(kit.Typist).Typing() }
	assert.False(t, typist())

	m, notice := press(t, m, "p")
	assert.Nil(t, notice)
	assert.True(t, typist(), "the keys are text: a digit does not open a workspace")
	assert.Equal(t, []string{"enter", "esc"}, helps(m.Keys()))
	assert.Contains(t, plain(m), " Proxy > _")

	// an address that is not one
	for _, r := range "proxy" {
		m, _ = press(t, m, string(r))
	}
	assert.Contains(t, plain(m), " Proxy > proxy_")
	m, notice = press(t, m, "enter")
	assert.Nil(t, notice)
	assert.True(t, typist())
	assert.Contains(t, plain(m), refused)
	assert.Empty(t, store.Settings().Proxy)

	// the line is corrected: the reason goes with the first key
	for range "proxy" {
		m, _ = press(t, m, "backspace")
	}
	assert.NotContains(t, plain(m), refused)
	m, _ = m.Update(tea.PasteMsg{Content: "http://proxy.example.com:3128\n"})
	assert.Contains(t, plain(m), " Proxy > http://proxy.example.com:3128_", "a line feed is not a part of an address")
	m, notice = press(t, m, "enter")
	require.NotNil(t, notice)
	assert.Equal(t, kit.NoticeMsg{Text: "Requests go through the proxy http://proxy.example.com:3128."}, *notice)
	assert.False(t, typist())
	assert.Equal(t, "http://proxy.example.com:3128", reload(t, path).Proxy)
	assert.Equal(t, "the default timeout; proxy: http://proxy.example.com:3128", requests(m))

	// esc keeps the address
	m, _ = press(t, m, "p")
	assert.Contains(t, plain(m), " Proxy > http://proxy.example.com:3128_", "the line starts with the address in use")
	m, _ = press(t, m, "x")
	m, notice = press(t, m, "esc")
	assert.Nil(t, notice)
	assert.False(t, typist())
	assert.Equal(t, "http://proxy.example.com:3128", store.Settings().Proxy)

	// an empty line takes the proxy away
	m, _ = press(t, m, "p")
	for range "http://proxy.example.com:3128" {
		m, _ = press(t, m, "backspace")
	}
	m, _ = press(t, m, "backspace")
	m, notice = press(t, m, "enter")
	require.NotNil(t, notice)
	assert.Equal(t, "Requests use the proxy of the environment, when it names one.", notice.Text)
	assert.Empty(t, reload(t, path).Proxy)

	// a paste outside the line is not taken
	m, cmd := m.Update(tea.PasteMsg{Content: "http://other"})
	assert.Nil(t, cmd)
	assert.False(t, typist())
	assert.Empty(t, store.Settings().Proxy)

	// a line is not longer than an address
	m, _ = press(t, m, "p")
	m, _ = m.Update(tea.PasteMsg{Content: "http://" + strings.Repeat("a", 500)})
	m, _ = press(t, m, "enter")
	assert.Len(t, store.Settings().Proxy, maxProxy)
}

// TestProxyHostile checks that an address of the state file, which anyone
// with access to it can write, and a typed one are drawn without their
// escape sequences.
func TestProxyHostile(t *testing.T) {
	t.Parallel()
	store := state.New(filepath.Join(t.TempDir(), state.FileName))
	store.SetSettings(state.Settings{Proxy: "http://proxy\x1b[2J\U0000202e:3128"})
	var m kit.Workspace = New(kit.NewTheme(false), Options{
		Info:       info,
		Store:      store,
		CheckProxy: func(string) error { return errors.New("no: \x1b[31m") },
	})
	view := m.View(78, 19)
	assert.NotContains(t, view, "\x1b[2J")
	assert.NotContains(t, view, "\U0000202e")
	assert.Contains(t, view, "http://proxy\\x1b[2J\\u202e:3128")

	// the line starts with the address without what cannot be typed
	m, _ = press(t, m, "p")
	m, _ = m.Update(tea.PasteMsg{Content: "\x1b[2J"})
	view = m.View(78, 19)
	assert.NotContains(t, view, "\x1b[2J")
	m, _ = press(t, m, "enter")
	view = m.View(78, 19)
	assert.NotContains(t, view, "\x1b[31m")
	assert.Contains(t, view, `no: \x1b[31m`)
}

// TestCheckUpdate checks for updates with u: only then, with the network
// settings in use, as an operation that esc stops.
func TestCheckUpdate(t *testing.T) {
	t.Parallel()
	store := state.New(filepath.Join(t.TempDir(), state.FileName))
	store.SetSettings(state.Settings{Proxy: "http://proxy.example.com:3128", HTTPTimeout: 10})
	var calls []state.Settings
	answer, failure := "A newer release is out: v0.1.40; this is v0.1.2.", error(nil)
	var m kit.Workspace = New(kit.NewTheme(false), Options{
		Info:     info,
		Store:    store,
		Timeouts: timeouts,
		CheckUpdate: func(ctx context.Context, settings state.Settings) (string, error) {
			calls = append(calls, settings)
			return answer, failure
		},
	})
	assert.Nil(t, m.Init(), "nothing is asked at the start")
	assert.Equal(t, []string{"u", "b", "t", "f"}, helps(m.Keys()), "the check is the first key")
	m, _ = screentest.Drive(t, m, screentest.Keys("b", "t", "b", "esc", "n")...)
	assert.Empty(t, calls, "no other key asks")
	assert.NotContains(t, plain(m), "v0.1.40")

	m, msgs := screentest.Drive(t, m, tuitest.Key("u"))
	texts, failed := screentest.Notices(msgs)
	assert.Equal(t, []string{answer}, texts)
	assert.False(t, failed)
	require.Len(t, calls, 1)
	assert.Equal(t, "http://proxy.example.com:3128", calls[0].Proxy, "the settings of About")
	assert.Equal(t, 30, calls[0].HTTPTimeout, "the timeout chosen before")

	failure = errors.New("ask GitHub for the latest release: no route to host")
	_, msgs = screentest.Drive(t, m, tuitest.Key("u"))
	texts, failed = screentest.Notices(msgs)
	assert.Equal(t, []string{"check for updates: ask GitHub for the latest release: no route to host"}, texts)
	assert.True(t, failed)

	failure = errors.WithMessage(context.Canceled, "ask GitHub for the latest release")
	_, msgs = screentest.Drive(t, m, tuitest.Key("u"))
	texts, failed = screentest.Notices(msgs)
	assert.Equal(t, []string{"The check for updates was stopped."}, texts)
	assert.False(t, failed)
}

// TestCheckUpdateRunning checks the keys while a check runs: esc stops it,
// u does not start another, and a check that the root model did not start
// leaves the reason to the footer.
func TestCheckUpdateRunning(t *testing.T) {
	t.Parallel()
	var m kit.Workspace = New(kit.NewTheme(false), Options{
		Info:  info,
		Store: state.New(""),
		CheckUpdate: func(ctx context.Context, _ state.Settings) (string, error) {
			return "", ctx.Err()
		},
	})
	m, cmd := m.Update(tuitest.Key("u"))
	start, ok := cmd().(kit.StartOperationMsg)
	require.True(t, ok)
	assert.Equal(t, "Check for updates", start.Operation.Title)
	assert.Equal(t, []string{"esc", "b", "f"}, helps(m.Keys()))

	m, cmd = m.Update(tuitest.Key("u"))
	assert.Nil(t, cmd, "one check at a time")
	_, cmd = m.Update(tuitest.Key("esc"))
	require.NotNil(t, cmd)
	assert.Equal(t, kit.CancelOperationMsg{}, cmd())

	// the operation was not started: another one runs
	m, cmd = m.Update(start.Operation.Failed(kit.ErrBusy))
	assert.Nil(t, cmd, "the footer has the reason")
	assert.Equal(t, []string{"u", "b", "f"}, helps(m.Keys()))

	// the result of an earlier check says nothing
	m, _ = m.Update(tuitest.Key("u"))
	m, cmd = m.Update(start.Operation.Run(context.Background()))
	assert.Nil(t, cmd, "a late result")
	assert.Equal(t, []string{"esc", "b", "f"}, helps(m.Keys()))
}

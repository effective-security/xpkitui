package providers

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// The size the workspace is drawn at: wide, so that no path of a
// temporary folder is cut.
const (
	viewWidth  = 150
	viewHeight = 30
)

// pin is the PIN of the token of the tests. It has letters that are no
// hexadecimal digits: no digest and no path has it by chance.
const pin = "Zq7xw9"

// owner is the line with the owner of a file, which is the user that runs
// the test.
var owner = regexp.MustCompile(`(Owner +).*`)

// fixture is a workspace over a token that needs no PKCS#11 module.
type fixture struct {
	t       *testing.T
	dir     string
	store   *state.Store
	hsm     *providertest.HSM
	manager *provider.Manager
	module  string
	config  string

	mu sync.Mutex
	// redacted are the secrets the workspace gave to the redactor, and
	// early the PINs a token got before the redactor had them.
	redacted []string
	early    []string
	// views are the screens that were drawn.
	views []string
	// list answers for the module when it is asked for its tokens, in
	// the place of the HSM.
	list func(ctx context.Context, module string) ([]cryptoprov.TokenInfo, error)
}

func newFixture(t *testing.T, lines ...string) *fixture {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	f := &fixture{
		t:     t,
		dir:   dir,
		store: state.New(filepath.Join(dir, "state.yaml")),
		hsm:   &providertest.HSM{PIN: pin},
	}
	f.module, err = providertest.WriteModule(dir)
	require.NoError(t, err)
	f.config, err = providertest.WriteConfig(dir, f.module, "ceremony", lines...)
	require.NoError(t, err)
	f.manager = provider.New(provider.Options{
		Redact: f.redact,
		Loaders: map[cryptoprov.ProviderType]cryptoprov.ProviderLoader{
			cryptoprov.ProviderTypePKCS11: f.load,
		},
		ListTokens: func(ctx context.Context, module string) ([]cryptoprov.TokenInfo, error) {
			if f.list != nil {
				return f.list(ctx, module)
			}
			return f.hsm.ModuleTokens(ctx, module)
		},
	})
	t.Cleanup(func() { _ = f.manager.Close() })
	return f
}

func (f *fixture) redact(secret string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.redacted = append(f.redacted, secret)
}

// load is the loader of the token: it notes a PIN the redactor does not
// know yet.
func (f *fixture) load(cfg cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
	f.mu.Lock()
	if p := cfg.Pin(); p != "" && !contains(f.redacted, p) {
		f.early = append(f.early, p)
	}
	f.mu.Unlock()
	return f.hsm.Load(cfg)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// workspace returns the workspace at the size of the tests.
func (f *fixture) workspace() kit.Workspace {
	f.t.Helper()
	m := New(kit.NewTheme(false), Options{
		Store:   f.store,
		Manager: f.manager,
		Redact:  f.redact,
		Dir:     f.dir,
		// no folder of the system is looked at
		ModuleFolder: func() string { return f.dir },
	})
	w, _ := screentest.Drive(f.t, m, tea.WindowSizeMsg{Width: viewWidth, Height: viewHeight})
	return w
}

// view is the workspace as the operator reads it, without what differs
// from run to run.
func (f *fixture) view(w kit.Workspace) string {
	text := tuitest.Plain(w.View(viewWidth, viewHeight))
	f.mu.Lock()
	f.views = append(f.views, text)
	f.mu.Unlock()
	text = strings.ReplaceAll(text, f.dir, "<dir>")
	return owner.ReplaceAllString(text, "${1}<owner>")
}

// press gives keys to the workspace, each when the one before has had
// its effect, and returns what the workspace told the root model.
func (f *fixture) press(w kit.Workspace, names ...string) (kit.Workspace, []tea.Msg) {
	f.t.Helper()
	var out []tea.Msg
	for _, name := range names {
		var msgs []tea.Msg
		w, msgs = screentest.Drive(f.t, w, tuitest.Key(name))
		out = append(out, msgs...)
		f.view(w)
	}
	return w, out
}

// typed gives a text to the workspace as key presses.
func (f *fixture) typed(w kit.Workspace, text string) kit.Workspace {
	f.t.Helper()
	w, _ = screentest.Drive(f.t, w, tuitest.Text(text)...)
	f.view(w)
	return w
}

// login types a PIN in the form and confirms the review page.
func (f *fixture) login(w kit.Workspace, text string) (kit.Workspace, []tea.Msg) {
	f.t.Helper()
	w = f.typed(w, text)
	return f.press(w, "enter", "enter")
}

func helps(bindings []key.Binding) []string {
	var out []string
	for _, b := range bindings {
		out = append(out, b.Help().Key+" "+b.Help().Desc)
	}
	return out
}

func stageOf(w kit.Workspace) stage {
	return w.(Model).stage
}

func TestNothingPicked(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.workspace()
	assert.Equal(t, "Providers", w.Title())
	assert.Nil(t, w.Init())
	tuitest.Golden(t, "empty", f.view(w))
	assert.Equal(t, []string{"o browse configs", "n new configuration", "m keys in memory", "a add a token"}, helps(w.Keys()))
	assert.False(t, w.(kit.Typist).Typing())
	assert.False(t, w.(kit.Modal).Modal(), "tab and the digits open another workspace from the list")

	// enter without a configuration picks one
	w, _ = f.press(w, "enter")
	require.Equal(t, stageBrowse, stageOf(w))
	assert.Contains(t, f.view(w), askConfig)
	assert.Contains(t, f.view(w), "ceremony.yaml")
	assert.NotEmpty(t, w.Keys())

	// the location line of the browser takes text
	w, _ = f.press(w, "g")
	assert.True(t, w.(kit.Typist).Typing())
	w, _ = f.press(w, "esc", "esc")
	assert.Equal(t, stageList, stageOf(w))
	assert.Equal(t, f.dir, f.store.Folder(state.KindCrypto))
	assert.Empty(t, f.store.Selected(state.KindCrypto))
}

// TestOffered checks that the configuration of the run before is shown
// and not opened.
func TestOffered(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.store.Select(state.KindCrypto, f.config)
	w := f.workspace()
	tuitest.Golden(t, "offered", f.view(w))
	assert.Equal(t, []string{"enter connect", "v validate", "o browse configs", "n new configuration", "m keys in memory", "a add a token"}, helps(w.Keys()))
	assert.Nil(t, f.manager.Session())
	assert.Zero(t, f.hsm.Logins())
}

func TestOpen(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.store.Select(state.KindCrypto, f.config)
	w := f.workspace()

	// the file of the module is shown before anything is loaded
	w, out := f.press(w, "enter")
	require.Equal(t, stageConfirm, stageOf(w))
	assert.Empty(t, out)
	tuitest.Golden(t, "module", f.view(w))
	theme := kit.NewTheme(false)
	moduleView := w.View(78, 19)
	for _, shortcut := range []string{"y", "esc"} {
		assert.Contains(t, moduleView, theme.Key.Render(shortcut))
	}
	assert.Equal(t, []string{"y load the module", "esc do not load"}, helps(w.Keys()))
	assert.Zero(t, f.hsm.Logins())

	// a key that is no answer does nothing
	w, _ = f.press(w, "enter", "x")
	require.Equal(t, stageConfirm, stageOf(w))

	// then the PIN the configuration does not have
	w, _ = f.press(w, "y")
	require.Equal(t, stagePIN, stageOf(w))
	assert.True(t, w.(kit.Typist).Typing())
	assert.True(t, w.(kit.Modal).Modal(), "tab is a key of the form")
	assert.NotEmpty(t, w.Keys())
	tuitest.Golden(t, "pin", f.view(w))
	assert.Zero(t, f.hsm.Logins())

	w = f.typed(w, pin)
	w, _ = f.press(w, "enter")
	tuitest.Golden(t, "review", f.view(w))
	assert.Zero(t, f.hsm.Logins())

	w, out = f.press(w, "enter")
	require.Equal(t, stageList, stageOf(w))
	text, ok := screentest.Provider(out)
	require.True(t, ok)
	assert.Equal(t, "SoftHSM/ceremony (pkcs11, local)", text)
	notices, _ := screentest.Notices(out)
	assert.Empty(t, notices)
	tuitest.Golden(t, "open", f.view(w))
	assert.Equal(t, []string{"d disconnect", "r list tokens", "v validate", "o browse configs", "n new configuration", "m keys in memory", "a add a token"}, helps(w.Keys()))
	assert.Equal(t, 1, f.hsm.Logins())
	require.NotNil(t, f.manager.Session())

	// enter does not log in again
	w, _ = f.press(w, "enter", "up", "down")
	assert.Equal(t, 1, f.hsm.Logins())

	// the PIN: the redactor had it before the token, and it is nowhere
	assert.Contains(t, f.redacted, pin)
	assert.Empty(t, f.early)
	require.NoError(t, f.store.Save())
	saved, err := os.ReadFile(f.store.Path())
	require.NoError(t, err)
	assert.NotContains(t, string(saved), pin)
	assert.NotEmpty(t, f.views)
	for _, view := range f.views {
		assert.NotContains(t, view, pin)
	}
	assert.NotContains(t, strings.Join(helps(w.Keys()), " "), pin)

	// the tokens are listed again
	f.hsm.Tokens = []cryptoprov.TokenInfo{
		{SlotID: 7, Label: "ceremony", Serial: "a1", Model: "SoftHSM v2", Current: true},
		{SlotID: 8, Label: "spare\x1b[2J", Serial: "b2", Model: "SoftHSM v2"},
	}
	w, _ = f.press(w, "r")
	view := f.view(w)
	assert.Contains(t, view, "Tokens of the module (2)")
	assert.Contains(t, view, `spare\x1b[2J`)
	assert.NotContains(t, w.View(viewWidth, viewHeight), "\x1b[2J")

	f.hsm.TokensErr = errors.New("the slot is gone")
	w, out = f.press(w, "r")
	assert.Contains(t, f.view(w), "The tokens were not listed: ")
	assert.Contains(t, f.view(w), "the slot is gone")
	notices, _ = screentest.Notices(out)
	assert.Empty(t, notices)

	// disconnect
	w, out = f.press(w, "d")
	text, ok = screentest.Provider(out)
	require.True(t, ok)
	assert.Empty(t, text)
	assert.Nil(t, f.manager.Session())
	assert.Equal(t, 1, f.hsm.Closed())
	assert.Contains(t, f.view(w), "No provider is open.")

	// d and r without a session do nothing
	w, out = f.press(w, "d", "r")
	assert.Empty(t, out)
	assert.Equal(t, 1, f.hsm.Closed())

	// the module was confirmed for the run: the PIN is asked at once
	w, _ = f.press(w, "enter")
	require.Equal(t, stagePIN, stageOf(w))

	// esc leaves the form, and nothing is opened
	w, _ = f.press(w, "esc")
	require.Equal(t, stageList, stageOf(w))
	assert.Nil(t, f.manager.Session())
	assert.Equal(t, 1, f.hsm.Logins())

	// another file at the path of the module is asked about again
	require.NoError(t, os.WriteFile(f.module, []byte("another module\n"), 0o600))
	w, _ = f.press(w, "enter")
	require.Equal(t, stageConfirm, stageOf(w))
	w, _ = f.press(w, "n")
	require.Equal(t, stageList, stageOf(w))
	assert.Equal(t, 1, f.hsm.Logins())
}

// TestWrongPIN checks that a wrong PIN is tried once and is not tried
// again by the program.
func TestWrongPIN(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.store.Select(state.KindCrypto, f.config)
	w := f.workspace()
	w, _ = f.press(w, "enter", "y")
	require.Equal(t, stagePIN, stageOf(w))

	const wrong = "Wq0000"
	w, out := f.login(w, wrong)
	require.Equal(t, stageList, stageOf(w))
	notices, failed := screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	assert.Contains(t, notices[0], "CKR_PIN_INCORRECT")
	assert.NotContains(t, notices[0], wrong)
	assert.Equal(t, 1, f.hsm.Logins())
	assert.Nil(t, f.manager.Session())
	text, ok := screentest.Provider(out)
	require.True(t, ok)
	assert.Empty(t, text)
	assert.Contains(t, f.view(w), "No provider is open.")
	assert.Contains(t, f.redacted, wrong)
	assert.Empty(t, f.early)

	// the next attempt is the decision of the operator
	w, _ = f.press(w, "enter")
	require.Equal(t, stagePIN, stageOf(w))
	assert.Equal(t, 1, f.hsm.Logins())
	w, out = f.login(w, pin)
	_, failed = screentest.Notices(out)
	assert.False(t, failed)
	assert.Equal(t, 2, f.hsm.Logins())
	assert.NotNil(t, f.manager.Session())
	for _, view := range f.views {
		assert.NotContains(t, view, pin)
		assert.NotContains(t, view, wrong)
	}
}

// TestPINOfTheConfiguration checks that a token whose configuration has
// the PIN is opened without a question about it.
func TestPINOfTheConfiguration(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "pin: "+pin)
	f.store.Select(state.KindCrypto, f.config)
	w := f.workspace()
	w, out := f.press(w, "enter", "y")
	require.Equal(t, stageList, stageOf(w))
	text, _ := screentest.Provider(out)
	assert.Equal(t, "SoftHSM/ceremony (pkcs11, local)", text)
	assert.Equal(t, 1, f.hsm.Logins())
	// the PIN of the file was given to the redactor when it was read
	assert.Contains(t, f.redacted, pin)
	assert.Empty(t, f.early)
	for _, view := range f.views {
		assert.NotContains(t, view, pin)
	}
}

func TestModuleNotConfirmed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.store.Select(state.KindCrypto, f.config)
	w := f.workspace()
	w, _ = f.press(w, "enter")
	require.Equal(t, stageConfirm, stageOf(w))
	w, out := f.press(w, "esc")
	assert.Equal(t, stageList, stageOf(w))
	assert.Empty(t, out)
	assert.Zero(t, f.hsm.Logins())
	assert.Nil(t, f.manager.Session())
	assert.Nil(t, w.(Model).plan)
}

func TestInMemory(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.workspace()
	w, out := f.press(w, "m")
	text, ok := screentest.Provider(out)
	require.True(t, ok)
	assert.Equal(t, "inmem (inmem, local)", text)
	tuitest.Golden(t, "memory", f.view(w))
	// nothing is remembered for it
	assert.Empty(t, f.store.Selected(state.KindCrypto))
	assert.Zero(t, f.hsm.Logins())
}

// TestPick checks that a configuration picked in the browser is
// remembered and read.
func TestPick(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	second, err := providertest.WriteConfig(f.dir, f.module, "second", "pin: "+pin)
	require.NoError(t, err)
	w := f.workspace()

	w, _ = f.press(w, "o")
	require.Equal(t, stageBrowse, stageOf(w))
	// the first configuration of the folder is under the cursor
	w, _ = f.press(w, "enter")
	require.Equal(t, stageConfirm, stageOf(w))
	assert.Equal(t, f.config, f.store.Selected(state.KindCrypto))
	assert.Equal(t, f.dir, f.store.Folder(state.KindCrypto))
	// the state file was written
	saved, err := state.Load(f.store.Path())
	require.NoError(t, err)
	assert.Equal(t, f.config, saved.Selected(state.KindCrypto))

	// a second token is opened with the first
	w, _ = f.press(w, "esc", "a")
	require.Equal(t, stageBrowse, stageOf(w))
	assert.Contains(t, f.view(w), askToken)
	w, _ = f.press(w, "down", "down", "enter")
	require.Equal(t, stageList, stageOf(w))
	assert.Equal(t, []string{second}, w.(Model).additional)
	assert.Contains(t, f.view(w), "Added tokens")
	assert.Contains(t, strings.Join(helps(w.Keys()), ","), "x remove added")
	// the same once more is not added twice
	w, _ = f.press(w, "a", "down", "down", "enter")
	assert.Equal(t, []string{second}, w.(Model).additional)
	// the configuration in use stays
	assert.Equal(t, f.config, f.store.Selected(state.KindCrypto))

	w, _ = f.press(w, "enter", "y")
	require.Equal(t, stagePIN, stageOf(w))
	w, out := f.login(w, pin)
	text, _ := screentest.Provider(out)
	assert.Equal(t, "SoftHSM/ceremony (pkcs11, local) +1", text)
	view := f.view(w)
	assert.Contains(t, view, "SoftHSM/second")
	assert.Contains(t, view, "Added tokens")
	assert.Equal(t, []string{"d disconnect", "r list tokens", "v validate", "up/down move", "o browse configs", "n new configuration", "m keys in memory", "a add a token", "x remove added"}, helps(w.Keys()))

	// the details are those of the provider under the cursor
	assert.Contains(t, view, filepath.Join("<dir>", "ceremony.yaml"))
	w, _ = f.press(w, "down", "down")
	assert.Equal(t, 1, w.(Model).cursor)
	assert.Contains(t, f.view(w), "Read from       "+filepath.Join("<dir>", "second.yaml"))
	w, _ = f.press(w, "up", "up")
	assert.Zero(t, w.(Model).cursor)

	w, _ = f.press(w, "x")
	assert.Empty(t, w.(Model).additional)

	// the browser opens on the configuration in use
	w, _ = f.press(w, "o")
	assert.Contains(t, f.view(w), " >* ceremony.yaml")
}

// TestWorkDir checks that the browser starts in the folder that was
// looked at in Home.
func TestWorkDir(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	other := filepath.Join(f.dir, "other")
	require.NoError(t, os.Mkdir(other, 0o700))
	w := f.workspace()
	w, _ = f.press(w, "o", "esc")
	assert.Equal(t, f.dir, w.(Model).visited)

	// without a folder of the run, the one that is remembered
	bare := New(kit.NewTheme(false), Options{Store: f.store, Manager: f.manager})
	started, _ := f.press(bare, "o")
	assert.Equal(t, f.dir, started.(Model).browser.Dir())

	w, out := screentest.Drive(t, w, kit.WorkDirMsg{Dir: other})
	assert.Len(t, out, 1)
	w, _ = f.press(w, "o")
	assert.Equal(t, other, w.(Model).browser.Dir())
}

func TestErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.workspace()

	// a file that is no configuration
	f.store.Select(state.KindCrypto, f.module)
	w, out := f.press(w, "enter")
	notices, failed := screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	assert.Contains(t, notices[0], provider.ErrNotConfiguration.Error())
	assert.Equal(t, stageList, stageOf(w))
	assert.Empty(t, w.(Model).busy)

	// a state file that cannot be written is reported once
	blocked := New(kit.NewTheme(false), Options{
		Store:   state.New(filepath.Join(f.module, "state.yaml")),
		Manager: f.manager,
		Dir:     f.dir,
	})
	w, out = f.press(blocked, "o", "esc")
	notices, failed = screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	_, out = f.press(w, "o", "esc")
	assert.Empty(t, out)

	// a provider that fails to close is closed all the same
	f.store.Select(state.KindCrypto, f.config)
	w = f.workspace()
	w, _ = f.press(w, "enter", "y")
	w, _ = f.login(w, pin)
	require.NotNil(t, f.manager.Session())
	f.hsm.CloseErr = errors.New("C_Finalize failed")
	w, out = f.press(w, "d")
	notices, failed = screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	assert.Contains(t, notices[0], "C_Finalize failed")
	assert.Nil(t, f.manager.Session())
	assert.Contains(t, f.view(w), "No provider is open.")
}

// TestHostileNames checks that what a configuration says is drawn
// escaped.
func TestHostileNames(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	hostile := filepath.Join(f.dir, "hostile.yaml")
	text := "manufacturer: SoftHSM\nmodel: \"evil\\e[2J\\u202e\"\npath: " + f.module + "\ntoken_label: t\n"
	require.NoError(t, os.WriteFile(hostile, []byte(text), 0o600))
	f.store.Select(state.KindCrypto, hostile)
	w := f.workspace()

	check := func(w kit.Workspace) {
		t.Helper()
		raw := w.View(viewWidth, viewHeight)
		assert.NotContains(t, raw, "\x1b[2J")
		assert.NotContains(t, raw, "\U0000202e")
		assert.Contains(t, tuitest.Plain(raw), `evil\x1b[2J\`+"u202e")
	}
	w, _ = f.press(w, "enter")
	require.Equal(t, stageConfirm, stageOf(w))
	check(w)
	w, _ = f.press(w, "y")
	require.Equal(t, stagePIN, stageOf(w))
	check(w)
	w, out := f.login(w, pin)
	require.Equal(t, stageList, stageOf(w))
	check(w)
	// the header gets the name as it is, and escapes it when it draws
	header, _ := screentest.Provider(out)
	assert.Contains(t, header, "evil")
}

// TestBusy checks the workspace while its operation runs: only esc acts,
// and a result that is not the one it waits for is dropped.
func TestBusy(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.store.Select(state.KindCrypto, f.config)
	var w kit.Workspace = f.workspace()

	// the operation is started and does not run yet
	w, cmd := w.Update(tuitest.Key("enter"))
	started := tuitest.Run(cmd)
	require.Len(t, started, 1)
	op := started[0].(kit.StartOperationMsg).Operation
	assert.Equal(t, opInspect, op.Title)
	assert.Equal(t, []string{"esc cancel"}, helps(w.Keys()))
	assert.Contains(t, f.view(w), "Read the configuration: in progress. esc cancels.")

	// no key acts but esc
	for _, name := range []string{"enter", "o", "m", "d", "a"} {
		var cmd tea.Cmd
		w, cmd = w.Update(tuitest.Key(name))
		assert.Nil(t, cmd, name)
		assert.Equal(t, stageList, stageOf(w), name)
	}
	_, cmd = w.Update(tuitest.Key("esc"))
	require.Len(t, tuitest.Run(cmd), 1)
	assert.IsType(t, kit.CancelOperationMsg{}, tuitest.Run(cmd)[0])

	// the result of another operation is dropped
	seq := w.(Model).seq
	late, cmd := w.Update(inspectedMsg{seq: seq - 1, err: errors.New("late")})
	assert.Nil(t, cmd)
	assert.Equal(t, opInspect, late.(Model).busy)
	late, cmd = w.Update(sessionMsg{seq: seq - 1})
	assert.Nil(t, cmd)
	assert.Equal(t, opInspect, late.(Model).busy)

	// an operation that was not started: the footer has the reason
	failed, cmd := w.Update(op.Failed(kit.ErrBusy))
	assert.Nil(t, cmd)
	assert.Empty(t, failed.(Model).busy)

	// cancelled: the error of the context is shown
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w, cmd = w.Update(op.Run(ctx))
	notices, isErr := screentest.Notices(tuitest.Run(cmd))
	require.Len(t, notices, 1)
	assert.True(t, isErr)
	assert.Contains(t, notices[0], context.Canceled.Error())
	assert.Empty(t, w.(Model).busy)

	// an operation of the session that was not started keeps what is shown
	w, _ = f.press(w, "m")
	require.True(t, w.(Model).session.open)
	w, cmd = w.Update(tuitest.Key("d"))
	op = tuitest.Run(cmd)[0].(kit.StartOperationMsg).Operation
	assert.Equal(t, opClose, op.Title)
	w, cmd = w.Update(op.Failed(kit.ErrBusy))
	assert.Nil(t, cmd)
	assert.True(t, w.(Model).session.open)
	assert.Empty(t, w.(Model).busy)

	// while the list is shown with an operation, the tokens leave room
	w, cmd = w.Update(tuitest.Key("r"))
	require.NotNil(t, cmd)
	assert.Contains(t, f.view(w), "List the tokens: in progress. esc cancels.")
}

// TestMessagesOfOthers checks that the workspace takes no message of
// another browser or form, and none of its own in another state.
func TestMessagesOfOthers(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.workspace()
	for _, msg := range []tea.Msg{
		kit.PickedMsg{ID: browserID, Path: f.config},
		kit.PickedMsg{ID: "home", Path: f.config},
		kit.BrowserClosedMsg{ID: browserID},
		form.SubmittedMsg{ID: formID},
		form.CancelledMsg{ID: formID},
		form.SubmittedMsg{ID: "keys"},
		kit.ProviderMsg{Text: "x"},
		savedMsg{},
		tea.FocusMsg{},
	} {
		next, cmd := w.Update(msg)
		assert.Nil(t, cmd, "%T", msg)
		assert.Equal(t, stageList, stageOf(next), "%T", msg)
	}
	assert.Empty(t, f.store.Selected(state.KindCrypto))

	// the form gets the size while it is open
	f.store.Select(state.KindCrypto, f.config)
	w, _ = f.press(w, "enter", "y")
	require.Equal(t, stagePIN, stageOf(w))
	w, _ = screentest.Drive(t, w, tea.WindowSizeMsg{Width: 90, Height: 24})
	assert.Equal(t, 90, w.(Model).width)
	assert.Contains(t, tuitest.Plain(w.View(90, 24)), "PIN of SoftHSM/ceremony")
}

func TestHeaderText(t *testing.T) {
	t.Parallel()
	assert.Empty(t, headerText(session{}))
	s := session{
		open: true,
		infos: []provider.Info{
			{Ref: provider.Ref{Manufacturer: "AWSKMS", Model: "kms"}, Type: cryptoprov.ProviderTypeAWS, Default: true},
			{Ref: provider.Ref{Manufacturer: "SoftHSM", Model: "b"}, Type: cryptoprov.ProviderTypePKCS11},
			{Ref: provider.Ref{Manufacturer: "SoftHSM", Model: "c"}, Type: cryptoprov.ProviderTypePKCS11},
		},
	}
	assert.Equal(t, "AWSKMS/kms (aws) +2", headerText(s))
}

// TestModuleDetails checks the page of a module that is a link and that
// others can write.
func TestModuleDetails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	require.NoError(t, os.Chmod(f.module, 0o666))
	link := filepath.Join(f.dir, "link.so")
	require.NoError(t, os.Symlink(f.module, link))
	linked, err := providertest.WriteConfig(f.dir, link, "linked")
	require.NoError(t, err)
	both := filepath.Join(f.dir, "both.yaml")
	text := "default: " + f.config + "\nproviders:\n  - " + linked + "\n"
	require.NoError(t, os.WriteFile(both, []byte(text), 0o600))
	f.store.Select(state.KindCrypto, both)

	w := f.workspace()
	w, _ = f.press(w, "enter")
	require.Equal(t, stageConfirm, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "(1 of 2)")
	assert.Contains(t, view, "Warning: others than the owner can write this file.")
	assert.Contains(t, view, "Used by         SoftHSM/ceremony")

	w, _ = f.press(w, "y")
	require.Equal(t, stageConfirm, stageOf(w))
	view = f.view(w)
	assert.Contains(t, view, "(2 of 2)")
	assert.Contains(t, view, "Path            "+filepath.Join("<dir>", "link.so"))
	assert.Contains(t, view, "Links to        "+filepath.Join("<dir>", providertest.ModuleName))
	assert.Contains(t, view, "Used by         SoftHSM/linked")

	// a narrow screen shows the whole path, on more lines
	narrow := tuitest.Plain(w.View(40, viewHeight))
	assert.Contains(t, strings.Join(strings.Fields(narrow), ""), strings.ReplaceAll(link, " ", ""))

	w, _ = f.press(w, "y")
	require.Equal(t, stagePIN, stageOf(w))
	// two tokens ask for a PIN
	assert.Contains(t, f.view(w), "PIN of SoftHSM/ceremony")
	assert.Contains(t, f.view(w), "PIN of SoftHSM/linked")
}

// TestPINIsNotKept looks through the whole model for a PIN that was
// typed: after the form has handed it on, or was left, no field of the
// workspace leads to it. The manager is not looked into: a token has to
// know its PIN.
func TestPINIsNotKept(t *testing.T) {
	t.Parallel()
	const typed = "Wq-not-kept-0000"
	open := func(t *testing.T) (*fixture, kit.Workspace) {
		f := newFixture(t)
		f.store.Select(state.KindCrypto, f.config)
		w, _ := f.press(f.workspace(), "enter", "y")
		require.Equal(t, stagePIN, stageOf(w))
		return f, w
	}

	t.Run("while it is typed", func(t *testing.T) {
		t.Parallel()
		f, w := open(t)
		w = f.typed(w, typed)
		assert.NotEmpty(t, screentest.Holds(w, typed, f.manager), "the form has what is typed: the search finds it")
	})

	t.Run("a wrong PIN", func(t *testing.T) {
		t.Parallel()
		f, w := open(t)
		w, out := f.login(w, typed)
		require.Equal(t, stageList, stageOf(w))
		_, failed := screentest.Notices(out)
		require.True(t, failed)
		assert.Empty(t, screentest.Holds(w, typed, f.manager))
		assert.Empty(t, screentest.Holds(out, typed), "no message for the root model has it")
	})

	t.Run("the PIN of the token", func(t *testing.T) {
		t.Parallel()
		f, w := open(t)
		w, out := f.login(w, pin)
		require.NotNil(t, f.manager.Session())
		assert.Empty(t, screentest.Holds(w, pin, f.manager))
		assert.Empty(t, screentest.Holds(out, pin))
	})

	t.Run("the form is left on its page", func(t *testing.T) {
		t.Parallel()
		f, w := open(t)
		w = f.typed(w, typed)
		w, _ = f.press(w, "esc")
		require.Equal(t, stageList, stageOf(w))
		assert.Empty(t, screentest.Holds(w, typed, f.manager))
		assert.Zero(t, f.hsm.Logins())
	})

	t.Run("the form is left on its review page", func(t *testing.T) {
		t.Parallel()
		f, w := open(t)
		w = f.typed(w, typed)
		// the review page, back to the field, and out
		w, _ = f.press(w, "enter", "esc", "esc")
		require.Equal(t, stageList, stageOf(w))
		assert.Empty(t, screentest.Holds(w, typed, f.manager))
		assert.Zero(t, f.hsm.Logins())
	})
}

// TestOpenedElsewhere: another workspace opens the providers of the program
// (the Ceremony workspace, for a session). What is shown is read again
// when this workspace is shown, and a message of an older change is not.
func TestOpenedElsewhere(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.workspace()
	w, out := f.press(w, "m")
	_, ok := screentest.Provider(out)
	require.True(t, ok)
	_, before := f.manager.Current()
	assert.Equal(t, before, w.(Model).session.generation)

	// an old message changes nothing
	w, _ = screentest.Drive(t, w, kit.ProviderMsg{Text: "old", Seq: before})
	assert.False(t, w.(Model).stale)

	// the providers are closed elsewhere
	require.NoError(t, f.manager.Close())
	_, after := f.manager.Current()
	w, _ = screentest.Drive(t, w, kit.ProviderMsg{Seq: after})
	assert.True(t, w.(Model).stale)
	assert.True(t, w.(Model).session.open, "nothing is read before the workspace is shown")
	w, msgs := screentest.Drive(t, w, kit.ShownMsg{})
	assert.False(t, w.(Model).stale)
	assert.False(t, w.(Model).session.open)
	assert.Equal(t, after, w.(Model).session.generation)
	text, ok := screentest.Provider(msgs)
	require.True(t, ok)
	assert.Empty(t, text)

	// shown again, nothing is read
	_, msgs = screentest.Drive(t, w, kit.ShownMsg{})
	_, ok = screentest.Provider(msgs)
	assert.False(t, ok)
}

func TestHeader(t *testing.T) {
	t.Parallel()
	assert.Empty(t, Header(nil))
	assert.Equal(t, "inmem (inmem, local)", Header([]provider.Info{{
		Ref:     provider.Ref{Manufacturer: "inmem"},
		Type:    cryptoprov.ProviderTypeInMemory,
		Region:  cryptoprov.RegionLocal,
		Default: true,
	}}))
}

func TestMissingTokenGuidance(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	m := f.workspace().(Model)
	w, _ := m.changed(sessionMsg{
		seq: m.seq,
		err: errors.New("unable to load config: crypto11: could not find PKCS#11 token"),
	})
	width, height := kit.BodySize(80, 24)
	lines := strings.Split(tuitest.Plain(w.View(width, height)), "\n")
	require.LessOrEqual(t, len(lines), height)
	assert.Contains(t, lines, "   export SOFTHSM2_CONF=~/.xpkitui/softhsm2pqc/softhsm2.conf")
	w, _ = m.changed(sessionMsg{
		seq: m.seq,
		err: errors.New("initialize PKCS#11 library: /lib/libsofthsm2.so: pkcs11: CKR_GENERAL_ERROR"),
	})
	assert.Contains(t, w.View(width, height), "SoftHSM could not initialize")
	w, _ = w.(Model).changed(sessionMsg{seq: m.seq})
	assert.NotContains(t, w.View(width, height), "SOFTHSM2_CONF")
}

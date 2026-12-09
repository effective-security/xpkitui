package keys

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// The size the workspace is drawn at: wide, so that no path of a
// temporary folder is cut.
const (
	viewWidth  = 130
	viewHeight = 30
)

// clock is the time of the tests.
var clock = time.Date(2026, 12, 8, 12, 4, 5, 0, time.UTC)

// pem is the body of a PEM block, which differs from key to key, and
// created the time a key was made at.
var (
	pem     = regexp.MustCompile(`(?m)^(\s+)[A-Za-z0-9+/=]{16,}$\n`)
	created = regexp.MustCompile(`Created     \S+`)
)

// fixture is a workspace over the providers of a manager.
type fixture struct {
	t       *testing.T
	dir     string
	store   *state.Store
	hsm     *providertest.HSM
	manager *provider.Manager
	runner  *ops.Runner
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	f := &fixture{
		t:     t,
		dir:   dir,
		store: state.New(filepath.Join(dir, "state.yaml")),
		hsm:   &providertest.HSM{},
	}
	f.manager = provider.New(provider.Options{Loaders: f.hsm.Loaders()})
	f.runner = ops.New(f.manager, ops.Options{Now: func() time.Time { return clock }})
	t.Cleanup(func() { _ = f.manager.Close() })
	return f
}

// open opens a configuration, as the Providers workspace does.
func (f *fixture) open(src provider.Source) {
	f.t.Helper()
	ctx := context.Background()
	plan, err := f.manager.Inspect(ctx, src)
	require.NoError(f.t, err)
	_, err = f.manager.Open(ctx, plan, plan.Confirm())
	require.NoError(f.t, err)
}

// memory opens the provider that keeps its keys in memory.
func (f *fixture) memory() {
	f.t.Helper()
	f.open(provider.Source{Config: provider.InMemory})
}

// token opens a token that needs no module, and returns the path of its
// configuration.
func (f *fixture) token(model string) string {
	f.t.Helper()
	module, err := providertest.WriteModule(f.dir)
	require.NoError(f.t, err)
	config, err := providertest.WriteConfig(f.dir, module, model)
	require.NoError(f.t, err)
	return config
}

// workspace returns the workspace at the size of the tests, told that
// the providers have changed and that it is shown.
func (f *fixture) workspace() kit.Workspace {
	f.t.Helper()
	m := New(kit.NewTheme(false), Options{
		Store:   f.store,
		Manager: f.manager,
		Runner:  f.runner,
		Dir:     f.dir,
	})
	w, _ := screentest.Drive(f.t, m,
		tea.WindowSizeMsg{Width: viewWidth, Height: viewHeight},
		kit.ProviderMsg{},
		kit.ShownMsg{},
	)
	return w
}

// view is the workspace as the operator reads it, without what differs
// from run to run: the folder of the test, the IDs of the keys and the
// public keys.
func (f *fixture) view(w kit.Workspace) string {
	text := tuitest.Plain(w.View(viewWidth, viewHeight))
	text = strings.ReplaceAll(text, f.dir, "<dir>")
	m := w.(Model)
	ids := make([]string, 0, len(m.keys)+2)
	for _, k := range m.keys {
		ids = append(ids, k.ID)
	}
	if m.detail != nil {
		ids = append(ids, m.detail.Key.ID)
	}
	if m.result != nil {
		ids = append(ids, m.result.KeyID)
	}
	for _, id := range ids {
		if id == "" {
			continue
		}
		// of the width of the ID: the columns stay where they are
		text = strings.ReplaceAll(text, id, "<id>"+strings.Repeat("-", max(len(id)-len("<id>"), 0)))
		if cut := 19; len(id) > cut {
			text = strings.ReplaceAll(text, id[:cut]+"~", "<id>"+strings.Repeat("-", cut-len("<id>"))+"~")
		}
	}
	text = created.ReplaceAllString(text, "Created     <time>")
	return pem.ReplaceAllString(text, "")
}

// ceremony opens a token that needs no PIN as the default provider.
func (f *fixture) ceremony() {
	f.t.Helper()
	f.open(provider.Source{Config: f.token("ceremony")})
}

// key makes a signing key in a provider without the form, and returns its
// ID. The zero ref is the default provider.
func (f *fixture) key(ref provider.Ref, label string) string {
	f.t.Helper()
	purpose, err := ops.ParsePurpose(purposeSign)
	require.NoError(f.t, err)
	res, err := f.runner.GenerateKey(context.Background(), &ops.GenerateKeyRequest{
		Provider: ref,
		Label:    label,
		Algo:     certutil.KeyTypeECDSA,
		Size:     256,
		Purpose:  purpose,
	})
	require.NoError(f.t, err)
	return res.KeyID
}

// labels are the labels of the keys on the screen, in their order.
func labels(w kit.Workspace) []string {
	var out []string
	for _, k := range w.(Model).keys {
		out = append(out, k.Label)
	}
	return out
}

// The places of the fields in the form of the filter.
const (
	placePrefix = iota
	placeLabel
	placeTypes
	placeUsage
	placeStates
	placeTags
	placeLimit
	placeToken
)

// filterField opens the form of the filter and goes to the field at a
// place.
func (f *fixture) filterField(w kit.Workspace, place int) kit.Workspace {
	f.t.Helper()
	w, _ = f.press(w, "f")
	require.Equal(f.t, stageFilter, stageOf(w))
	for range place {
		w, _ = f.press(w, "enter")
	}
	return w
}

// review leaves the fields that are left of a form, to its review page.
func (f *fixture) review(w kit.Workspace, fields int) kit.Workspace {
	f.t.Helper()
	for range fields {
		w, _ = f.press(w, "enter")
	}
	return w
}

// press gives keys to the workspace, each when the one before has had
// its effect, and returns what the workspace told the root model.
func (f *fixture) press(w kit.Workspace, names ...string) (kit.Workspace, []tea.Msg) {
	f.t.Helper()
	return screentest.Drive(f.t, w, screentest.Keys(names...)...)
}

// typed gives a text to the workspace as key presses.
func (f *fixture) typed(w kit.Workspace, text string) kit.Workspace {
	f.t.Helper()
	w, _ = screentest.Drive(f.t, w, tuitest.Text(text)...)
	return w
}

// generate fills the form of a new key and confirms it: the label, the
// algorithm and the size by the number of times down is pressed, and the
// name of the output file in the folder of the test.
func (f *fixture) generate(w kit.Workspace, label string, algo, size int, file string) (kit.Workspace, []tea.Msg) {
	f.t.Helper()
	w, _ = f.press(w, "g")
	require.Equal(f.t, stageGenerate, stageOf(w))
	w = f.typed(w, label)
	w, _ = f.press(w, "enter")
	for range algo {
		w, _ = f.press(w, "down")
	}
	w, _ = f.press(w, "enter")
	for range size {
		w, _ = f.press(w, "down")
	}
	// size, purpose, key store; the folder is the one in use
	w, _ = f.press(w, "enter", "enter", "enter", "tab")
	w = f.typed(w, file)
	// the name, what happens to a file that exists
	w, _ = f.press(w, "enter", "enter")
	return f.press(w, "enter")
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

// TestGenerateInMemory generates a key in the provider that keeps its
// keys in memory, reads it and asks before it is destroyed.
func TestGenerateInMemory(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.store.Select(state.KindOutput, f.dir)
	f.memory()
	w := f.workspace()
	assert.Contains(t, f.view(w), "No key passes the filter.")

	w, out := f.generate(w, "root", 1, 0, "root.key")
	notices, failed := screentest.Notices(out)
	assert.Empty(t, notices)
	assert.False(t, failed)
	require.Equal(t, stageResult, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "The key was generated")
	assert.Contains(t, view, "Written     "+filepath.Join("<dir>", "root.key"))
	assert.Contains(t, view, "-----BEGIN PUBLIC KEY-----")
	stat, err := os.Stat(filepath.Join(f.dir, "root.key"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), stat.Mode().Perm())

	w, _ = f.press(w, "enter")
	require.Equal(t, stageList, stageOf(w))
	require.Len(t, w.(Model).keys, 1)
	assert.Contains(t, f.view(w), "ECDSA    256    sign          enabled")
	assert.Contains(t, strings.Join(helps(w.Keys()), ","), "d destroy")

	w, _ = f.press(w, "enter")
	require.Equal(t, stageDetail, stageOf(w))
	assert.Contains(t, f.view(w), "Public key  not read: p reads it")
	w, _ = f.press(w, "p")
	assert.Contains(t, f.view(w), "-----BEGIN PUBLIC KEY-----")

	w, _ = f.press(w, "d")
	require.Equal(t, stageDestroy, stageOf(w))
	assert.True(t, w.(kit.Typist).Typing())
	assert.Contains(t, f.view(w), "Destroy this key?")
}

// TestGenerateEveryAlgorithm makes a key of each algorithm in the provider
// that keeps its keys in memory, with the form: the list has its type and
// its size, and its file has the key.
func TestGenerateEveryAlgorithm(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		algo string
		// downs is how many times down is pressed in the list of the
		// algorithms, and in the list of the sizes
		downs, size int
		row         string
	}{
		{certutil.KeyTypeRSA, 0, 1, "RSA      2048   sign          enabled"},
		{certutil.KeyTypeECDSA, 1, 2, "ECDSA    521    sign          enabled"},
		{certutil.KeyTypeMLDSA, 2, 0, "ML-DSA   65     sign          enabled"},
	} {
		t.Run(tc.algo, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.store.Select(state.KindOutput, f.dir)
			f.memory()
			w := f.workspace()

			w, out := f.generate(w, "key", tc.downs, tc.size, "key.pem")
			notices, _ := screentest.Notices(out)
			require.Empty(t, notices)
			require.Equal(t, stageResult, stageOf(w))
			view := f.view(w)
			// the provider has the key for the run; what lasts is the file
			assert.Contains(t, view, "Kept in     a file, in plain: no token has the key")
			assert.Contains(t, view, "Written     "+filepath.Join("<dir>", "key.pem"))
			assert.Contains(t, view, "-----BEGIN PUBLIC KEY-----")
			stat, err := os.Stat(filepath.Join(f.dir, "key.pem"))
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), stat.Mode().Perm())

			w, _ = f.press(w, "enter")
			require.Equal(t, []string{"key"}, labels(w))
			assert.Contains(t, f.view(w), tc.row)
			assert.Equal(t, tc.algo, f.store.Choice(state.ChoiceKeyAlgo))

			// the description, and the key destroyed by its label
			w, _ = f.press(w, "enter", "p")
			assert.Contains(t, f.view(w), "Type        "+strings.Join(strings.Fields(tc.row)[:2], " "))
			assert.Contains(t, f.view(w), "Public key  -----BEGIN PUBLIC KEY-----")
			w, _ = f.press(w, "d")
			w = f.typed(w, "key")
			w, out = f.press(w, "enter")
			notices, failed := screentest.Notices(out)
			assert.Equal(t, []string{"Key key: destroyed"}, notices)
			assert.False(t, failed)
			assert.Empty(t, labels(w))
		})
	}
}

package keys

import (
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// fiveKeys are the labels of the keys of a test, in the order they are
// made and listed.
var fiveKeys = []string{"ca_root", "ca_issuing", "tls_a", "tls_b", "ocsp"}

// TestNoProvider checks the workspace before a provider is open: it says
// where one is opened, and no key reads anything.
func TestNoProvider(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.workspace()
	assert.Equal(t, "Keys", w.Title())
	assert.Nil(t, w.Init())
	assert.Contains(t, f.view(w), "No provider is open.")
	assert.Contains(t, f.view(w), "Open Providers to connect")
	assert.Nil(t, w.Keys())
	assert.False(t, w.(kit.Typist).Typing())
	assert.False(t, w.(kit.Modal).Modal())

	for _, name := range []string{"g", "f", "/", "r"} {
		next, out := f.press(w, name)
		notices, failed := screentest.Notices(out)
		assert.Equal(t, []string{noProviderText}, notices, name)
		assert.False(t, failed, name)
		assert.Equal(t, stageList, stageOf(next), name)
	}
	for _, name := range []string{"enter", "d", "n", "b", "s", "up", "down", "pgup", "pgdown", "home", "end", "esc"} {
		next, out := f.press(w, name)
		assert.Empty(t, out, name)
		assert.Equal(t, w, next, name)
	}
}

// TestList checks the list of the keys of a token: the rows, the cursor
// and the keys of the footer.
func TestList(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ceremony()
	// nothing is read before the workspace is shown
	hidden, _ := screentest.Drive(t, New(kit.NewTheme(false), Options{Store: f.store, Manager: f.manager, Runner: f.runner}),
		tea.WindowSizeMsg{Width: viewWidth, Height: viewHeight},
		kit.ProviderMsg{},
	)
	assert.Contains(t, f.view(hidden), "The keys are not listed yet. r lists them.")
	assert.Equal(t, []string{"g generate", "/ label", "f filter", "r reload"}, helps(hidden.Keys()))

	// If the operator switched to Keys during connect, no second
	// ShownMsg will arrive to trigger the first listing.
	visible, _ := screentest.Drive(t, hidden, kit.ProviderMsg{Active: true})
	assert.Contains(t, f.view(visible), "Page 1, 0 keys.")

	// an empty token
	w := f.workspace()
	assert.Contains(t, f.view(w), "No key passes the filter.")
	assert.Contains(t, f.view(w), "Page 1, 0 keys.")
	// the workspace is shown again: what it has is not read again
	again, out := screentest.Drive(t, w, kit.ShownMsg{})
	assert.Empty(t, out)
	assert.Equal(t, w.(Model).seq, again.(Model).seq)

	for _, label := range fiveKeys {
		f.key(provider.Ref{}, label)
	}
	w, _ = f.press(w, "r")
	assert.Equal(t, fiveKeys, labels(w))
	tuitest.Golden(t, "list", f.view(w))
	assert.Equal(t, []string{"enter details", "g generate", "d destroy", "/ label", "f filter", "r reload", "up/down move"}, helps(w.Keys()))

	// the cursor stays in the list
	rows := kit.Table{}.PageSize(w.(Model).tableHeight(viewHeight))
	require.Greater(t, rows, len(fiveKeys))
	for _, step := range []struct {
		key  string
		want int
	}{
		{"up", 0},
		{"down", 1},
		{"down", 2},
		{"end", 4},
		{"down", 4},
		{"home", 0},
		{"pgdown", 4},
		{"pgup", 0},
	} {
		w, _ = f.press(w, step.key)
		assert.Equal(t, step.want, w.(Model).cursor, step.key)
	}
	w, _ = f.press(w, "down", "down")
	assert.Contains(t, f.view(w), " > <id>---------------~  tls_a")

	// the cursor is where it was after the list was read again, and not
	// after the end of a list that became shorter
	w, _ = f.press(w, "end", "r")
	assert.Equal(t, 4, w.(Model).cursor)
	id := w.(Model).keys[4].ID
	_, err := f.runner.DestroyKey(t.Context(), &ops.DestroyKeyRequest{ID: id, Confirm: "ocsp"})
	require.NoError(t, err)
	w, _ = f.press(w, "r")
	assert.Equal(t, 3, w.(Model).cursor)
	assert.Equal(t, fiveKeys[:4], labels(w))
}

// TestPages checks a list that is read page by page.
func TestPages(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ceremony()
	for _, label := range fiveKeys {
		f.key(provider.Ref{}, label)
	}
	w := f.workspace()

	// two keys on a page
	w = f.filterField(w, placeLimit)
	assert.True(t, w.(kit.Modal).Modal(), "tab is a key of the form")
	assert.True(t, w.(kit.Typist).Typing())
	w = f.typed(w, "2")
	w = f.review(w, 1)
	tuitest.Golden(t, "filter_review", f.view(w))
	w, out := f.press(w, "enter")
	assert.Empty(t, out)
	require.Equal(t, stageList, stageOf(w))
	assert.Equal(t, fiveKeys[:2], labels(w))
	assert.Contains(t, f.view(w), "Page 1, 2 keys. n reads the next page.")
	assert.Contains(t, helps(w.Keys()), "n next page")
	assert.NotContains(t, helps(w.Keys()), "b page before")

	// there is no page before the first
	same, _ := f.press(w, "b")
	assert.Equal(t, w.(Model).seq, same.(Model).seq)

	w, _ = f.press(w, "down", "n")
	assert.Equal(t, fiveKeys[2:4], labels(w))
	assert.Zero(t, w.(Model).cursor, "the cursor is at the top of another page")
	assert.Contains(t, f.view(w), "Page 2, 2 keys. n reads the next page.")
	assert.Contains(t, helps(w.Keys()), "b page before")

	// the page is read again, not the first
	w, _ = f.press(w, "down", "r")
	assert.Equal(t, fiveKeys[2:4], labels(w))
	assert.Equal(t, 1, w.(Model).cursor)

	w, _ = f.press(w, "n")
	assert.Equal(t, fiveKeys[4:], labels(w))
	assert.Contains(t, f.view(w), "Page 3, 1 keys.")
	assert.NotContains(t, helps(w.Keys()), "n next page")
	assert.NotContains(t, helps(w.Keys()), "up/down move")
	// and none after the last
	same, _ = f.press(w, "n")
	assert.Equal(t, w.(Model).seq, same.(Model).seq)

	w, _ = f.press(w, "b", "b")
	assert.Equal(t, fiveKeys[:2], labels(w))
	assert.Equal(t, 0, w.(Model).page)

	// the form has the filter in use, and another filter starts at the
	// first page
	w, _ = f.press(w, "n")
	w = f.filterField(w, placeLimit)
	w, _ = f.press(w, "backspace")
	w = f.typed(w, "3")
	w = f.review(w, 1)
	assert.Contains(t, f.view(w), "Keys on a page        3")
	w, _ = f.press(w, "enter")
	assert.Equal(t, fiveKeys[:3], labels(w))
	assert.Equal(t, 0, w.(Model).page)
}

// TestFilterForm checks the filters of the form, what it refuses, and
// that leaving it changes nothing.
func TestFilterForm(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ceremony()
	for _, label := range fiveKeys {
		f.key(provider.Ref{}, label)
	}
	w := f.workspace()

	// one label
	w = f.filterField(w, placeLabel)
	w = f.typed(w, "ocsp")
	w = f.review(w, placeLimit-placeLabel+1)
	assert.Contains(t, f.view(w), "Label is exactly      ocsp")
	w, _ = f.press(w, "enter")
	assert.Equal(t, []string{"ocsp"}, labels(w))
	assert.Contains(t, f.view(w), "Filter type=RSA,ECDSA,ML-DSA state=enabled,disabled label=ocsp")

	// a type no key has, and keys for encryption
	w = f.filterField(w, placeLabel)
	w, _ = f.press(w, "backspace", "backspace", "backspace", "backspace", "enter", "down", "enter", "down", "down")
	w = f.review(w, placeLimit-placeUsage+1)
	view := f.view(w)
	assert.Contains(t, view, "Label is exactly      (none)")
	assert.Contains(t, view, "Key type              RSA")
	assert.Contains(t, view, "Usage                 encrypt")
	w, _ = f.press(w, "enter")
	assert.Empty(t, labels(w))
	assert.Contains(t, f.view(w), "Filter type=RSA state=enabled,disabled usage=encrypt")
	assert.Contains(t, f.view(w), "No key passes the filter.")
	assert.Equal(t, []string{"g generate", "/ label", "f filter", "r reload"}, helps(w.Keys()))

	// a value the listing refuses is refused by the form: nothing is
	// listed
	before := w.(Model).seq
	w = f.filterField(w, placeTags)
	w = f.typed(w, "owner")
	w = f.review(w, placeLimit-placeTags+1)
	assert.Contains(t, f.view(w), `a tag is written name=value: "owner"`)
	w, _ = f.press(w, "enter")
	assert.Equal(t, stageFilter, stageOf(w))
	assert.Equal(t, before, w.(Model).seq)

	// esc goes back to the fields, and esc again leaves the form
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageFilter, stageOf(w))
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageList, stageOf(w))
	assert.Equal(t, before, w.(Model).seq, "the filter in use stays")
	assert.Contains(t, f.view(w), "Filter type=RSA state=enabled,disabled usage=encrypt")
	assert.False(t, w.(kit.Modal).Modal())

	// the form follows the size of the screen
	w, _ = f.press(w, "f")
	w, _ = screentest.Drive(t, w, tea.WindowSizeMsg{Width: 90, Height: 20})
	assert.Equal(t, 90, w.(Model).width)
	assert.Equal(t, stageFilter, stageOf(w))
}

// TestPrefix checks the line in which the start of a label is typed.
func TestPrefix(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ceremony()
	for _, label := range fiveKeys {
		f.key(provider.Ref{}, label)
	}
	w := f.workspace()

	w, _ = f.press(w, "/")
	require.Equal(t, stagePrefix, stageOf(w))
	assert.True(t, w.(kit.Typist).Typing(), "a digit and a question mark are text")
	assert.False(t, w.(kit.Modal).Modal())
	assert.Equal(t, []string{"enter list", "esc cancel"}, helps(w.Keys()))
	w = f.typed(w, "tlx?2")
	w, _ = f.press(w, "backspace", "backspace", "backspace", "tab", "up")
	assert.Contains(t, f.view(w), " Label starts with tl_")
	// what is pasted is text of one line
	w, _ = screentest.Drive(t, w, tea.PasteMsg{Content: "s\x1b[2J\n_"})
	assert.Equal(t, "tls[2J_", w.(Model).typed)
	w, _ = f.press(w, "backspace", "backspace", "backspace", "backspace")
	w = f.typed(w, "_")

	// esc leaves the filter as it is
	left, _ := f.press(w, "esc")
	assert.Equal(t, stageList, stageOf(left))
	assert.Equal(t, fiveKeys, labels(left))
	assert.Empty(t, left.(Model).filter.Prefix)

	w, _ = f.press(w, "enter")
	require.Equal(t, stageList, stageOf(w))
	assert.Equal(t, []string{"tls_a", "tls_b"}, labels(w))
	assert.Contains(t, f.view(w), "Filter type=RSA,ECDSA,ML-DSA state=enabled,disabled prefix=tls_")

	// the line starts with the filter in use, and the form has it too
	w, _ = f.press(w, "/")
	assert.Contains(t, f.view(w), " Label starts with tls__")
	for range len("tls_") + 1 {
		// one more than there is to erase
		w, _ = f.press(w, "backspace")
	}
	w, _ = f.press(w, "enter")
	assert.Equal(t, fiveKeys, labels(w))

	w, _ = f.press(w, "/")
	w = f.typed(w, "ca_")
	w, _ = f.press(w, "enter", "f")
	w = f.review(w, placeLimit+1)
	assert.Contains(t, f.view(w), "Label starts with     ca_")

	// nothing is typed into a line that is not shown
	w, _ = f.press(w, "esc", "esc")
	require.Equal(t, stageList, stageOf(w))
	before := w.(Model).typed
	w, _ = screentest.Drive(t, w, tea.PasteMsg{Content: "pasted"})
	assert.Equal(t, before, w.(Model).typed)
}

// TestSeveralProviders checks a session with two providers: one is
// shown, and a key goes to the next.
func TestSeveralProviders(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.open(provider.Source{Config: f.token("ceremony"), Additional: []string{f.token("backup")}})
	infos := f.manager.Session().Providers()
	require.Len(t, infos, 2)
	f.key(infos[0].Ref, "ca_root")
	f.key(infos[1].Ref, "copy_of_root")

	w := f.workspace()
	assert.Contains(t, f.view(w), " Provider SoftHSM/ceremony (pkcs11) 1/2   Token ceremony (serial 0001)")
	assert.Equal(t, []string{"ca_root"}, labels(w))
	assert.Contains(t, helps(w.Keys()), "s next provider")

	// a filter stays, the token of the provider before does not
	w, _ = f.press(w, "/")
	w = f.typed(w, "c")
	w, _ = f.press(w, "enter")
	m := w.(Model)
	m.filter.Token = ops.TokenRef{Label: "ceremony"}
	w, _ = f.press(m, "s")
	assert.Contains(t, f.view(w), " Provider SoftHSM/backup (pkcs11) 2/2   Token backup (serial 0001)")
	assert.Equal(t, []string{"copy_of_root"}, labels(w))
	assert.Equal(t, "c", w.(Model).filter.Prefix)
	assert.Zero(t, w.(Model).filter.Token)

	// a new key is made in the provider that is shown
	w, _ = f.press(w, "g")
	assert.Contains(t, f.view(w), "Generate a key")
	w, _ = f.press(w, "esc")
	assert.Equal(t, infos[1].Ref, w.(Model).ref())

	// after the last comes the first
	w, _ = f.press(w, "s")
	assert.Contains(t, f.view(w), " Provider SoftHSM/ceremony (pkcs11) 1/2")
	assert.Equal(t, []string{"ca_root"}, labels(w))

	// the folder of the run is the start of the browser of the form
	w, _ = screentest.Drive(t, w, kit.WorkDirMsg{Dir: "/work"})
	assert.Equal(t, "/work", w.(Model).base)

	// the providers are closed: nothing of them is left on the screen
	require.NoError(t, f.manager.Close())
	w, _ = screentest.Drive(t, w, kit.ProviderMsg{})
	assert.Contains(t, f.view(w), "No provider is open.")
	assert.Empty(t, labels(w))
	assert.Zero(t, w.(Model).ref())
	assert.Nil(t, w.Keys())
}

// TestOneProvider checks that the key of the next provider does nothing
// when there is one.
func TestOneProvider(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	w := f.workspace()
	assert.Contains(t, f.view(w), " Provider inmem (inmem)\n")
	assert.NotContains(t, helps(w.Keys()), "s next provider")
	next, out := f.press(w, "s")
	assert.Empty(t, out)
	assert.Equal(t, w.(Model).seq, next.(Model).seq)
}

// TestTokens checks a module with several tokens: the form of the filter
// offers them, and the listing is of the one that is picked.
func TestTokens(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.hsm.Tokens = []cryptoprov.TokenInfo{
		{
			SlotID:  1,
			Label:   "ceremony",
			Serial:  "0001",
			Current: true,
		},
		{
			SlotID: 2,
			Serial: "0002",
		},
		{
			SlotID: 3,
		},
	}
	f.ceremony()
	f.key(provider.Ref{}, "ca_root")
	w := f.workspace()
	require.Len(t, w.(Model).tokens, 3)

	w = f.filterField(w, placeToken)
	view := f.view(w)
	assert.Contains(t, view, "> the token of the configuration")
	assert.Contains(t, view, "ceremony (serial 0001)")
	assert.Contains(t, view, "slot 2 (serial 0002)")
	assert.Contains(t, view, "slot 3")
	w, _ = f.press(w, "down", "down")
	w = f.review(w, 1)
	assert.Contains(t, f.view(w), "Token                 slot 2 (serial 0002)")
	w, out := f.press(w, "enter")
	require.Equal(t, stageList, stageOf(w))
	assert.Equal(t, ops.TokenRef{Serial: "0002"}, w.(Model).filter.Token)
	notices, failed := screentest.Notices(out)
	assert.Empty(t, notices)
	assert.False(t, failed)
	assert.Contains(t, f.view(w), " Provider SoftHSM/ceremony (pkcs11)   Token slot 2 (serial 0002)")
	assert.Equal(t, []string{"ca_root"}, labels(w), "the module of the test has one store for every slot")

	// other providers: the token is not one of theirs
	w, _ = screentest.Drive(t, w, kit.ProviderMsg{}, kit.ShownMsg{})
	assert.Zero(t, w.(Model).filter.Token)
	assert.NotContains(t, w.(Model).values, fieldToken)
	assert.Equal(t, []string{"ca_root"}, labels(w))
	assert.Contains(t, f.view(w), "Token ceremony (serial 0001)")
}

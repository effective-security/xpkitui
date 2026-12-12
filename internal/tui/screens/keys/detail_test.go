package keys

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// evil is text a token or a file could carry: an escape sequence that
// clears the screen, a line feed and a character that turns the direction
// of the text.
const evil = "evil\x1b[2J\nline" + "\U0000202e"

// drawsNothing fails when text has a character of evil that would draw.
func drawsNothing(t *testing.T, text string) {
	t.Helper()
	assert.NotContains(t, text, "\x1b[2J")
	assert.NotContains(t, text, "\U0000202e")
	assert.Contains(t, tuitest.Plain(text), `evil\x1b[2J`)
}

// TestDetail checks the description of a key: what is read when it is
// asked for, and the lines that scroll.
func TestDetail(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ceremony()
	f.key(provider.Ref{}, "ca_root")
	w := f.workspace()

	w, out := f.press(w, "enter")
	assert.Empty(t, out)
	require.Equal(t, stageDetail, stageOf(w))
	tuitest.Golden(t, "detail", f.view(w))
	assert.Equal(t, []string{"p public key", "t tags", "d destroy", "esc back", "up/down move", "pgup/pgdn scroll"}, helps(w.Keys()))
	assert.False(t, w.(kit.Typist).Typing())

	// the tags and the public key are read when they are asked for, and
	// one stays when the other is read
	w, _ = f.press(w, "t")
	view := f.view(w)
	assert.Contains(t, view, "Tags        (none)")
	assert.Contains(t, view, "Public key  not read: p reads it")
	w, _ = f.press(w, "p")
	view = f.view(w)
	assert.Contains(t, view, "Tags        (none)")
	assert.Contains(t, view, "Public key  -----BEGIN PUBLIC KEY-----")

	// a body that is too small for the description scrolls
	w, _ = screentest.Drive(t, w, tea.WindowSizeMsg{Width: viewWidth, Height: 12})
	m := w.(Model)
	all, window := len(m.lines(viewWidth)), m.window(12)
	require.Greater(t, all, window)
	last := all - window
	assert.Contains(t, tuitest.Plain(w.View(viewWidth, 12)), "Lines 1 to 7 of ")
	for _, step := range []struct {
		key  string
		want int
	}{
		{"up", 0},
		{"down", 1},
		{"down", 2},
		{"pgdown", min(2+window, last)},
		{"end", last},
		{"down", last},
		{"pgup", max(last-window, 0)},
		{"home", 0},
		{"x", 0},
	} {
		w, _ = f.press(w, step.key)
		assert.Equal(t, step.want, w.(Model).scroll, step.key)
	}
	w, _ = f.press(w, "end")
	assert.Contains(t, tuitest.Plain(w.View(viewWidth, 12)), "-----END PUBLIC KEY-----")
	// what is read again leaves the lines where they are
	w, _ = f.press(w, "t")
	assert.Equal(t, last, w.(Model).scroll)

	w, _ = f.press(w, "esc")
	require.Equal(t, stageList, stageOf(w))
	assert.Nil(t, w.(Model).detail)

	// the next description starts at its top
	w, _ = f.press(w, "enter")
	assert.Zero(t, w.(Model).scroll)
	w, _ = f.press(w, "esc")

	// a key that is gone: the error is shown and the list stays
	_, err := f.runner.DestroyKey(context.Background(), &ops.DestroyKeyRequest{ID: w.(Model).keys[0].ID, Confirm: "ca_root"})
	require.NoError(t, err)
	w, out = f.press(w, "enter")
	notices, failed := screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	assert.Equal(t, stageList, stageOf(w))
	assert.Empty(t, w.(Model).busy)
}

// TestDestroy checks that a key is destroyed only after its label was
// typed, and that the comparison is not made on the screen.
func TestDestroy(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ceremony()
	for _, label := range fiveKeys {
		f.key(provider.Ref{}, label)
	}
	w := f.workspace()

	w, _ = f.press(w, "down", "d")
	require.Equal(t, stageDestroy, stageOf(w))
	tuitest.Golden(t, "destroy", f.view(w))
	assert.Equal(t, []string{"enter destroy", "esc keep the key"}, helps(w.Keys()))
	assert.True(t, w.(kit.Typist).Typing())

	// enter alone does nothing
	same, out := f.press(w, "enter")
	assert.Empty(t, out)
	assert.Equal(t, w.(Model).seq, same.(Model).seq)

	// another label: the operation refuses, and the question stays
	w = f.typed(w, "ca_root")
	w, out = f.press(w, "enter")
	notices, failed := screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	assert.Contains(t, notices[0], "the label of the key was not typed")
	require.Equal(t, stageDestroy, stageOf(w))
	assert.Contains(t, f.view(w), " > ca_root_")
	listed, err := f.runner.ListKeys(context.Background(), &ops.ListKeysRequest{})
	require.NoError(t, err)
	assert.Len(t, listed.Keys, len(fiveKeys), "no key was destroyed")

	// esc keeps the key, and what was typed is forgotten
	kept, _ := f.press(w, "esc")
	assert.Equal(t, stageList, stageOf(kept))
	assert.Empty(t, kept.(Model).typed)
	kept, _ = f.press(kept, "d")
	assert.Contains(t, f.view(kept), " > _")

	// the label of the key
	for range len("ca_root") {
		w, _ = f.press(w, "backspace")
	}
	w = f.typed(w, "ca_issuing")
	w, out = f.press(w, "enter")
	notices, failed = screentest.Notices(out)
	assert.Equal(t, []string{"Key ca_issuing: destroyed"}, notices)
	assert.False(t, failed)
	require.Equal(t, stageList, stageOf(w))
	assert.Equal(t, []string{"ca_root", "tls_a", "tls_b", "ocsp"}, labels(w))
	assert.Empty(t, w.(Model).typed)

	// from the description, esc goes back to it
	w, _ = f.press(w, "home", "enter", "d")
	require.Equal(t, stageDestroy, stageOf(w))
	assert.Contains(t, f.view(w), "Label       ca_root")
	w, _ = f.press(w, "esc")
	require.Equal(t, stageDetail, stageOf(w))
	w, _ = f.press(w, "d")
	w = f.typed(w, "ca_root")
	w, out = f.press(w, "enter")
	notices, _ = screentest.Notices(out)
	assert.Equal(t, []string{"Key ca_root: destroyed"}, notices)
	assert.Equal(t, stageList, stageOf(w))
	assert.Equal(t, []string{"tls_a", "tls_b", "ocsp"}, labels(w))

	// a key without a label is destroyed by its ID
	asked := w.(Model).ask(cryptoprov.KeyInfo{ID: "0a1b2c"})
	assert.Contains(t, f.view(asked), "Type the ID of the key to destroy it.")
}

// TestBusy checks the workspace while an operation runs, and what it does
// with a result that is late.
func TestBusy(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ceremony()
	f.key(provider.Ref{}, "ca_root")
	loaded := f.workspace().(Model)

	// the operation is started and has not returned
	next, cmd := loaded.Update(tuitest.Key("r"))
	busy := next.(Model)
	started := tuitest.Run(cmd)
	require.Len(t, started, 1)
	op := started[0].(kit.StartOperationMsg).Operation
	assert.Equal(t, opList, op.Title)
	assert.Equal(t, opList, busy.busy)
	assert.Contains(t, f.view(busy), "List the keys: in progress. esc cancels.")
	assert.Equal(t, []string{"esc cancel"}, helps(busy.Keys()))
	assert.Less(t, busy.tableHeight(viewHeight), loaded.tableHeight(viewHeight), "the line takes room from the table")
	assert.Less(t, busy.window(viewHeight), loaded.window(viewHeight))

	// no key starts another one
	for _, name := range []string{"r", "g", "f", "/", "enter", "d", "down"} {
		same, none := busy.Update(tuitest.Key(name))
		assert.Nil(t, none, name)
		assert.Equal(t, busy, same, name)
	}
	_, cancel := busy.Update(tuitest.Key("esc"))
	assert.Equal(t, []tea.Msg{kit.CancelOperationMsg{}}, tuitest.Run(cancel))
	// and nothing is pasted
	same, _ := busy.Update(tea.PasteMsg{Content: "text"})
	assert.Equal(t, busy, same)

	// the result of an operation before this one is dropped
	late := busy.seq - 1
	for _, msg := range []tea.Msg{
		listedMsg{seq: late, result: &ops.ListKeysResult{}},
		infoMsg{seq: late, result: &ops.KeyInfoResult{}},
		generatedMsg{seq: late, result: &ops.GenerateKeyResult{}},
		destroyedMsg{seq: late, result: &ops.DestroyKeyResult{}},
	} {
		same, none := busy.Update(msg)
		assert.Nil(t, none)
		assert.Equal(t, busy, same)
	}

	// the root model did not run it: the footer has the reason
	refused := op.Failed(kit.ErrBusy)
	next, cmd = busy.Update(refused)
	assert.Nil(t, cmd, "the reason is not said twice")
	assert.Empty(t, next.(Model).busy)
	assert.Contains(t, f.view(next), "The keys are not listed yet. r lists them.")

	// it failed
	next, cmd = busy.Update(listedMsg{seq: busy.seq, err: errors.New("token " + evil)})
	require.Len(t, tuitest.Run(cmd), 1)
	view := next.View(viewWidth, viewHeight)
	assert.Contains(t, tuitest.Plain(view), "The keys were not listed.")
	assert.Contains(t, tuitest.Plain(view), "r lists them again.")
	drawsNothing(t, view)
	assert.Empty(t, next.(Model).keys, "the rows of the list before are not left")

	// every operation tells the workspace when it was not run
	for name, start := range map[string]func() (Model, tea.Cmd){
		opInfo:     func() (Model, tea.Cmd) { return loaded.describe("id", true, true) },
		opGenerate: func() (Model, tea.Cmd) { return loaded.generate(ops.GenerateKeyRequest{}) },
		opDestroy:  func() (Model, tea.Cmd) { return loaded.destroy() },
	} {
		running, cmd := start()
		assert.Equal(t, name, running.busy)
		op := tuitest.Run(cmd)[0].(kit.StartOperationMsg).Operation
		assert.Equal(t, name, op.Title)
		next, cmd := running.Update(op.Failed(kit.ErrBusy))
		assert.Nil(t, cmd, name)
		assert.Empty(t, next.(Model).busy, name)
		assert.Equal(t, loaded.stage, next.(Model).stage, name)
	}

	// a message of another workspace does nothing
	same, cmd = loaded.Update(struct{}{})
	assert.Nil(t, cmd)
	assert.Equal(t, loaded, same)
}

// TestHostileText checks that what a token tells cannot draw: the fields
// of a key, of a token and of a provider, and an error.
func TestHostileText(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ceremony()
	m := f.workspace().(Model)
	m.infos = []provider.Info{
		{
			Ref:  provider.Ref{Manufacturer: evil, Model: evil},
			Type: cryptoprov.ProviderTypePKCS11,
		},
	}
	token := cryptoprov.TokenInfo{Label: evil, Serial: evil}
	key := cryptoprov.KeyInfo{
		ID:               evil,
		Name:             evil,
		Label:            evil,
		Type:             evil,
		Class:            evil,
		State:            cryptoprov.KeyState(evil),
		CurrentVersionID: evil,
		PublicKey:        evil,
		Meta:             map[string]string{evil: evil},
		Tags:             map[string]string{evil: evil, "a": "b"},
	}

	listed, _ := m.Update(listedMsg{seq: m.seq, result: &ops.ListKeysResult{Token: token, Keys: []cryptoprov.KeyInfo{key}}})
	drawsNothing(t, listed.View(viewWidth, viewHeight))

	// the line that is typed
	typing, _ := f.press(listed, "/")
	typing, _ = screentest.Drive(t, typing, tea.KeyPressMsg{Text: evil})
	assert.NotContains(t, typing.View(viewWidth, viewHeight), "\x1b[2J")
	assert.NotContains(t, typing.View(viewWidth, viewHeight), "\U0000202e")

	described, _ := listed.Update(infoMsg{
		seq:    m.seq,
		result: &ops.KeyInfoResult{Token: token, Key: key, URI: evil},
		public: true,
		tags:   true,
	})
	require.Equal(t, stageDetail, stageOf(described))
	view := described.View(viewWidth, 60)
	drawsNothing(t, view)
	plain := tuitest.Plain(view)
	for _, name := range []string{"Name", "Class", "Version", "Token", "URI", "Meta", "Tags", "Public key"} {
		assert.Contains(t, plain, "   "+name, name)
	}
	assert.Contains(t, plain, "a=b")

	asked, _ := f.press(described, "d")
	require.Equal(t, stageDestroy, stageOf(asked))
	drawsNothing(t, asked.View(viewWidth, viewHeight))

	// the key was made, and what followed failed
	generated, cmd := listed.Update(generatedMsg{
		seq: m.seq,
		result: &ops.GenerateKeyResult{
			KeyID:    evil,
			Label:    evil,
			Provider: provider.Ref{Manufacturer: evil, Model: evil},
			URI:      evil,
			Output:   evil,
			Public:   evil,
		},
		err: errors.New(evil),
	})
	require.Len(t, tuitest.Run(cmd), 1, "the error is in the footer too")
	require.Equal(t, stageResult, stageOf(generated))
	view = generated.View(viewWidth, 60)
	drawsNothing(t, view)
	assert.Contains(t, tuitest.Plain(view), "The key exists, and what followed failed.")
	assert.Contains(t, tuitest.Plain(view), "the URI of the key; only the owner of the file reads it")

	// a key without a size, and one of a provider without a model
	assert.Equal(t, "AES", keyType(cryptoprov.KeyInfo{Type: "AES"}))
	assert.Equal(t, "RSA 2048", keyType(cryptoprov.KeyInfo{Type: "RSA", Size: 2048}))
	assert.Equal(t, "256", keyType(cryptoprov.KeyInfo{Size: 256}))
}

// TestGenerateOnToken makes keys in a token: the token keeps them, and a
// file is written only when one is named.
func TestGenerateOnToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.ceremony()
	w := f.workspace()

	// ML-DSA, the size after the one that is offered first, no file: the
	// end of the label becomes the time and a random number
	w, out := f.generate(w, "issuing"+ops.LabelSuffix, 2, 1, "")
	assert.Empty(t, out)
	require.Equal(t, stageResult, stageOf(w))
	assert.Equal(t, []string{"enter back to the list", "up/down move", "pgup/pgdn scroll"}, helps(w.Keys()))
	view := tuitest.Plain(w.View(viewWidth, 60))
	assert.Contains(t, view, "Label       issuing_20261208120405_")
	assert.Contains(t, view, "Kept in     SoftHSM/ceremony")
	assert.Contains(t, view, "URI         pkcs11:manufacturer=SoftHSM;model=ceremony;serial=0001;token=ceremony;id=")
	assert.NotContains(t, view, "Written")
	assert.Contains(t, view, "-----END PUBLIC KEY-----")

	// the result scrolls, and enter or esc goes to the list with the key
	w, _ = f.press(w, "down")
	assert.Equal(t, 1, w.(Model).scroll)
	w, _ = f.press(w, "esc")
	require.Equal(t, stageList, stageOf(w))
	require.Len(t, w.(Model).keys, 1)
	assert.Contains(t, f.view(w), "ML-DSA   44     sign          enabled")

	// the choices are the start of the next form, in the next run too
	saved, err := state.Load(filepath.Join(f.dir, "state.yaml"))
	require.NoError(t, err)
	for choice, want := range map[state.Choice]string{
		state.ChoiceKeyAlgo:  "ML-DSA",
		state.ChoiceKeySize:  "44",
		state.ChoiceKeyUsage: purposeSign,
	} {
		assert.Equal(t, want, saved.Choice(choice), string(choice))
	}
	w, _ = f.press(w, "g")
	form := f.view(w)
	assert.Contains(t, form, "> ML-DSA")
	assert.Contains(t, form, "> ML-DSA-44")
	assert.True(t, w.(kit.Modal).Modal())
	assert.True(t, w.(kit.Typist).Typing(), "the label is typed")
	// esc leaves the form, and nothing is generated
	w, _ = f.press(w, "esc")
	require.Equal(t, stageList, stageOf(w))

	// an ECDSA key with the file that gets its URI. The folder is the one
	// in use
	f.store.Select(state.KindOutput, f.dir)
	file := func(w kit.Workspace, label string) kit.Workspace {
		w, _ = f.press(w, "g")
		w = f.typed(w, label)
		// the label, the algorithm, the size, the purpose, the key store;
		// tab leaves the folder
		w, _ = f.press(w, "enter", "enter", "enter", "enter", "enter", "tab")
		return f.typed(w, "key.uri")
	}
	w, _ = f.press(w, "g")
	w = f.typed(w, "first")
	// ECDSA comes before ML-DSA, and P-256 is its first size
	w, _ = f.press(w, "enter", "up", "enter", "up", "enter", "enter", "enter", "tab")
	w = f.typed(w, "key.uri")
	w, _ = f.press(w, "enter", "enter")
	review := f.view(w)
	assert.Contains(t, review, "Algorithm                 ECDSA")
	assert.Contains(t, review, "Size                      P-256")
	assert.Contains(t, review, filepath.Join("<dir>", "key.uri")+"  new")
	w, out = f.press(w, "enter")
	assert.Empty(t, out)
	require.Equal(t, stageResult, stageOf(w))
	view = f.view(w)
	assert.Contains(t, view, "Written     "+filepath.Join("<dir>", "key.uri"))
	assert.Contains(t, view, "the URI of the key; only the owner of the file reads it")
	content, err := os.ReadFile(filepath.Join(f.dir, "key.uri"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(content), "pkcs11:"), "the file has the URI, not the key")
	w, _ = f.press(w, "enter")
	assert.Contains(t, f.view(w), "ECDSA    256    sign          enabled")

	// the file exists and is kept: no key is made
	before := len(w.(Model).keys)
	w = file(w, "again")
	w, _ = f.press(w, "enter", "enter")
	w, out = f.press(w, "enter")
	notices, failed := screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	require.Equal(t, stageList, stageOf(w))
	w, _ = f.press(w, "r")
	assert.Len(t, w.(Model).keys, before)

	// it is replaced when the form says so
	w = file(w, "again")
	w, _ = f.press(w, "enter", "down", "enter")
	assert.Contains(t, f.view(w), "A file that exists        is replaced")
	w, out = f.press(w, "enter")
	assert.Empty(t, out)
	require.Equal(t, stageResult, stageOf(w))
	w, _ = f.press(w, "enter")
	assert.Len(t, w.(Model).keys, before+1)

	// a purpose the algorithm does not have is refused by the form:
	// nothing is started
	w, _ = f.press(w, "g")
	w = f.typed(w, "wrap")
	w, _ = f.press(w, "enter", "enter", "enter", "down", "enter", "enter", "tab", "enter", "enter")
	assert.Contains(t, f.view(w), "ECDSA keys are signing keys")
	started := w.(Model).seq
	w, _ = f.press(w, "enter")
	require.Equal(t, stageGenerate, stageOf(w))
	assert.Equal(t, started, w.(Model).seq)

	// esc goes back to the fields, which have what was filled in: an RSA
	// key of the size after the first
	w, _ = f.press(w, "esc", "enter", "up", "enter", "down", "enter", "enter", "enter", "tab", "enter", "enter")
	review = f.view(w)
	assert.Contains(t, review, "Label                     wrap")
	assert.Contains(t, review, "Algorithm                 RSA")
	assert.Contains(t, review, "Size                      2048 bits")
	assert.Contains(t, review, "Purpose                   encryption")
	w, out = f.press(w, "enter")
	assert.Empty(t, out)
	require.Equal(t, stageResult, stageOf(w))
	w, _ = f.press(w, "enter")
	assert.Contains(t, f.view(w), "wrap                                              RSA      2048   ")
}

// TestGeneratePlain makes a key that no provider keeps: it is in its file
// and not in the list.
func TestGeneratePlain(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.store.Select(state.KindOutput, f.dir)
	f.ceremony()
	w := f.workspace()

	w, _ = f.press(w, "g")
	w = f.typed(w, "offline")
	// the label, ECDSA, P-256, signing; a file in plain
	w, _ = f.press(w, "enter", "down", "enter", "enter", "enter", "down", "enter", "tab")
	// a file needs a name without a folder
	w = f.typed(w, "sub/offline.key")
	w, _ = f.press(w, "enter")
	assert.Contains(t, f.view(w), "a name, without a folder")
	for range len("sub/offline.key") {
		w, _ = f.press(w, "backspace")
	}
	// and a key in plain needs a file
	w, _ = f.press(w, "enter", "enter")
	assert.Contains(t, f.view(w), ops.ErrOutputRequired.Error())
	before := w.(Model).seq
	w, _ = f.press(w, "enter")
	require.Equal(t, stageGenerate, stageOf(w))
	assert.Equal(t, before, w.(Model).seq, "nothing was started")

	// back to the fields, which have what was filled in, to the name of
	// the file
	w, _ = f.press(w, "esc", "enter", "enter", "enter", "enter", "enter", "tab")
	w = f.typed(w, "offline.key")
	w, _ = f.press(w, "enter", "enter")
	review := f.view(w)
	assert.Contains(t, review, "Key store                 in a file, in plain")
	assert.Contains(t, review, filepath.Join("<dir>", "offline.key"))
	w, out := f.press(w, "enter")
	assert.Empty(t, out)
	require.Equal(t, stageResult, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "Kept in     a file, in plain: no token has the key")
	assert.Contains(t, view, "the private key, in plain; only the owner of the file reads it")
	assert.NotContains(t, view, "URI  ")
	stat, err := os.Stat(filepath.Join(f.dir, "offline.key"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), stat.Mode().Perm())

	w, _ = f.press(w, "enter")
	assert.Empty(t, w.(Model).keys, "no token has the key")
}

// TestGenerateInMemoryNeedsAFile checks that the form refuses a key of the
// provider that keeps its keys in memory when no file gets it.
func TestGenerateInMemoryNeedsAFile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	w := f.workspace()
	w, _ = f.generate(w, "lost", 1, 0, "")
	require.Equal(t, stageGenerate, stageOf(w), "the review page stays")
	assert.Contains(t, f.view(w), ops.ErrOutputRequired.Error())
	assert.Contains(t, f.view(w), "Key store                 in inmem")
}

// TestStateNotSaved checks that a state file that cannot be written does
// not stop a key from being made, and is said once.
func TestStateNotSaved(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	blocker := filepath.Join(f.dir, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	f.store = state.New(filepath.Join(blocker, state.FileName))
	f.ceremony()
	w := f.workspace()

	w, out := f.generate(w, "one", 1, 0, "")
	notices, failed := screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	assert.Contains(t, notices[0], "create state directory")
	require.Equal(t, stageResult, stageOf(w), "the key was made")
	w, _ = f.press(w, "enter")

	// the choices of the form hold for the run
	assert.Equal(t, "ECDSA", f.store.Choice(state.ChoiceKeyAlgo))
	w, _ = f.press(w, "g")
	w = f.typed(w, "two")
	w, _ = f.press(w, "enter", "enter", "enter", "enter", "enter", "tab", "enter", "enter")
	w, out = f.press(w, "enter")
	assert.Empty(t, out, "it is said once")
	require.Equal(t, stageResult, stageOf(w))
}

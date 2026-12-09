//go:build cgo && !xpki_without_pkcs11

package keys

import (
	"context"
	"testing"
	"uuid"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/testenv"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
)

// TestSoftHSM runs the workspace on the token of the SoftHSM fixture
// (make hsmconfig): a key is generated with the form, listed by the start
// of its label, described and destroyed. The key has a label of this run.
func TestSoftHSM(t *testing.T) {
	t.Parallel()
	config := testenv.RequireSoftHSM(t)
	f := newFixture(t)
	// the module of the fixture, not the one of the tests; the fixture
	// closes the manager it has at the end
	f.manager = provider.New(provider.Options{})
	f.runner = ops.New(f.manager, ops.Options{})
	f.open(provider.Source{Config: config})

	label := "xpkitui_keys_" + uuid.NewV4().String()[:8]
	t.Cleanup(func() {
		// what a failed test left behind
		ctx := context.Background()
		left, err := f.runner.ListKeys(ctx, &ops.ListKeysRequest{Prefix: label})
		if err != nil {
			return
		}
		for _, key := range left.Keys {
			_, _ = f.runner.DestroyKey(ctx, &ops.DestroyKeyRequest{ID: key.ID, Confirm: ops.Confirmation(&key)})
		}
	})

	// the token has the keys of other tests: only the ones of this run
	w := f.workspace()
	assert.Contains(t, f.view(w), "(pkcs11)")
	w, _ = f.press(w, "/")
	w = f.typed(w, label)
	w, out := f.press(w, "enter")
	assert.Empty(t, out)
	assert.Empty(t, labels(w))

	// ECDSA P-256; the token keeps the key, and no file is asked for
	w, out = f.generate(w, label, 1, 0, "")
	notices, _ := screentest.Notices(out)
	require.Empty(t, notices)
	require.Equal(t, stageResult, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "Label       "+label)
	assert.Contains(t, view, "URI         pkcs11:")
	assert.NotContains(t, view, "Written")
	assert.Contains(t, view, "-----BEGIN PUBLIC KEY-----")

	// the token has more objects than a page: the pages before the one
	// with the key have none, and are not shown
	w, _ = f.press(w, "enter")
	require.Equal(t, []string{label}, labels(w))
	assert.Contains(t, f.view(w), "ECDSA    256    sign          enabled")

	w, out = f.press(w, "enter", "p")
	assert.Empty(t, out)
	require.Equal(t, stageDetail, stageOf(w))
	view = f.view(w)
	assert.Contains(t, view, "Key "+label)
	assert.Contains(t, view, "URI         pkcs11:")
	assert.Contains(t, view, "Public key  -----BEGIN PUBLIC KEY-----")

	// another label destroys nothing
	w, _ = f.press(w, "d")
	w = f.typed(w, label+"x")
	w, out = f.press(w, "enter")
	_, failed := screentest.Notices(out)
	assert.True(t, failed)
	require.Equal(t, stageDestroy, stageOf(w))

	w, _ = f.press(w, "backspace")
	w, out = f.press(w, "enter")
	notices, failed = screentest.Notices(out)
	assert.Equal(t, []string{"Key " + label + ": destroyed"}, notices)
	assert.False(t, failed)
	require.Equal(t, stageList, stageOf(w))
	assert.Empty(t, labels(w))
}

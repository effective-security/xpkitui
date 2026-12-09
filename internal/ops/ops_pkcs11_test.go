//go:build cgo && !xpki_without_pkcs11

package ops

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"uuid"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/testenv"
)

// TestSoftHSMKeys makes, lists, describes and destroys keys on the token of
// the SoftHSM fixture (make hsmconfig). The keys have a label of this run
// and are destroyed at the end.
func TestSoftHSMKeys(t *testing.T) {
	t.Parallel()
	config := testenv.RequireSoftHSM(t)
	ctx := context.Background()

	m := provider.New(provider.Options{})
	plan, err := m.Inspect(ctx, provider.Source{Config: config})
	require.NoError(t, err)
	_, err = m.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, m.Close()) })
	r := New(m, Options{})

	prefix := "xpkitui_ops_" + uuid.NewV4().String()[:8] + "_"
	t.Cleanup(func() {
		// what a failed test left behind
		left, err := r.ListKeys(ctx, &ListKeysRequest{Prefix: prefix})
		if err != nil {
			return
		}
		for _, key := range left.Keys {
			_, _ = r.DestroyKey(ctx, &DestroyKeyRequest{ID: key.ID, Confirm: Confirmation(&key)})
		}
	})

	dir := t.TempDir()
	made := make(map[string]*GenerateKeyResult)
	for _, tc := range []struct {
		algo string
		size int
	}{
		{algo: certutil.KeyTypeECDSA, size: 256},
		{algo: certutil.KeyTypeRSA, size: 2048},
		{algo: certutil.KeyTypeMLDSA, size: 65},
	} {
		out := filepath.Join(dir, tc.algo+".uri")
		res, err := r.GenerateKey(ctx, &GenerateKeyRequest{
			Label:   prefix + tc.algo + LabelSuffix,
			Algo:    tc.algo,
			Size:    tc.size,
			Purpose: csr.SigningKey,
			Output:  out,
		})
		require.NoError(t, err, tc.algo)
		made[tc.algo] = res

		assert.True(t, strings.HasPrefix(res.Label, prefix+tc.algo+"_"), res.Label)
		assert.True(t, strings.HasPrefix(res.URI, "pkcs11:"), res.URI)
		assert.Contains(t, res.URI, "id="+res.KeyID)
		assert.False(t, res.Plain)
		assert.Contains(t, res.Public, publicPEM)
		assert.Equal(t, plan.Tokens[0].Manufacturer, res.Provider.Manufacturer)

		text, err := os.ReadFile(out)
		require.NoError(t, err)
		assert.Equal(t, res.URI, string(text))
		stat, err := os.Stat(out)
		require.NoError(t, err)
		assert.Equal(t, secretMode, stat.Mode().Perm())
	}

	listed, err := r.ListKeys(ctx, &ListKeysRequest{Prefix: prefix})
	require.NoError(t, err)
	require.Len(t, listed.Keys, 3)
	assert.True(t, listed.Token.Current)
	assert.Equal(t, plan.Tokens[0].TokenLabel, listed.Token.Label)
	for _, key := range listed.Keys {
		want := made[key.Type]
		require.NotNil(t, want, key.Type)
		assert.Equal(t, want.KeyID, key.ID)
		assert.Equal(t, want.Label, key.Label)
		assert.Equal(t, cryptoprov.KeyUsageSign, key.Usage)
		assert.Equal(t, cryptoprov.KeyStateEnabled, key.State)
	}

	// the token by its label, and one type, a page at a time
	one, err := r.ListKeys(ctx, &ListKeysRequest{
		Token:    TokenRef{Label: listed.Token.Label, Serial: listed.Token.Serial},
		Prefix:   prefix,
		PageSize: 2,
	})
	require.NoError(t, err)
	assert.Len(t, one.Keys, 2)
	assert.NotEmpty(t, one.NextPageToken)
	typed, err := r.ListKeys(ctx, &ListKeysRequest{Prefix: prefix, Types: []string{"mldsa"}})
	require.NoError(t, err)
	require.Len(t, typed.Keys, 1)
	assert.Equal(t, 65, typed.Keys[0].Size)

	_, err = r.ListKeys(ctx, &ListKeysRequest{Token: TokenRef{Label: "no such token"}})
	assert.ErrorIs(t, err, ErrTokenNotFound)
	_, err = r.ListKeys(ctx, &ListKeysRequest{Tags: map[string]string{"env": "prod"}})
	assert.ErrorIs(t, err, cryptoprov.ErrNotSupported, "a token has no tags")

	ec := made[certutil.KeyTypeECDSA]
	info, err := r.KeyInfo(ctx, &KeyInfoRequest{ID: ec.KeyID, Public: true})
	require.NoError(t, err)
	assert.Equal(t, ec.URI, info.URI)
	assert.Equal(t, ec.Public, info.Key.PublicKey)
	assert.Equal(t, 256, info.Key.Size)

	_, err = r.DestroyKey(ctx, &DestroyKeyRequest{ID: ec.KeyID, Confirm: made[certutil.KeyTypeRSA].Label})
	require.ErrorIs(t, err, ErrNotConfirmed)
	gone, err := r.DestroyKey(ctx, &DestroyKeyRequest{ID: ec.KeyID, Confirm: ec.Label})
	require.NoError(t, err)
	assert.Equal(t, cryptoprov.KeyStateDestroyed, gone.State)
	_, err = r.KeyInfo(ctx, &KeyInfoRequest{ID: ec.KeyID})
	assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)

	listed, err = r.ListKeys(ctx, &ListKeysRequest{Prefix: prefix})
	require.NoError(t, err)
	assert.Len(t, listed.Keys, 2)
}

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

// TestSoftHSMReview makes a root on the token of the SoftHSM fixture and
// signs with its key: the review is the certificate that is signed, and
// needs the public key of the CA only. The key has a label of this run and
// is destroyed at the end. The test does not run in parallel with
// TestSoftHSMKeys: a listing of the token while another session makes a key
// on it can miss keys.
func TestSoftHSMReview(t *testing.T) {
	config := testenv.RequireSoftHSM(t)
	ctx := context.Background()

	m := provider.New(provider.Options{})
	plan, err := m.Inspect(ctx, provider.Source{Config: config})
	require.NoError(t, err)
	_, err = m.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, m.Close()) })
	r := New(m, Options{})

	prefix := "xpkitui_review_" + uuid.NewV4().String()[:8] + "_"
	t.Cleanup(func() {
		left, err := r.ListKeys(ctx, &ListKeysRequest{Prefix: prefix})
		if !assert.NoError(t, err) {
			return
		}
		assert.Len(t, left.Keys, 1, "the key of the root")
		for _, key := range left.Keys {
			_, err := r.DestroyKey(ctx, &DestroyKeyRequest{ID: key.ID, Confirm: Confirmation(&key)})
			assert.NoError(t, err)
		}
	})

	f := &reviewFiles{
		t:   t,
		r:   r,
		dir: t.TempDir(),
	}
	f.config = f.write("ca.yaml", reviewConfig)
	f.ca = filepath.Join(f.dir, "ca")
	root, err := r.ReviewRoot(ctx, &CreateRootRequest{
		CSRProfile: f.write("ca_profile.yaml", reviewCA),
		KeyLabel:   prefix + "ca" + LabelSuffix,
		CAConfig:   f.config,
		Profile:    "ca",
		Output:     f.ca,
	})
	require.NoError(t, err)
	assert.Empty(t, root.Warnings, "the key is on the token")
	made, err := r.CreateRoot(ctx, root.Request, approved(t, root.Request))
	require.NoError(t, err)
	keyURI, err := os.ReadFile(f.ca + ExtKey)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(keyURI), "pkcs11:"), "the file of the key has its URI")
	rootCert := certificate(t, made.CertificateFile)
	assert.Equal(t, root.Preview.Certificate.Subject, certInfo(rootCert).Subject)

	plain := f.request("plain", plainLeaf)
	for _, profile := range []string{"leaf", "ca"} {
		review, err := r.ReviewSign(ctx, f.sign(plain, profile, "signed_"+profile))
		require.NoError(t, err, profile)
		assert.False(t, review.Key.Plain, profile)
		res, err := r.SignCSR(ctx, review.Request, approved(t, review.Request))
		require.NoError(t, err, profile)
		crt := certificate(t, res.CertificateFile)
		agrees(t, review, crt)
		require.NoError(t, crt.CheckSignatureFrom(rootCert), profile)
	}
}

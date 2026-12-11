package ceremony

import (
	"context"
	"crypto"
	"path/filepath"
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bare is a provider with no optional interface.
type bare struct {
	cryptoprov.Provider
}

// fixed are providers of a test: one, the default.
type fixed struct {
	p cryptoprov.Provider
}

func (f fixed) Provider(provider.Ref) (cryptoprov.Provider, error) {
	return f.p, nil
}

func (f fixed) Providers() []provider.Info {
	return []provider.Info{
		{
			Ref: provider.Ref{
				Manufacturer: f.p.Manufacturer(),
				Model:        f.p.Model(),
			},
			Default: true,
		},
	}
}

// keyRequest is a key a test creates.
func keyRequest(label string) *cryptoprov.GenerateKeyRequest {
	return &cryptoprov.GenerateKeyRequest{
		Label: label,
		Type:  "ECDSA",
		Size:  256,
	}
}

// TestGuardKeepsInterfaces checks that a provider behind a guard has the
// optional interfaces of the provider, and no other: package ops asks for
// them.
func TestGuardKeepsInterfaces(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	token, err := e.providers.Provider(provider.Ref{})
	require.NoError(t, err)
	mem := inmemcrypto.NewProvider()

	for _, tc := range []struct {
		name         string
		p            cryptoprov.Provider
		keys, tokens bool
	}{
		{"token", token, true, true},
		{"memory", mem, true, false},
		{"bare", bare{Provider: mem}, false, false},
	} {
		for _, creates := range []bool{true, false} {
			g := &guard{
				providers: fixed{p: tc.p},
				creates:   creates,
				made:      func(context.Context, *madeKey) error { return nil },
			}
			p, err := g.Provider(provider.Ref{})
			require.NoError(t, err)
			_, keys := p.(cryptoprov.KeyManager)
			_, tokens := p.(cryptoprov.TokenManager)
			assert.Equal(t, tc.keys, keys, tc.name)
			assert.Equal(t, tc.tokens, tokens, tc.name)
			assert.Equal(t, tc.p.Manufacturer(), p.Manufacturer())
			assert.Equal(t, tc.p.Model(), p.Model())
			assert.Equal(t, tc.p.Type(), p.Type())
			assert.Equal(t, tc.p.Region(), p.Region())
		}
	}
}

// TestSigningGuard checks that the providers of a signing session create,
// export and destroy no key, and give the keys that exist.
func TestSigningGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEngine(t, false)
	token, err := e.providers.Provider(provider.Ref{})
	require.NoError(t, err)
	existing, err := token.GenerateKey(ctx, keyRequest("existing"))
	require.NoError(t, err)
	id, _, err := token.IdentifyKey(ctx, existing)
	require.NoError(t, err)

	g := &guard{
		providers: e.providers,
	}
	p, err := g.Provider(provider.Ref{})
	require.NoError(t, err)
	_, err = p.GenerateKey(ctx, keyRequest("new"))
	require.ErrorIs(t, err, ErrNoKeyCreated)
	_, _, err = p.ExportKey(ctx, id)
	require.Error(t, err)
	require.ErrorIs(t, p.(cryptoprov.KeyManager).DestroyKey(ctx, id), ErrNoKeyDestroyed)
	slot, err := p.(cryptoprov.TokenManager).Token(1)
	require.NoError(t, err)
	require.ErrorIs(t, slot.DestroyKey(ctx, id), ErrNoKeyDestroyed)

	got, err := p.GetKey(ctx, id)
	require.NoError(t, err)
	assert.True(t, samePublic(got.(crypto.Signer).Public(), existing.(crypto.Signer).Public()))
	gotID, _, err := p.IdentifyKey(ctx, got)
	require.NoError(t, err)
	assert.Equal(t, id, gotID)
	info, err := p.(cryptoprov.KeyManager).KeyInfo(ctx, id, cryptoprov.KeyFieldMetadata)
	require.NoError(t, err)
	assert.Equal(t, "existing", info.Label)
	list, err := p.(cryptoprov.KeyManager).ListKeys(ctx, &cryptoprov.ListKeysRequest{})
	require.NoError(t, err)
	assert.Len(t, list.Keys, 1, "no key was created")
	tokens, err := p.(cryptoprov.TokenManager).ListTokens(ctx)
	require.NoError(t, err)
	assert.Len(t, tokens, 1)
}

// TestRequestGuard checks that the providers of a request session create
// keys, tell of each before it is used, and give, export and destroy no
// key they did not create.
func TestRequestGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEngine(t, false)
	token, err := e.providers.Provider(provider.Ref{})
	require.NoError(t, err)
	existing, err := token.GenerateKey(ctx, keyRequest("existing"))
	require.NoError(t, err)
	foreign, _, err := token.IdentifyKey(ctx, existing)
	require.NoError(t, err)

	var told []*madeKey
	g := &guard{
		providers: e.providers,
		creates:   true,
		made: func(_ context.Context, key *madeKey) error {
			told = append(told, key)
			return nil
		},
	}
	p, err := g.Provider(provider.Ref{})
	require.NoError(t, err)
	_, err = p.GetKey(ctx, foreign)
	require.ErrorIs(t, err, ErrNoKeyLoaded)
	_, _, err = p.ExportKey(ctx, foreign)
	require.ErrorIs(t, err, ErrNoKeyLoaded)
	require.ErrorIs(t, p.(cryptoprov.KeyManager).DestroyKey(ctx, foreign), ErrNoKeyDestroyed)

	made, err := p.GenerateKey(ctx, keyRequest("new"))
	require.NoError(t, err)
	require.Len(t, told, 1)
	key := told[0]
	id, _, err := p.IdentifyKey(ctx, made)
	require.NoError(t, err)
	assert.Equal(t, id, key.id)
	assert.Equal(t, evidence.Key{
		Provider:   "SoftHSM/token",
		KeyID:      id,
		Label:      "new",
		Type:       "ECDSA",
		Size:       256,
		URI:        key.key.URI,
		SPKISHA256: spkiDigest(made.(crypto.Signer).Public()),
	}, key.key)
	assert.Contains(t, key.key.URI, "id="+id)
	assert.True(t, key.leftOver())

	_, err = p.GetKey(ctx, id)
	require.NoError(t, err)
	uri, _, err := p.ExportKey(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, key.key.URI, uri)
	require.ErrorIs(t, p.(cryptoprov.KeyManager).DestroyKey(ctx, id), ErrNoKeyDestroyed,
		"a key is destroyed only when the operator chose it")

	// a key that is not recorded is not used
	g.made = func(context.Context, *madeKey) error { return assert.AnError }
	_, err = p.GenerateKey(ctx, keyRequest("not recorded"))
	require.ErrorIs(t, err, assert.AnError)
	assert.Len(t, g.created(), 2, "the key exists all the same, and is left over")
}

// TestSigningSessionCreatesNoKey runs the operations that create a key with
// the runner of a signing session: each is refused, with its approval.
func TestSigningSessionCreatesNoKey(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	req := e.request()
	all(t, req)
	_, err := req.Close(e.ctx)
	require.NoError(t, err)
	s := e.signing(req.Dir())

	csrReview, err := s.runner.ReviewCSR(e.ctx, &ops.CreateCSRRequest{
		CSRProfile: filepath.Join(e.planDir, "csr", "l1.yaml"),
		KeyLabel:   "signing*",
		Output:     filepath.Join(e.dir, "new"),
	})
	require.NoError(t, err, "a review creates no key")
	a, err := ops.Approve(csrReview.Request, ops.ApprovalWord)
	require.NoError(t, err)
	_, err = s.runner.CreateCSR(e.ctx, csrReview.Request, a)
	require.ErrorIs(t, err, ErrNoKeyCreated)

	rootReview, err := s.runner.ReviewRoot(e.ctx, &ops.CreateRootRequest{
		CSRProfile: filepath.Join(e.planDir, "csr", "root.yaml"),
		KeyLabel:   "signing*",
		CAConfig:   filepath.Join(e.planDir, "ca-config.yaml"),
		Profile:    "ROOT",
		Output:     filepath.Join(e.dir, "new"),
	})
	require.NoError(t, err)
	a, err = ops.Approve(rootReview.Request, ops.ApprovalWord)
	require.NoError(t, err)
	_, err = s.runner.CreateRoot(e.ctx, rootReview.Request, a)
	require.ErrorIs(t, err, ErrNoKeyCreated)

	token, err := e.providers.Provider(provider.Ref{})
	require.NoError(t, err)
	list, err := token.(cryptoprov.KeyManager).ListKeys(e.ctx, &cryptoprov.ListKeysRequest{})
	require.NoError(t, err)
	assert.Len(t, list.Keys, 3, "the keys of the request session, and no other")
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
}

// TestRequestSessionLoadsNoKey runs the operations that use a key that
// exists with the runner of a request session: each is refused.
func TestRequestSessionLoadsNoKey(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)

	// a root made outside the session
	outside := ops.New(e.manager, ops.Options{})
	rootReview, err := outside.ReviewRoot(e.ctx, &ops.CreateRootRequest{
		CSRProfile: filepath.Join(e.planDir, "csr", "root.yaml"),
		KeyLabel:   "outside*",
		CAConfig:   filepath.Join(e.planDir, "ca-config.yaml"),
		Profile:    "ROOT",
		Output:     filepath.Join(e.dir, "outside"),
	})
	require.NoError(t, err)
	a, err := ops.Approve(rootReview.Request, ops.ApprovalWord)
	require.NoError(t, err)
	root, err := outside.CreateRoot(e.ctx, rootReview.Request, a)
	require.NoError(t, err)

	s := e.request()
	all(t, s)
	_, err = s.runner.ReviewSign(e.ctx, &ops.SignCSRRequest{
		CSR:      filepath.Join(s.Dir(), "out", "t_l1.csr"),
		CACert:   root.CertificateFile,
		CAKey:    root.Key.File,
		CAConfig: filepath.Join(e.planDir, "ca-config.yaml"),
		Profile:  "L1_CA",
		Output:   filepath.Join(e.dir, "signed"),
	})
	require.ErrorIs(t, err, ErrNoKeyLoaded)

	csrReview, err := s.runner.ReviewCSR(e.ctx, &ops.CreateCSRRequest{
		Provider:   root.Key.Provider,
		CSRProfile: filepath.Join(e.planDir, "csr", "root.yaml"),
		KeyLabel:   "outside",
		KeyID:      root.Key.KeyID,
		Output:     filepath.Join(e.dir, "again"),
	})
	require.NoError(t, err, "the review describes the key and does not use it")
	a, err = ops.Approve(csrReview.Request, ops.ApprovalWord)
	require.NoError(t, err)
	_, err = s.runner.CreateCSR(e.ctx, csrReview.Request, a)
	require.ErrorIs(t, err, ErrNoKeyLoaded)

	_, err = s.DestroyLeftOver(e.ctx, evidence.Key{
		Provider: "SoftHSM/token",
		KeyID:    root.Key.KeyID,
	}, root.Key.Label)
	require.ErrorIs(t, err, ErrNoKeyDestroyed)
	_, err = s.Close(e.ctx)
	require.NoError(t, err)
}

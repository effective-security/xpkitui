package ceremony

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"sync"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/provider"
)

var (
	// ErrNoKeyCreated is the cause when a signing session is asked for a
	// new key: it has no means to make one.
	ErrNoKeyCreated = errors.New("a signing session creates no key")
	// ErrNoKeyLoaded is the cause when a request session is asked for a
	// key it did not create: it has no means to load one.
	ErrNoKeyLoaded = errors.New("a request session uses no key it did not create")
	// ErrNoKeyDestroyed is the cause when a session is asked to destroy a
	// key that is not a left-over key of a request session.
	ErrNoKeyDestroyed = errors.New("a session destroys only a key it created and no result has")
)

// Providers are the providers of the open session (*provider.Session).
type Providers interface {
	// Provider returns the provider ref names.
	Provider(ref provider.Ref) (cryptoprov.Provider, error)
	// Providers describes the providers, the default one first.
	Providers() []provider.Info
}

// madeKey is a key a request session created.
type madeKey struct {
	ref provider.Ref
	// id is empty when the provider could not identify the key.
	id     string
	public crypto.PublicKey
	key    evidence.Key
	// step is the step that created the key.
	step string
	// result reports the key of a result: a step with it is done.
	result bool
	// destroyed reports a key the operator destroyed.
	destroyed bool
}

// leftOver reports a key no result has and that was not destroyed.
func (k *madeKey) leftOver() bool {
	return !k.result && !k.destroyed
}

// keyMade is called by a request guard as soon as a provider returns a new
// key, before anything signs with it. An error keeps the key from being
// used.
type keyMade func(ctx context.Context, key *madeKey) error

// guard is what a session lets the operations do with its providers. The
// guard of a request session creates keys and uses only those; the guard
// of a signing session uses keys and creates none. Neither destroys a key
// unless it is a left-over key of the request session (destroy).
type guard struct {
	providers Providers
	// creates says that the session creates keys: a request session.
	creates bool
	// made is called for each new key of a request session.
	made keyMade

	mu sync.Mutex
	// keys are the keys a request session created, in their order.
	keys []*madeKey
	// destroy is the key that may be destroyed now.
	destroy *madeKey
}

// Provider returns the provider ref names, behind the guard. The provider
// keeps the optional interfaces it has (cryptoprov.KeyManager and
// cryptoprov.TokenManager), and has no other.
func (g *guard) Provider(ref provider.Ref) (cryptoprov.Provider, error) {
	p, err := g.providers.Provider(ref)
	if err != nil {
		return nil, err
	}
	base := &guarded{
		inner: p,
		ref: provider.Ref{
			Manufacturer: p.Manufacturer(),
			Model:        p.Model(),
		},
		g: g,
	}
	keys, hasKeys := p.(cryptoprov.KeyManager)
	tokens, hasTokens := p.(cryptoprov.TokenManager)
	switch {
	case hasKeys && hasTokens:
		return &guardedAll{
			guarded:       base,
			guardedKeys:   guardedKeys{inner: keys, base: base},
			guardedTokens: guardedTokens{inner: tokens, base: base},
		}, nil
	case hasKeys:
		return &guardedWithKeys{
			guarded:     base,
			guardedKeys: guardedKeys{inner: keys, base: base},
		}, nil
	case hasTokens:
		return &guardedWithTokens{
			guarded:       base,
			guardedTokens: guardedTokens{inner: tokens, base: base},
		}, nil
	}
	return base, nil
}

// find returns the key with an ID that the session created in a provider.
// The caller holds the lock.
func (g *guard) find(ref provider.Ref, id string) *madeKey {
	for _, key := range g.keys {
		if key.ref == ref && key.id != "" && key.id == id {
			return key
		}
	}
	return nil
}

// created returns the keys the session created.
func (g *guard) created() []*madeKey {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]*madeKey(nil), g.keys...)
}

// guarded is a provider behind a guard.
type guarded struct {
	inner cryptoprov.Provider
	ref   provider.Ref
	g     *guard
}

// GenerateKey creates a key in a request session, which is told of it
// before the key is returned. A signing session creates none.
func (p *guarded) GenerateKey(ctx context.Context, req *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	if !p.g.creates {
		return nil, errors.Wrapf(ErrNoKeyCreated, "%s %s", p.ref.Manufacturer, p.ref.Model)
	}
	prv, err := p.inner.GenerateKey(ctx, req)
	if err != nil {
		return nil, err
	}
	key := &madeKey{
		ref: p.ref,
		key: evidence.Key{
			Provider: providerName(p.ref),
			Type:     req.Type,
			Size:     req.Size,
		},
	}
	if req.Label != "" {
		key.key.Label = req.Label
	}
	if signer, ok := prv.(crypto.Signer); ok {
		key.public = signer.Public()
		key.key.SPKISHA256 = spkiDigest(key.public)
	}
	id, label, identifyErr := p.inner.IdentifyKey(ctx, prv)
	if identifyErr == nil {
		key.id, key.key.KeyID = id, id
		if label != "" {
			key.key.Label = label
		}
		if uri, exported, err := p.inner.ExportKey(ctx, id); err == nil {
			clear(exported)
			key.key.URI = uri
		}
	}

	p.g.mu.Lock()
	p.g.keys = append(p.g.keys, key)
	p.g.mu.Unlock()

	if err := p.g.made(ctx, key); err != nil {
		return nil, err
	}
	if identifyErr != nil {
		return nil, errors.WithMessagef(identifyErr, "the key %q was created, but it could not be identified", key.key.Label)
	}
	return prv, nil
}

// GetKey returns a key of a signing session, and of a request session only
// a key it created.
func (p *guarded) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	if err := p.own(keyID); err != nil {
		return nil, err
	}
	return p.inner.GetKey(ctx, keyID)
}

// own reports a key a request session did not create.
func (p *guarded) own(keyID string) error {
	if !p.g.creates {
		return nil
	}
	p.g.mu.Lock()
	defer p.g.mu.Unlock()
	if p.g.find(p.ref, keyID) == nil {
		return errors.Wrapf(ErrNoKeyLoaded, "the key %q of %s %s", keyID, p.ref.Manufacturer, p.ref.Model)
	}
	return nil
}

// IdentifyKey returns the ID and the label of a key handle.
func (p *guarded) IdentifyKey(ctx context.Context, key crypto.PrivateKey) (string, string, error) {
	return p.inner.IdentifyKey(ctx, key)
}

// ExportKey returns the reference of a key a request session created. A
// signing session writes no reference of a key.
func (p *guarded) ExportKey(ctx context.Context, keyID string) (string, []byte, error) {
	if !p.g.creates {
		return "", nil, errors.Errorf("a signing session does not export the key %q", keyID)
	}
	if err := p.own(keyID); err != nil {
		return "", nil, err
	}
	return p.inner.ExportKey(ctx, keyID)
}

// Manufacturer returns the manufacturer of the provider.
func (p *guarded) Manufacturer() string { return p.inner.Manufacturer() }

// Model returns the model of the provider.
func (p *guarded) Model() string { return p.inner.Model() }

// Type returns the type of the provider.
func (p *guarded) Type() cryptoprov.ProviderType { return p.inner.Type() }

// Region returns the region of the provider.
func (p *guarded) Region() string { return p.inner.Region() }

// destroy reports a key that may not be destroyed: the session destroys a
// key only in DestroyLeftOver.
func (p *guarded) destroy(keyID string) error {
	p.g.mu.Lock()
	defer p.g.mu.Unlock()
	if d := p.g.destroy; d == nil || d.ref != p.ref || d.id != keyID {
		return errors.Wrapf(ErrNoKeyDestroyed, "the key %q of %s %s", keyID, p.ref.Manufacturer, p.ref.Model)
	}
	return nil
}

// guardedKeys are the keys of a provider behind a guard.
type guardedKeys struct {
	inner cryptoprov.KeyManager
	base  *guarded
}

// ListKeys lists the keys.
func (k guardedKeys) ListKeys(ctx context.Context, req *cryptoprov.ListKeysRequest) (*cryptoprov.ListKeysResponse, error) {
	return k.inner.ListKeys(ctx, req)
}

// KeyInfo describes a key.
func (k guardedKeys) KeyInfo(ctx context.Context, keyID string, fields cryptoprov.KeyFields) (*cryptoprov.KeyInfo, error) {
	return k.inner.KeyInfo(ctx, keyID, fields)
}

// DestroyKey destroys a left-over key the operator chose.
func (k guardedKeys) DestroyKey(ctx context.Context, keyID string) error {
	if err := k.base.destroy(keyID); err != nil {
		return err
	}
	return k.inner.DestroyKey(ctx, keyID)
}

// guardedTokens are the tokens of a provider behind a guard.
type guardedTokens struct {
	inner cryptoprov.TokenManager
	base  *guarded
}

// ListTokens lists the tokens.
func (t guardedTokens) ListTokens(ctx context.Context) ([]cryptoprov.TokenInfo, error) {
	return t.inner.ListTokens(ctx)
}

// Token returns the keys of a token, behind the guard.
func (t guardedTokens) Token(slotID uint) (cryptoprov.KeyManager, error) {
	keys, err := t.inner.Token(slotID)
	if err != nil {
		return nil, err
	}
	return guardedKeys{inner: keys, base: t.base}, nil
}

// The providers with the optional interfaces of the one behind the guard.
type (
	guardedWithKeys struct {
		*guarded
		guardedKeys
	}
	guardedWithTokens struct {
		*guarded
		guardedTokens
	}
	guardedAll struct {
		*guarded
		guardedKeys
		guardedTokens
	}
)

// providerName returns a provider as the evidence names it.
func providerName(ref provider.Ref) string {
	if ref.Model == "" {
		return ref.Manufacturer
	}
	return ref.Manufacturer + "/" + ref.Model
}

// spkiDigest returns the SHA-256 of a public key in DER, in hex; empty
// for a key that is not encoded.
func spkiDigest(pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

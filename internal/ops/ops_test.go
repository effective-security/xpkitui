package ops

import (
	"cmp"
	"context"
	"crypto"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
)

const (
	privatePEM = "PRIVATE KEY-----"
	publicPEM  = "-----BEGIN PUBLIC KEY-----"
)

// clock is the time of every test: 2026-12-08 12:04:05 UTC.
var clock = time.Date(2026, time.December, 8, 12, 4, 5, 0, time.UTC)

// stamped matches the label that "name*" becomes at clock.
var stamped = regexp.MustCompile(`^name_20261208120405_[0-9a-f]{8}$`)

// memory opens the in-memory provider as the session of a runner.
func memory(t *testing.T) (*Runner, *provider.Manager) {
	t.Helper()
	m := provider.New(provider.Options{})
	ctx := context.Background()
	plan, err := m.Inspect(ctx, provider.Source{})
	require.NoError(t, err)
	_, err = m.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, m.Close()) })
	return New(m, Options{Now: func() time.Time { return clock }}), m
}

// generate makes a key of the in-memory session and returns its result.
func generate(t *testing.T, r *Runner, label, algo string, size int) *GenerateKeyResult {
	t.Helper()
	res, err := r.GenerateKey(context.Background(), &GenerateKeyRequest{
		Label:   label,
		Algo:    algo,
		Size:    size,
		Purpose: csr.SigningKey,
		Output:  filepath.Join(t.TempDir(), "key.pem"),
	})
	require.NoError(t, err)
	return res
}

// labels returns the labels of keys, sorted.
func labels(keys []cryptoprov.KeyInfo) []string {
	list := make([]string, len(keys))
	for i, key := range keys {
		list[i] = key.Label
	}
	slices.Sort(list)
	return list
}

// hsm is a provider with three tokens, as a PKCS#11 module is. It keeps
// its keys and gives their URI, not the keys.
type hsm struct {
	*inmemcrypto.Provider
	other *inmemcrypto.Provider

	listErr     error
	tokenErr    error
	identifyErr error
	exportErr   error
	destroyErr  error
	// current is the serial number of the token the provider is logged
	// in to; the first one when it is empty.
	current string
	// onExport, when set, runs when the reference of a key is read: after
	// the key was made, and before a file is written.
	onExport func()
	// deferred makes a destroyed key stay, pending deletion.
	deferred  bool
	destroyed []string
	// pages, when set, are the pages of a listing by the token that asks
	// for them, and asked the tokens that were asked for.
	pages map[string]*cryptoprov.ListKeysResponse
	asked []string
}

func newHSM() *hsm {
	return &hsm{
		Provider: inmemcrypto.NewProvider(),
		other:    inmemcrypto.NewProvider(),
	}
}

func (h *hsm) Manufacturer() string          { return "Acme" }
func (h *hsm) Model() string                 { return "hsm" }
func (h *hsm) Type() cryptoprov.ProviderType { return cryptoprov.ProviderTypePKCS11 }

func (h *hsm) ListTokens(context.Context) ([]cryptoprov.TokenInfo, error) {
	if h.listErr != nil {
		return nil, h.listErr
	}
	tokens := []cryptoprov.TokenInfo{
		{SlotID: 1, Label: "first", Serial: "s1"},
		{SlotID: 2, Label: "second", Serial: "s2"},
		{SlotID: 3, Label: "second", Serial: "s3"},
	}
	for i := range tokens {
		tokens[i].Current = tokens[i].Serial == cmp.Or(h.current, "s1")
	}
	return tokens, nil
}

func (h *hsm) ListKeys(ctx context.Context, req *cryptoprov.ListKeysRequest) (*cryptoprov.ListKeysResponse, error) {
	if h.pages == nil {
		return h.Provider.ListKeys(ctx, req)
	}
	h.asked = append(h.asked, req.PageToken)
	return h.pages[req.PageToken], nil
}

func (h *hsm) Token(uint) (cryptoprov.KeyManager, error) {
	if h.tokenErr != nil {
		return nil, h.tokenErr
	}
	return h.other, nil
}

func (h *hsm) IdentifyKey(ctx context.Context, key crypto.PrivateKey) (string, string, error) {
	if h.identifyErr != nil {
		return "", "", h.identifyErr
	}
	return h.Provider.IdentifyKey(ctx, key)
}

func (h *hsm) ExportKey(_ context.Context, keyID string) (string, []byte, error) {
	if h.onExport != nil {
		h.onExport()
	}
	if h.exportErr != nil {
		return "", nil, h.exportErr
	}
	uri := hsmURI(keyID)
	return uri, []byte(uri), nil
}

// hsmURI is the URI of a key of the first token of an hsm.
func hsmURI(keyID string) string {
	return "pkcs11:manufacturer=Acme;model=hsm;serial=s1;token=first;id=" + keyID + ";type=private"
}

func (h *hsm) KeyInfo(ctx context.Context, keyID string, fields cryptoprov.KeyFields) (*cryptoprov.KeyInfo, error) {
	info, err := h.Provider.KeyInfo(ctx, keyID, fields)
	if err == nil && slices.Contains(h.destroyed, keyID) {
		info.State = cryptoprov.KeyStatePendingDeletion
	}
	return info, err
}

func (h *hsm) DestroyKey(ctx context.Context, keyID string) error {
	if h.destroyErr != nil {
		return h.destroyErr
	}
	h.destroyed = append(h.destroyed, keyID)
	if h.deferred {
		return nil
	}
	return h.Provider.DestroyKey(ctx, keyID)
}

// one is a session with one provider.
type one struct {
	p   cryptoprov.Provider
	err error
}

func (o one) Provider(provider.Ref) (cryptoprov.Provider, error) {
	return o.p, o.err
}

// bare is a provider that only makes keys.
type bare struct {
	cryptoprov.Provider
}

func runner(p cryptoprov.Provider) *Runner {
	return New(one{p: p}, Options{Now: func() time.Time { return clock }})
}

func TestListKeys(t *testing.T) {
	t.Parallel()
	r, _ := memory(t)
	ctx := context.Background()

	generate(t, r, "ca_root", certutil.KeyTypeECDSA, 384)
	generate(t, r, "ca_issuing", certutil.KeyTypeMLDSA, 65)
	generate(t, r, "tls", certutil.KeyTypeRSA, 2048)
	enc, err := r.GenerateKey(ctx, &GenerateKeyRequest{
		Label:   "storage",
		Algo:    certutil.KeyTypeRSA,
		Size:    2048,
		Purpose: csr.EncryptionKey,
		Output:  filepath.Join(t.TempDir(), "enc.pem"),
	})
	require.NoError(t, err)

	cases := map[string]struct {
		req  ListKeysRequest
		want []string
	}{
		"every key":           {want: []string{"ca_issuing", "ca_root", "storage", "tls"}},
		"prefix":              {req: ListKeysRequest{Prefix: "ca_"}, want: []string{"ca_issuing", "ca_root"}},
		"label":               {req: ListKeysRequest{Label: "tls"}, want: []string{"tls"}},
		"label of no key":     {req: ListKeysRequest{Label: "ca_"}, want: []string{}},
		"one type":            {req: ListKeysRequest{Types: []string{"ecdsa"}}, want: []string{"ca_root"}},
		"types in one value":  {req: ListKeysRequest{Types: []string{"MLDSA, ecdsa", ""}}, want: []string{"ca_issuing", "ca_root"}},
		"types and all types": {req: ListKeysRequest{Types: []string{"RSA"}, AllTypes: true}, want: []string{"storage", "tls"}},
		"all types":           {req: ListKeysRequest{AllTypes: true}, want: []string{"ca_issuing", "ca_root", "storage", "tls"}},
		"usage":               {req: ListKeysRequest{Usage: "encrypt"}, want: []string{"storage"}},
		"both usages":         {req: ListKeysRequest{Usage: "Sign, encrypt"}, want: []string{"ca_issuing", "ca_root", "storage", "tls"}},
		"state":               {req: ListKeysRequest{States: []string{"disabled"}}, want: []string{}},
		"states":              {req: ListKeysRequest{States: []string{"disabled,Enabled", "enabled"}, Prefix: "t"}, want: []string{"tls"}},
		"every state":         {req: ListKeysRequest{States: []string{"destroyed", "ALL"}, Prefix: "s"}, want: []string{"storage"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, tc.req.Validate())
			res, err := r.ListKeys(ctx, &tc.req)
			require.NoError(t, err)
			assert.Equal(t, tc.want, labels(res.Keys))
			assert.Empty(t, res.NextPageToken)
			assert.True(t, res.Token.Current)
			assert.Equal(t, inmemcrypto.ProviderName, res.Token.Manufacturer)
		})
	}

	t.Run("what a row shows", func(t *testing.T) {
		res, err := r.ListKeys(ctx, &ListKeysRequest{Label: "storage"})
		require.NoError(t, err)
		require.Len(t, res.Keys, 1)
		key := res.Keys[0]
		assert.Equal(t, enc.KeyID, key.ID)
		assert.Equal(t, certutil.KeyTypeRSA, key.Type)
		assert.Equal(t, 2048, key.Size)
		assert.Equal(t, cryptoprov.KeyUsageEncrypt, key.Usage)
		assert.Equal(t, cryptoprov.KeyStateEnabled, key.State)
		assert.Empty(t, key.PublicKey, "a listing has no public key")
	})

	t.Run("pages", func(t *testing.T) {
		req := &ListKeysRequest{PageSize: 3}
		first, err := r.ListKeys(ctx, req)
		require.NoError(t, err)
		assert.Len(t, first.Keys, 3)
		require.NotEmpty(t, first.NextPageToken)

		req.PageToken = first.NextPageToken
		second, err := r.ListKeys(ctx, req)
		require.NoError(t, err)
		assert.Len(t, second.Keys, 1)
		assert.Empty(t, second.NextPageToken)
		assert.Equal(t, []string{"ca_issuing", "ca_root", "storage", "tls"},
			labels(append(first.Keys, second.Keys...)))

		// the token of one listing is not the token of another
		_, err = r.ListKeys(ctx, &ListKeysRequest{PageSize: 3, Prefix: "ca_", PageToken: first.NextPageToken})
		assert.ErrorIs(t, err, cryptoprov.ErrInvalidPageToken)
	})
}

// TestListKeysSkipsEmptyPages checks the listing of a token that answers
// a filter with pages without keys: the operator gets the first page that
// has some.
func TestListKeysSkipsEmptyPages(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	key := func(label string) cryptoprov.KeyInfo {
		return cryptoprov.KeyInfo{ID: "id-" + label, Label: label}
	}
	h := newHSM()
	h.pages = map[string]*cryptoprov.ListKeysResponse{
		"":   {NextPageToken: "p2"},
		"p2": {Keys: []cryptoprov.KeyInfo{}, NextPageToken: "p3"},
		"p3": {Keys: []cryptoprov.KeyInfo{key("ca_root")}, NextPageToken: "p4"},
		"p4": {NextPageToken: "p5"},
		"p5": {Keys: []cryptoprov.KeyInfo{key("ca_issuing"), key("ca_ocsp")}, NextPageToken: "p6"},
		"p6": {NextPageToken: "p7"},
		"p7": {},
	}
	r := runner(h)

	first, err := r.ListKeys(ctx, &ListKeysRequest{Prefix: "ca_"})
	require.NoError(t, err)
	assert.Equal(t, []string{"ca_root"}, labels(first.Keys))
	assert.Equal(t, "p4", first.NextPageToken)
	assert.Equal(t, []string{"", "p2", "p3"}, h.asked)
	assert.Equal(t, "first", first.Token.Label)

	second, err := r.ListKeys(ctx, &ListKeysRequest{Prefix: "ca_", PageToken: first.NextPageToken})
	require.NoError(t, err)
	assert.Equal(t, []string{"ca_issuing", "ca_ocsp"}, labels(second.Keys))
	assert.Equal(t, "p6", second.NextPageToken)

	// the pages after the last key have none: the listing ends
	last, err := r.ListKeys(ctx, &ListKeysRequest{Prefix: "ca_", PageToken: second.NextPageToken})
	require.NoError(t, err)
	assert.Empty(t, last.Keys)
	assert.Empty(t, last.NextPageToken)

	// the request is not changed
	req := &ListKeysRequest{Prefix: "ca_"}
	_, err = r.ListKeys(ctx, req)
	require.NoError(t, err)
	assert.Empty(t, req.PageToken)

	// a provider that answers with the token it was given is not asked
	// forever
	h.pages = map[string]*cryptoprov.ListKeysResponse{
		"":     {NextPageToken: "loop"},
		"loop": {NextPageToken: "loop"},
	}
	h.asked = nil
	_, err = r.ListKeys(ctx, &ListKeysRequest{})
	require.Error(t, err)
	assert.Equal(t, "failed to list keys on slot 1: the provider returned the page token of the request", err.Error())
	assert.Equal(t, []string{"", "loop"}, h.asked)

	// nor is one that answers with nothing
	h.pages = map[string]*cryptoprov.ListKeysResponse{"": {NextPageToken: "gone"}}
	_, err = r.ListKeys(ctx, &ListKeysRequest{})
	require.Error(t, err)
	assert.Equal(t, "failed to list keys on slot 1: the provider returned no page", err.Error())

	// the operator cancels a listing that goes through many pages
	cancelled, cancel := context.WithCancel(ctx)
	h.pages = map[string]*cryptoprov.ListKeysResponse{
		"":   {NextPageToken: "p2"},
		"p2": {NextPageToken: "p3"},
		"p3": {Keys: []cryptoprov.KeyInfo{key("late")}},
	}
	h.asked = nil
	cancel()
	_, err = r.ListKeys(cancelled, &ListKeysRequest{})
	require.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, h.asked, "the provider is not asked after the end of the context")
}

func TestListKeysRequest(t *testing.T) {
	t.Parallel()

	q, err := (&ListKeysRequest{}).query()
	require.NoError(t, err)
	assert.Equal(t, DefaultPageSize, q.PageSize)
	assert.Equal(t, KeyTypes, q.Filter.Types)
	assert.Equal(t, []cryptoprov.KeyState{cryptoprov.KeyStateEnabled, cryptoprov.KeyStateDisabled}, q.Filter.States)
	assert.Equal(t, cryptoprov.KeyFieldMetadata|cryptoprov.KeyFieldState, q.Fields)

	q, err = (&ListKeysRequest{
		PageSize: cryptoprov.MaxPageSize + 1,
		Tags:     map[string]string{"env": "prod"},
		AllTypes: true,
		States:   []string{StateAll},
	}).query()
	require.NoError(t, err)
	assert.Equal(t, cryptoprov.MaxPageSize, q.PageSize)
	assert.Empty(t, q.Filter.Types)
	assert.Empty(t, q.Filter.States)
	assert.Equal(t, map[string]string{"env": "prod"}, q.Filter.Tags)

	var none *ListKeysRequest
	bad := map[string]struct {
		req  *ListKeysRequest
		says string
	}{
		"nil":                {req: none, says: "invalid list keys request: nil"},
		"negative page size": {req: &ListKeysRequest{PageSize: -1}, says: "invalid page size: -1"},
		"usage":              {req: &ListKeysRequest{Usage: "verify"}, says: `invalid key usage "verify"`},
		"type":               {req: &ListKeysRequest{Types: []string{"RSA,DSA"}}, says: `unsupported key type: "DSA"`},
		"state":              {req: &ListKeysRequest{States: []string{"gone"}}, says: `invalid key state "gone"`},
		"tag without a name": {req: &ListKeysRequest{Tags: map[string]string{"": "x"}}, says: "empty tag name"},
	}
	for name, tc := range bad {
		t.Run(name, func(t *testing.T) {
			assert.ErrorContains(t, tc.req.Validate(), tc.says)
			_, err := runner(newHSM()).ListKeys(context.Background(), tc.req)
			assert.ErrorContains(t, err, tc.says)
		})
	}
}

func TestKeyInfo(t *testing.T) {
	t.Parallel()
	r, _ := memory(t)
	ctx := context.Background()
	made := generate(t, r, "ca_root", certutil.KeyTypeMLDSA, 44)

	res, err := r.KeyInfo(ctx, &KeyInfoRequest{ID: made.KeyID})
	require.NoError(t, err)
	assert.Equal(t, made.KeyID, res.Key.ID)
	assert.Equal(t, "ca_root", res.Key.Label)
	assert.Equal(t, certutil.KeyTypeMLDSA, res.Key.Type)
	assert.Equal(t, 44, res.Key.Size)
	assert.Empty(t, res.Key.PublicKey)
	assert.Empty(t, res.URI, "a key in memory has no URI, and its export is the key itself")
	assert.True(t, res.Token.Current)

	res, err = r.KeyInfo(ctx, &KeyInfoRequest{ID: made.KeyID, Public: true, Tags: true})
	require.NoError(t, err)
	assert.Contains(t, res.Key.PublicKey, publicPEM)
	assert.Equal(t, made.Public, res.Key.PublicKey)

	_, err = r.KeyInfo(ctx, &KeyInfoRequest{ID: "nokey"})
	assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
	assert.ErrorContains(t, err, "failed to get key on slot 0")

	var none *KeyInfoRequest
	_, err = r.KeyInfo(ctx, none)
	assert.ErrorContains(t, err, "invalid key info request: nil")
	_, err = r.KeyInfo(ctx, &KeyInfoRequest{ID: "  "})
	assert.ErrorContains(t, err, "key ID is required")

	t.Run("URI of a key a provider keeps", func(t *testing.T) {
		h := newHSM()
		r := runner(h)
		made, err := r.GenerateKey(ctx, &GenerateKeyRequest{Label: "kept", Algo: "ecdsa", Size: 256, Purpose: csr.SigningKey})
		require.NoError(t, err)

		res, err := r.KeyInfo(ctx, &KeyInfoRequest{ID: made.KeyID})
		require.NoError(t, err)
		assert.Equal(t, hsmURI(made.KeyID), res.URI)
		assert.Equal(t, uint(1), res.Token.SlotID)

		h.exportErr = errors.New("token is gone")
		_, err = r.KeyInfo(ctx, &KeyInfoRequest{ID: made.KeyID})
		assert.ErrorContains(t, err, `failed to get the URI of key "`+made.KeyID+`": token is gone`)
	})
}

func TestGenerateKey(t *testing.T) {
	t.Parallel()
	r, _ := memory(t)
	ctx := context.Background()

	for _, tc := range []struct {
		algo string
		size int
		pem  string
	}{
		{algo: "RSA", size: 2048, pem: "-----BEGIN RSA PRIVATE KEY-----"},
		{algo: "ecdsa", size: 256, pem: "-----BEGIN EC PRIVATE KEY-----"},
		{algo: "MLDSA", size: 65, pem: "-----BEGIN PRIVATE KEY-----"},
	} {
		t.Run(tc.algo, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "key.pem")
			res, err := r.GenerateKey(ctx, &GenerateKeyRequest{
				Label:   "name*",
				Algo:    tc.algo,
				Size:    tc.size,
				Purpose: csr.SigningKey,
				Output:  out,
			})
			require.NoError(t, err)
			assert.Regexp(t, stamped, res.Label)
			assert.NotEmpty(t, res.KeyID)
			assert.Empty(t, res.URI)
			assert.True(t, res.Plain)
			assert.Contains(t, res.Public, publicPEM)
			assert.Equal(t, out, res.Output)
			assert.Equal(t, provider.Ref{Manufacturer: inmemcrypto.ProviderName}, res.Provider)

			text, err := os.ReadFile(out)
			require.NoError(t, err)
			assert.Contains(t, string(text), tc.pem)
			stat, err := os.Stat(out)
			require.NoError(t, err)
			assert.Equal(t, secretMode, stat.Mode().Perm())

			listed, err := r.ListKeys(ctx, &ListKeysRequest{Label: res.Label})
			require.NoError(t, err)
			require.Len(t, listed.Keys, 1)
			assert.Equal(t, res.KeyID, listed.Keys[0].ID)
		})
	}

	t.Run("a key in memory needs a file", func(t *testing.T) {
		_, err := r.GenerateKey(ctx, &GenerateKeyRequest{Label: "lost", Algo: "ECDSA", Size: 256, Purpose: csr.SigningKey})
		require.ErrorIs(t, err, ErrOutputRequired)
		listed, err := r.ListKeys(ctx, &ListKeysRequest{Label: "lost"})
		require.NoError(t, err)
		assert.Empty(t, listed.Keys, "no key is made that could not be kept")
	})

	t.Run("output", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "key.pem")
		require.NoError(t, os.WriteFile(out, []byte("before"), 0o644))
		req := &GenerateKeyRequest{Label: "out", Algo: "ECDSA", Size: 256, Purpose: csr.SigningKey, Output: out}

		_, err := r.GenerateKey(ctx, req)
		require.ErrorIs(t, err, ErrOutputExists)
		text, err := os.ReadFile(out)
		require.NoError(t, err)
		assert.Equal(t, "before", string(text))

		req.Force = true
		res, err := r.GenerateKey(ctx, req)
		require.NoError(t, err)
		assert.Equal(t, out, res.Output)
		text, err = os.ReadFile(out)
		require.NoError(t, err)
		assert.Contains(t, string(text), privatePEM)
		stat, err := os.Stat(out)
		require.NoError(t, err)
		assert.Equal(t, secretMode, stat.Mode().Perm(), "the file that was replaced was readable by everybody")
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Len(t, entries, 1, "no temporary file is left")

		req.Output = dir
		_, err = r.GenerateKey(ctx, req)
		assert.ErrorContains(t, err, "is a folder")
		req.Output = filepath.Join(dir, "nofolder", "key.pem")
		_, err = r.GenerateKey(ctx, req)
		assert.ErrorIs(t, err, os.ErrNotExist)
		req.Output = filepath.Join(out, "key.pem")
		_, err = r.GenerateKey(ctx, req)
		assert.Error(t, err)

		listed, err := r.ListKeys(ctx, &ListKeysRequest{Label: "out"})
		require.NoError(t, err)
		assert.Len(t, listed.Keys, 1, "a key is made only when its file can be written")
	})

	t.Run("plain key without a session", func(t *testing.T) {
		r := New(provider.New(provider.Options{}), Options{})
		out := filepath.Join(t.TempDir(), "plain.pem")
		req := &GenerateKeyRequest{Plain: true, Label: "plain", Algo: "ECDSA", Size: 384, Purpose: csr.SigningKey, Output: out}

		res, err := r.GenerateKey(ctx, req)
		require.NoError(t, err)
		assert.True(t, res.Plain)
		assert.Equal(t, provider.Ref{}, res.Provider, "no provider keeps the key")
		assert.Equal(t, "plain", res.Label)
		assert.Contains(t, res.Public, publicPEM)
		text, err := os.ReadFile(out)
		require.NoError(t, err)
		assert.Contains(t, string(text), privatePEM)

		req.Plain = false
		req.Force = true
		_, err = r.GenerateKey(ctx, req)
		assert.ErrorIs(t, err, provider.ErrNoSession)
	})
}

func TestGenerateKeyInAProvider(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHSM()
	r := runner(h)
	req := &GenerateKeyRequest{Label: "name*", Algo: "ML-DSA", Size: 87, Purpose: csr.SigningKey}

	res, err := r.GenerateKey(ctx, req)
	require.NoError(t, err)
	assert.Regexp(t, stamped, res.Label)
	assert.Equal(t, hsmURI(res.KeyID), res.URI)
	assert.False(t, res.Plain)
	assert.Empty(t, res.Output)
	assert.Contains(t, res.Public, publicPEM)
	assert.Equal(t, provider.Ref{Manufacturer: "Acme", Model: "hsm"}, res.Provider)

	out := filepath.Join(t.TempDir(), "key.uri")
	req.Output = out
	res, err = r.GenerateKey(ctx, req)
	require.NoError(t, err)
	text, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Equal(t, res.URI, string(text), "the file has the reference and not the key")

	t.Run("the key exists when a later step fails", func(t *testing.T) {
		h.exportErr = errors.New("token is gone")
		res, err := r.GenerateKey(ctx, &GenerateKeyRequest{Label: "half", Algo: "ECDSA", Size: 256, Purpose: csr.SigningKey})
		require.ErrorContains(t, err, "was created, but its reference could not be read: token is gone")
		require.NotNil(t, res)
		assert.NotEmpty(t, res.KeyID)
		assert.Equal(t, "half", res.Label)
		h.exportErr = nil

		h.identifyErr = errors.New("no such handle")
		res, err = r.GenerateKey(ctx, &GenerateKeyRequest{Label: "unknown", Algo: "ECDSA", Size: 256, Purpose: csr.SigningKey})
		require.ErrorContains(t, err, `the key "unknown" was created, but it could not be identified: no such handle`)
		require.NotNil(t, res)
		assert.Empty(t, res.KeyID)
		assert.Equal(t, "unknown", res.Label)
		h.identifyErr = nil

		// the folder of the output is gone after it was checked
		dir := filepath.Join(t.TempDir(), "sub")
		require.NoError(t, os.Mkdir(dir, 0o700))
		r := New(one{p: h}, Options{Now: func() time.Time {
			require.NoError(t, os.Remove(dir))
			return clock
		}})
		res, err = r.GenerateKey(ctx, &GenerateKeyRequest{
			Label: "nofile", Algo: "ECDSA", Size: 256, Purpose: csr.SigningKey, Output: filepath.Join(dir, "key.uri"),
		})
		require.ErrorContains(t, err, "was created, but its file was not written")
		require.NotNil(t, res)
		assert.NotEmpty(t, res.URI)
		assert.Empty(t, res.Output)
	})

	t.Run("provider that does not describe keys", func(t *testing.T) {
		res, err := runner(bare{Provider: h}).GenerateKey(ctx, &GenerateKeyRequest{Label: "bare", Algo: "ECDSA", Size: 256, Purpose: csr.SigningKey})
		require.NoError(t, err)
		assert.NotEmpty(t, res.URI)
		assert.Empty(t, res.Public)
	})

	t.Run("no provider", func(t *testing.T) {
		_, err := New(one{err: provider.ErrNoSession}, Options{}).GenerateKey(ctx, req)
		assert.ErrorIs(t, err, provider.ErrNoSession)
	})

	t.Run("cancelled", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, err := r.GenerateKey(cancelled, &GenerateKeyRequest{Label: "late", Algo: "ECDSA", Size: 256, Purpose: csr.SigningKey})
		assert.ErrorIs(t, err, context.Canceled)
	})
}

func TestGenerateKeyRequest(t *testing.T) {
	t.Parallel()
	good := GenerateKeyRequest{Label: "ca", Algo: "ECDSA", Size: 256, Purpose: csr.SigningKey}
	require.NoError(t, good.Validate())

	var none *GenerateKeyRequest
	assert.ErrorContains(t, none.Validate(), "invalid generate key request: nil")

	cases := map[string]struct {
		change func(req *GenerateKeyRequest)
		says   string
		is     error
	}{
		"no label":             {change: func(req *GenerateKeyRequest) { req.Label = "" }, says: "key label is required"},
		"control character":    {change: func(req *GenerateKeyRequest) { req.Label = "ca\x1b[2J" }, says: "key label has a control character"},
		"no purpose":           {change: func(req *GenerateKeyRequest) { req.Purpose = csr.Undefined }, says: "invalid key purpose: 0"},
		"unknown purpose":      {change: func(req *GenerateKeyRequest) { req.Purpose = 3 }, says: "invalid key purpose: 3"},
		"unknown algorithm":    {change: func(req *GenerateKeyRequest) { req.Algo = "DSA" }, says: "invalid algorithm: DSA"},
		"curve":                {change: func(req *GenerateKeyRequest) { req.Size = 255 }, says: "validate ECDSA key"},
		"weak RSA key":         {change: func(req *GenerateKeyRequest) { req.Algo, req.Size = "RSA", 1024 }, says: "RSA key is too weak: 1024"},
		"parameter set":        {change: func(req *GenerateKeyRequest) { req.Algo, req.Size = "ML-DSA", 256 }, says: "validate ML-DSA key"},
		"ECDSA key to encrypt": {change: func(req *GenerateKeyRequest) { req.Purpose = csr.EncryptionKey }, says: "ECDSA keys are signing keys"},
		"plain without a file": {change: func(req *GenerateKeyRequest) { req.Plain = true }, is: ErrOutputRequired},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			req := good
			tc.change(&req)
			err := req.Validate()
			require.Error(t, err)
			if tc.says != "" {
				assert.ErrorContains(t, err, tc.says)
			}
			if tc.is != nil {
				assert.ErrorIs(t, err, tc.is)
			}
			_, err = runner(newHSM()).GenerateKey(context.Background(), &req)
			assert.Error(t, err)
		})
	}

	encrypt := GenerateKeyRequest{Label: "storage", Algo: "rsa", Size: 4096, Purpose: csr.EncryptionKey}
	assert.NoError(t, encrypt.Validate())
}

func TestDestroyKey(t *testing.T) {
	t.Parallel()
	r, _ := memory(t)
	ctx := context.Background()
	made := generate(t, r, "ca_root", certutil.KeyTypeECDSA, 256)
	other := generate(t, r, "ca_issuing", certutil.KeyTypeECDSA, 256)

	for name, confirm := range map[string]string{
		"label of another key": "ca_issuing",
		"the ID of the key":    made.KeyID,
		"another case":         "CA_ROOT",
		"with a space":         "ca_root ",
	} {
		_, err := r.DestroyKey(ctx, &DestroyKeyRequest{ID: made.KeyID, Confirm: confirm})
		require.ErrorIs(t, err, ErrNotConfirmed, name)
	}
	_, err := r.DestroyKey(ctx, &DestroyKeyRequest{ID: made.KeyID})
	require.ErrorIs(t, err, ErrNotConfirmed)
	_, err = r.DestroyKey(ctx, &DestroyKeyRequest{Confirm: "ca_root"})
	require.ErrorContains(t, err, "key ID is required")
	var none *DestroyKeyRequest
	_, err = r.DestroyKey(ctx, none)
	require.ErrorContains(t, err, "invalid destroy key request: nil")
	_, err = r.DestroyKey(ctx, &DestroyKeyRequest{ID: "nokey", Confirm: "ca_root"})
	require.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)

	listed, err := r.ListKeys(ctx, &ListKeysRequest{})
	require.NoError(t, err)
	assert.Equal(t, []string{"ca_issuing", "ca_root"}, labels(listed.Keys), "nothing was destroyed")

	res, err := r.DestroyKey(ctx, &DestroyKeyRequest{ID: made.KeyID, Confirm: "ca_root"})
	require.NoError(t, err)
	assert.Equal(t, made.KeyID, res.Key.ID)
	assert.Equal(t, "ca_root", res.Key.Label)
	assert.Equal(t, cryptoprov.KeyStateDestroyed, res.State)
	assert.True(t, res.Token.Current)

	listed, err = r.ListKeys(ctx, &ListKeysRequest{})
	require.NoError(t, err)
	require.Len(t, listed.Keys, 1)
	assert.Equal(t, other.KeyID, listed.Keys[0].ID)

	t.Run("backend that defers the destruction", func(t *testing.T) {
		h := newHSM()
		h.deferred = true
		r := runner(h)
		made, err := r.GenerateKey(ctx, &GenerateKeyRequest{Label: "kms", Algo: "ECDSA", Size: 256, Purpose: csr.SigningKey})
		require.NoError(t, err)
		res, err := r.DestroyKey(ctx, &DestroyKeyRequest{ID: made.KeyID, Confirm: "kms"})
		require.NoError(t, err)
		assert.Equal(t, cryptoprov.KeyStatePendingDeletion, res.State)
		assert.Equal(t, cryptoprov.KeyStateEnabled, res.Key.State, "the key as it was")
	})

	t.Run("provider that fails", func(t *testing.T) {
		h := newHSM()
		r := runner(h)
		made, err := r.GenerateKey(ctx, &GenerateKeyRequest{Label: "stays", Algo: "ECDSA", Size: 256, Purpose: csr.SigningKey})
		require.NoError(t, err)
		h.destroyErr = errors.New("CKR_ACTION_PROHIBITED")
		_, err = r.DestroyKey(ctx, &DestroyKeyRequest{ID: made.KeyID, Confirm: "stays"})
		assert.ErrorContains(t, err, `unable to destroy key "`+made.KeyID+`" on slot 1: CKR_ACTION_PROHIBITED`)
	})

	assert.Equal(t, "label", Confirmation(&cryptoprov.KeyInfo{ID: "id", Label: "label"}))
	assert.Equal(t, "id", Confirmation(&cryptoprov.KeyInfo{ID: "id"}))
}

func TestTokens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHSM()
	r := runner(h)

	_, err := r.GenerateKey(ctx, &GenerateKeyRequest{Label: "on_first", Algo: "ECDSA", Size: 256, Purpose: csr.SigningKey})
	require.NoError(t, err)
	_, err = csr.NewProvider(h.other).NewKeyRequest("on_second", "ECDSA", 256, csr.SigningKey).Generate(ctx)
	require.NoError(t, err)

	cases := map[string]struct {
		token TokenRef
		slot  uint
		want  []string
	}{
		"the token of the login":     {slot: 1, want: []string{"on_first"}},
		"label of the current token": {token: TokenRef{Label: "first"}, slot: 1, want: []string{"on_first"}},
		"label of two tokens":        {token: TokenRef{Label: "second"}, slot: 2, want: []string{"on_second"}},
		"serial":                     {token: TokenRef{Serial: "s3"}, slot: 3, want: []string{"on_second"}},
		"label and serial":           {token: TokenRef{Label: "second", Serial: "s3"}, slot: 3, want: []string{"on_second"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := r.ListKeys(ctx, &ListKeysRequest{Token: tc.token})
			require.NoError(t, err)
			assert.Equal(t, tc.slot, res.Token.SlotID)
			assert.Equal(t, tc.want, labels(res.Keys))
		})
	}

	_, err = r.ListKeys(ctx, &ListKeysRequest{Token: TokenRef{Label: "first", Serial: "s2"}})
	require.ErrorIs(t, err, ErrTokenNotFound)
	assert.ErrorContains(t, err, `label="first", serial="s2"`)

	// a key of another token has no URI: the provider is not logged in there
	listed, err := r.ListKeys(ctx, &ListKeysRequest{Token: TokenRef{Serial: "s2"}})
	require.NoError(t, err)
	require.Len(t, listed.Keys, 1)
	info, err := r.KeyInfo(ctx, &KeyInfoRequest{Token: TokenRef{Serial: "s2"}, ID: listed.Keys[0].ID})
	require.NoError(t, err)
	assert.Empty(t, info.URI)
	assert.Equal(t, uint(2), info.Token.SlotID)

	h.tokenErr = errors.New("slot is empty")
	_, err = r.ListKeys(ctx, &ListKeysRequest{Token: TokenRef{Serial: "s2"}})
	assert.ErrorContains(t, err, "failed to open token on slot 2: slot is empty")
	h.listErr = errors.New("module is gone")
	_, err = r.KeyInfo(ctx, &KeyInfoRequest{ID: "x"})
	assert.ErrorContains(t, err, "failed to list tokens: module is gone")
	_, err = r.DestroyKey(ctx, &DestroyKeyRequest{ID: "x", Confirm: "x"})
	assert.ErrorContains(t, err, "failed to list tokens: module is gone")

	t.Run("provider without tokens", func(t *testing.T) {
		r, _ := memory(t)
		_, err := r.ListKeys(ctx, &ListKeysRequest{Token: TokenRef{Label: "first"}})
		require.ErrorIs(t, err, ErrTokenNotFound)
		assert.ErrorContains(t, err, "inmem  has no tokens")
	})

	t.Run("provider without a list of keys", func(t *testing.T) {
		_, err := runner(bare{Provider: h}).ListKeys(ctx, &ListKeysRequest{})
		require.ErrorIs(t, err, cryptoprov.ErrNotSupported)
		assert.ErrorContains(t, err, "Acme hsm does not list its keys")
	})

	t.Run("no provider", func(t *testing.T) {
		r := New(provider.New(provider.Options{}), Options{})
		_, err := r.ListKeys(ctx, &ListKeysRequest{})
		assert.ErrorIs(t, err, provider.ErrNoSession)
		_, err = r.KeyInfo(ctx, &KeyInfoRequest{ID: "x"})
		assert.ErrorIs(t, err, provider.ErrNoSession)
		_, err = r.DestroyKey(ctx, &DestroyKeyRequest{ID: "x", Confirm: "x"})
		assert.ErrorIs(t, err, provider.ErrNoSession)
	})

	assert.True(t, TokenRef{}.IsCurrent())
	assert.False(t, TokenRef{Serial: "s1"}.IsCurrent())
}

func TestHelpers(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "ca", KeyLabel("ca", clock, "0a1b2c3d-0000"))
	assert.Equal(t, "ca_20261208120405_30613162", KeyLabel("ca*", clock, "0a1b2c3d-0000"),
		"hsm-tool writes the first four characters of the UUID in hex")
	assert.Equal(t, "_20261208120405_3061", KeyLabel("*", clock.In(time.FixedZone("east", 3600)), "0a"))
	assert.Equal(t, "ca*x", KeyLabel("ca*x", clock, "0a1b"))

	assert.True(t, NeedsOutput(true, cryptoprov.ProviderTypePKCS11))
	assert.True(t, NeedsOutput(false, cryptoprov.ProviderTypeInMemory))
	assert.False(t, NeedsOutput(false, cryptoprov.ProviderTypePKCS11))
	assert.False(t, NeedsOutput(false, cryptoprov.ProviderTypeAWS))

	assert.Equal(t, "type=RSA,ECDSA,ML-DSA state=enabled,disabled", (&ListKeysRequest{}).Summary())
	assert.Equal(t, "type=all state=all", (&ListKeysRequest{AllTypes: true, States: []string{"ALL"}}).Summary())
	assert.Equal(t, "type=ML-DSA state=destroyed usage=sign prefix=prod_ label=root tag=env=prod tag=team=pki",
		(&ListKeysRequest{
			Types:  []string{"mldsa"},
			States: []string{"destroyed"},
			Usage:  "sign",
			Prefix: "prod_",
			Label:  "root",
			Tags: map[string]string{
				"team": "pki",
				"env":  "prod",
			},
		}).Summary())
	assert.Contains(t, (&ListKeysRequest{Usage: "wrap"}).Summary(), "invalid key usage")

	assert.Equal(t, []int{3072, 2048, 4096}, KeySizes("rsa"))
	assert.Equal(t, []int{256, 384, 521}, KeySizes("ECDSA"))
	assert.Equal(t, []int{65, 44, 87}, KeySizes("mldsa"))
	assert.Empty(t, KeySizes("DSA"))
	for _, algo := range KeyTypes {
		for _, size := range KeySizes(algo) {
			req := GenerateKeyRequest{Label: "x", Algo: algo, Size: size, Purpose: csr.SigningKey}
			assert.NoError(t, req.Validate(), "%s %d", algo, size)
		}
	}

	for name, want := range map[string]csr.KeyPurpose{
		"s": csr.SigningKey, "Sign": csr.SigningKey, " signing ": csr.SigningKey,
		"e": csr.EncryptionKey, "ENCRYPT": csr.EncryptionKey, "encryption": csr.EncryptionKey,
	} {
		got, err := ParsePurpose(name)
		require.NoError(t, err, name)
		assert.Equal(t, want, got, name)
	}
	_, err := ParsePurpose("verify")
	assert.ErrorContains(t, err, `unsupported purpose: "verify"`)

	for name, want := range map[string]string{
		"rsa": "RSA", " ECDSA ": "ECDSA", "ml-dsa": "ML-DSA", "MLDSA": "ML-DSA",
	} {
		got, err := KeyType(name)
		require.NoError(t, err, name)
		assert.Equal(t, want, got, name)
	}
	_, err = KeyType("AES")
	assert.ErrorContains(t, err, `unsupported key type: "AES"`)
}

func TestWriteSecret(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")

	require.NoError(t, writeSecret(path, []byte("one"), false))
	err := writeSecret(path, []byte("two"), false)
	require.ErrorIs(t, err, ErrOutputExists)
	require.NoError(t, writeSecret(path, []byte("three"), true))
	text, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "three", string(text))

	missing := filepath.Join(dir, "nofolder", "secret")
	assert.ErrorIs(t, writeSecret(missing, []byte("x"), false), os.ErrNotExist)
	assert.ErrorIs(t, writeSecret(missing, []byte("x"), true), os.ErrNotExist)
	// a folder can not be replaced by a file
	sub := filepath.Join(dir, "sub")
	require.NoError(t, os.Mkdir(sub, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "file"), nil, 0o600))
	assert.ErrorContains(t, writeSecret(sub, []byte("x"), true), "replace "+sub)

	assert.ErrorContains(t, checkOutput(filepath.Join(path, "below"), false), "output")
	assert.ErrorIs(t, checkOutput(path, false), ErrOutputExists)
	assert.NoError(t, checkOutput(path, true))
	assert.NoError(t, checkOutput(filepath.Join(dir, "new"), false))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	assert.Equal(t, []string{"secret", "sub"}, names, "no temporary file is left")
}

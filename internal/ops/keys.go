package ops

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"

	"github.com/effective-security/xpkitui/internal/provider"
)

const (
	// DefaultPageSize is the number of keys of a page when a request names
	// none. A page is what a table shows before the operator asks for more:
	// on a cloud provider every key of a page can cost a request.
	DefaultPageSize = 50

	// StateAll is the state that lists the keys in every state.
	StateAll = "all"

	// listSeparator separates the values of a list that was typed in one
	// field.
	listSeparator = ","
)

// ErrNotConfirmed is the cause when the text that was typed to destroy a
// key is not the label of the key.
var ErrNotConfirmed = errors.New("the label of the key was not typed")

// KeyTypes are the key types a listing shows unless a request says
// otherwise: the asymmetric keys a PKI uses, and not the symmetric data
// keys of a cloud account.
var KeyTypes = []string{
	certutil.KeyTypeRSA,
	certutil.KeyTypeECDSA,
	certutil.KeyTypeMLDSA,
}

// defaultKeyStates are the states a listing shows unless a request says
// otherwise.
var defaultKeyStates = []cryptoprov.KeyState{
	cryptoprov.KeyStateEnabled,
	cryptoprov.KeyStateDisabled,
}

// ListKeysRequest asks for one page of the keys of a token: hsm key list.
type ListKeysRequest struct {
	// Provider is the provider; the zero value is the default one.
	Provider provider.Ref
	// Token selects the token of a provider with several.
	Token TokenRef
	// Prefix lists the keys whose label starts with it.
	Prefix string
	// Label lists the keys with exactly this label.
	Label string
	// Usage lists the keys with one of the usages: "sign", "encrypt", or
	// both with a comma. Empty is any usage.
	Usage string
	// Types lists the keys of these types: RSA, ECDSA, ML-DSA. A value may
	// hold several with commas. Empty is KeyTypes, unless AllTypes is set.
	Types []string
	// Tags lists the keys that have every tag, or cloud label, with its
	// value. A PKCS#11 token has no tags and refuses the filter.
	Tags map[string]string
	// States lists the keys in these states: enabled, disabled,
	// pending_deletion, destroyed, unavailable, or StateAll. Empty is
	// enabled and disabled.
	States []string
	// AllTypes lists keys of every type, symmetric and MAC keys included.
	AllTypes bool
	// PageSize is the largest number of keys of the page;
	// DefaultPageSize when zero.
	PageSize int
	// PageToken is the NextPageToken of the page before, of a request with
	// the same filter; empty for the first page.
	PageToken string
}

// Validate reports a request no provider accepts. It needs no provider.
func (req *ListKeysRequest) Validate() error {
	_, err := req.query()
	return err
}

// Summary describes the filter of the request in one line, for the
// operator: "type=RSA,ECDSA,ML-DSA state=enabled,disabled prefix=prod_".
// What a request leaves empty is shown with the value that is used. A
// request that is not valid gives its error.
func (req *ListKeysRequest) Summary() string {
	q, err := req.query()
	if err != nil {
		return err.Error()
	}
	types, states := StateAll, StateAll
	if len(q.Filter.Types) > 0 {
		types = strings.Join(q.Filter.Types, listSeparator)
	}
	if len(q.Filter.States) > 0 {
		names := make([]string, len(q.Filter.States))
		for i, state := range q.Filter.States {
			names[i] = string(state)
		}
		states = strings.Join(names, listSeparator)
	}
	parts := []string{"type=" + types, "state=" + states}
	if q.Filter.Usage != 0 {
		parts = append(parts, "usage="+q.Filter.Usage.String())
	}
	if q.Filter.LabelPrefix != "" {
		parts = append(parts, "prefix="+q.Filter.LabelPrefix)
	}
	if q.Filter.Label != "" {
		parts = append(parts, "label="+q.Filter.Label)
	}
	for _, name := range slices.Sorted(maps.Keys(q.Filter.Tags)) {
		parts = append(parts, "tag="+name+"="+q.Filter.Tags[name])
	}
	return strings.Join(parts, " ")
}

// query returns the listing the request describes, as hsm-tool builds it
// from its flags.
func (req *ListKeysRequest) query() (*cryptoprov.ListKeysRequest, error) {
	if req == nil {
		return nil, errors.New("invalid list keys request: nil")
	}
	if req.PageSize < 0 {
		return nil, errors.Errorf("invalid page size: %d", req.PageSize)
	}
	q := &cryptoprov.ListKeysRequest{
		PageSize:  min(cmp.Or(req.PageSize, DefaultPageSize), cryptoprov.MaxPageSize),
		PageToken: req.PageToken,
		Filter: cryptoprov.KeyFilter{
			Label:       req.Label,
			LabelPrefix: req.Prefix,
			Tags:        req.Tags,
			States:      defaultKeyStates,
		},
		Fields: cryptoprov.KeyFieldMetadata | cryptoprov.KeyFieldState,
	}

	var err error
	if q.Filter.Usage, err = cryptoprov.ParseKeyUsage(req.Usage); err != nil {
		return nil, err
	}

	types := splitList(req.Types)
	switch {
	case len(types) > 0:
		for _, name := range types {
			t, err := KeyType(name)
			if err != nil {
				return nil, err
			}
			if !slices.Contains(q.Filter.Types, t) {
				q.Filter.Types = append(q.Filter.Types, t)
			}
		}
	case !req.AllTypes:
		q.Filter.Types = KeyTypes
	}

	if states := splitList(req.States); len(states) > 0 {
		q.Filter.States = nil
		for _, name := range states {
			if strings.EqualFold(name, StateAll) {
				// no filter on the state; it is still read, since the
				// table shows it
				q.Filter.States = nil
				break
			}
			state, err := cryptoprov.ParseKeyState(name)
			if err != nil {
				return nil, err
			}
			if !slices.Contains(q.Filter.States, state) {
				q.Filter.States = append(q.Filter.States, state)
			}
		}
	}
	if err := q.Validate(); err != nil {
		return nil, err
	}
	return q, nil
}

// splitList returns the values of a list whose elements are given apart or
// joined with commas, without the empty ones.
func splitList(values []string) []string {
	var list []string
	for _, value := range values {
		for item := range strings.SplitSeq(value, listSeparator) {
			if item = strings.TrimSpace(item); item != "" {
				list = append(list, item)
			}
		}
	}
	return list
}

// KeyType returns the key type a name stands for: RSA, ECDSA or ML-DSA,
// in any case and with "MLDSA" for ML-DSA.
func KeyType(name string) (string, error) {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if csr.IsPostQuantumAlgo(upper) {
		return certutil.KeyTypeMLDSA, nil
	}
	if slices.Contains(KeyTypes, upper) {
		return upper, nil
	}
	return "", errors.Errorf("unsupported key type: %q", name)
}

// ListKeysResult is one page of the keys of a token.
type ListKeysResult struct {
	// Token is the token that was listed. A provider without tokens is
	// one, with the names of the provider.
	Token cryptoprov.TokenInfo
	// Keys are the keys of the page. A page can hold fewer keys than
	// asked for while NextPageToken is set. It holds none only when the
	// listing has ended.
	Keys []cryptoprov.KeyInfo
	// NextPageToken asks for the page after this one; empty after the
	// last.
	NextPageToken string
}

// ListKeys returns one page of the keys of a token: the first page of the
// listing, from req.PageToken on, that has a key.
//
// A provider that checks a filter after its search (a PKCS#11 token with
// many objects, for a prefix) answers with pages without keys before the
// ones that have some. Such a page tells the operator nothing, so the page
// after it is read in its place, until one has keys or the listing ends.
// The context ends a listing that goes through many of them.
func (r *Runner) ListKeys(ctx context.Context, req *ListKeysRequest) (*ListKeysResult, error) {
	q, err := req.query()
	if err != nil {
		return nil, err
	}
	s, err := r.store(ctx, req.Provider, req.Token)
	if err != nil {
		return nil, err
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, errors.WithMessagef(err, "list keys on slot %d", s.token.SlotID)
		}
		page, err := s.keys.ListKeys(ctx, q)
		if err != nil {
			return nil, errors.WithMessagef(err, "failed to list keys on slot %d", s.token.SlotID)
		}
		if page == nil {
			return nil, errors.Errorf("failed to list keys on slot %d: the provider returned no page", s.token.SlotID)
		}
		if len(page.Keys) > 0 || page.NextPageToken == "" {
			return &ListKeysResult{
				Token:         s.token,
				Keys:          page.Keys,
				NextPageToken: page.NextPageToken,
			}, nil
		}
		if page.NextPageToken == q.PageToken {
			// a provider that returns the token it was given would be
			// asked forever
			return nil, errors.Errorf("failed to list keys on slot %d: the provider returned the page token of the request", s.token.SlotID)
		}
		q.PageToken = page.NextPageToken
	}
}

// KeyInfoRequest asks for the description of one key: hsm key info.
type KeyInfoRequest struct {
	// Provider is the provider; the zero value is the default one.
	Provider provider.Ref
	// Token selects the token of a provider with several.
	Token TokenRef
	// ID is the ID of the key, as a listing has it.
	ID string
	// Public asks for the public key in PEM.
	Public bool
	// Tags asks for the tags, or cloud labels, of the key.
	Tags bool
}

// Validate reports a request without a key. It needs no provider.
func (req *KeyInfoRequest) Validate() error {
	if req == nil {
		return errors.New("invalid key info request: nil")
	}
	if strings.TrimSpace(req.ID) == "" {
		return errors.New("key ID is required")
	}
	return nil
}

// KeyInfoResult describes one key.
type KeyInfoResult struct {
	// Token is the token the key is on.
	Token cryptoprov.TokenInfo
	// Key is the key, with the groups of fields the request asked for.
	Key cryptoprov.KeyInfo
	// URI is the pkcs11: URI a configuration stores to load the key. It
	// is empty for a key in memory, which has none, and for a key on a
	// token the provider is not logged in to.
	URI string
}

// KeyInfo describes one key of a token.
func (r *Runner) KeyInfo(ctx context.Context, req *KeyInfoRequest) (*KeyInfoResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	s, err := r.store(ctx, req.Provider, req.Token)
	if err != nil {
		return nil, err
	}
	fields := cryptoprov.KeyFieldMetadata | cryptoprov.KeyFieldState
	if req.Public {
		fields |= cryptoprov.KeyFieldPublicKey
	}
	if req.Tags {
		fields |= cryptoprov.KeyFieldTags
	}
	key, err := s.keys.KeyInfo(ctx, req.ID, fields)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to get key on slot %d", s.token.SlotID)
	}
	res := &KeyInfoResult{
		Token: s.token,
		Key:   *key,
	}
	// an in-memory provider exports the key itself, which is not asked for
	if s.token.Current && s.provider.Type() != cryptoprov.ProviderTypeInMemory {
		uri, exported, err := s.provider.ExportKey(ctx, req.ID)
		clear(exported)
		if err != nil {
			return nil, errors.WithMessagef(err, "failed to get the URI of key %q", req.ID)
		}
		res.URI = uri
	}
	return res, nil
}

// DestroyKeyRequest asks to destroy one key: hsm key remove.
type DestroyKeyRequest struct {
	// Provider is the provider; the zero value is the default one.
	Provider provider.Ref
	// Token selects the token of a provider with several.
	Token TokenRef
	// ID is the ID of the key, as a listing has it.
	ID string
	// Confirm is what the operator typed to confirm: the label of the
	// key, or its ID when it has no label (Confirmation).
	Confirm string
}

// Validate reports a request without a key or without the confirmation. It
// needs no provider, and so does not know the label: DestroyKey compares.
func (req *DestroyKeyRequest) Validate() error {
	if req == nil {
		return errors.New("invalid destroy key request: nil")
	}
	if strings.TrimSpace(req.ID) == "" {
		return errors.New("key ID is required")
	}
	if req.Confirm == "" {
		return errors.WithStack(ErrNotConfirmed)
	}
	return nil
}

// Confirmation returns what the operator types to destroy key: its label,
// or its ID when it has none.
func Confirmation(key *cryptoprov.KeyInfo) string {
	if key.Label != "" {
		return key.Label
	}
	return key.ID
}

// DestroyKeyResult says what was destroyed.
type DestroyKeyResult struct {
	// Token is the token the key was on.
	Token cryptoprov.TokenInfo
	// Key is the key as it was before.
	Key cryptoprov.KeyInfo
	// State is the state of the key after the call: destroyed, or
	// pending_deletion on a backend that defers the destruction (AWS KMS,
	// Google Cloud KMS). It is empty when the provider did not tell.
	State cryptoprov.KeyState
}

// DestroyKey destroys one key of a token, or schedules its destruction on a
// backend that defers it. It reads the key first and destroys it only when
// Confirm is its label, so a row that moved under the cursor, or a label of
// another key, destroys nothing: the error is then ErrNotConfirmed.
func (r *Runner) DestroyKey(ctx context.Context, req *DestroyKeyRequest) (*DestroyKeyResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	s, err := r.store(ctx, req.Provider, req.Token)
	if err != nil {
		return nil, err
	}
	key, err := s.keys.KeyInfo(ctx, req.ID, cryptoprov.KeyFieldMetadata|cryptoprov.KeyFieldState)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to get key on slot %d", s.token.SlotID)
	}
	if req.Confirm != Confirmation(key) {
		return nil, errors.Wrapf(ErrNotConfirmed, "key %q", req.ID)
	}

	if err := s.keys.DestroyKey(ctx, req.ID); err != nil {
		return nil, errors.WithMessagef(err, "unable to destroy key %q on slot %d", req.ID, s.token.SlotID)
	}
	res := &DestroyKeyResult{
		Token: s.token,
		Key:   *key,
	}
	after, err := s.keys.KeyInfo(ctx, req.ID, cryptoprov.KeyFieldState)
	switch {
	case err == nil:
		res.State = after.State
	case errors.Is(err, cryptoprov.ErrKeyNotFound):
		res.State = cryptoprov.KeyStateDestroyed
	}

	logger.KV(xlog.NOTICE,
		"status", "destroyed",
		"manufacturer", s.provider.Manufacturer(),
		"model", s.provider.Model(),
		"slot", s.token.SlotID,
		"id", key.ID,
		"label", key.Label,
		"state", string(res.State),
	)
	return res, nil
}

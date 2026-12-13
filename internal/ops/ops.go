package ops

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"

	"github.com/effective-security/xpkitui/internal/provider"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/xpkitui", "ops")

// ErrTokenNotFound is the cause when a provider has no token with the label
// and serial number of a TokenRef.
var ErrTokenNotFound = errors.New("token not found")

// Providers finds a provider of the session that is open; the zero Ref is
// the default one. Without a session it fails with provider.ErrNoSession. A
// provider.Manager is one.
type Providers interface {
	Provider(ref provider.Ref) (cryptoprov.Provider, error)
}

// Options configure a Runner.
type Options struct {
	// Now is the clock of the time stamp in a key label; time.Now when
	// nil.
	Now func() time.Time
	// Offline turns the operations that reach a network off: FetchCRL,
	// FetchOCSP, and ValidateCert with WithAIA or Revocation are
	// ErrOffline. A ceremony session of a plan without network has it.
	Offline bool
	// Network, when it is set, turns them off while it is off: the runner
	// of the program has the one the Ceremony workspace turns off while a
	// session of a plan without network is open.
	Network *NetworkSwitch
}

// NetworkSwitch turns the operations that reach a network off and on for
// the runners that have it (Options.Network). It is safe for concurrent
// use; the zero value is on.
type NetworkSwitch struct {
	off atomic.Bool
}

// SetOff turns the operations that reach a network off, or on again. A
// nil switch changes nothing.
func (n *NetworkSwitch) SetOff(off bool) {
	if n != nil {
		n.off.Store(off)
	}
}

// Off reports whether the operations that reach a network are off.
func (n *NetworkSwitch) Off() bool {
	return n != nil && n.off.Load()
}

// Runner runs the operations on the provider session of the program. It
// has no state of its own and is safe for concurrent use.
type Runner struct {
	providers Providers
	now       func() time.Time
	offline   bool
	network   *NetworkSwitch
}

// New returns a Runner over the providers of the open session.
func New(providers Providers, opts Options) *Runner {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Runner{
		providers: providers,
		now:       now,
		offline:   opts.Offline,
		network:   opts.Network,
	}
}

// Offline reports a runner whose operations reach no network now
// (Options.Offline, or Options.Network off).
func (r *Runner) Offline() bool {
	return r.offline || r.network.Off()
}

// online returns ErrOffline for an operation that reaches a network, when
// the runner is offline.
func (r *Runner) online(operation string) error {
	if r.Offline() {
		return errors.Wrapf(ErrOffline, "%s", operation)
	}
	return nil
}

// TokenRef selects a token of a provider that has several, which is a
// PKCS#11 module with its slots: the --token and --serial of hsm-tool. The
// zero value is the token the provider is logged in to. A token is selected
// when it has every value that is set, as the token of a token
// configuration is.
type TokenRef struct {
	// Label is the token label.
	Label string
	// Serial is the token serial number.
	Serial string
}

// IsCurrent reports whether t selects the token the provider is logged in
// to.
func (t TokenRef) IsCurrent() bool {
	return t == TokenRef{}
}

// matches reports whether t selects token.
func (t TokenRef) matches(token cryptoprov.TokenInfo) bool {
	if t.IsCurrent() {
		return token.Current
	}
	return (t.Label == "" || t.Label == token.Label) &&
		(t.Serial == "" || t.Serial == token.Serial)
}

// store is the key store an operation works on: a token of a provider.
type store struct {
	provider cryptoprov.Provider
	token    cryptoprov.TokenInfo
	keys     cryptoprov.KeyManager
}

// store returns the keys of the token that ref and token select. A provider
// without tokens is one token, which only the zero TokenRef selects. Of
// several tokens that match, the first is taken.
func (r *Runner) store(ctx context.Context, ref provider.Ref, token TokenRef) (*store, error) {
	p, err := r.providers.Provider(ref)
	if err != nil {
		return nil, err
	}
	keys, ok := p.(cryptoprov.KeyManager)
	if !ok {
		return nil, errors.Wrapf(cryptoprov.ErrNotSupported, "%s %s does not list its keys", p.Manufacturer(), p.Model())
	}
	tokens, ok := p.(cryptoprov.TokenManager)
	if !ok {
		if !token.IsCurrent() {
			return nil, errors.Wrapf(ErrTokenNotFound, "%s %s has no tokens: label=%q, serial=%q",
				p.Manufacturer(), p.Model(), token.Label, token.Serial)
		}
		return &store{
			provider: p,
			token: cryptoprov.TokenInfo{
				Manufacturer: p.Manufacturer(),
				Model:        p.Model(),
				Current:      true,
			},
			keys: keys,
		}, nil
	}

	list, err := tokens.ListTokens(ctx)
	if err != nil {
		return nil, errors.WithMessage(err, "failed to list tokens")
	}
	for _, info := range list {
		if !token.matches(info) {
			continue
		}
		if !info.Current {
			if keys, err = tokens.Token(info.SlotID); err != nil {
				return nil, errors.WithMessagef(err, "failed to open token on slot %d", info.SlotID)
			}
		}
		return &store{
			provider: p,
			token:    info,
			keys:     keys,
		}, nil
	}
	return nil, errors.Wrapf(ErrTokenNotFound, "label=%q, serial=%q", token.Label, token.Serial)
}

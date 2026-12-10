package pkiconf

import (
	"context"
	"fmt"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"

	"github.com/effective-security/xpkitui/internal/provider"
)

// LivePageSize is the number of keys the live check asks a provider for:
// one page, to show that the provider answers.
const LivePageSize = 20

// LiveProvider is what one provider of a session answered.
type LiveProvider struct {
	// Info describes the provider: the names of its configuration, its
	// type and its region.
	Info provider.Info
	// Tokens are the tokens of a provider with several, the one it is
	// logged in to marked.
	Tokens []cryptoprov.TokenInfo
	// ListsKeys reports a provider that lists keys; Keys and More are of
	// such a provider only.
	ListsKeys bool
	// Keys is the number of keys on the first page of its listing.
	Keys int
	// More reports that the listing has more pages.
	More bool
}

// LiveReport is the result of the live level of the check of a provider
// configuration: what the providers answered after they were loaded and
// logged in to. It is what "hsm-tool hsm key list" proves.
type LiveReport struct {
	// Config is the configuration the session was opened from.
	Config string
	// Providers are the providers of the session, the default one first.
	Providers []LiveProvider
	// Findings has an error for every list a provider did not give.
	Findings Findings
}

// CheckLive asks every provider of an open session for its tokens and for
// one page of its keys. The session is the proof that the providers load
// and that the login works; the lists show that they answer. Nothing is
// changed.
//
// A list a provider fails to give is a finding. The error is for a
// session that is not open and for a context that ended.
func CheckLive(ctx context.Context, session *provider.Session) (*LiveReport, error) {
	if session == nil {
		return nil, errors.WithStack(provider.ErrNoSession)
	}
	report := &LiveReport{
		Config: session.Config(),
	}
	for _, info := range session.Providers() {
		if err := ctx.Err(); err != nil {
			return nil, errors.WithStack(err)
		}
		live := LiveProvider{
			Info:      info,
			ListsKeys: info.HasKeys,
		}
		name := info.Ref.Manufacturer + " " + info.Ref.Model

		if info.HasTokens {
			tokens, err := session.Tokens(ctx, info.Ref)
			if err != nil {
				if ctx.Err() != nil {
					return nil, errors.WithStack(ctx.Err())
				}
				report.Findings = append(report.Findings, Finding{
					Severity: Error,
					Rule:     RuleLiveTokens,
					File:     info.Location,
					Message:  fmt.Sprintf("%s did not list its tokens: %s", name, err.Error()),
				})
			}
			live.Tokens = tokens
		}

		if info.HasKeys {
			page, err := listKeys(ctx, session, info.Ref)
			switch {
			case err != nil && ctx.Err() != nil:
				return nil, errors.WithStack(ctx.Err())
			case err != nil:
				report.Findings = append(report.Findings, Finding{
					Severity: Error,
					Rule:     RuleLiveKeys,
					File:     info.Location,
					Message:  fmt.Sprintf("%s did not list its keys: %s", name, err.Error()),
				})
			default:
				live.Keys = len(page.Keys)
				live.More = page.NextPageToken != ""
			}
		}
		report.Providers = append(report.Providers, live)
	}
	return report, nil
}

// listKeys asks a provider for the first page of its keys, of every type
// and in every state, with nothing but their IDs and names.
func listKeys(ctx context.Context, session *provider.Session, ref provider.Ref) (*cryptoprov.ListKeysResponse, error) {
	p, err := session.Provider(ref)
	if err != nil {
		return nil, err
	}
	keys, ok := p.(cryptoprov.KeyManager)
	if !ok {
		return nil, errors.Wrapf(cryptoprov.ErrNotSupported, "%s %s lists no keys", p.Manufacturer(), p.Model())
	}
	page, err := keys.ListKeys(ctx, &cryptoprov.ListKeysRequest{
		PageSize: LivePageSize,
	})
	if err != nil {
		return nil, errors.WithStack(err)
	}
	if page == nil {
		return nil, errors.New("the provider returned no page")
	}
	return page, nil
}

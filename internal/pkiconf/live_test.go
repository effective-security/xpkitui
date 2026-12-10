package pkiconf

import (
	"context"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
)

const livePIN = "7391-live"

// open opens a crypto configuration with a token of hsm as the default
// provider and the in-memory provider next to it.
func open(t *testing.T, hsm *providertest.HSM) (*provider.Manager, *provider.Session) {
	t.Helper()
	dir := t.TempDir()
	module, err := providertest.WriteModule(dir)
	require.NoError(t, err)
	token, err := providertest.WriteConfig(dir, module, "root")
	require.NoError(t, err)
	crypto := write(t, dir, "crypto.yaml", "default: "+token+"\nproviders:\n  - inmem\n", 0o600)

	report, err := LintProviderConfig(crypto, Options{})
	require.NoError(t, err)
	require.False(t, report.Findings.HasErrors(), text(report.Findings))

	manager := provider.New(provider.Options{Loaders: hsm.Loaders()})
	ctx := context.Background()
	plan, err := manager.Inspect(ctx, provider.Source{Config: crypto})
	require.NoError(t, err)
	answers := plan.Confirm()
	answers.PINs[0] = hsm.PIN
	session, err := manager.Open(ctx, plan, answers)
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Close() })
	return manager, session
}

func TestCheckLive(t *testing.T) {
	t.Parallel()
	hsm := &providertest.HSM{PIN: livePIN}
	_, session := open(t, hsm)
	ctx := context.Background()

	// a key on the token, so that the listing has one
	p, err := session.Provider(provider.Ref{})
	require.NoError(t, err)
	_, err = p.GenerateKey(ctx, &cryptoprov.GenerateKeyRequest{
		Label: "live-key",
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(t, err)

	report, err := CheckLive(ctx, session)
	require.NoError(t, err)
	assert.Equal(t, session.Config(), report.Config)
	assert.Empty(t, report.Findings, text(report.Findings))
	require.Len(t, report.Providers, 2)

	token := report.Providers[0]
	assert.True(t, token.Info.Default)
	assert.Equal(t, cryptoprov.ProviderTypePKCS11, token.Info.Type)
	require.Len(t, token.Tokens, 1)
	assert.True(t, token.Tokens[0].Current)
	assert.Equal(t, providertest.Serial, token.Tokens[0].Serial)
	assert.True(t, token.ListsKeys)
	assert.Equal(t, 1, token.Keys)
	assert.False(t, token.More)

	memory := report.Providers[1]
	assert.Equal(t, cryptoprov.ProviderTypeInMemory, memory.Info.Type)
	assert.Empty(t, memory.Tokens)
	assert.True(t, memory.ListsKeys)
	assert.Zero(t, memory.Keys)

	// the login happened once: the check logs in to nothing
	assert.Equal(t, 1, hsm.Logins())
	assert.NotContains(t, text(report.Findings), livePIN)
}

func TestCheckLiveFindings(t *testing.T) {
	t.Parallel()
	hsm := &providertest.HSM{
		PIN:       livePIN,
		TokensErr: errors.New("CKR_DEVICE_REMOVED"),
	}
	manager, session := open(t, hsm)
	ctx := context.Background()

	report, err := CheckLive(ctx, session)
	require.NoError(t, err)
	f := only(t, report.Findings, RuleLiveTokens)
	assert.Equal(t, Error, f.Severity)
	assert.Contains(t, f.Message, "SoftHSM root did not list its tokens")
	assert.Contains(t, f.Message, "CKR_DEVICE_REMOVED")
	assert.Equal(t, report.Providers[0].Info.Location, f.File)
	// the keys of the provider are still listed
	assert.True(t, report.Providers[0].ListsKeys)
	assert.Len(t, report.Providers, 2)

	// a context that ended is the error of the check
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = CheckLive(cancelled, session)
	require.ErrorIs(t, err, context.Canceled)

	// a session that was closed gives no list
	require.NoError(t, manager.Close())
	report, err = CheckLive(ctx, session)
	require.NoError(t, err)
	assert.Len(t, report.Findings.Of(RuleLiveTokens), 1)
	assert.Len(t, report.Findings.Of(RuleLiveKeys), 2)
	for _, f := range report.Findings {
		assert.Equal(t, Error, f.Severity)
	}

	_, err = CheckLive(ctx, nil)
	require.ErrorIs(t, err, provider.ErrNoSession)
}

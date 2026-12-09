package providertest_test

import (
	"context"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
)

func TestHSM(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	module, err := providertest.WriteModule(dir)
	require.NoError(t, err)
	config, err := providertest.WriteConfig(dir, module, "token")
	require.NoError(t, err)

	hsm := &providertest.HSM{PIN: "1234"}
	m := provider.New(provider.Options{Loaders: hsm.Loaders()})
	plan, err := m.Inspect(ctx, provider.Source{Config: config})
	require.NoError(t, err)
	require.True(t, plan.Tokens[0].AsksPIN)

	answers := plan.Confirm()
	answers.PINs[0] = "0000"
	_, err = m.Open(ctx, plan, answers)
	require.ErrorIs(t, err, providertest.ErrPIN)
	assert.Equal(t, 1, hsm.Logins())

	answers.PINs[0] = "1234"
	session, err := m.Open(ctx, plan, answers)
	require.NoError(t, err)
	assert.Equal(t, 2, hsm.Logins())
	info := session.Providers()[0]
	assert.Equal(t, cryptoprov.ProviderTypePKCS11, info.Type)
	assert.True(t, info.HasTokens)
	assert.True(t, info.HasKeys)

	tokens, err := session.Tokens(ctx, provider.Ref{})
	require.NoError(t, err)
	require.Len(t, tokens, 1)
	assert.Equal(t, "token", tokens[0].Label)
	assert.True(t, tokens[0].Current)

	p, err := session.Provider(provider.Ref{})
	require.NoError(t, err)
	key, err := p.GenerateKey(ctx, &cryptoprov.GenerateKeyRequest{Label: "k", Type: "ECDSA", Size: 256})
	require.NoError(t, err)
	id, _, err := p.IdentifyKey(ctx, key)
	require.NoError(t, err)
	uri, exported, err := p.ExportKey(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "pkcs11:manufacturer=SoftHSM;model=token;serial=0001;token=token;id="+id+";type=private", uri)
	assert.Equal(t, uri, string(exported))
	_, _, err = p.ExportKey(ctx, "nokey")
	assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
	other, err := p.(cryptoprov.TokenManager).Token(2)
	require.NoError(t, err)
	assert.NotNil(t, other)

	hsm.Tokens = []cryptoprov.TokenInfo{{SlotID: 9, Label: "other"}}
	tokens, err = session.Tokens(ctx, provider.Ref{})
	require.NoError(t, err)
	assert.Equal(t, uint(9), tokens[0].SlotID)
	hsm.TokensErr = errors.New("slot is gone")
	_, err = session.Tokens(ctx, provider.Ref{})
	assert.ErrorContains(t, err, "slot is gone")

	hsm.CloseErr = errors.New("C_Finalize failed")
	assert.ErrorContains(t, m.Close(), "C_Finalize failed")
	assert.Equal(t, 1, hsm.Closed())

	_, err = providertest.WriteModule(dir + "/nofolder")
	assert.Error(t, err)
	_, err = providertest.WriteConfig(dir+"/nofolder", module, "x")
	assert.Error(t, err)
}

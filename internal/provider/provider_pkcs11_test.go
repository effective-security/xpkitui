//go:build cgo && !xpki_without_pkcs11

package provider

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/xpki/v2/crypto11"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/testenv"
)

// vendorHSM is a manufacturer name that xpki has no provider for.
const vendorHSM = "xpkitui-test-vendor"

// TestSoftHSM opens the token of the SoftHSM fixture (make hsmconfig) with
// the loader of crypto11. Its parts run one after another: two sessions on
// one token share its login, and the second would not see a wrong PIN.
func TestSoftHSM(t *testing.T) {
	config := testenv.RequireSoftHSM(t)
	ctx := context.Background()

	var redacted []string
	m := New(Options{
		Redact: func(secret string) {
			redacted = append(redacted, secret)
		},
	})
	t.Cleanup(func() { assert.NoError(t, m.Close()) })

	plan, err := m.Inspect(ctx, Source{Config: config})
	require.NoError(t, err)
	require.Len(t, plan.Tokens, 1)
	fixture := plan.Tokens[0]
	assert.Equal(t, cryptoprov.ProviderTypePKCS11, fixture.Type)
	assert.Equal(t, softHSM, fixture.Manufacturer)
	assert.NotEmpty(t, fixture.TokenLabel)
	assert.False(t, fixture.AsksPIN, "the fixture has its PIN in a file")
	require.NotNil(t, fixture.Module)
	assert.True(t, filepath.IsAbs(fixture.Module.Path))
	assert.Len(t, fixture.Module.SHA256, 64)
	assert.Positive(t, fixture.Module.Size)
	assert.True(t, fixture.Module.Mode.IsRegular())
	pin := fixture.config().Pin()
	require.NotEmpty(t, pin)
	assert.Equal(t, []string{pin}, redacted, "the PIN of the file is redacted before a module is loaded")

	t.Run("PIN of the configuration", func(t *testing.T) {
		_, err := m.Open(ctx, plan, Answers{})
		require.ErrorIs(t, err, ErrModuleNotConfirmed)

		session, err := m.Open(ctx, plan, plan.Confirm())
		require.NoError(t, err)
		infos := session.Providers()
		require.Len(t, infos, 1)
		assert.Equal(t, cryptoprov.ProviderTypePKCS11, infos[0].Type)
		assert.Equal(t, cryptoprov.RegionLocal, infos[0].Region)
		assert.True(t, infos[0].HasTokens)
		assert.True(t, infos[0].HasKeys)
		assert.Equal(t, fixture.Module, infos[0].Module)

		tokens, err := session.Tokens(ctx, Ref{})
		require.NoError(t, err)
		var current []string
		for _, token := range tokens {
			if token.Current {
				current = append(current, token.Label)
			}
		}
		assert.Equal(t, []string{fixture.TokenLabel}, current, "the provider is logged in to the token of the fixture")

		require.NoError(t, m.Close())
		_, err = session.Tokens(ctx, Ref{})
		assert.ErrorIs(t, err, ErrClosed)
	})

	t.Run("typed PIN", func(t *testing.T) {
		// the token under the name of a vendor and without a PIN, as an
		// operator has it for a ceremony
		text, err := json.Marshal(map[string]string{
			"Manufacturer": vendorHSM,
			"Model":        "typed",
			"Path":         fixture.Module.Path,
			"TokenLabel":   fixture.TokenLabel,
			"TokenSerial":  fixture.TokenSerial,
		})
		require.NoError(t, err)
		typed := filepath.Join(t.TempDir(), "typed.json")
		require.NoError(t, os.WriteFile(typed, text, 0o600))

		plan, err := m.Inspect(ctx, Source{Config: typed})
		require.NoError(t, err)
		require.Len(t, plan.Tokens, 1)
		assert.Equal(t, cryptoprov.ProviderTypePKCS11, plan.Tokens[0].Type)
		assert.True(t, plan.Tokens[0].AsksPIN)

		// a wrong PIN is the error of the token, and nothing stays open
		answers := plan.Confirm()
		answers.PINs[0] = "wrong-" + pin
		_, err = m.Open(ctx, plan, answers)
		require.Error(t, err)
		assert.ErrorContains(t, err, "CKR_PIN_INCORRECT")
		assert.NotContains(t, err.Error(), pin)
		assert.Nil(t, m.Session())
		assert.Contains(t, redacted, "wrong-"+pin)

		answers.PINs[0] = pin
		session, err := m.Open(ctx, plan, answers)
		require.NoError(t, err)
		assert.Equal(t, Ref{Manufacturer: vendorHSM, Model: "typed"}, session.Providers()[0].Ref)
		tokens, err := session.Tokens(ctx, session.Providers()[0].Ref)
		require.NoError(t, err)
		assert.NotEmpty(t, tokens)
		require.NoError(t, m.Close())
	})
}

// TestSoftHSMModuleTokens lists the tokens of the module of the SoftHSM
// fixture without a login: the token of the fixture is among them, and no
// session is opened.
func TestSoftHSMModuleTokens(t *testing.T) {
	config := testenv.RequireSoftHSM(t)
	ctx := context.Background()
	m := New(Options{})
	plan, err := m.Inspect(ctx, Source{Config: config})
	require.NoError(t, err)
	require.Len(t, plan.Tokens, 1)
	fixture := plan.Tokens[0]
	require.NotNil(t, fixture.Module)

	module, err := DescribeModule(fixture.Module.Path)
	require.NoError(t, err)
	assert.Equal(t, fixture.Module.SHA256, module.SHA256)
	tokens, err := m.ModuleTokens(ctx, *module)
	require.NoError(t, err)
	var labels []string
	for _, token := range tokens {
		labels = append(labels, token.Label)
		assert.False(t, token.Current, token.Label)
		assert.True(t, token.Label != "" || token.Serial != "")
	}
	assert.Contains(t, labels, fixture.TokenLabel)
	assert.Nil(t, m.Session())

	// the two paths a module is loaded under give the same tokens: the
	// name of the open file, and the copy of it
	held, err := holdModule(fixture.Module.Path)
	require.NoError(t, err)
	defer held.release()
	for _, load := range []func() (string, func(), error){held.loadPath, held.privateCopy} {
		path, done, err := load()
		require.NoError(t, err)
		assert.NotEqual(t, fixture.Module.Path, path, "the path of the module is not used a second time")
		listed, err := crypto11.ListModuleTokens(ctx, path)
		done()
		require.NoError(t, err, path)
		assert.Len(t, listed, len(tokens), path)
	}
	require.NoError(t, held.unchanged())
}

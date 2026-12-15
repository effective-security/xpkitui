//go:build cgo && !xpki_without_pkcs11 && !xpki_without_aws

package ceremony

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/testenv"
)

// TestDevCeremonyOnSoftHSMAndKMS retains the mixed-provider security
// check. The combined configuration makes SoftHSM the default for Root.
func TestDevCeremonyOnSoftHSMAndKMS(t *testing.T) {
	token := devSoftHSM(t)
	requireDevKMS(t)
	crypto, err := os.ReadFile(filepath.Join(devDir, "crypto", devCrypto))
	require.NoError(t, err)
	runDevFixtures(t, devCeremony{
		files: map[string]string{
			devToken:  string(token),
			devCrypto: string(crypto),
		},
	}, devSoftRef, devFirstRef, devSecondRef, tokenPIN(t, token), awsSecret)
}

// TestDevCrypto opens the providers of etc/dev/crypto, as etc/dev/README.md
// tells an operator to: the token of the fixture, with the copy of its
// configuration make hsmconfig writes there, and the two emulators, each of
// which answers a listing.
func TestDevCrypto(t *testing.T) {
	testenv.RequireSoftHSM(t)
	testenv.RequireFile(t, "the token configuration make hsmconfig copies into etc/dev", filepath.Join(devDir, "crypto", devToken))
	requireDevKMS(t)

	ctx := context.Background()
	m := provider.New(provider.Options{})
	t.Cleanup(func() { assert.NoError(t, m.Close()) })
	plan, err := m.Inspect(ctx, provider.Source{Config: filepath.Join(devDir, "crypto", "crypto.yaml")})
	require.NoError(t, err)
	session, err := m.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)
	var refs []string
	for _, info := range session.Providers() {
		refs = append(refs, info.Ref.Manufacturer+"/"+info.Ref.Model)
	}
	assert.Equal(t, []string{"SoftHSM/", "AWSKMS/kms1", "AWSKMS/kms2"}, refs)
	r := ops.New(m, ops.Options{})
	for _, info := range session.Providers() {
		_, err := r.ListKeys(ctx, &ops.ListKeysRequest{Provider: info.Ref, PageSize: 1})
		assert.NoError(t, err, "%s answers", info.Ref.Manufacturer+"/"+info.Ref.Model)
	}
}

//go:build !xpki_without_aws

package ceremony

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/testenv"
)

var (
	devFirstRef = provider.Ref{
		Manufacturer: awskmscrypto.ProviderName,
		Model:        "kms1",
	}
	devSecondRef = provider.Ref{
		Manufacturer: awskmscrypto.ProviderName,
		Model:        "kms2",
	}
)

// awsSecret is the secret key the SDK of AWS gets for the emulator, apart
// from the ID of the key, which a request carries.
const awsSecret = "xpkitui-secret-of-the-emulator"

// TestDevCeremonyOnKMS runs the unmodified provider layout without a token.
func TestDevCeremonyOnKMS(t *testing.T) {
	requireDevKMS(t)
	request, l2 := runDevFixtures(t, devCeremony{}, devFirstRef, devFirstRef, devSecondRef, awsSecret)

	// The L2 operator has only the second provider, with no access to kms1.
	manager := provider.New(provider.Options{})
	t.Cleanup(func() { assert.NoError(t, manager.Close()) })
	source := provider.Source{Config: filepath.Join(devDir, "crypto", devKMS2File)}
	plan, err := manager.Inspect(t.Context(), source)
	require.NoError(t, err)
	session, err := manager.Open(t.Context(), plan, plan.Confirm())
	require.NoError(t, err)
	require.Len(t, session.Providers(), 1)
	require.Equal(t, devSecondRef, session.Providers()[0].Ref)
	results := manifest(t, request).Results
	require.Len(t, results, 3)
	require.Equal(t, "l2", results[2].Step)
	key, err := PublicKeys(session)(t.Context(), evidence.Key{URI: results[2].KeyURI})
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(key)
	require.NoError(t, err)
	assert.Equal(t, l2.RawSubjectPublicKeyInfo, der)
}

func requireDevKMS(t *testing.T) {
	t.Helper()
	testenv.RequireTCP(t, testenv.LocalKMSName, testenv.LocalKMS2)
	testenv.RequireTCP(t, testenv.LocalKMSName, testenv.LocalKMS)
	dir := t.TempDir()
	for name, file := range map[string]string{
		"AWS_CONFIG_FILE":             "config",
		"AWS_SHARED_CREDENTIALS_FILE": "credentials",
	} {
		path := filepath.Join(dir, file)
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		t.Setenv(name, path)
	}
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_ACCESS_KEY_ID", "notusedbyemulator")
	t.Setenv("AWS_SECRET_ACCESS_KEY", awsSecret)

}

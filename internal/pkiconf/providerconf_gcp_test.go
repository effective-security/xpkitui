//go:build !xpki_without_gcp

package pkiconf

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/stretchr/testify/require"
)

// TestGCPRefusesWhatTheLintRefuses gives a configuration without a key
// ring to the loader of the provider, which refuses it before it makes a
// client.
func TestGCPRefusesWhatTheLintRefuses(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, attributes := range map[string]string{
		"none":  "Endpoint=localhost:9000",
		"empty": "Keyring=",
	} {
		path := write(t, dir, name+".yaml", "manufacturer: GCPKMS\nmodel: KMS\nattributes: "+attributes+"\n", 0o600)
		cfg, err := loadToken(path)
		require.NoError(t, err, name)
		_, err = gcpkmscrypto.KmsLoader(cfg)
		require.Error(t, err, name)
		require.Contains(t, err.Error(), "Keyring", name)
	}
}

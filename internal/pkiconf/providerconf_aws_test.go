//go:build !xpki_without_aws

package pkiconf

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/stretchr/testify/require"
)

// TestAWSRefusesWhatTheLintRefuses gives the attributes the lint calls an
// error to the loader of the provider, which refuses each before it makes
// a client.
func TestAWSRefusesWhatTheLintRefuses(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, tc := range refusedByAWS {
		path := write(t, dir, tc.name+".yaml", "manufacturer: AWSKMS\nmodel: KMS\nattributes: Region=us-west-2,"+tc.attributes+"\n", 0o600)
		cfg, err := loadToken(path)
		require.NoError(t, err, tc.name)
		_, err = awskmscrypto.KmsLoader(cfg)
		require.Error(t, err, tc.name)
		require.Contains(t, err.Error(), "invalid", tc.name)
	}
}

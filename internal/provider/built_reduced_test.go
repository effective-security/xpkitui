//go:build xpki_without_pkcs11 && xpki_without_aws && xpki_without_gcp

package provider

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
)

// TestBuiltWithoutProviders is the build with the three tags of xpki, one
// of the builds of make test-tags: the provider in memory is what is left.
func TestBuiltWithoutProviders(t *testing.T) {
	t.Parallel()
	assert.Equal(t, map[cryptoprov.ProviderType]string{
		cryptoprov.ProviderTypePKCS11: ExcludedByTag,
		cryptoprov.ProviderTypeAWS:    ExcludedByTag,
		cryptoprov.ProviderTypeGCP:    ExcludedByTag,
	}, excluded(Built()))
}

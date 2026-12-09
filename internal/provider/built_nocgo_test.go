//go:build !cgo && !xpki_without_pkcs11 && !xpki_without_aws && !xpki_without_gcp

package provider

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
)

// TestBuiltWithoutCGO is the build with CGO_ENABLED=0, one of the builds
// of make test-tags: the PKCS#11 provider needs cgo.
func TestBuiltWithoutCGO(t *testing.T) {
	t.Parallel()
	assert.Equal(t, map[cryptoprov.ProviderType]string{
		cryptoprov.ProviderTypePKCS11: ExcludedNoCGO,
	}, excluded(Built()))
}

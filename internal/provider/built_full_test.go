//go:build cgo && !xpki_without_pkcs11 && !xpki_without_aws && !xpki_without_gcp

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestBuiltWithEveryProvider is the build of a release: nothing is left
// out.
func TestBuiltWithEveryProvider(t *testing.T) {
	t.Parallel()
	assert.Empty(t, excluded(Built()))
}

package provider

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestBuilt checks what the program says about its build against what the
// loaders of xpki do: a provider that is said to be left out is one whose
// loader refuses every configuration. It holds in every build; the reduced
// builds of make test-tags are the ones in which it has something to find.
func TestBuilt(t *testing.T) {
	t.Parallel()
	built := Built()
	var types []cryptoprov.ProviderType
	for _, c := range built {
		types = append(types, c.Type)
		assert.NotEmpty(t, c.Name)
	}
	assert.Equal(t, []cryptoprov.ProviderType{
		cryptoprov.ProviderTypePKCS11,
		cryptoprov.ProviderTypeAWS,
		cryptoprov.ProviderTypeGCP,
		cryptoprov.ProviderTypeInMemory,
	}, types)

	loaders := New(Options{}).loaders
	for _, c := range built {
		load, ok := loaders[c.Type]
		require.True(t, ok, "%s has a loader in every build", c.Name)
		if c.Excluded == "" {
			// a loader that is there is not called: it may wait for a
			// device or the network
			continue
		}
		assert.Contains(t, []string{ExcludedByTag, ExcludedNoCGO}, c.Excluded, c.Name)
		_, err := load(nil)
		require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded, c.Name)
	}

	memory := built[len(built)-1]
	assert.Empty(t, memory.Excluded, "the provider in memory is in every build")
	assert.Equal(t, built[0].Excluded, PKCS11Excluded(), "the reason the wizard gives is the one of About")
}

// excluded returns why each provider that is left out is.
func excluded(built []Compiled) map[cryptoprov.ProviderType]string {
	out := map[cryptoprov.ProviderType]string{}
	for _, c := range built {
		if c.Excluded != "" {
			out[c.Type] = c.Excluded
		}
	}
	return out
}

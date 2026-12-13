package review

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// TestValues checks the texts of the values a review shows.
func TestValues(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "no", CAText(false, 3))
	assert.Equal(t, "yes, with CAs below it", CAText(true, NoLimit))
	assert.Equal(t, "yes, with no CA below it", CAText(true, 0))
	assert.Equal(t, "yes, with 2 CA below it", CAText(true, 2))

	assert.Equal(t, "Acme", ProviderName(provider.Ref{Manufacturer: "Acme"}))
	assert.Equal(t, "Acme/hsm", ProviderName(provider.Ref{Manufacturer: "Acme", Model: "hsm"}))

	at := time.Date(2026, 12, 12, 15, 4, 5, 0, time.FixedZone("X", 3600))
	assert.Equal(t, "2026-12-12 14:04 UTC", Stamp(at))

	theme := kit.NewTheme(false)
	assert.Empty(t, Warnings(theme, nil, 40))
	lines := Warnings(theme, []string{"evil\x1b[2J"}, 40)
	assert.Len(t, lines, 2, "a warning and an empty line")
	assert.Contains(t, lines[0], `evil\x1b[2J`)
}

// TestAsk checks the question of each kind of signing: it says what the
// word does.
func TestAsk(t *testing.T) {
	t.Parallel()
	tcs := []struct {
		req  ops.Signing
		want string
	}{
		{&ops.CreateCSRRequest{}, "Type approve to create the key and sign the request with it"},
		{&ops.CreateCSRRequest{KeyID: "key-1"}, "Type approve to sign the request with the key that exists"},
		{&ops.CreateRootRequest{}, "Type approve to create the key and sign its own certificate with it"},
		{&ops.SignCSRRequest{}, "Type approve to sign with this key"},
	}
	for _, tc := range tcs {
		assert.Equal(t, tc.want, Ask(tc.req))
	}
}

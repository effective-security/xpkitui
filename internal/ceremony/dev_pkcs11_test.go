//go:build cgo && !xpki_without_pkcs11

package ceremony

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/testenv"
)

var devSoftRef = provider.Ref{Manufacturer: "SoftHSM"}

func devSoftHSM(t *testing.T) []byte {
	t.Helper()
	token, err := os.ReadFile(testenv.RequireSoftHSM(t))
	require.NoError(t, err)
	return token
}

// TestDevCeremonyOnSoftHSM runs all three steps on the development token
// without requiring AWS support or either emulator.
func TestDevCeremonyOnSoftHSM(t *testing.T) {
	token := devSoftHSM(t)
	runDevFixtures(t, devCeremony{
		single: devToken,
		files:  map[string]string{devToken: string(token)},
	}, devSoftRef, devSoftRef, devSoftRef, tokenPIN(t, token))
}

// tokenPIN returns the PIN of a token configuration, read from its file
// when the configuration names one, as the one of the fixture does.
func tokenPIN(t *testing.T, config []byte) string {
	t.Helper()
	var token struct {
		Pin string
	}
	require.NoError(t, json.Unmarshal(config, &token))
	pin := token.Pin
	if path, ok := strings.CutPrefix(pin, "file:"); ok {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		pin = strings.TrimSpace(string(data))
	}
	require.GreaterOrEqual(t, len(pin), 4, "the PIN of the fixture is long enough to be found")
	return pin
}

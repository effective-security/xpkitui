package pkiconf

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedactPIN(t *testing.T) {
	t.Parallel()
	const head = "# the token of the ceremony\nmanufacturer: SoftHSM\nmodel: v2 # the model\npath: /usr/lib/softhsm/libsofthsm2.so\n"

	t.Run("a PIN in YAML", func(t *testing.T) {
		t.Parallel()
		data := head + "pin: \"" + literalPIN + "\" # typed by hand\ntoken_label: ceremony\n"
		content, redacted, err := RedactPIN("token.yaml", []byte(data))
		require.NoError(t, err)
		assert.True(t, redacted)
		// the line of the PIN and no other: the comments stay
		assert.Equal(t, head+"pin: "+PINRedacted+" # typed by hand\ntoken_label: ceremony\n", string(content))

		// what was redacted stays as it is
		again, redacted, err := RedactPIN("token.yaml", content)
		require.NoError(t, err)
		assert.False(t, redacted)
		assert.Equal(t, string(content), string(again))
	})

	t.Run("a PIN in JSON", func(t *testing.T) {
		t.Parallel()
		data := "{\n  \"Manufacturer\": \"SoftHSM\",\n  \"Pin\": \"" + literalPIN + "\",\n  \"TokenLabel\": \"ceremony\"\n}\n"
		content, redacted, err := RedactPIN("token.json", []byte(data))
		require.NoError(t, err)
		assert.True(t, redacted)
		assert.NotContains(t, string(content), literalPIN)
		var after tokenFile
		require.NoError(t, decode("token.json", content, &after))
		assert.Equal(t, tokenFile{
			Manufacturer: "SoftHSM",
			TokenLabel:   "ceremony",
			Pin:          PINRedacted,
		}, after)
	})

	t.Run("nothing to take out", func(t *testing.T) {
		t.Parallel()
		for name, pin := range map[string]string{
			"no PIN":        "",
			"an empty PIN":  "pin: \"\"\n",
			"a PIN file":    "pin: file:/etc/xpki/pin.txt\n",
			"taken out":     "pin: " + PINRedacted + "\n",
			"a PIN, quoted": "pin: '" + PINRedacted + "'\n",
		} {
			data := head + pin
			content, redacted, err := RedactPIN("token.yaml", []byte(data))
			require.NoError(t, err, name)
			assert.False(t, redacted, name)
			assert.Equal(t, data, string(content), name)
		}
	})

	t.Run("a PIN that is not taken out", func(t *testing.T) {
		t.Parallel()
		for name, data := range map[string]string{
			"under an anchor":         head + "token_label: &pin " + literalPIN + "\npin: *pin\n",
			"an anchor at the PIN":    head + "pin: &pin " + literalPIN + "\ntoken_label: *pin\n",
			"in another value":        head + "pin: " + literalPIN + "\ntoken_label: " + literalPIN + "\n",
			"in a comment":            head + "pin: " + literalPIN + " # was " + literalPIN + "\n",
			"inside another value":    head + "pin: " + literalPIN + "\nattributes: pin=" + literalPIN + "\n",
			"a short one, in a value": head + "pin: 7\ntoken_serial: \"7\"\n",
			"not YAML":                "pin: [" + literalPIN + "\n",
			"not a configuration":     "pin:\n  - " + literalPIN + "\n",
			"an empty file":           "",
		} {
			content, redacted, err := RedactPIN("token.yaml", []byte(data))
			require.Error(t, err, name)
			assert.ErrorIs(t, err, ErrNotRedacted, name)
			assert.Nil(t, content, name)
			assert.False(t, redacted, name)
			assert.NotContains(t, err.Error(), literalPIN, name)
		}
	})

	t.Run("a short PIN next to other text", func(t *testing.T) {
		t.Parallel()
		// "7" is in the path and in the comment: it is no value of its own
		data := "manufacturer: SoftHSM\npath: /opt/hsm7/lib.so # version 7\npin: 7\n"
		content, redacted, err := RedactPIN("token.yaml", []byte(data))
		require.NoError(t, err)
		assert.True(t, redacted)
		assert.Equal(t, "manufacturer: SoftHSM\npath: /opt/hsm7/lib.so # version 7\npin: "+PINRedacted+"\n", string(content))
	})
}

// TestLintReadsThroughTheCaller: a caller that gives a reader gets every
// file of a configuration through it, once, and no other file is read.
func TestLintReadsThroughTheCaller(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	lib := module(t, dir)
	pinFile := write(t, dir, "pin.txt", literalPIN+"\n", 0o600)
	first := write(t, dir, "first.yaml", "manufacturer: SoftHSM\nmodel: a\npath: "+lib+"\ntoken_label: one\npin: file:"+pinFile+"\n", 0o600)
	second := write(t, dir, "second.yaml", "manufacturer: AWSKMS\nmodel: b\nattributes: Region=us-west-2\n", 0o600)
	crypto := write(t, dir, "crypto.yaml", "default: first.yaml\nproviders:\n  - second.yaml\n  - missing.yaml\n", 0o600)

	var read []string
	opts := Options{
		Read: func(path string) ([]byte, error) {
			read = append(read, path)
			return os.ReadFile(path)
		},
	}
	report, err := LintProviderConfig(crypto, opts)
	require.NoError(t, err)
	assert.Equal(t, []string{crypto, first, second, filepath.Join(dir, "missing.yaml")}, read)
	only(t, report.Findings, RuleTokenConfig)
	assert.Len(t, report.Tokens, 2)

	read = nil
	_, err = LintToken(first, opts)
	require.NoError(t, err)
	assert.Equal(t, []string{first}, read)

	read = nil
	_, err = LintCrypto(crypto, opts)
	require.NoError(t, err)
	assert.Len(t, read, 4)

	// the error of the reader is the error of the check
	_, err = LintProviderConfig(crypto, Options{
		Read: func(string) ([]byte, error) { return nil, os.ErrPermission },
	})
	assert.ErrorIs(t, err, os.ErrPermission)
}

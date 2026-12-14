package release

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixtures of testdata (testdata/README.md) and the IDs of their keys.
const (
	testdataDir      = "testdata"
	testKeyFile      = "test.pub"
	hashedSigFile    = "hashed.minisig"
	legacySigFile    = "legacy.minisig"
	releaseSigFile   = "release.minisig"
	testKeyID        = "D178AAECC5575A5F"
	testComment      = "xpkitui v0.1.1"
	releaseKeyID     = "8E4F6926B668F77C"
	releaseComment   = "xpkitui test fixture, not a release"
	linuxArchive     = "xpkitui_v0.1.1_linux_amd64.tar.gz"
	darwinArchive    = "xpkitui_v0.1.1_darwin_arm64.tar.gz"
	linuxContent     = "alpha\n"
	darwinContent    = "beta\n"
	signatureLineSig = 1
	signatureLineTC  = 2
)

// fixture returns the content of a file of testdata.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(testdataDir, name))
	require.NoError(t, err)
	return b
}

// testKey returns the public key of the fixtures.
func testKey(t *testing.T) PublicKey {
	t.Helper()
	k, err := ParsePublicKey(fixture(t, testKeyFile))
	require.NoError(t, err)
	return k
}

// withLine returns the signature file text with its line i replaced.
func withLine(t *testing.T, text []byte, i int, line string) []byte {
	t.Helper()
	lines := splitLines(text)
	require.Len(t, lines, signatureLines)
	lines[i] = line
	return []byte(strings.Join(lines, "\n") + "\n")
}

func TestParsePublicKey(t *testing.T) {
	t.Parallel()
	file := fixture(t, testKeyFile)
	k, err := ParsePublicKey(file)
	require.NoError(t, err)
	assert.Equal(t, testKeyID, k.ID())

	bare := splitLines(file)[1]
	k2, err := ParsePublicKey([]byte(bare))
	require.NoError(t, err, "the line of base64 alone")
	assert.Equal(t, k, k2)

	crlf := strings.ReplaceAll(string(file), "\n", "\r\n")
	k3, err := ParsePublicKey([]byte(crlf))
	require.NoError(t, err, "a file with carriage returns")
	assert.Equal(t, k, k3)

	raw, err := base64.StdEncoding.DecodeString(bare)
	require.NoError(t, err)
	otherAlgorithm := append([]byte(algorithmHashed), raw[algorithmSize:]...)

	for name, text := range map[string]string{
		"empty":             "",
		"two keys":          bare + "\n" + bare,
		"no comment prefix": "a comment\n" + bare,
		"three lines":       "untrusted comment: x\n" + bare + "\n" + bare,
		"not base64":        "untrusted comment: x\n" + "!!!!",
		"short":             base64.StdEncoding.EncodeToString(raw[:publicKeySize-1]),
		"long":              base64.StdEncoding.EncodeToString(append(raw, 0)),
		"algorithm":         base64.StdEncoding.EncodeToString(otherAlgorithm),
	} {
		_, err := ParsePublicKey([]byte(text))
		assert.ErrorIs(t, err, ErrMalformed, name)
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()
	k := testKey(t)
	message := fixture(t, ChecksumsFile)
	for _, file := range []string{hashedSigFile, legacySigFile} {
		s, err := ParseSignature(fixture(t, file))
		require.NoError(t, err, file)
		assert.Equal(t, file == hashedSigFile, s.hashed, file)
		assert.Equal(t, testKeyID, s.KeyID(), file)
		assert.Equal(t, testComment, s.TrustedComment, file)
		assert.NoError(t, k.Verify(message, s), file)

		tampered := append([]byte(nil), message...)
		tampered[0] ^= 1
		assert.ErrorIs(t, k.Verify(tampered, s), ErrBadSignature, file+": a changed file")
		assert.ErrorIs(t, k.Verify(append(message, '\n'), s), ErrBadSignature, file+": a longer file")
	}
}

func TestVerifyTampered(t *testing.T) {
	t.Parallel()
	k := testKey(t)
	message := fixture(t, ChecksumsFile)
	text := fixture(t, hashedSigFile)

	comment := withLine(t, text, signatureLineTC, trustedPrefix+"xpkitui v9.9.9")
	s, err := ParseSignature(comment)
	require.NoError(t, err)
	err = k.Verify(message, s)
	require.ErrorIs(t, err, ErrBadSignature, "a changed trusted comment")
	assert.Contains(t, err.Error(), "trusted comment")

	raw, err := base64.StdEncoding.DecodeString(splitLines(text)[signatureLineSig])
	require.NoError(t, err)
	raw[len(raw)-1] ^= 1
	sig := withLine(t, text, signatureLineSig, base64.StdEncoding.EncodeToString(raw))
	s, err = ParseSignature(sig)
	require.NoError(t, err)
	assert.ErrorIs(t, k.Verify(message, s), ErrBadSignature, "a changed signature")

	crlf := strings.ReplaceAll(string(text), "\n", "\r\n")
	s, err = ParseSignature([]byte(crlf))
	require.NoError(t, err, "a file with carriage returns")
	assert.NoError(t, k.Verify(message, s))
}

func TestVerifyOtherKey(t *testing.T) {
	t.Parallel()
	release, err := ParsePublicKey(keyFile)
	require.NoError(t, err)
	s, err := ParseSignature(fixture(t, hashedSigFile))
	require.NoError(t, err)
	err = release.Verify(fixture(t, ChecksumsFile), s)
	require.ErrorIs(t, err, ErrOtherKey)
	assert.Contains(t, err.Error(), testKeyID)
	assert.Contains(t, err.Error(), releaseKeyID)
}

func TestParseSignatureMalformed(t *testing.T) {
	t.Parallel()
	text := fixture(t, hashedSigFile)
	lines := splitLines(text)
	raw, err := base64.StdEncoding.DecodeString(lines[signatureLineSig])
	require.NoError(t, err)
	otherAlgorithm := append([]byte("Ex"), raw[algorithmSize:]...)
	global, err := base64.StdEncoding.DecodeString(lines[3])
	require.NoError(t, err)

	cases := map[string][]byte{
		"empty":            nil,
		"three lines":      []byte(strings.Join(lines[:3], "\n")),
		"five lines":       append(append([]byte(nil), text...), "extra\n"...),
		"untrusted prefix": withLine(t, text, 0, "comment: x"),
		"trusted prefix":   withLine(t, text, signatureLineTC, "comment: x"),
		"not base64":       withLine(t, text, signatureLineSig, "!!!!"),
		"short":            withLine(t, text, signatureLineSig, base64.StdEncoding.EncodeToString(raw[:signatureSize-1])),
		"algorithm":        withLine(t, text, signatureLineSig, base64.StdEncoding.EncodeToString(otherAlgorithm)),
		"global base64":    withLine(t, text, 3, "!!!!"),
		"global short":     withLine(t, text, 3, base64.StdEncoding.EncodeToString(global[:len(global)-1])),
	}
	for name, text := range cases {
		_, err := ParseSignature(text)
		assert.ErrorIs(t, err, ErrMalformed, name)
		assert.False(t, errors.Is(err, ErrBadSignature), name)
	}
}

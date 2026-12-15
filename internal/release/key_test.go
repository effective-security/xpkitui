package release

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestKey checks the key compiled into the program. Its ID is pinned: a
// new key of the releases changes this test, Documentation/release.md and
// the fixture testdata/release.minisig in the same change.
func TestKey(t *testing.T) {
	t.Parallel()
	k, err := Key()
	require.NoError(t, err)
	assert.Equal(t, releaseKeyID, k.ID())

	// the line of the key file, which minisign -P takes
	lines := splitLines(keyFile)
	assert.Equal(t, lines[len(lines)-1], k.String())
	again, err := ParsePublicKey([]byte(k.String()))
	require.NoError(t, err)
	assert.Equal(t, k, again)
	assert.Empty(t, PublicKey{}.String(), "a zero key has no text")
}

func TestVerifyRelease(t *testing.T) {
	t.Parallel()
	checksums := fixture(t, ChecksumsFile)
	c, comment, err := Verify(checksums, fixture(t, releaseSigFile))
	require.NoError(t, err)
	assert.Equal(t, releaseComment, comment)
	assert.Equal(t, []string{linuxArchive, darwinArchive}, c.Names())

	_, _, err = Verify(checksums, fixture(t, hashedSigFile))
	assert.ErrorIs(t, err, ErrOtherKey, "signed with the key of the tests")

	_, _, err = Verify(checksums, []byte("not a signature"))
	assert.ErrorIs(t, err, ErrMalformed)

	_, _, err = VerifyWith(testKey(t), checksums, fixture(t, legacySigFile))
	assert.ErrorIs(t, err, ErrLegacy, "a release is signed of the BLAKE2b-512 of the file")
	c, comment, err = VerifyWith(testKey(t), checksums, fixture(t, hashedSigFile))
	require.NoError(t, err, "a release candidate, signed with another key")
	assert.Equal(t, testComment, comment)
	assert.Len(t, c.Names(), 2)

	tampered := append([]byte(nil), checksums...)
	tampered[0] ^= 1
	_, _, err = Verify(tampered, fixture(t, releaseSigFile))
	require.ErrorIs(t, err, ErrBadSignature)
	assert.Contains(t, err.Error(), ChecksumsFile)
}

func TestVerifyWithoutKey(t *testing.T) {
	t.Parallel()
	// a signature of the key ID zero, checked with a PublicKey that
	// ParsePublicKey did not make
	sig := fixture(t, hashedSigFile)
	parsed, err := ParseSignature(sig)
	require.NoError(t, err)
	parsed.id = [keyIDSize]byte{}
	assert.ErrorIs(t, PublicKey{}.Verify(fixture(t, ChecksumsFile), parsed), ErrMalformed)
	_, _, err = VerifyWith(PublicKey{}, fixture(t, ChecksumsFile), sig)
	assert.Error(t, err)
}

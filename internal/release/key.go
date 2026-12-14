package release

import (
	_ "embed"
	"sync"

	"github.com/cockroachdb/errors"
)

// keyFile is the public key of the releases, as minisign -G wrote it. Its
// secret key is kept offline by a maintainer (Documentation/release.md).
//
//go:embed minisign.pub
var keyFile []byte

// releaseKey parses keyFile once.
var releaseKey = sync.OnceValues(func() (PublicKey, error) {
	return ParsePublicKey(keyFile)
})

// Key returns the public key of the releases, which is compiled into the
// binary. The error is for a binary built with a key file that is not a
// key; a test of the package fails on it.
func Key() (PublicKey, error) {
	return releaseKey()
}

// Verify checks the signature of a checksum file with the key of the
// releases and returns the digests it has and the trusted comment of the
// signature, which names the version of the release.
func Verify(checksums, signature []byte) (Checksums, string, error) {
	key, err := Key()
	if err != nil {
		return Checksums{}, "", err
	}
	return VerifyWith(key, checksums, signature)
}

// VerifyWith is Verify with another key: the one of a release candidate
// in TestReleaseDir, or the key of the tests of an upgrade. A release is
// signed in the default format of minisign, of the BLAKE2b-512 of the
// file, so a signature in the legacy format is refused, as minisign -H
// does.
func VerifyWith(key PublicKey, checksums, signature []byte) (Checksums, string, error) {
	sig, err := ParseSignature(signature)
	if err != nil {
		return Checksums{}, "", err
	}
	if !sig.hashed {
		return Checksums{}, "", errors.Wrap(ErrLegacy, SignatureFile)
	}
	if err := key.Verify(checksums, sig); err != nil {
		return Checksums{}, "", errors.WithMessage(err, ChecksumsFile)
	}
	c, err := ParseChecksums(checksums)
	if err != nil {
		return Checksums{}, "", errors.WithMessage(err, ChecksumsFile)
	}
	return c, sig.TrustedComment, nil
}

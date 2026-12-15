package release

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/cockroachdb/errors"
	"golang.org/x/crypto/blake2b"
)

// The parts of the formats of minisign: the algorithm of a key or of a
// signature (Ed25519; with "ED" the signature is of the BLAKE2b-512 of the
// file, as minisign makes it by default), the size of the ID of a key, and
// the lines of a key and of a signature.
const (
	algorithmPure   = "Ed"
	algorithmHashed = "ED"
	algorithmSize   = 2
	keyIDSize       = 8
	publicKeySize   = algorithmSize + keyIDSize + ed25519.PublicKeySize
	signatureSize   = algorithmSize + keyIDSize + ed25519.SignatureSize
	untrustedPrefix = "untrusted comment: "
	trustedPrefix   = "trusted comment: "
	signatureLines  = 4
)

var (
	// ErrMalformed is a key or a signature that is not in the format of
	// minisign.
	ErrMalformed = errors.New("not in the format of minisign")
	// ErrOtherKey is a signature made with another key than the one it is
	// checked with.
	ErrOtherKey = errors.New("signed with another key")
	// ErrBadSignature is a signature that does not verify: the file or the
	// trusted comment is not the one that was signed.
	ErrBadSignature = errors.New("the signature does not verify")
	// ErrLegacy is a signature of a release in the legacy format of
	// minisign, of the file itself: a release is signed in the default
	// format.
	ErrLegacy = errors.New("a signature in the legacy format of minisign")
)

// PublicKey is a public key of minisign.
type PublicKey struct {
	id  [keyIDSize]byte
	key ed25519.PublicKey
}

// ID returns the ID of the key as minisign prints it: 16 hexadecimal
// digits, in capitals.
func (k PublicKey) ID() string {
	return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(k.id[:]))
}

// String returns the key as the line of base64 that minisign -P takes,
// which ParsePublicKey reads; empty for a zero key.
func (k PublicKey) String() string {
	if len(k.key) != ed25519.PublicKeySize {
		return ""
	}
	raw := make([]byte, 0, publicKeySize)
	raw = append(raw, algorithmPure...)
	raw = append(raw, k.id[:]...)
	raw = append(raw, k.key...)
	return base64.StdEncoding.EncodeToString(raw)
}

// ParsePublicKey reads a public key of minisign: the file minisign -G
// writes, with its comment line, or its line of base64 alone.
func ParsePublicKey(text []byte) (PublicKey, error) {
	lines := splitLines(text)
	if len(lines) == 2 && strings.HasPrefix(lines[0], untrustedPrefix) {
		lines = lines[1:]
	}
	if len(lines) != 1 {
		return PublicKey{}, errors.Wrap(ErrMalformed, "a public key is one line of base64")
	}
	raw, err := base64.StdEncoding.DecodeString(lines[0])
	if err != nil || len(raw) != publicKeySize || string(raw[:algorithmSize]) != algorithmPure {
		return PublicKey{}, errors.Wrap(ErrMalformed, "the public key")
	}
	var k PublicKey
	copy(k.id[:], raw[algorithmSize:])
	k.key = ed25519.PublicKey(bytes.Clone(raw[algorithmSize+keyIDSize:]))
	return k, nil
}

// Signature is a signature of minisign.
type Signature struct {
	hashed bool
	id     [keyIDSize]byte
	sig    []byte
	// TrustedComment is the trusted comment of the signature, which the
	// global signature covers: a release names its version there.
	TrustedComment string
	global         []byte
}

// KeyID returns the ID of the key that made the signature, as
// PublicKey.ID does.
func (s *Signature) KeyID() string {
	return PublicKey{id: s.id}.ID()
}

// ParseSignature reads a signature of minisign: an untrusted comment, the
// signature, the trusted comment and the global signature, one line each.
func ParseSignature(text []byte) (*Signature, error) {
	lines := splitLines(text)
	if len(lines) != signatureLines ||
		!strings.HasPrefix(lines[0], untrustedPrefix) ||
		!strings.HasPrefix(lines[2], trustedPrefix) {
		return nil, errors.Wrap(ErrMalformed, "a signature has four lines")
	}
	raw, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil || len(raw) != signatureSize {
		return nil, errors.Wrap(ErrMalformed, "the signature")
	}
	s := &Signature{
		TrustedComment: strings.TrimPrefix(lines[2], trustedPrefix),
	}
	switch string(raw[:algorithmSize]) {
	case algorithmPure:
	case algorithmHashed:
		s.hashed = true
	default:
		return nil, errors.Wrap(ErrMalformed, "the algorithm of the signature")
	}
	copy(s.id[:], raw[algorithmSize:])
	s.sig = bytes.Clone(raw[algorithmSize+keyIDSize:])
	s.global, err = base64.StdEncoding.DecodeString(lines[3])
	if err != nil || len(s.global) != ed25519.SignatureSize {
		return nil, errors.Wrap(ErrMalformed, "the global signature")
	}
	return s, nil
}

// Verify checks that s is the signature of message by k, and that its
// trusted comment is the one that was signed.
func (k PublicKey) Verify(message []byte, s *Signature) error {
	if len(k.key) != ed25519.PublicKeySize {
		// a PublicKey that ParsePublicKey did not make: no key
		return errors.Wrap(ErrMalformed, "no public key")
	}
	if s.id != k.id {
		return errors.Wrapf(ErrOtherKey, "the key %s, not %s", s.KeyID(), k.ID())
	}
	signed := message
	if s.hashed {
		sum := blake2b.Sum512(message)
		signed = sum[:]
	}
	if !ed25519.Verify(k.key, signed, s.sig) {
		return errors.Wrap(ErrBadSignature, "the file")
	}
	global := append(bytes.Clone(s.sig), s.TrustedComment...)
	if !ed25519.Verify(k.key, global, s.global) {
		return errors.Wrap(ErrBadSignature, "the trusted comment")
	}
	return nil
}

// splitLines returns the lines of text without their ends, a carriage
// return among them, and without the empty line after the last line feed.
func splitLines(text []byte) []string {
	var lines []string
	for line := range strings.SplitSeq(strings.TrimSuffix(string(text), "\n"), "\n") {
		lines = append(lines, strings.TrimSuffix(line, "\r"))
	}
	return lines
}

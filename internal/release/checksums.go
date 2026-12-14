package release

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
)

// The files of a release besides its archives, the suffix minisign gives
// the signature of a file, and the separators of a line of sha256sum: two
// spaces, or a space and the mark of binary mode.
const (
	ChecksumsFile   = "checksums.txt"
	SignatureSuffix = ".minisig"
	SignatureFile   = ChecksumsFile + SignatureSuffix
	textSeparator   = "  "
	binSeparator    = " *"
	hexDigestSize   = 2 * sha256.Size
	separatorSize   = len(textSeparator)
)

var (
	// ErrNotChecksums is a checksum file that is not in the format of
	// sha256sum, or that names a file that is not a plain name, or one
	// twice.
	ErrNotChecksums = errors.New("not a checksum file of sha256sum")
	// ErrNotListed is a file that the checksum file does not name.
	ErrNotListed = errors.New("not in the checksum file")
	// ErrDigest is a file whose digest is not the one of the checksum
	// file.
	ErrDigest = errors.New("not the file of the checksum file")
)

// Checksums are the SHA-256 digests of the files of a release, by the
// name of the file.
type Checksums struct {
	names   []string
	digests map[string][sha256.Size]byte
}

// Names returns the names of the files, in the order of the checksum
// file.
func (c Checksums) Names() []string {
	return append([]string(nil), c.names...)
}

// ParseChecksums reads a checksum file in the format of sha256sum: a line
// of the hexadecimal digest, a separator and the name of a file for each
// file. A name is the name of a file alone, without a folder, and is named
// once.
func ParseChecksums(text []byte) (Checksums, error) {
	c := Checksums{digests: map[string][sha256.Size]byte{}}
	for i, line := range splitLines(text) {
		// the digest has a fixed length: a name may have the separators in
		// it
		if len(line) <= hexDigestSize+separatorSize {
			return Checksums{}, errors.Wrapf(ErrNotChecksums, "line %d", i+1)
		}
		sep := line[hexDigestSize : hexDigestSize+separatorSize]
		name := line[hexDigestSize+separatorSize:]
		raw, err := hex.DecodeString(line[:hexDigestSize])
		if err != nil || sep != textSeparator && sep != binSeparator {
			return Checksums{}, errors.Wrapf(ErrNotChecksums, "line %d", i+1)
		}
		if !plainName(name) {
			return Checksums{}, errors.Wrapf(ErrNotChecksums, "line %d: %q is not the name of a file", i+1, name)
		}
		if _, dup := c.digests[name]; dup {
			return Checksums{}, errors.Wrapf(ErrNotChecksums, "line %d: %q is named twice", i+1, name)
		}
		c.names = append(c.names, name)
		c.digests[name] = [sha256.Size]byte(raw)
	}
	return c, nil
}

// Check reads the file of the name from r and compares its digest with
// the one of the checksum file.
func (c Checksums) Check(name string, r io.Reader) error {
	want, ok := c.digests[name]
	if !ok {
		return errors.Wrapf(ErrNotListed, "%q", name)
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return errors.Wrapf(err, "read %q", name)
	}
	if [sha256.Size]byte(h.Sum(nil)) != want {
		return errors.Wrapf(ErrDigest, "%q", name)
	}
	return nil
}

// plainName reports the name of a file without a folder, which the
// program can show and open: valid UTF-8, no separator of a path, no
// control or invisible character, not the name of a folder.
func plainName(name string) bool {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		// a mark or a letter may draw nothing: a variation selector, a
		// joiner of graphemes, a filler of Hangul
		if !unicode.IsPrint(r) || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			return false
		}
	}
	return true
}

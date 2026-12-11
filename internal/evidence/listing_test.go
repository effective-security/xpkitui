package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestListing: the listing is what sha256sum prints for the files, sorted
// by path, and the digest is the SHA-256 of it.
func TestListing(t *testing.T) {
	t.Parallel()
	const (
		// the SHA-256 of nothing and of "abc" (FIPS 180-2, appendix B)
		empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		abc   = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	)
	files := []File{
		{
			Path: "tokens/b.yaml",
			Data: []byte("abc"),
		},
		{
			Path: "ceremony.yaml",
		},
		{
			Path: "a/z.yaml",
			Data: []byte("abc"),
		},
	}
	want := abc + "  a/z.yaml\n" + empty + "  ceremony.yaml\n" + abc + "  tokens/b.yaml\n"
	assert.Equal(t, want, string(Listing(files)))
	assert.Equal(t, "tokens/b.yaml", files[0].Path, "the files of the caller stay in their order")

	sum := sha256.Sum256([]byte(want))
	assert.Equal(t, hex.EncodeToString(sum[:]), Digest(files))
	assert.Equal(t, empty, Digest(nil))
}

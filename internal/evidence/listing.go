package evidence

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
)

// File is one file of a plan, as a session copies it into its evidence.
type File struct {
	// Path is the path of the file in the folder of the plan, with "/"
	// between its parts.
	Path string
	// Data is the content of the copy. It is the content of the file,
	// but for a token configuration with a PIN written in it: the copy
	// has pkiconf.PINRedacted in the place of the PIN.
	Data []byte
	// Redacted says that Data is not the content of the file: a PIN was
	// taken out.
	Redacted bool
}

// listingSeparator is between the digest and the path in a line of the
// listing, as sha256sum writes it.
const listingSeparator = "  "

// Listing returns the listing of the files of a plan the plan digest is
// made of: for each file a line with the SHA-256 of its content in hex,
// two spaces and its path, the lines sorted by path, each with a line
// feed at its end (ceremony.md, section 7). It is what sha256sum prints
// for the files, so the digest of a plan can be checked without this
// program.
func Listing(files []File) []byte {
	sorted := slices.Clone(files)
	slices.SortFunc(sorted, func(a, b File) int {
		return cmp.Compare(a.Path, b.Path)
	})
	var out bytes.Buffer
	for _, f := range sorted {
		sum := sha256.Sum256(f.Data)
		out.WriteString(hex.EncodeToString(sum[:]))
		out.WriteString(listingSeparator)
		out.WriteString(f.Path)
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// Digest returns the plan digest of the files of a plan: the SHA-256 of
// their Listing, in hex. It is what a rehearsal is bound to, and what the
// transcript of a session starts its chain with.
func Digest(files []File) string {
	sum := sha256.Sum256(Listing(files))
	return hex.EncodeToString(sum[:])
}

package pkiconf

import (
	"bytes"
	"strings"

	"github.com/cockroachdb/errors"
	"go.yaml.in/yaml/v3"
)

// PINRedacted stands for a PIN that is written in a token configuration,
// in a copy of the file that others read: the evidence of a ceremony.
const PINRedacted = "<redacted>"

// ErrNotRedacted is the cause when a PIN that is written in a token
// configuration cannot be taken out of a copy of it.
var ErrNotRedacted = errors.New("the PIN cannot be taken out of the file")

// RedactPIN returns the content of a token configuration for a copy that
// others read: with PINRedacted in the place of a PIN that is written in
// the file. redacted says that there was one. A file without a PIN, with
// the path of a PIN file, or with PINRedacted already, is returned as it
// is: a PIN file is named and not read.
//
// The change is the one EditFile makes: in a YAML file the line of the PIN
// and no other, and the result is taken only when it reads back as the
// file with the other value, and has the PIN in no other place: not as
// another value or under an anchor, and, for a PIN of four characters or
// more, nowhere in its text. A PIN that is not taken out that way is an
// error with the cause ErrNotRedacted, and no content is returned. No
// error has the PIN in it.
func RedactPIN(path string, data []byte) (content []byte, redacted bool, err error) {
	doc, findings := parse(path, data)
	if len(findings) > 0 || doc.root == nil {
		return nil, false, errors.Wrapf(ErrNotRedacted, "%s is not read", path)
	}
	var t tokenFile
	if err := decode(path, data, &t); err != nil {
		// the text of the error of a decoder can quote a value
		return nil, false, errors.Wrapf(ErrNotRedacted, "%s is not read as a token configuration", path)
	}
	if t.Pin == "" || t.Pin == PINRedacted || strings.HasPrefix(t.Pin, pinFilePrefix) {
		return data, false, nil
	}
	key := doc.key(keyPin)
	if key == nil {
		return nil, false, errors.Wrapf(ErrNotRedacted, "%s: the key of the PIN is not found", path)
	}
	edited, err := EditFile(path, data, Set(PINRedacted, key.Value))
	if err != nil {
		// the error of the edit is kept out: nothing of the file is quoted
		return nil, false, errors.Wrapf(ErrNotRedacted,
			"%s: the value of %q cannot be changed where it is written (an alias, or a key that is there twice)", path, key.Value)
	}
	var after tokenFile
	if err := decode(path, edited.Content, &after); err != nil || after.Pin != PINRedacted {
		return nil, false, errors.Wrapf(ErrNotRedacted, "%s: the file still has a PIN after the change", path)
	}
	if hasText(path, edited.Content, t.Pin) {
		return nil, false, errors.Wrapf(ErrNotRedacted,
			"%s: the PIN is written in another place of the file as well (another value, an anchor or a comment)", path)
	}
	return edited.Content, true, nil
}

// minPINSearch is the length from which a PIN is looked for in the whole
// text of a file. A shorter one could not be told from ordinary text; the
// log has the same limit (logcapture.MinSecret).
const minPINSearch = 4

// hasText reports whether a file still has a secret: as a key or a value
// of its tree, where an alias has the value of its anchor, or, for a
// secret that is long enough to be told from other text, anywhere in the
// file, a comment included.
func hasText(path string, data []byte, secret string) bool {
	if len(secret) >= minPINSearch && bytes.Contains(data, []byte(secret)) {
		return true
	}
	doc, findings := parse(path, data)
	if len(findings) > 0 {
		return true
	}
	found := false
	doc.scalars(doc.root, 0, func(n *yaml.Node) {
		found = found || n.Value == secret
	})
	return found
}

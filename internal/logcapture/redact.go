package logcapture

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"sync"
)

// Mark is what a secret is replaced by.
const Mark = "<redacted>"

// MinSecret is the length of the shortest secret that is replaced. A
// shorter text cannot be told from the ordinary content of a line: one
// digit is in every time stamp.
const MinSecret = 4

// Redactor replaces the secrets it was told about by Mark. It is the second
// line of defense: xpki does not log a PIN or a key, but a library of a
// vendor may, and a later change may by mistake.
//
// The zero value is ready to use, and a Redactor is safe for use by several
// goroutines.
type Redactor struct {
	mu sync.RWMutex
	// forms are the registered secrets as they can be written in a line,
	// the longest first.
	forms [][]byte
}

// Add registers a secret, such as a PIN that was typed. It reports false,
// and registers nothing, for a secret shorter than MinSecret.
func (r *Redactor) Add(secret string) bool {
	if len(secret) < MinSecret {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, form := range forms(secret) {
		if !slices.ContainsFunc(r.forms, func(known []byte) bool { return bytes.Equal(known, form) }) {
			r.forms = append(r.forms, form)
		}
	}
	// the longest first: a secret that contains another one is replaced
	// as a whole
	slices.SortStableFunc(r.forms, func(a, b []byte) int { return len(b) - len(a) })
	return true
}

// Redact returns the line with every registered secret replaced by Mark.
// It returns the line itself when there is nothing to replace.
func (r *Redactor) Redact(line []byte) []byte {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, form := range r.forms {
		if bytes.Contains(line, form) {
			line = bytes.ReplaceAll(line, form, []byte(Mark))
		}
	}
	return line
}

// forms returns a secret as it is, and as a JSON encoder writes it inside a
// string, with and without the escapes for HTML.
func forms(secret string) [][]byte {
	out := [][]byte{[]byte(secret)}
	for _, escapeHTML := range []bool{true, false} {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(escapeHTML)
		if err := enc.Encode(secret); err != nil {
			continue
		}
		// without the quotes around it and the line feed after it
		form := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(b.String()), `"`), `"`)
		if !slices.ContainsFunc(out, func(known []byte) bool { return string(known) == form }) {
			out = append(out, []byte(form))
		}
	}
	return out
}

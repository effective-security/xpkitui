package logcapture

import (
	"bytes"
	"cmp"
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
	// the longest first: hold reads its length
	slices.SortStableFunc(r.forms, func(a, b []byte) int { return len(b) - len(a) })
	return true
}

// span is a part of a text: the bytes from start up to end.
type span struct {
	start, end int
}

// Redact returns the line without the registered secrets: every byte that
// is a part of one is taken out, and each run of such bytes is replaced by
// Mark. Where two secrets overlap, or a secret overlaps itself, the run is
// all of them, so no part of a secret stays. It returns the line itself
// when there is nothing to replace.
func (r *Redactor) Redact(line []byte) []byte {
	return r.redact(line, 0, len(line))
}

// redact returns data[from:to] without the registered secrets. They are
// looked for in all of data: a secret that starts before from, or ends
// after to, is found too, and its part in the piece is replaced by Mark.
// So a text can be returned in pieces, at any place, when the piece
// before is still in data with the bytes a secret can reach back, and the
// bytes it can reach forward have arrived (hold).
func (r *Redactor) redact(data []byte, from, to int) []byte {
	var out []byte
	at := from
	for _, s := range r.cover(data) {
		if s.end <= at {
			continue
		}
		if s.start >= to {
			break
		}
		if out == nil {
			out = make([]byte, 0, to-from)
		}
		if s.start > at {
			out = append(out, data[at:s.start]...)
		}
		out = append(out, Mark...)
		at = min(s.end, to)
	}
	if out == nil {
		return data[from:to]
	}
	return append(out, data[at:to]...)
}

// cover returns the parts of data that are secrets, in their order. Two
// secrets that overlap are one part; two that only touch are two.
func (r *Redactor) cover(data []byte) []span {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var spans []span
	for _, form := range r.forms {
		first := len(spans)
		for at := 0; ; {
			i := bytes.Index(data[at:], form)
			if i < 0 {
				break
			}
			start := at + i
			// the next one may start inside this one: "aaaaa" has "aaaa"
			// twice
			at = start + 1
			if last := len(spans) - 1; last >= first && start < spans[last].end {
				spans[last].end = start + len(form)
				continue
			}
			spans = append(spans, span{start: start, end: start + len(form)})
		}
	}
	if len(spans) < 2 {
		return spans
	}
	// the parts of the forms together
	slices.SortFunc(spans, func(a, b span) int { return cmp.Compare(a.start, b.start) })
	merged := spans[:1]
	for _, s := range spans[1:] {
		if last := &merged[len(merged)-1]; s.start < last.end {
			last.end = max(last.end, s.end)
			continue
		}
		merged = append(merged, s)
	}
	return merged
}

// hold returns how far a secret reaches from one of its bytes, back and
// forward: one less than the length of the longest. A byte is known to be
// outside every secret only when that many bytes after it have arrived,
// and a secret that covers a byte started at most that many before it.
func (r *Redactor) hold() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.forms) == 0 {
		return 0
	}
	// the longest is the first
	return len(r.forms[0]) - 1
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

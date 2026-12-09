package kit

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sanitize makes text from outside the program safe to draw: the content of
// a file, a field of a certificate, a key label, an error or a log line.
// Control characters, escape sequences and the characters that change the
// direction of text are replaced by a visible escape such as \x1b, so that
// the text cannot move the cursor, change colors or repaint another part of
// the screen. Line feeds and tabs are kept.
func Sanitize(s string) string {
	return sanitize(s, false)
}

// SanitizeLine is Sanitize for text that is drawn on one line: line feeds
// and tabs are replaced as well.
func SanitizeLine(s string) string {
	return sanitize(s, true)
}

// Typed returns s without the characters SanitizeLine replaces. It is for
// a line that is typed or pasted into a field: what cannot be drawn is not
// taken.
func Typed(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError || unsafeRune(r) {
			return -1
		}
		return r
	}, s)
}

func sanitize(s string, oneLine bool) string {
	clean := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		// every byte that is not printable ASCII takes the slow path
		if c < 0x20 || c >= 0x7f {
			clean = false
			break
		}
	}
	if clean {
		return s
	}

	var b strings.Builder
	b.Grow(len(s) + 8)
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[0])
		case (r == '\n' || r == '\t') && !oneLine:
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case unsafeRune(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
		s = s[size:]
	}
	return b.String()
}

// unsafeRune reports whether r, which is not an ASCII control character,
// may not be drawn as it is.
func unsafeRune(r rune) bool {
	switch {
	case r >= 0x80 && r <= 0x9f:
		// C1 controls: 0x9b is CSI, the start of an escape sequence
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f, r == 0x061c:
		// embeddings, overrides, isolates and marks of the direction of
		// text: they change the order in which the text around them is shown
		return true
	case r == 0x2028, r == 0x2029:
		// line and paragraph separators
		return true
	case r == 0xfeff:
		// byte order mark, invisible
		return true
	}
	// other control and format characters, and code points that have no
	// meaning: private use, surrogates
	return unicode.In(r, unicode.Cc, unicode.Cs, unicode.Co)
}

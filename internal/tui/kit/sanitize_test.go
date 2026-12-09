package kit

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/assert"
)

// u returns the escape Sanitize writes for the code point with the given
// four hex digits. The test data spells such characters with the escapes of
// Go and never as the characters themselves: they are invisible or reorder
// the text of this file.
func u(hex string) string {
	return `\u` + hex
}

func TestSanitize(t *testing.T) {
	t.Parallel()
	tcases := []struct {
		name string
		in   string
		exp  string
		line string // SanitizeLine, when it differs
	}{
		{name: "empty"},
		{name: "ascii", in: "CN=Test Root CA, O=trusty.com", exp: "CN=Test Root CA, O=trusty.com"},
		{name: "latin and cjk", in: "CN=T\U000000ebst, O=\U000065e5\U0000672c", exp: "CN=T\U000000ebst, O=\U000065e5\U0000672c"},
		{name: "line feed and tab", in: "a\n\tb", exp: "a\n\tb", line: `a\x0a\x09b`},
		{name: "carriage return", in: "ok\rFAILED", exp: `ok\x0dFAILED`},
		{name: "escape sequence", in: "\x1b[2J\x1b[31mred", exp: `\x1b[2J\x1b[31mred`},
		{name: "cursor up", in: "x\x1b[1A\x1b[2Kapproved", exp: `x\x1b[1A\x1b[2Kapproved`},
		{name: "bell and backspace", in: "a\a\bb", exp: `a\x07\x08b`},
		{name: "nul and del", in: "a\x00b\x7fc", exp: `a\x00b\x7fc`},
		{name: "C1 CSI", in: "a\U0000009b31mb", exp: "a" + u("009b") + "31mb"},
		{name: "OSC title", in: "\x1b]0;title\a", exp: `\x1b]0;title\x07`},
		{name: "right-to-left override", in: "CN=good\U0000202egro.live", exp: "CN=good" + u("202e") + "gro.live"},
		{name: "isolate", in: "a\U00002066b\U00002069c", exp: "a" + u("2066") + "b" + u("2069") + "c"},
		{name: "direction marks", in: "a\U0000200eb\U0000200fc\U0000061cd", exp: "a" + u("200e") + "b" + u("200f") + "c" + u("061c") + "d"},
		{name: "line separators", in: "a\U00002028b\U00002029c", exp: "a" + u("2028") + "b" + u("2029") + "c"},
		{name: "byte order mark", in: "\U0000feffa", exp: u("feff") + "a"},
		{name: "private use", in: "a\U0000e000b", exp: "a" + u("e000") + "b"},
		{name: "invalid utf-8", in: "a\xffb\xc3", exp: `a\xffb\xc3`},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.exp, Sanitize(tc.in))
			line := tc.line
			if line == "" {
				line = tc.exp
			}
			assert.Equal(t, line, SanitizeLine(tc.in))
		})
	}
}

// FuzzSanitize checks the property the screen depends on: whatever the
// input, the output has no control character and no escape sequence.
func FuzzSanitize(f *testing.F) {
	for _, seed := range []string{"", "plain", "\x1b[2J", "a\nb\tc", "\U0000202e", "\xff\xfe", "\U0000009b0m", "\U000065e5\r"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		for _, out := range []string{Sanitize(in), SanitizeLine(in)} {
			if !utf8.ValidString(out) {
				t.Fatalf("output is not valid UTF-8: %q", out)
			}
			if ansi.Strip(out) != out {
				t.Fatalf("output has an escape sequence: %q", out)
			}
			for _, r := range out {
				if r == '\n' || r == '\t' {
					continue
				}
				if r < 0x20 || r == 0x7f || unsafeRune(r) {
					t.Fatalf("output has %U: %q", r, out)
				}
			}
		}
		if strings.ContainsAny(SanitizeLine(in), "\n\t") {
			t.Fatalf("a line has a line feed or tab: %q", SanitizeLine(in))
		}
		if clean := Sanitize(in); Sanitize(clean) != clean {
			t.Fatalf("not stable: %q", clean)
		}
	})
}

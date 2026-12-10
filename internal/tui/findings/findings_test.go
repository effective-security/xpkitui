package findings

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

func TestSummary(t *testing.T) {
	t.Parallel()
	theme := kit.NewTheme(false)
	assert.Equal(t, None, tuitest.Plain(Summary(theme, nil)))
	list := pkiconf.Findings{
		{Severity: pkiconf.Note, Message: "a"},
	}
	assert.Equal(t, "1 note", tuitest.Plain(Summary(theme, list)))
	list = append(list, pkiconf.Finding{Severity: pkiconf.Warning, Message: "b"})
	assert.Equal(t, "1 warning, 1 note", tuitest.Plain(Summary(theme, list)))
	list = append(list, pkiconf.Finding{Severity: pkiconf.Error, Message: "c"})
	assert.Equal(t, "1 error, 1 warning, 1 note", tuitest.Plain(Summary(theme, list)))

	for _, s := range []pkiconf.Severity{pkiconf.Error, pkiconf.Warning, pkiconf.Note} {
		assert.Equal(t, s.String(), tuitest.Plain(Severity(theme, s)))
	}
}

func TestPlace(t *testing.T) {
	t.Parallel()
	assert.Empty(t, Place(pkiconf.Finding{Line: 3}))
	assert.Equal(t, "token.yaml", Place(pkiconf.Finding{File: "/etc/pki/token.yaml"}))
	assert.Equal(t, "token.yaml:3", Place(pkiconf.Finding{File: "/etc/pki/token.yaml", Line: 3}))
}

// TestLines draws findings whose texts come from a file: they are wrapped,
// not cut, and what a terminal would act on is escaped.
func TestLines(t *testing.T) {
	t.Parallel()
	theme := kit.NewTheme(false)
	const width = 40
	list := pkiconf.Findings{
		{
			Severity:   pkiconf.Error,
			File:       "/etc/pki/evil\x1b[2J.yaml",
			Line:       7,
			Message:    "unknown key \"a\x1b[31m\U0000202eb\": the library refuses the file\nand a second line",
			Suggestion: "write it\x07 as the library reads it, which is a long thing to say",
		},
		{
			Severity: pkiconf.Note,
			Message:  "no place",
		},
	}
	lines := Lines(theme, list, width, Place)
	text := strings.Join(lines, "\n")
	for _, raw := range []string{"\x1b[2J", "\x1b[31m", "\U0000202e", "\x07"} {
		assert.NotContains(t, text, raw)
	}
	plain := tuitest.Plain(text)
	for _, line := range strings.Split(plain, "\n") {
		assert.LessOrEqual(t, len(line), width, line)
	}
	assert.True(t, strings.HasPrefix(plain, `   error    evil\x1b[2J.yaml:7`), plain)
	// nothing is cut: the words are all there
	joined := strings.Join(strings.Fields(plain), " ")
	assert.Contains(t, joined, `\x1b[31m`+"\\u202e"+`b": the library refuses the file\x0aand a second line`)
	assert.Contains(t, joined, `write it\x07 as the library reads it, which is a long thing to say`)
	assert.Contains(t, plain, "\n   note     no place")

	// one finding, with a place of the screen
	one := Finding(theme, list[1], width, func(pkiconf.Finding) string { return "line 2" })
	require.Len(t, one, 1)
	assert.Equal(t, "   note     line 2  no place", tuitest.Plain(one[0]))
	assert.Empty(t, Lines(theme, nil, width, Place))
	// a width that is too small draws all the same
	assert.NotEmpty(t, Lines(theme, list, 1, Place))
}

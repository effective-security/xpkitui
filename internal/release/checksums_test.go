package release

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// line returns a line of sha256sum for content under name.
func line(content, separator, name string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:]) + separator + name + "\n"
}

func TestParseChecksums(t *testing.T) {
	t.Parallel()
	c, err := ParseChecksums(fixture(t, ChecksumsFile))
	require.NoError(t, err)
	assert.Equal(t, []string{linuxArchive, darwinArchive}, c.Names())

	names := c.Names()
	names[0] = "changed"
	assert.Equal(t, linuxArchive, c.Names()[0], "Names returns a copy")

	assert.NoError(t, c.Check(linuxArchive, strings.NewReader(linuxContent)))
	assert.NoError(t, c.Check(darwinArchive, strings.NewReader(darwinContent)))

	binary, err := ParseChecksums([]byte(line(linuxContent, binSeparator, linuxArchive)))
	require.NoError(t, err, "the mark of binary mode")
	assert.NoError(t, binary.Check(linuxArchive, strings.NewReader(linuxContent)))

	spaces, err := ParseChecksums([]byte(line(linuxContent, binSeparator, "my  file.tar.gz") + line(darwinContent, textSeparator, " *x")))
	require.NoError(t, err, "names with the separators in them")
	assert.Equal(t, []string{"my  file.tar.gz", " *x"}, spaces.Names())
	assert.NoError(t, spaces.Check(" *x", strings.NewReader(darwinContent)))

	crlf, err := ParseChecksums([]byte(strings.ReplaceAll(line(linuxContent, textSeparator, linuxArchive), "\n", "\r\n")))
	require.NoError(t, err, "carriage returns")
	assert.Equal(t, []string{linuxArchive}, crlf.Names())
}

func TestParseChecksumsMalformed(t *testing.T) {
	t.Parallel()
	good := line(linuxContent, textSeparator, linuxArchive)
	digest, _, _ := strings.Cut(good, textSeparator)
	cases := map[string]string{
		"empty":         "",
		"empty line":    good + "\n" + good,
		"no separator":  digest + " " + linuxArchive,
		"not hex":       strings.Repeat("zz", sha256.Size) + textSeparator + linuxArchive,
		"short digest":  digest[2:] + textSeparator + linuxArchive,
		"no name":       digest + textSeparator,
		"dot":           digest + textSeparator + ".",
		"dot dot":       digest + textSeparator + "..",
		"folder":        digest + textSeparator + "dist/" + linuxArchive,
		"absolute":      digest + textSeparator + "/" + linuxArchive,
		"backslash":     digest + textSeparator + `dist\` + linuxArchive,
		"named twice":   good + good,
		"escape":        digest + textSeparator + "x\x1b[31m.tar.gz",
		"next line":     digest + textSeparator + "x\u0085.tar.gz",
		"bidi":          digest + textSeparator + "x\U0000202e.tar.gz",
		"tab":           digest + textSeparator + "x\t.tar.gz",
		"invalid UTF-8": digest + textSeparator + "x\x9b31m.tar.gz",
		"joiner":        digest + textSeparator + "xpkitui\u034f.tar.gz",
		"selector":      digest + textSeparator + "xpkitui\ufe0f.tar.gz",
		"filler":        digest + textSeparator + "xpkitui\u3164.tar.gz",
		"other mark":    digest + " ?" + linuxArchive,
		"space first":   " " + digest + textSeparator + linuxArchive,
	}
	for name, text := range cases {
		_, err := ParseChecksums([]byte(text))
		assert.ErrorIs(t, err, ErrNotChecksums, name)
	}

	_, err := ParseChecksums([]byte(cases["escape"]))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "\x1b", "a hostile name comes out escaped")
	assert.Contains(t, err.Error(), `\x1b`)
}

func TestCheck(t *testing.T) {
	t.Parallel()
	c, err := ParseChecksums(fixture(t, ChecksumsFile))
	require.NoError(t, err)

	err = c.Check("other.tar.gz", strings.NewReader(linuxContent))
	assert.ErrorIs(t, err, ErrNotListed)

	err = c.Check(linuxArchive, strings.NewReader(darwinContent))
	assert.ErrorIs(t, err, ErrDigest)

	broken := errors.New("broken")
	err = c.Check(linuxArchive, iotest.ErrReader(broken))
	assert.ErrorIs(t, err, broken)
	assert.False(t, errors.Is(err, ErrDigest))
}

package app

import (
	"bytes"
	"io"
	"strings"
)

// The variables of the environment that say the character set of the
// terminal, the first that is set: the locale.
var localeVars = []string{"LC_ALL", "LC_CTYPE", "LANG"}

// utf8Locale reports whether the locale says that the terminal takes UTF-8.
// Without one the locale is C, which is ASCII: a serial login often has
// none, and a terminal there draws a box drawing character as several
// characters of another set.
func utf8Locale(getenv func(string) string) bool {
	for _, name := range localeVars {
		if value := getenv(name); value != "" {
			value = strings.ToLower(value)
			return strings.Contains(value, "utf-8") || strings.Contains(value, "utf8")
		}
	}
	return false
}

// keyRewrites are the keys that some terminals send as bytes that Bubble
// Tea does not read as the key, and the bytes of the same key that it
// reads. A rewrite is a quarter longer than what it replaces at most.
var keyRewrites = []struct {
	from, to string
}{
	// the Linux console sends f1 to f5 as ESC [ [ and a letter, which
	// would arrive as the letter
	{from: "\x1b[[A", to: "\x1bOP"},
	{from: "\x1b[[B", to: "\x1bOQ"},
	{from: "\x1b[[C", to: "\x1bOR"},
	{from: "\x1b[[D", to: "\x1bOS"},
	{from: "\x1b[[E", to: "\x1b[15~"},
	// and shift+tab as ESC and tab, which would arrive as alt+tab
	{from: "\x1b\t", to: "\x1b[Z"},
	// a vt220, and a terminal set to send it, sends backspace as ctrl+h;
	// no key of the program is ctrl+h
	{from: "\b", to: "\x7f"},
}

// rewriteKeys returns the bytes a terminal sent with the keys of
// keyRewrites as Bubble Tea reads them. A sequence is rewritten when it is
// whole in what was read: a terminal writes the sequence of a key at once.
func rewriteKeys(data []byte) []byte {
	if !bytes.ContainsAny(data, "\x1b\b") {
		return data
	}
	out := make([]byte, 0, len(data)+len(data)/4)
	for i := 0; i < len(data); {
		matched := false
		for _, r := range keyRewrites {
			if bytes.HasPrefix(data[i:], []byte(r.from)) {
				out = append(out, r.to...)
				i += len(r.from)
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, data[i])
			i++
		}
	}
	return out
}

// ttyFile is the terminal as Bubble Tea takes it: a file it puts in raw
// mode, reads with a reader it can cancel, and asks the size of.
type ttyFile interface {
	io.ReadWriteCloser
	Fd() uintptr
}

// keyFile is the terminal with the keys of keyRewrites rewritten: the
// file is the same, only what is read differs.
type keyFile struct {
	ttyFile
}

// Read reads what the terminal sent and rewrites its keys. It reads no more
// than the rewrites leave room for in p.
func (f keyFile) Read(p []byte) (int, error) {
	return readKeys(f.ttyFile, p)
}

// keyReader is a reader that is not a terminal, with the keys of
// keyRewrites rewritten: the input of a test.
type keyReader struct {
	io.Reader
}

// Read reads and rewrites the keys.
func (r keyReader) Read(p []byte) (int, error) {
	return readKeys(r.Reader, p)
}

// readKeys reads from r into p and rewrites the keys. A rewrite makes four
// bytes five at most, so four fifths of p are read; a p shorter than five
// bytes is read as it is.
func readKeys(r io.Reader, p []byte) (int, error) {
	if len(p) < 5 {
		return r.Read(p)
	}
	buf := make([]byte, len(p)*4/5)
	n, err := r.Read(buf)
	return copy(p, rewriteKeys(buf[:n])), err
}

// keyInput returns the input of the screen with the keys of keyRewrites
// rewritten, a terminal as a terminal.
func keyInput(in io.Reader) io.Reader {
	if f, ok := in.(ttyFile); ok {
		return keyFile{ttyFile: f}
	}
	return keyReader{Reader: in}
}

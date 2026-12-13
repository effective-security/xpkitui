package app

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"

	tea "charm.land/bubbletea/v2"
)

// The variables of the environment that say the character set of the
// terminal, the first that is set: the locale.
var localeVars = []string{"LC_ALL", "LC_CTYPE", "LANG"}

// utf8Locale reports whether the locale says that the terminal takes UTF-8.
// Without one the locale is C, which is ASCII. A terminal without UTF-8
// draws a box drawing character as several characters of another set; the
// locale is what says so, when it is set for the terminal (a serial login
// of Debian or Ubuntu gets the UTF-8 locale of the system, and needs
// --ascii).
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
// reads. A rewrite is half longer than what it replaces at most
// (keyGrowth).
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
// mode (Fd), reads with a reader it can cancel (Fd and Name, as
// cancelreader.File has them), and asks the size of.
type ttyFile interface {
	io.ReadWriteCloser
	Fd() uintptr
	Name() string
}

// keyFile is the terminal with the keys of keyRewrites rewritten: the
// file is the same, only what is read differs.
type keyFile struct {
	ttyFile
	keys keyRewriter
}

// Read reads what the terminal sent and rewrites its keys.
func (f *keyFile) Read(p []byte) (int, error) {
	return f.keys.read(f.ttyFile, p, func() (int, bool) { return waiting(f.Fd()) })
}

// keyReader is a reader that is not a terminal, with the keys of
// keyRewrites rewritten: the input of a test.
type keyReader struct {
	io.Reader
	keys keyRewriter
}

// Read reads and rewrites the keys. A reader that says how much it has
// left, as a strings.Reader, says what is waiting.
func (r *keyReader) Read(p []byte) (int, error) {
	return r.keys.read(r.Reader, p, func() (int, bool) {
		if l, ok := r.Reader.(interface{ Len() int }); ok {
			return l.Len(), true
		}
		return 0, false
	})
}

// keyGrowth is how much longer a rewrite makes what it replaces at most,
// as a fraction: two bytes make three ("\x1b\t" is "\x1b[Z").
const (
	keyGrowthNum = 3
	keyGrowthDen = 2
)

// keyLongest is the longest sequence of keyRewrites.
const keyLongest = 4

// keyRewriter rewrites the keys of what is read, read after read.
type keyRewriter struct {
	// mu makes one read at a time: Bubble Tea may start a reader of the
	// terminal while the one it cancelled ends.
	mu sync.Mutex
	// held is the start of a sequence of keyRewrites that ended a read
	// that filled its room: the rest of it is waiting to be read.
	held []byte
}

// read reads from r into p and rewrites the keys. It reads what leaves room
// in p for the rewrites. A read that fills that room may cut a sequence the
// terminal wrote at once: when more bytes are waiting (waiting, which does
// not wait), the start of it is held for the next read, which has them at
// once. A read that does not fill its room, or after which nothing is
// waiting, holds nothing back: an escape typed alone is not held. When the
// reader cannot tell what is waiting, nothing is held. A p too short for
// the longest sequence is read as it is.
func (k *keyRewriter) read(r io.Reader, p []byte, waiting func() (int, bool)) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	size := len(p) * keyGrowthDen / keyGrowthNum
	if size < keyLongest {
		return r.Read(p)
	}
	buf := make([]byte, size)
	held := copy(buf, k.held)
	k.held = nil
	n, err := r.Read(buf[held:])
	data := buf[:held+n]
	if n == size-held && err == nil {
		if more, known := waiting(); known && more > 0 {
			cut := cutSequence(data)
			k.held = slices.Clone(data[cut:])
			data = data[:cut]
		}
	}
	return copy(p, rewriteKeys(data)), err
}

// cutSequence returns where a sequence of keyRewrites starts that the end
// of data cuts, or len(data) when it ends with none.
func cutSequence(data []byte) int {
	for start := max(len(data)-keyLongest+1, 0); start < len(data); start++ {
		tail := data[start:]
		for _, r := range keyRewrites {
			if len(tail) < len(r.from) && bytes.HasPrefix([]byte(r.from), tail) {
				return start
			}
		}
	}
	return len(data)
}

// keyInput returns the input of the screen with the keys of keyRewrites
// rewritten, a terminal as a terminal.
func keyInput(in io.Reader) io.Reader {
	if f, ok := in.(ttyFile); ok {
		return &keyFile{ttyFile: f}
	}
	return &keyReader{Reader: in}
}

// ttyExec runs a program of a workspace in the terminal: the editor of CSR
// Profiles. The program gets the terminal itself as its input. Bubble Tea
// would give it the input of the screen, which is keyFile, and os/exec
// gives a reader that is not an *os.File through a pipe: an editor would
// not be on a terminal.
type ttyExec struct {
	// in is the input of the terminal, set when it is opened.
	in io.Reader
}

// run runs the program, as tea.ExecProcess does.
func (e *ttyExec) run(cmd *exec.Cmd, done func(error) tea.Msg) tea.Cmd {
	if f, ok := e.in.(*os.File); ok && cmd.Stdin == nil {
		cmd.Stdin = f
	}
	return tea.ExecProcess(cmd, done)
}

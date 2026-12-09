package logs

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// host is a program around the workspace, without a frame.
type host struct {
	w kit.Workspace
}

func (h host) Init() tea.Cmd { return h.w.Init() }

func (h host) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	h.w, cmd = h.w.Update(msg)
	return h, cmd
}

func (h host) View() tea.View { return tea.NewView(h.w.View(100, 14)) }

// stopped is a context that has ended: a wait for lines returns what is
// there and does not block the test.
func stopped() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// start returns the workspace over a capture, with the lines that are in
// it delivered.
func start(t *testing.T, capture *logcapture.Capture, dir string) host {
	t.Helper()
	h := host{w: New(kit.NewTheme(false), Options{Context: stopped(), Source: capture, Dir: dir})}
	return tuitest.Drive(t, h, tuitest.Run(h.Init())...).(host)
}

// more delivers the lines that arrived since.
func more(t *testing.T, h host) host {
	t.Helper()
	return tuitest.Drive(t, h, tuitest.Run(h.w.(Model).wait(false))...).(host)
}

func press(t *testing.T, h host, names ...string) host {
	t.Helper()
	for _, name := range names {
		h = tuitest.Drive(t, h, tuitest.Key(name)).(host)
	}
	return h
}

func screen(h host) string {
	return tuitest.Plain(h.View().Content)
}

func helps(bindings []key.Binding) []string {
	var out []string
	for _, b := range bindings {
		if help := b.Help(); help.Key != "" {
			out = append(out, help.Key+" "+help.Desc)
		}
	}
	return out
}

// write puts lines into the capture as the xlog JSON formatter writes
// them.
func write(t *testing.T, capture *logcapture.Capture, lines ...string) {
	t.Helper()
	_, err := capture.Write([]byte(strings.Join(lines, "\n") + "\n"))
	require.NoError(t, err)
}

func record(second int, level, pkg, msg string) string {
	return fmt.Sprintf(`{"time":"2026-12-08T17:03:%02dZ","level":%q,"pkg":%q,"msg":%q}`, second, level, pkg, msg)
}

var sample = []string{
	`{"time":"2026-12-08T17:03:55Z","level":"I","pkg":"app","func":"run","status":"started","version":"v0.1.2"}`,
	`{"time":"2026-12-08T17:03:56Z","level":"N","pkg":"pkcs11","msg":"module loaded","path":"/usr/lib/softhsm/libsofthsm2.so"}`,
	`{"time":"2026-12-08T17:03:57Z","level":"D","pkg":"pkcs11","msg":"C_OpenSession","slot":3}`,
	`{"time":"2026-12-08T17:03:58Z","level":"W","pkg":"cryptoprov","msg":"token is not initialized"}`,
	`a line a library printed`,
	`{"time":"2026-12-08T17:03:59Z","level":"E","pkg":"pkcs11","func":"login","src":"session.go:120","msg":"C_Login failed: CKR_PIN_INCORRECT","pin":"<redacted>"}`,
}

func TestEmpty(t *testing.T) {
	t.Parallel()
	h := start(t, logcapture.NewCapture(nil, nil, 10), "")
	tuitest.Golden(t, "empty", screen(h))
	assert.Contains(t, screen(h), "The log of this run is kept in memory only.")
	assert.Contains(t, screen(h), "Nothing was logged yet.")
	assert.Equal(t, "Logs", h.w.Title())
	assert.Equal(t, []string{"enter whole record", "l level", "end follow", "home oldest", "up/down move"}, helps(h.w.Keys()))

	// enter on nothing shows no record
	h = press(t, h, "enter", "up", "down", "pgup", "pgdown", "home", "end", "l")
	assert.Contains(t, screen(h), "Nothing was logged yet.")

	// a workspace without a source waits for nothing
	assert.Nil(t, New(kit.NewTheme(false), Options{}).Init())
}

func TestLines(t *testing.T) {
	t.Parallel()
	capture := logcapture.NewCapture(nil, nil, 100)
	write(t, capture, sample...)
	h := start(t, capture, "/var/cache/xpkitui/logs/20261208T170355Z-4242")
	text := screen(h)
	tuitest.Golden(t, "lines", text)

	assert.Contains(t, text, " Log file  /var/cache/xpkitui/logs/20261208T170355Z-4242/xpki.log")
	assert.Contains(t, text, "   17:03:55 I app          status=started version=v0.1.2")
	assert.Contains(t, text, "   17:03:57 D pkcs11       C_OpenSession slot=3")
	assert.Contains(t, text, "              a line a library printed", "a line that is not a record")
	assert.Contains(t, text, " > 17:03:59 E pkcs11       C_Login failed: CKR_PIN_INCORRECT pin=<redacted> src=session.go:120")
	assert.Contains(t, text, "6 lines, following the newest")

	// what happened comes first, whatever the order of the keys
	write(t, capture, `{"time":"2026-12-08T17:04:00Z","level":"E","pkg":"app","alpha":1,"err":"no such token","reason":"login","status":"failed","zeta":2}`)
	h = more(t, h)
	assert.Contains(t, screen(h), " > 17:04:00 E app          status=failed reason=login err=no such token alpha=1 zeta=2")
}

func TestFollow(t *testing.T) {
	t.Parallel()
	capture := logcapture.NewCapture(nil, nil, 100)
	write(t, capture, record(1, "I", "app", "one"), record(2, "I", "app", "two"))
	h := start(t, capture, "")
	assert.Contains(t, screen(h), " > 17:03:02 I app          two")

	// the cursor stays on the newest line
	write(t, capture, record(3, "I", "app", "three"))
	h = more(t, h)
	assert.Contains(t, screen(h), " > 17:03:03 I app          three")
	assert.Contains(t, screen(h), "3 lines, following the newest")

	// after a move it stays on its line
	h = press(t, h, "up")
	assert.Contains(t, screen(h), " > 17:03:02 I app          two")
	assert.Contains(t, screen(h), "3 lines, at line 2")
	write(t, capture, record(4, "I", "app", "four"))
	h = more(t, h)
	assert.Contains(t, screen(h), " > 17:03:02 I app          two")
	assert.Contains(t, screen(h), "4 lines, at line 2")

	// down to the last line follows again, and so does end
	h = press(t, h, "down", "down")
	assert.Contains(t, screen(h), "4 lines, following the newest")
	h = press(t, h, "home")
	assert.Contains(t, screen(h), " > 17:03:01 I app          one")
	assert.Contains(t, screen(h), "4 lines, at line 1")
	h = press(t, h, "end")
	assert.Contains(t, screen(h), " > 17:03:04 I app          four")
	assert.Contains(t, screen(h), "following the newest")

	// lines that were delivered already change nothing and start no wait
	model, cmd := h.w.Update(entriesMsg{entries: capture.Since(0)})
	assert.Nil(t, cmd)
	assert.Equal(t, h.w, model)
}

func TestPages(t *testing.T) {
	t.Parallel()
	capture := logcapture.NewCapture(nil, nil, 100)
	for i := range 40 {
		write(t, capture, record(i, "I", "app", fmt.Sprintf("line %d", i)))
	}
	h := start(t, capture, "")
	assert.Contains(t, screen(h), " > 17:03:39 I app          line 39")
	assert.NotContains(t, screen(h), "line 28", "the screen has the last lines")

	h = press(t, h, "pgup")
	assert.Contains(t, screen(h), " > 17:03:29 I app          line 29")
	h = press(t, h, "pgup", "pgup", "pgup", "pgup")
	assert.Contains(t, screen(h), " > 17:03:00 I app          line 0")
	h = press(t, h, "pgdown")
	assert.Contains(t, screen(h), " > 17:03:10 I app          line 10")
	assert.Contains(t, screen(h), "40 lines, at line 11")
	h = press(t, h, "pgdown", "pgdown", "pgdown")
	assert.Contains(t, screen(h), "40 lines, following the newest")
}

func TestLevel(t *testing.T) {
	t.Parallel()
	capture := logcapture.NewCapture(nil, nil, 100)
	write(t, capture, sample...)
	h := start(t, capture, "")
	h = press(t, h, "up", "up", "up")
	assert.Contains(t, screen(h), " > 17:03:57 D pkcs11       C_OpenSession")

	// info and above: the debug line is gone, and the cursor is on the
	// line before it
	h = press(t, h, "l")
	text := screen(h)
	assert.NotContains(t, text, "C_OpenSession")
	assert.Contains(t, text, " > 17:03:56 N pkcs11       module loaded")
	assert.Contains(t, text, "a line a library printed", "a line without a level is always shown")
	assert.Contains(t, text, "5 lines of 6, level: info and above, at line 2")

	h = press(t, h, "l")
	assert.Contains(t, screen(h), "3 lines of 6, level: warnings and errors, at line 1")
	assert.NotContains(t, screen(h), "module loaded")
	h = press(t, h, "l")
	assert.Contains(t, screen(h), "2 lines of 6, level: errors, at line 1")
	assert.NotContains(t, screen(h), "token is not initialized")
	h = press(t, h, "l")
	assert.Contains(t, screen(h), "6 lines, at line 5", "the cursor is on the line it was on")

	// a level that no line has
	quiet := logcapture.NewCapture(nil, nil, 10)
	write(t, quiet, record(1, "D", "app", "detail"))
	q := press(t, start(t, quiet, ""), "l")
	assert.Contains(t, screen(q), "No line of this level. Press l for another level.")
	assert.Contains(t, screen(q), "0 lines of 1, level: info and above")
	q = press(t, q, "enter")
	assert.Contains(t, screen(q), "No line of this level.", "there is no record to show")

	// one line
	q = press(t, q, "l", "l", "l")
	assert.Contains(t, screen(q), "1 line, following the newest")
}

func TestRecord(t *testing.T) {
	t.Parallel()
	capture := logcapture.NewCapture(nil, nil, 100)
	write(t, capture, sample...)
	write(t, capture, `{"time":"2026-12-08T17:04:00Z","level":"E","pkg":"authority","msg":"`+strings.Repeat("sign request: profile ROOT not found, ", 8)+`"}`)
	h := start(t, capture, "")

	h = press(t, h, "up", "enter")
	text := screen(h)
	tuitest.Golden(t, "record", text)
	assert.Contains(t, text, " Log record 6")
	assert.Contains(t, text, " Level      ERROR")
	assert.Contains(t, text, " Function   login")
	assert.Contains(t, text, " Message    C_Login failed: CKR_PIN_INCORRECT")
	assert.Contains(t, text, " pin        <redacted>")
	assert.Equal(t, []string{"esc back"}, helps(h.w.Keys()))

	// the keys of the list do nothing here
	h = press(t, h, "up", "l")
	assert.Contains(t, screen(h), " Log record 6")
	h = press(t, h, "esc")
	assert.Contains(t, screen(h), " > 17:03:59 E pkcs11")

	// a long message is wrapped, and no line is longer than the screen
	h = press(t, h, "end", "enter")
	text = screen(h)
	assert.Contains(t, text, " Log record 7")
	assert.Equal(t, 8, strings.Count(strings.Join(strings.Fields(text), " "), "sign request: profile ROOT not found"), "nothing of the message is lost")
	assert.Greater(t, strings.Count(text, "\n"+strings.Repeat(" ", labelWidth+2)), 2, "it goes on under itself")
	for _, line := range strings.Split(text, "\n") {
		assert.LessOrEqual(t, len(line), 100, line)
	}

	// a record that has more lines than the screen says so
	small := h.w.View(40, 6)
	assert.Len(t, strings.Split(small, "\n"), 6)
	assert.Contains(t, tuitest.Plain(small), "The record goes on in the log file.")

	// a line that is not a record
	h = press(t, h, "enter", "up", "up", "enter")
	text = screen(h)
	assert.Contains(t, text, " Log record 5")
	assert.Contains(t, text, " Message    a line a library printed")
	assert.NotContains(t, text, "Level")
}

func TestHostileLine(t *testing.T) {
	t.Parallel()
	capture := logcapture.NewCapture(nil, nil, 10)
	write(t, capture,
		`{"time":"\u001b[2J17:00:00 hidden","level":"\u001b","pkg":"\u001b[31mpkg","msg":"subject \u001b[2J\u202egnp.exe","la\u001bbel":"va\u0007lue"}`,
		"raw \x1b[2J line",
	)
	h := start(t, capture, "")
	raw := h.w.View(100, 14)
	text := tuitest.Plain(raw)
	assert.NotContains(t, text, "\x1b")
	assert.NotContains(t, text, "\U0000202e")
	assert.Contains(t, text, `subject \x1b[2J\u202egnp.exe la\x1bbel=va\x07lue`)
	assert.Contains(t, text, `raw \x1b[2J line`)
	assert.Contains(t, text, "            ? "+`\x1b[31mpkg`, "a time and a level that are not what xlog writes are not shown")

	h = press(t, h, "up", "enter")
	text = tuitest.Plain(h.w.View(100, 14))
	assert.NotContains(t, text, "\x1b")
	assert.NotContains(t, text, "\U0000202e")
	assert.Contains(t, text, `subject \x1b[2J\u202egnp.exe`)
	assert.Contains(t, text, `la\x1bbel`)

	// a narrow screen: no row is wider than it
	for _, line := range strings.Split(tuitest.Plain(start(t, capture, "/some/long/directory/of/the/run").w.View(30, 8)), "\n") {
		assert.LessOrEqual(t, len([]rune(line)), 30, line)
	}
}

func TestMany(t *testing.T) {
	t.Parallel()
	capture := logcapture.NewCapture(nil, nil, 2*maxEntries)
	for i := range maxEntries + 50 {
		write(t, capture, record(i%60, "I", "app", fmt.Sprintf("line %d", i)))
	}
	h := start(t, capture, "")
	m := h.w.(Model)
	assert.Len(t, m.entries, maxEntries, "the oldest lines are dropped")
	assert.Equal(t, uint64(51), m.entries[0].Seq)
	assert.Contains(t, screen(h), fmt.Sprintf("line %d", maxEntries+49))
	assert.Contains(t, screen(h), fmt.Sprintf("%d lines, following the newest", maxEntries))
}

// failing is a source whose file cannot be written.
type failing struct {
	*logcapture.Capture
}

func (failing) Err() error { return errors.New("write the log: disk \x1b[2J full") }

func TestFailure(t *testing.T) {
	t.Parallel()
	capture := logcapture.NewCapture(nil, nil, 10)
	write(t, capture, record(1, "I", "app", "one"))
	h := host{w: New(kit.NewTheme(false), Options{Context: stopped(), Source: failing{capture}, Dir: "/logs"})}
	h = tuitest.Drive(t, h, tuitest.Run(h.Init())...).(host)
	text := screen(h)
	assert.Contains(t, text, `The log file is not written: write the log: disk \x1b[2J full`)
	assert.Contains(t, text, "one", "the lines are shown all the same")
}

// TestWait checks the wait for lines with a context that has not ended, as
// in the program.
func TestWait(t *testing.T) {
	t.Parallel()
	capture := logcapture.NewCapture(nil, nil, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := New(kit.NewTheme(false), Options{Context: ctx, Source: capture})

	got := make(chan tea.Msg, 1)
	go func() { got <- m.wait(false)() }()
	select {
	case msg := <-got:
		t.Fatalf("the wait returned %v before a line arrived", msg)
	case <-time.After(20 * time.Millisecond):
	}
	write(t, capture, record(1, "I", "app", "one"))
	var msg tea.Msg
	select {
	case msg = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the wait did not return")
	}
	require.IsType(t, entriesMsg{}, msg)
	assert.Len(t, msg.(entriesMsg).entries, 1)

	// after a delivery a moment passes, so that lines arrive together
	w, cmd := m.Update(msg)
	require.NotNil(t, cmd)
	write(t, capture, record(2, "I", "app", "two"), record(3, "I", "app", "three"))
	begin := time.Now()
	msg = cmd()
	assert.GreaterOrEqual(t, time.Since(begin), batch)
	assert.Len(t, msg.(entriesMsg).entries, 2)
	w, cmd = w.Update(msg)
	require.NotNil(t, cmd)
	assert.Len(t, w.(Model).entries, 3)

	// the end of the program ends the wait
	go func() { got <- cmd() }()
	cancel()
	select {
	case msg = <-got:
		assert.Nil(t, msg)
	case <-time.After(5 * time.Second):
		t.Fatal("the wait did not end")
	}
}

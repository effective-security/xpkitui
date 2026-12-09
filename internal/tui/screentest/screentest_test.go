package screentest

import (
	"context"
	"testing"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"

	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// recorder is a workspace that records what it is given and starts what a
// key asks for.
type recorder struct {
	got []string
}

type doneMsg string

func (r recorder) Title() string { return "Recorder" }

func (r recorder) Init() tea.Cmd { return nil }

func (r recorder) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	// the list is shared with the copies of the workspace
	r.got = append([]string(nil), r.got...)
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		r.got = append(r.got, "key "+msg.String())
		switch msg.String() {
		case "o":
			// an operation that takes longer than a command may
			return r, kit.StartOperation(kit.Operation{
				Title: "Wait",
				Run: func(context.Context) tea.Msg {
					time.Sleep(120 * time.Millisecond)
					return doneMsg("operation")
				},
			})
		case "e":
			// an operation that tells nothing at its end
			return r, kit.StartOperation(kit.Operation{
				Title: "Nothing",
				Run:   func(context.Context) tea.Msg { return nil },
			})
		case "n":
			return r, tea.Batch(
				kit.Notify("saved"),
				kit.NotifyError(errors.New("not written")),
				kit.SetLogLevel("debug", 1),
				kit.CancelOperation(),
			)
		case "p":
			return r, tea.Sequence(kit.SetProvider("first", 1), kit.SetProvider("second", 2), kit.SetWorkDir("/work", 1))
		case "c":
			return r, func() tea.Msg { return doneMsg("command") }
		case "l":
			return r, func() tea.Msg { return tuitest.Key("l") }
		}
	case doneMsg:
		r.got = append(r.got, "done "+string(msg))
	case kit.ProviderMsg:
		r.got = append(r.got, "provider "+msg.Text)
	case kit.WorkDirMsg:
		r.got = append(r.got, "dir "+msg.Dir)
	}
	return r, nil
}

func (r recorder) View(int, int) string { return "" }

func (r recorder) Keys() []key.Binding { return nil }

func TestDrive(t *testing.T) {
	t.Parallel()

	// the result of a key is given before the next key, an operation that
	// takes its time included
	w, out := Drive(t, recorder{}, Keys("o", "c", "e", "x")...)
	assert.Empty(t, out)
	assert.Equal(t, []string{"key o", "done operation", "key c", "done command", "key e", "key x"}, w.(recorder).got)

	// what is for the root model is returned, and not given to the
	// workspace
	w, out = Drive(t, recorder{}, Keys("n")...)
	assert.Equal(t, []string{"key n"}, w.(recorder).got)
	assert.ElementsMatch(t, []tea.Msg{
		kit.NoticeMsg{Text: "saved"},
		kit.NoticeMsg{Text: "not written", Error: true},
		kit.LogLevelMsg{Level: "debug", Seq: 1},
		kit.CancelOperationMsg{},
	}, out)
	texts, failed := Notices(out)
	assert.ElementsMatch(t, []string{"saved", "not written"}, texts)
	assert.True(t, failed)
	_, found := Provider(out)
	assert.False(t, found)

	// what the root model gives to every workspace is both
	w, out = Drive(t, recorder{}, Keys("p")...)
	assert.Equal(t, []string{"key p", "provider first", "provider second", "dir /work"}, w.(recorder).got)
	assert.Equal(t, []tea.Msg{
		kit.ProviderMsg{Text: "first", Seq: 1},
		kit.ProviderMsg{Text: "second", Seq: 2},
		kit.WorkDirMsg{Dir: "/work", Seq: 1},
	}, out)
	text, found := Provider(out)
	assert.True(t, found)
	assert.Equal(t, "second", text, "the last one")
	texts, failed = Notices(out)
	assert.Empty(t, texts)
	assert.False(t, failed)

	// nothing to give
	w, out = Drive(t, recorder{})
	assert.Empty(t, out)
	assert.Empty(t, w.(recorder).got)
	assert.Empty(t, Keys())
}

// failer records a failure instead of ending the test.
type failer struct {
	testing.TB
	failed bool
}

func (f *failer) Errorf(string, ...any) { f.failed = true }
func (f *failer) FailNow()              { f.failed = true; panic(f) }
func (f *failer) Helper()               {}

func TestDriveDoesNotRest(t *testing.T) {
	t.Parallel()
	f := &failer{TB: t}
	assert.PanicsWithValue(t, f, func() { Drive(f, recorder{}, Keys("l")...) })
	assert.True(t, f.failed)
}

// keeper has a secret in every kind of place Holds looks at.
type keeper struct {
	plain   string
	bytes   []byte
	runes   []rune
	array   [8]byte
	pointer *string
	any     any
	nested  struct{ deep map[string][]string }
	keys    map[string]int
	self    *keeper
	fn      func() string
	ch      chan string
	nothing *keeper
	empty   map[string]string
	none    []string
	number  int
}

func TestHolds(t *testing.T) {
	t.Parallel()
	const secret = "Zq7xw9"
	text := "pin " + secret
	full := &keeper{
		plain:   text,
		bytes:   []byte(text),
		runes:   []rune(text),
		pointer: &text,
		any:     text,
		keys:    map[string]int{text: 1},
		fn:      func() string { return secret },
		ch:      make(chan string, 1),
		number:  7,
	}
	copy(full.array[:], secret)
	full.nested.deep = map[string][]string{"pins": {"other", text}}
	// a value that leads back to itself is looked at once
	full.self = full

	assert.ElementsMatch(t, []string{
		".plain",
		".bytes",
		".runes",
		".array",
		".pointer",
		".any",
		".nested.deep[pins][]",
		".keys[" + text + "]",
	}, Holds(full, secret))
	assert.Empty(t, Holds(full, "another secret"))
	assert.Empty(t, Holds(keeper{plain: "nothing", number: 1}, secret))
	assert.Empty(t, Holds(nil, secret))

	// what the value was given and does not own is not followed
	owner := struct {
		mine   string
		theirs *keeper
		ours   *string
	}{theirs: full, ours: &text}
	assert.Equal(t, []string{".ours"}, Holds(owner, secret, full, nil, "not a pointer"))
	assert.Empty(t, Holds(owner, secret, full, &text))
}

package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fake is a workspace that records what it is given.
type fake struct {
	name string
	got  []string
}

type (
	loadedMsg string
	pingMsg   struct{}
	// opMsg is the end of an operation of a test.
	opMsg struct {
		name string
		err  error
	}
)

func (f fake) Title() string { return f.name }

func (f fake) Init() tea.Cmd {
	return func() tea.Msg { return loadedMsg(f.name) }
}

func (f fake) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		f.got = append(f.got, "key "+msg.String())
		if msg.String() == "n" {
			return f, kit.Notify("noticed by " + f.name)
		}
	case tea.WindowSizeMsg:
		f.got = append(f.got, fmt.Sprintf("size %dx%d", msg.Width, msg.Height))
	case loadedMsg:
		f.got = append(f.got, "loaded "+string(msg))
	case pingMsg:
		f.got = append(f.got, "ping")
	case tea.PasteMsg:
		f.got = append(f.got, "paste "+msg.Content)
	case kit.ShownMsg:
		f.got = append(f.got, "shown")
	case kit.ProviderMsg:
		f.got = append(f.got, "provider "+msg.Text)
	case kit.WorkDirMsg:
		f.got = append(f.got, "folder "+msg.Dir)
	case opMsg:
		f.got = append(f.got, fmt.Sprintf("op %s: %v", msg.name, msg.err))
	}
	return f, nil
}

func (f fake) View(width, height int) string {
	return fmt.Sprintf(" workspace %s, body %dx%d\n %s", f.name, width, height, strings.Join(f.got, ", "))
}

func (f fake) Keys() []key.Binding {
	return []key.Binding{key.NewBinding(key.WithKeys("n"), key.WithHelp("n", "notice"))}
}

func newModel(names ...string) tea.Model {
	opts := Options{Version: "v0.1.2", Theme: kit.NewTheme(false)}
	for _, name := range names {
		opts.Workspaces = append(opts.Workspaces, fake{name: name})
	}
	return New(opts)
}

func got(m tea.Model, i int) []string {
	return m.(Model).workspaces[i].(fake).got
}

func TestInit(t *testing.T) {
	t.Parallel()
	m := newModel("one", "two")
	m = tuitest.Drive(t, m, tuitest.Run(m.Init())...)
	// the result of a command goes to every workspace
	assert.ElementsMatch(t, []string{"loaded one", "loaded two"}, got(m, 0))
	assert.ElementsMatch(t, []string{"loaded one", "loaded two"}, got(m, 1))
}

func TestRouting(t *testing.T) {
	t.Parallel()
	m := tuitest.Drive(t, newModel("one", "two", "three"), tuitest.Small)
	for i := range 3 {
		assert.Equal(t, []string{"size 78x19"}, got(m, i), "a workspace gets the size of its body")
	}

	// a key goes to the open workspace only
	m = tuitest.Drive(t, m, tuitest.Key("a"))
	assert.Equal(t, []string{"size 78x19", "key a"}, got(m, 0))
	assert.Len(t, got(m, 1), 1)

	// a function key opens a workspace and is not given to it
	m = tuitest.Drive(t, m, tuitest.Key("f4"), tuitest.Key("b"))
	assert.Equal(t, 2, m.(Model).active)
	assert.Equal(t, []string{"size 78x19", "shown", "key b"}, got(m, 2), "the workspace is told that it is shown")
	assert.Len(t, got(m, 0), 2)

	// a function key without a workspace goes to the open workspace
	m = tuitest.Drive(t, m, tuitest.Key("f9"))
	assert.Equal(t, 2, m.(Model).active)
	assert.Equal(t, []string{"size 78x19", "shown", "key b", "key f9"}, got(m, 2))

	// the key of the open workspace does nothing
	m = tuitest.Drive(t, m, tuitest.Key("f4"))
	assert.Len(t, got(m, 2), 4)

	m = tuitest.Drive(t, m, tuitest.Key("f2"), pingMsg{})
	assert.Equal(t, 0, m.(Model).active)
	for i := range 3 {
		assert.Equal(t, "ping", got(m, i)[len(got(m, i))-1], "another message goes to every workspace")
	}
}

// What is pasted is text for the screen that is shown: the open workspace
// gets it and no other, and the list of the keys takes none.
func TestPaste(t *testing.T) {
	t.Parallel()
	m := tuitest.Drive(t, newModel("one", "two"), tuitest.Small, tea.PasteMsg{Content: "first"})
	assert.Equal(t, []string{"size 78x19", "paste first"}, got(m, 0))
	assert.Equal(t, []string{"size 78x19"}, got(m, 1), "a workspace that is not open gets no text")

	m = tuitest.Drive(t, m, tuitest.Key("f3"), tea.PasteMsg{Content: "second"})
	assert.Equal(t, []string{"size 78x19", "shown", "paste second"}, got(m, 1))
	assert.Len(t, got(m, 0), 2)

	// the list of the keys is not a place for text, and stays
	m = tuitest.Drive(t, m, tuitest.Key("f1"), tea.PasteMsg{Content: "third"})
	assert.True(t, m.(Model).help)
	assert.Len(t, got(m, 1), 3)
	assert.Len(t, got(m, 0), 2)

	// a program without a workspace takes it and does nothing
	empty := tuitest.Drive(t, New(Options{Theme: kit.NewTheme(true)}), tuitest.Small, tea.PasteMsg{Content: "x"})
	assert.Empty(t, empty.(Model).workspaces)
}

func TestUpdateDoesNotChangeTheOldModel(t *testing.T) {
	t.Parallel()
	before := tuitest.Drive(t, newModel("one", "two"), tuitest.Small)
	after := tuitest.Drive(t, before, tuitest.Key("a"), pingMsg{})
	assert.Equal(t, []string{"size 78x19"}, got(before, 0))
	assert.Equal(t, []string{"size 78x19", "key a", "ping"}, got(after, 0))
}

func TestQuit(t *testing.T) {
	t.Parallel()
	m, cmd := newModel("one").Update(tuitest.Key("ctrl+c"))
	require.NotNil(t, cmd)
	assert.Equal(t, tea.QuitMsg{}, cmd())
	assert.Empty(t, got(m, 0), "the quit key is not given to the workspace")
}

// footer returns the last line of the screen.
func footer(m tea.Model) string {
	lines := strings.Split(tuitest.Plain(m.View().Content), "\n")
	return lines[len(lines)-1]
}

func TestNotice(t *testing.T) {
	t.Parallel()
	m := tuitest.Drive(t, newModel("one", "two"), tuitest.Small, tuitest.Key("n"))
	assert.Equal(t, " noticed by one", footer(m))

	// the next key press takes it away
	m = tuitest.Drive(t, m, tuitest.Key("a"))
	assert.Equal(t, " n notice  ? help  tab next workspace  ctrl+c quit", footer(m))

	// a notice is text from outside: it cannot draw
	m = tuitest.Drive(t, m, kit.NoticeMsg{Text: "bad\x1b[2J\nline", Error: true})
	assert.Equal(t, ` bad\x1b[2J\x0aline`, footer(m))

	// a notice of the start is shown as an error
	start := tuitest.Drive(t, New(Options{Theme: kit.NewTheme(false), Notice: "state was not loaded"}), tuitest.Small)
	assert.Equal(t, " state was not loaded", footer(start))
	assert.True(t, start.(Model).notice.Error)
}

func TestView(t *testing.T) {
	t.Parallel()
	m := newModel("Home", "Keys", "About")
	view := m.View()
	assert.True(t, view.AltScreen)
	assert.Equal(t, "", view.Content, "nothing is drawn before the size is known")

	m = tuitest.Drive(t, m, tea.WindowSizeMsg{Width: 79, Height: 24})
	assert.Equal(t, "The terminal is too small.\nxpkitui needs 80 columns and 24 lines.", m.View().Content)

	m = tuitest.Drive(t, m, tuitest.Small, tuitest.Key("f3"))
	tuitest.Golden(t, "frame_80x24", m.View().Content)

	m = tuitest.Drive(t, m, tuitest.Large, tuitest.Key("f2"))
	tuitest.Golden(t, "frame_120x40", m.View().Content)
}

func TestNoWorkspaces(t *testing.T) {
	t.Parallel()
	m := tuitest.Drive(t, New(Options{Version: "v1", Theme: kit.NewTheme(true)}), tuitest.Small, tuitest.Key("a"), pingMsg{})
	lines := strings.Split(tuitest.Plain(m.View().Content), "\n")
	require.Len(t, lines, 24)
	assert.Equal(t, " xpkitui v1   no provider", lines[0])
	assert.Equal(t, " ? help  ctrl+c quit", lines[23])
	assert.Nil(t, m.Init(), "nothing to start")

	// the list of the keys without a workspace
	m = tuitest.Drive(t, m, tuitest.Key("?"))
	text := tuitest.Plain(m.View().Content)
	assert.Contains(t, text, "Everywhere")
	assert.NotContains(t, text, "Keys of")
	assert.NotContains(t, text, "workspace")
}

func TestHelp(t *testing.T) {
	t.Parallel()
	m := tuitest.Drive(t, newModel("Home", "Keys", "About"), tuitest.Small)
	m = tuitest.Drive(t, m, tuitest.Key("f3"))
	before := tuitest.Plain(m.View().Content)

	m = tuitest.Drive(t, m, tuitest.Key("?"))
	text := tuitest.Plain(m.View().Content)
	tuitest.Golden(t, "help_80x24", m.View().Content)
	assert.Contains(t, text, " Keys of Keys")
	assert.Contains(t, text, "   n                notice")
	assert.Contains(t, text, "   tab, shift+tab   the next and the previous workspace")
	assert.Contains(t, text, "   1-3              the workspace at that place on the bar")
	assert.Contains(t, text, "   alt+1-3, f2-f4   the same; they also work in a form and a typed line")
	assert.Contains(t, text, "   ? or f1          this list; f1 while a field is typed in")
	assert.Contains(t, text, "   ctrl+c           quit")
	assert.Equal(t, " any key back  ? help  tab next workspace  ctrl+c quit", footer(m))
	assert.Contains(t, text, "[2 Keys]", "the bar still says which workspace is open")

	// any key closes the list and is not given to the workspace, a
	// function key of a workspace included
	for _, name := range []string{"n", "esc", "f2", "tab", "shift+tab", "1", "alt+1", "?"} {
		closed := tuitest.Drive(t, m, tuitest.Key(name))
		assert.Equal(t, before, tuitest.Plain(closed.View().Content), name)
	}

	// f1 opens it too
	m = tuitest.Drive(t, m, tuitest.Key("x"), tuitest.Key("f1"))
	assert.Contains(t, tuitest.Plain(m.View().Content), " Keys of Keys")
	closed := tuitest.Drive(t, m, tuitest.Key("esc"))
	assert.Equal(t, before, tuitest.Plain(closed.View().Content), "the workspace is under the list as it was")

	// ctrl+c quits from the list
	_, cmd := m.Update(tuitest.Key("ctrl+c"))
	require.NotNil(t, cmd)
	assert.IsType(t, tea.QuitMsg{}, cmd())
}

// TestWorkspaceKeys checks the keys that move along the bar: the terminal
// may take the function keys for itself, so tab, shift+tab, a digit and alt
// with a digit open a workspace too.
func TestWorkspaceKeys(t *testing.T) {
	t.Parallel()
	start := tuitest.Drive(t, newModel("one", "two", "three"), tuitest.Small)
	active := func(m tea.Model) int { return m.(Model).active }

	// tab goes on and round, shift+tab goes back and round
	m := start
	for _, want := range []int{1, 2, 0, 1} {
		m = tuitest.Drive(t, m, tuitest.Key("tab"))
		assert.Equal(t, want, active(m))
	}
	assert.Equal(t, []string{"size 78x19", "shown", "shown"}, got(m, 1), "the key is not given to the workspace, which is told that it is shown")
	for _, want := range []int{0, 2, 1} {
		m = tuitest.Drive(t, m, tuitest.Key("shift+tab"))
		assert.Equal(t, want, active(m))
	}

	// a digit and alt with it open the workspace at that place
	for name, want := range map[string]int{"1": 0, "2": 1, "3": 2, "alt+1": 0, "alt+2": 1, "alt+3": 2, "f2": 0, "f3": 1, "f4": 2} {
		for _, from := range []string{"f2", "f3", "f4"} {
			m = tuitest.Drive(t, start, tuitest.Key(from), tuitest.Key(name))
			assert.Equal(t, want, active(m), "%s after %s", name, from)
		}
	}

	// a key without a workspace is a key of the open one
	for _, name := range []string{"4", "9", "0", "alt+4", "alt+0", "f5"} {
		m = tuitest.Drive(t, start, tuitest.Key(name))
		assert.Equal(t, 0, active(m), name)
		assert.Equal(t, []string{"size 78x19", "key " + name}, got(m, 0), name)
	}

	// the bar and the footer say the keys
	lines := strings.Split(tuitest.Plain(start.View().Content), "\n")
	assert.Equal(t, " [1 one]   2 two    3 three", lines[1])
	assert.Equal(t, " n notice  ? help  tab next workspace  ctrl+c quit", footer(start))

	// one workspace: its keys are its own
	alone := tuitest.Drive(t, newModel("one"), tuitest.Small)
	for _, name := range []string{"tab", "shift+tab", "1", "2"} {
		m = tuitest.Drive(t, alone, tuitest.Key(name))
		assert.Equal(t, []string{"size 78x19", "key " + name}, got(m, 0), name)
	}
	assert.Equal(t, " n notice  ? help  ctrl+c quit", footer(alone))
	// alt with the digit and the function key are never given to it
	m = tuitest.Drive(t, alone, tuitest.Key("alt+1"), tuitest.Key("f2"))
	assert.Equal(t, []string{"size 78x19"}, got(m, 0))
}

// keeper is a workspace that shows a form or asks a question: the keys
// that move along the bar are its own.
type keeper struct {
	fake
	modal bool
}

func (w keeper) Modal() bool { return w.modal }

func (w keeper) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	updated, cmd := w.fake.Update(msg)
	w.fake = updated.(fake)
	return w, cmd
}

// TestWorkspaceKeysKept checks that tab, shift+tab and a digit are keys of
// the open workspace while it types or shows a form, and that alt with a
// digit and a function key leave it also then.
func TestWorkspaceKeysKept(t *testing.T) {
	t.Parallel()
	for name, first := range map[string]kit.Workspace{
		"a field is typed in": typist{fake{name: "Form"}},
		"a form is shown":     keeper{fake: fake{name: "Form"}, modal: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := Options{
				Version:    "v0.1.2",
				Theme:      kit.NewTheme(false),
				Workspaces: []kit.Workspace{first, fake{name: "Logs"}},
			}
			start := tuitest.Drive(t, New(opts), tuitest.Small)
			record := func(m tea.Model) []string {
				switch w := m.(Model).workspaces[0].(type) {
				case typist:
					return w.got
				case keeper:
					return w.got
				}
				return nil
			}

			m := tuitest.Drive(t, start, tuitest.Key("tab"), tuitest.Key("shift+tab"), tuitest.Key("2"))
			assert.Equal(t, 0, m.(Model).active)
			assert.Equal(t, []string{"size 78x19", "key tab", "key shift+tab", "key 2"}, record(m))
			assert.Equal(t, " n notice  ? help  alt+1-2 workspaces  ctrl+c quit", footer(m), "the footer has the key that works here")

			for _, key := range []string{"alt+2", "f3"} {
				m = tuitest.Drive(t, start, tuitest.Key(key))
				assert.Equal(t, 1, m.(Model).active, key)
				assert.Equal(t, []string{"size 78x19"}, record(m), key)
				// the other workspace keeps nothing: the way back is free
				assert.Equal(t, " n notice  ? help  tab next workspace  ctrl+c quit", footer(m), key)
				m = tuitest.Drive(t, m, tuitest.Key("tab"))
				assert.Equal(t, 0, m.(Model).active, key)
			}
		})
	}

	// a workspace that is modal in one state only
	opts := Options{
		Version:    "v0.1.2",
		Theme:      kit.NewTheme(false),
		Workspaces: []kit.Workspace{keeper{fake: fake{name: "List"}}, fake{name: "Logs"}},
	}
	m := tuitest.Drive(t, New(opts), tuitest.Small, tuitest.Key("2"))
	assert.Equal(t, 1, m.(Model).active)
}

// TestProviderMsg checks that every workspace learns that the providers
// have changed, and that the header keeps the last change, not the last
// message: the commands of two changes return in any order.
func TestProviderMsg(t *testing.T) {
	t.Parallel()
	m := tuitest.Drive(t, newModel("one", "two"), tuitest.Small)
	assert.Contains(t, header(m), "no provider")

	m = tuitest.Drive(t, m, tuitest.Run(kit.SetProvider("SoftHSM/ceremony (pkcs11, local)", 2))...)
	assert.Contains(t, header(m), "SoftHSM/ceremony (pkcs11, local)")
	for i := range 2 {
		assert.Equal(t, []string{"size 78x19", "provider SoftHSM/ceremony (pkcs11, local)"}, got(m, i))
	}

	// the message of the change before arrives late
	m = tuitest.Drive(t, m, tuitest.Run(kit.SetProvider("inmem (inmem, local)", 1))...)
	assert.Contains(t, header(m), "SoftHSM/ceremony (pkcs11, local)")
	assert.Len(t, got(m, 0), 3, "a workspace reads the providers again all the same")

	// no provider is open; text from a token cannot draw
	m = tuitest.Drive(t, m, tuitest.Run(kit.SetProvider("", 3))...)
	assert.Contains(t, header(m), "no provider")
	m = tuitest.Drive(t, m, tuitest.Run(kit.SetProvider("evil\x1b[2J", 4))...)
	assert.Contains(t, header(m), `evil\x1b[2J`)

	// the level of the log is kept the same way
	m = tuitest.Drive(t, m, tuitest.Run(kit.SetLogLevel("debug", 5))...)
	m = tuitest.Drive(t, m, tuitest.Run(kit.SetLogLevel("error", 4))...)
	assert.Contains(t, header(m), "DEBUG")
	assert.NotContains(t, header(m), "ERROR")
}

// TestSessionMsg checks the marker of a ceremony in the header: before the
// provider, kept by the number of its change, sanitized, and gone when no
// session runs.
func TestSessionMsg(t *testing.T) {
	t.Parallel()
	m := tuitest.Drive(t, newModel("one", "two"), tuitest.Small)
	m = tuitest.Drive(t, m, tuitest.Run(kit.SetProvider("inmem (inmem, local)", 1))...)

	m = tuitest.Drive(t, m, tuitest.Run(kit.SetSession(kit.SessionMsg{
		Marker: kit.MarkerRequest,
		Name:   "trustyca",
		Step:   "step 1 of 3",
		Seq:    2,
	}))...)
	assert.Contains(t, header(m), " REQUEST  trustyca  step 1 of 3   inmem (inmem, local)")
	assert.Len(t, got(m, 0), 2, "the header has it, no workspace")

	// a late change does not replace a newer one
	m = tuitest.Drive(t, m, tuitest.Run(kit.SetSession(kit.SessionMsg{Marker: kit.MarkerRehearsal, Name: "old", Seq: 1}))...)
	assert.Contains(t, header(m), "REQUEST")
	assert.NotContains(t, header(m), "REHEARSAL")

	// text from a plan cannot draw
	m = tuitest.Drive(t, m, tuitest.Run(kit.SetSession(kit.SessionMsg{Marker: kit.MarkerSigning, Name: "evil\x1b[2J", Seq: 3}))...)
	assert.Contains(t, header(m), `SIGNING  evil\x1b[2J`)

	m = tuitest.Drive(t, m, tuitest.Run(kit.SetSession(kit.SessionMsg{Seq: 4}))...)
	assert.NotContains(t, header(m), "SIGNING")
	assert.Contains(t, header(m), "xpkitui v0.1.2   inmem (inmem, local)")
}

// TestWorkDirMsg checks that every workspace is told the folder the run
// works in, and that the folder of an older change, whose command returns
// late, does not replace the one of a newer change.
func TestWorkDirMsg(t *testing.T) {
	t.Parallel()
	const size = "size 78x19"
	m := tuitest.Drive(t, newModel("one", "two"), tuitest.Small)

	m = tuitest.Drive(t, m, tuitest.Run(kit.SetWorkDir("/work/first", 1))...)
	for i := range 2 {
		assert.Equal(t, []string{size, "folder /work/first"}, got(m, i))
	}

	// the commands of two changes return in the other order
	m = tuitest.Drive(t, m, tuitest.Run(kit.SetWorkDir("/work/third", 3))...)
	m = tuitest.Drive(t, m, tuitest.Run(kit.SetWorkDir("/work/second", 2))...)
	for i := range 2 {
		assert.Equal(t, []string{size, "folder /work/first", "folder /work/third"}, got(m, i), "the late one is not given on")
	}

	// the next change is told
	m = tuitest.Drive(t, m, tuitest.Run(kit.SetWorkDir("/work/fourth", 4))...)
	for i := range 2 {
		assert.Equal(t, "folder /work/fourth", got(m, i)[3])
	}
}

// A workspace hands a message to another by its title: that one is opened
// and gets it, after it was told that it is shown, and no other gets it.
func TestShow(t *testing.T) {
	t.Parallel()
	const size = "size 78x19"
	m := tuitest.Drive(t, newModel("one", "two", "three"), tuitest.Small)

	m = tuitest.Drive(t, m, tuitest.Run(kit.Show("three", pingMsg{}))...)
	assert.Equal(t, 2, m.(Model).active)
	assert.Equal(t, []string{size, "shown", "ping"}, got(m, 2))
	assert.Equal(t, []string{size}, got(m, 0))
	assert.Equal(t, []string{size}, got(m, 1))

	// the open one is not told again that it is shown
	m = tuitest.Drive(t, m, tuitest.Run(kit.Show("three", pingMsg{}))...)
	assert.Equal(t, []string{size, "shown", "ping", "ping"}, got(m, 2))

	// without a message the workspace is only opened
	m = tuitest.Drive(t, m, tuitest.Run(kit.Show("one", nil))...)
	assert.Equal(t, 0, m.(Model).active)
	assert.Equal(t, []string{size, "shown"}, got(m, 0))

	// a title no workspace has opens nothing and gives nothing
	m = tuitest.Drive(t, m, tuitest.Run(kit.Show("four", pingMsg{}))...)
	assert.Equal(t, 0, m.(Model).active)
	assert.Equal(t, []string{size, "shown"}, got(m, 0))
	assert.Equal(t, []string{size}, got(m, 1))
	assert.Equal(t, []string{size, "shown", "ping", "ping"}, got(m, 2))
}

// typist is a workspace in which keys are text.
type typist struct {
	fake
}

func (typist) Typing() bool { return true }

func (w typist) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	updated, cmd := w.fake.Update(msg)
	w.fake = updated.(fake)
	return w, cmd
}

func TestHelpWhileTyping(t *testing.T) {
	t.Parallel()
	opts := Options{Version: "v0.1.2", Theme: kit.NewTheme(false), Workspaces: []kit.Workspace{typist{fake{name: "Form"}}}}
	m := tuitest.Drive(t, New(opts), tuitest.Small)

	// a question mark is text for the field
	m = tuitest.Drive(t, m, tuitest.Key("?"))
	text := tuitest.Plain(m.View().Content)
	assert.Contains(t, text, "key ?")
	assert.NotContains(t, text, "Keys of Form")

	// f1 is not
	m = tuitest.Drive(t, m, tuitest.Key("f1"))
	text = tuitest.Plain(m.View().Content)
	assert.Contains(t, text, " Keys of Form")
	assert.NotContains(t, text, "workspace", "one workspace has no keys to switch")
}

// waiting returns an operation that ends when its context does or when
// release is closed, and the channel on which it reports that it runs.
func waiting(name string, release <-chan struct{}) (kit.Operation, <-chan context.Context) {
	runs := make(chan context.Context, 1)
	return kit.Operation{
		Title: name,
		Run: func(ctx context.Context) tea.Msg {
			runs <- ctx
			select {
			case <-ctx.Done():
				return opMsg{name: name, err: ctx.Err()}
			case <-release:
				return opMsg{name: name}
			}
		},
		Failed: func(err error) tea.Msg { return opMsg{name: name, err: err} },
	}, runs
}

// background runs a command as the program does and returns the channel
// of its message.
func background(cmd tea.Cmd) <-chan tea.Msg {
	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()
	return done
}

func header(m tea.Model) string {
	return strings.Split(tuitest.Plain(m.View().Content), "\n")[0]
}

func last(m tea.Model, i int) string {
	all := got(m, i)
	return all[len(all)-1]
}

func TestOperation(t *testing.T) {
	t.Parallel()
	m := tuitest.Drive(t, newModel("one", "two"), tuitest.Small)
	assert.Equal(t, " xpkitui v0.1.2   no provider", header(m))

	release := make(chan struct{})
	op, runs := waiting("Generate key", release)
	m, cmd := m.Update(kit.StartOperationMsg{Operation: op})
	require.NotNil(t, cmd)
	done := background(cmd)
	ctx := <-runs
	assert.Equal(t, " xpkitui v0.1.2   no provider   [running] Generate key", header(m))

	// one at a time: the second is not started, and its workspace is told
	second, secondRuns := waiting("Sign", nil)
	m, cmd = m.Update(kit.StartOperationMsg{Operation: second})
	assert.Nil(t, cmd)
	assert.Equal(t, " Sign was not started: Generate key is still running.", footer(m))
	for i := range 2 {
		assert.Equal(t, "op Sign: another operation is running", last(m, i))
	}
	assert.Empty(t, secondRuns)
	assert.Equal(t, " xpkitui v0.1.2   no provider   [running] Generate key", header(m))

	// one that cannot say that it failed is not started either
	m, cmd = m.Update(kit.StartOperationMsg{Operation: kit.Operation{Title: "Quiet", Run: second.Run}})
	assert.Nil(t, cmd)
	assert.Equal(t, " Quiet was not started: Generate key is still running.", footer(m))

	// cancel ends the context, and the operation still returns its result
	require.NoError(t, ctx.Err())
	m = tuitest.Drive(t, m, tuitest.Run(kit.CancelOperation())...)
	assert.Equal(t, " xpkitui v0.1.2   no provider   [cancelling] Generate key", header(m))
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	m = tuitest.Drive(t, m, kit.CancelOperationMsg{})
	assert.Equal(t, " xpkitui v0.1.2   no provider   [cancelling] Generate key", header(m), "a second cancel changes nothing")

	m = tuitest.Drive(t, m, <-done)
	assert.Equal(t, " xpkitui v0.1.2   no provider", header(m))
	for i := range 2 {
		assert.Equal(t, "op Generate key: context canceled", last(m, i), "the result goes to every workspace")
	}

	// the next one starts, and ends by itself
	op, runs = waiting("Generate key", release)
	m, cmd = m.Update(kit.StartOperationMsg{Operation: op})
	require.NotNil(t, cmd)
	done = background(cmd)
	<-runs
	close(release)
	result := <-done
	m = tuitest.Drive(t, m, result)
	assert.Equal(t, "op Generate key: <nil>", last(m, 0))
	assert.Equal(t, " xpkitui v0.1.2   no provider", header(m))

	// what comes late is dropped
	before := got(m, 0)
	m = tuitest.Drive(t, m, result, kit.CancelOperationMsg{})
	assert.Equal(t, before, got(m, 0))

	// an operation without a function is not one
	m, cmd = m.Update(kit.StartOperationMsg{Operation: kit.Operation{Title: "Nothing"}})
	assert.Nil(t, cmd)
	assert.Equal(t, " xpkitui v0.1.2   no provider", header(m))
}

func TestOperationPanic(t *testing.T) {
	t.Parallel()
	m := tuitest.Drive(t, newModel("one"), tuitest.Small)
	op := kit.Operation{
		Title:  "Generate key",
		Run:    func(context.Context) tea.Msg { panic("the module broke\x1b[2J") },
		Failed: func(err error) tea.Msg { return opMsg{name: "failed", err: err} },
	}
	m = tuitest.Drive(t, m, kit.StartOperationMsg{Operation: op})
	assert.Equal(t, ` Generate key failed: panic: the module broke\x1b[2J`, footer(m), "the program goes on and says what happened")
	assert.Equal(t, "op failed: Generate key failed: panic: the module broke\x1b[2J", last(m, 0))
	assert.Equal(t, " xpkitui v0.1.2   no provider", header(m))

	// without the function for a failure the footer still has the reason,
	// and a result of nothing is given to nobody
	op.Failed = nil
	before := got(m, 0)
	m = tuitest.Drive(t, m, kit.StartOperationMsg{Operation: op})
	assert.Contains(t, footer(m), "Generate key failed: panic:")
	op.Run = func(context.Context) tea.Msg { return nil }
	m = tuitest.Drive(t, m, tuitest.Key("a"), kit.StartOperationMsg{Operation: op})
	assert.Equal(t, append(before, "key a"), got(m, 0))
	assert.Equal(t, " xpkitui v0.1.2   no provider", header(m))
}

func TestOperationQuit(t *testing.T) {
	t.Parallel()
	m := tuitest.Drive(t, newModel("one"), tuitest.Small)
	op, runs := waiting("Generate key", nil)
	m, cmd := m.Update(kit.StartOperationMsg{Operation: op})
	done := background(cmd)
	ctx := <-runs

	// the first press asks, and another key takes the question back
	m, cmd = m.Update(tuitest.Key("ctrl+c"))
	assert.Nil(t, cmd)
	assert.Equal(t, " Generate key is running. Press ctrl+c again to cancel it and quit.", footer(m))
	m = tuitest.Drive(t, m, tuitest.Key("a"))
	assert.NotContains(t, footer(m), "is running")
	m, cmd = m.Update(tuitest.Key("ctrl+c"))
	assert.Nil(t, cmd)
	require.NoError(t, ctx.Err())

	// the second press cancels and quits
	_, cmd = m.Update(tuitest.Key("ctrl+c"))
	require.NotNil(t, cmd)
	assert.Equal(t, tea.QuitMsg{}, cmd())
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	end := <-done
	assert.Equal(t, operationMsg{seq: 1, result: opMsg{name: "Generate key", err: context.Canceled}}, end)

	// the end of the operation takes the question back too
	m = tuitest.Drive(t, m, end)
	assert.Equal(t, "op Generate key: context canceled", last(m, 0))
	_, cmd = m.Update(tuitest.Key("ctrl+c"))
	require.NotNil(t, cmd)
	assert.Equal(t, tea.QuitMsg{}, cmd(), "nothing runs: one press quits")
}

// TestSessionQuit: while a session is open the first ctrl+c asks, as
// while an operation runs; a rehearsal and a sealed session do not.
func TestSessionQuit(t *testing.T) {
	t.Parallel()
	for _, marker := range []string{kit.MarkerRequest, kit.MarkerSigning} {
		m := tuitest.Drive(t, newModel("one"), tuitest.Small,
			kit.SessionMsg{Marker: marker, Name: "plan", Step: "step 1 of 2", Seq: 1})
		m, cmd := m.Update(tuitest.Key("ctrl+c"))
		assert.Nil(t, cmd, marker)
		assert.Equal(t, " A session is open. Press ctrl+c again to quit: the session can be resumed.", footer(m), marker)
		assert.LessOrEqual(t, len(footer(m)), tuitest.Small.Width, "the notice is one line at 80 columns")

		// another key takes the question back
		m = tuitest.Drive(t, m, tuitest.Key("a"))
		assert.NotContains(t, footer(m), "session is open")
		m, cmd = m.Update(tuitest.Key("ctrl+c"))
		assert.Nil(t, cmd, marker)
		_, cmd = m.Update(tuitest.Key("ctrl+c"))
		require.NotNil(t, cmd, marker)
		assert.Equal(t, tea.QuitMsg{}, cmd(), marker)
	}

	// an operation that starts after the question is asked about again,
	// and the second press cancels it
	m := tuitest.Drive(t, newModel("one"), tuitest.Small,
		kit.SessionMsg{Marker: kit.MarkerRequest, Name: "plan", Seq: 1})
	m, cmd := m.Update(tuitest.Key("ctrl+c"))
	assert.Nil(t, cmd)
	op, runs := waiting("Run the step", nil)
	m, cmd = m.Update(kit.StartOperationMsg{Operation: op})
	done := background(cmd)
	ctx := <-runs
	m, cmd = m.Update(tuitest.Key("ctrl+c"))
	assert.Nil(t, cmd, "the question was about the session, not the operation")
	assert.Equal(t, " Run the step is running. Press ctrl+c again to cancel it and quit.", footer(m))
	require.NoError(t, ctx.Err())
	_, cmd = m.Update(tuitest.Key("ctrl+c"))
	require.NotNil(t, cmd)
	assert.Equal(t, tea.QuitMsg{}, cmd())
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	<-done

	// a rehearsal, and a session that was sealed or aborted, which leaves
	// no marker: one press quits
	for _, msg := range []kit.SessionMsg{
		{Marker: kit.MarkerRehearsal, Name: "plan", Seq: 1},
		{Seq: 2},
	} {
		m := tuitest.Drive(t, newModel("one"), tuitest.Small,
			kit.SessionMsg{Marker: kit.MarkerRequest, Name: "plan", Seq: 1}, msg)
		_, cmd := m.Update(tuitest.Key("ctrl+c"))
		require.NotNil(t, cmd, msg.Marker)
		assert.Equal(t, tea.QuitMsg{}, cmd(), msg.Marker)
	}
}

func TestOperationEndsWithTheProgram(t *testing.T) {
	t.Parallel()
	program, stop := context.WithCancel(context.Background())
	opts := Options{Version: "v0.1.2", Theme: kit.NewTheme(false), Context: program, Workspaces: []kit.Workspace{fake{name: "one"}}}
	m := tuitest.Drive(t, New(opts), tuitest.Small)
	op, runs := waiting("Generate key", nil)
	_, cmd := m.Update(kit.StartOperationMsg{Operation: op})
	done := background(cmd)
	<-runs
	stop()
	assert.Equal(t, operationMsg{seq: 1, result: opMsg{name: "Generate key", err: context.Canceled}}, <-done)
}

func TestHeaderStatus(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 8, 23, 4, 40, 0, time.FixedZone("west", -5*3600))
	opts := Options{
		Version:    "v0.1.2",
		Theme:      kit.NewTheme(false),
		LogLevel:   "info",
		Clock:      func() time.Time { return at },
		Workspaces: []kit.Workspace{fake{name: "one"}},
	}
	var m tea.Model = New(opts)
	m = tuitest.Drive(t, m, tuitest.Small)
	assert.Equal(t, " xpkitui v0.1.2   no provider"+strings.Repeat(" ", 46)+"INFO", header(m), "no time before the clock was read")

	// the time is in UTC, whatever the zone of the clock
	m = tuitest.Drive(t, m, tuitest.Run(m.Init())...)
	line := header(m)
	assert.Len(t, []rune(line), 79, "the right part ends one cell before the edge")
	assert.True(t, strings.HasSuffix(line, "INFO  04:04Z"), line)
	assert.NotNil(t, m.(Model).tick(), "the clock is read again when the minute ends")

	m = tuitest.Drive(t, m, tuitest.Run(kit.SetLogLevel("debug\x1b[2J", 1))...)
	assert.True(t, strings.HasSuffix(header(m), `DEBUG\X1B[2J  04:04Z`), header(m))

	// a running operation and the status share the line
	op, _ := waiting("Generate key", nil)
	m, _ = m.Update(kit.StartOperationMsg{Operation: op})
	assert.Contains(t, header(m), "no provider   [running] Generate key")
	assert.True(t, strings.HasSuffix(header(m), "04:04Z"))

	// without a clock nothing ticks
	assert.Nil(t, New(Options{}).tick())
}

// formHost is a workspace that shows a form.
type formHost struct {
	form form.Model
	left bool
}

func (w formHost) Title() string { return "Keys" }

func (w formHost) Init() tea.Cmd { return w.form.Init() }

func (w formHost) Update(msg tea.Msg) (kit.Workspace, tea.Cmd) {
	if _, ok := msg.(form.CancelledMsg); ok {
		w.left = true
		return w, nil
	}
	var cmd tea.Cmd
	w.form, cmd = w.form.Update(msg)
	return w, cmd
}

func (w formHost) View(int, int) string { return w.form.View() }

func (w formHost) Keys() []key.Binding { return w.form.Keys() }

func (w formHost) Typing() bool { return w.form.Typing() }

// TestFormInAWorkspace checks a form under the root model: what is typed
// is text, also the key of the help, and the footer has the keys of the
// field with the focus.
func TestFormInAWorkspace(t *testing.T) {
	t.Parallel()
	spec := form.Spec{
		ID:    "key",
		Title: "Generate a key",
		Pages: []form.Page{{
			Title: "The key",
			Fields: []form.Field{
				{Key: "label", Title: "Label"},
				{
					Key:     "algo",
					Title:   "Algorithm",
					Kind:    form.Choice,
					Options: func(form.Values) []form.Option { return []form.Option{{Value: "RSA"}, {Value: "ECDSA"}} },
				},
			},
		}},
	}
	theme := kit.NewTheme(false)
	width, height := kit.BodySize(80, 24)
	var m tea.Model = New(Options{
		Version:    "v0.1.2",
		Theme:      theme,
		Workspaces: []kit.Workspace{formHost{form: form.New(theme, spec, width, height)}},
	})
	m = tuitest.Drive(t, m, tuitest.Small)
	m = tuitest.Drive(t, m, tuitest.Run(m.Init())...)
	for _, msg := range tuitest.Text("a?b") {
		m = tuitest.Drive(t, m, msg)
	}
	text := tuitest.Plain(m.View().Content)
	assert.Contains(t, text, "> a?b")
	assert.Equal(t, " enter next  esc leave  ? help  ctrl+c quit", footer(m))

	// f1 is the help while a line is typed
	m = tuitest.Drive(t, m, tuitest.Key("f1"))
	assert.Contains(t, tuitest.Plain(m.View().Content), "   esc              leave")
	m = tuitest.Drive(t, m, tuitest.Key("x"))
	assert.Contains(t, tuitest.Plain(m.View().Content), "> a?b", "the key that closed the list was not typed")

	// in a list the question mark is the help again
	m = tuitest.Drive(t, m, tuitest.Key("enter"))
	assert.Equal(t, " up/down choose  enter review  esc leave  shift+tab back  ? help  ctrl+c quit", footer(m))
	m = tuitest.Drive(t, m, tuitest.Key("?"))
	assert.Contains(t, tuitest.Plain(m.View().Content), "Keys of Keys")
	m = tuitest.Drive(t, m, tuitest.Key("esc"))
	assert.False(t, m.(Model).workspaces[0].(formHost).left, "the key that closed the list did not leave the form")

	m = tuitest.Drive(t, m, tuitest.Key("esc"))
	assert.True(t, m.(Model).workspaces[0].(formHost).left)
}

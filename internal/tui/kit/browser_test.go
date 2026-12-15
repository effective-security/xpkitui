package kit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// host is a program around a browser: it keeps what the browser sends.
type host struct {
	b    Browser
	sent []tea.Msg
}

func (h host) Init() tea.Cmd { return h.b.Init() }

func (h host) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg.(type) {
	case PickedMsg, BrowserClosedMsg:
		h.sent = append(h.sent, msg)
		return h, nil
	}
	var cmd tea.Cmd
	h.b, cmd = h.b.Update(msg)
	return h, cmd
}

func (h host) View() tea.View { return tea.NewView(h.b.View(78, 19)) }

// describeByName is a Describe that knows files by their extension, as the
// kit knows nothing about PKI.
func describeByName(path string) FileInfo {
	switch filepath.Ext(path) {
	case ".yaml":
		return FileInfo{Kind: "crypto config", Summary: "default softhsm.yaml, 2 providers", Wanted: true}
	case ".pem":
		return FileInfo{Kind: "certificate", Summary: "CN=Test Root CA, CA, expires 2046-12-08"}
	}
	if stat, err := os.Stat(path); err == nil && stat.IsDir() {
		return FileInfo{Kind: "folder"}
	}
	return FileInfo{}
}

// tree makes the folder the tests browse and returns its path.
func tree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"certs/root.pem", "certs/chain.pem", "Plans/.keep", "zeta/.keep"} {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	}
	for _, name := range []string{"crypto.yaml", "aws-kms.yaml", "Notes.txt", "root.pem", ".hidden.yaml"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600))
	}
	return dir
}

// open returns a browser of the folder with its first listing loaded.
func open(t *testing.T, opts BrowserOptions) host {
	t.Helper()
	if opts.ID == "" {
		opts.ID = "test"
	}
	h := host{b: NewBrowser(NewTheme(false), opts)}
	return drive(t, h, tuitest.Run(h.Init())...)
}

func drive(t *testing.T, h host, msgs ...tea.Msg) host {
	t.Helper()
	return tuitest.Drive(t, h, msgs...).(host)
}

func keys(names ...string) []tea.Msg {
	msgs := make([]tea.Msg, len(names))
	for i, name := range names {
		msgs[i] = tuitest.Key(name)
	}
	return msgs
}

// view returns the text of the browser with the folder of the test replaced
// by a fixed name.
func view(h host, dir string) string {
	return strings.ReplaceAll(tuitest.Plain(h.b.View(200, 19)), dir, "/work")
}

func names(h host) []string {
	out := make([]string, len(h.b.shown))
	for i, index := range h.b.shown {
		out[i] = h.b.entries[index].name
	}
	return out
}

func helps(bindings []key.Binding) []string {
	var out []string
	for _, b := range bindings {
		if help := b.Help().Key; help != "" {
			out = append(out, help)
		}
	}
	return out
}

func TestBrowserListing(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	h := open(t, BrowserOptions{Title: "Pick a crypto configuration", Dir: dir, Describe: describeByName})

	assert.Equal(t, dir, h.b.Dir())
	// folders first, then files, without regard to case; hidden files are
	// left out
	assert.Equal(t, []string{"certs", "Plans", "zeta", "aws-kms.yaml", "crypto.yaml"}, names(h))
	tuitest.Golden(t, "browser", view(h, dir))
	assert.Equal(t, []string{"enter", "g", "esc", "left", "/", ".", "up/down"}, helps(h.b.Keys()))

	// every line fits
	for _, width := range []int{78, 118, 40} {
		for line := range strings.SplitSeq(h.b.View(width, 19), "\n") {
			assert.LessOrEqual(t, lipgloss.Width(line), width, line)
		}
	}
	assert.Len(t, strings.Split(h.b.View(78, 19), "\n"), 19)

	// hidden files
	h = drive(t, h, keys("down", "down", "down", ".")...)
	assert.Equal(t, []string{"certs", "Plans", "zeta", ".hidden.yaml", "aws-kms.yaml", "crypto.yaml"}, names(h))
	assert.Equal(t, "aws-kms.yaml", h.b.selectedName(), "the cursor stays on its entry")
	assert.Contains(t, view(h, dir)+"\n", "6 entries\n")
	h = drive(t, h, keys(".")...)
	assert.Contains(t, view(h, dir)+"\n", "5 entries, 1 hidden\n")
}

func TestBrowserMoves(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	h := open(t, BrowserOptions{Dir: dir, ShowAll: true, Describe: describeByName})
	assert.Equal(t, "certs", h.b.selectedName())

	h = drive(t, h, keys("up")...)
	assert.Equal(t, "certs", h.b.selectedName())
	h = drive(t, h, keys("down", "down")...)
	assert.Equal(t, "zeta", h.b.selectedName())
	h = drive(t, h, keys("end")...)
	assert.Equal(t, "root.pem", h.b.selectedName())
	h = drive(t, h, keys("down", "pgdown")...)
	assert.Equal(t, "root.pem", h.b.selectedName())
	h = drive(t, h, keys("pgup")...)
	assert.Equal(t, "certs", h.b.selectedName())
	h = drive(t, h, keys("pgdown", "home")...)
	assert.Equal(t, "certs", h.b.selectedName())

	// into a folder and back: the cursor is on the folder that was left
	h = drive(t, h, keys("down", "down", "left")...)
	assert.Equal(t, filepath.Dir(dir), h.b.Dir())
	assert.Equal(t, filepath.Base(dir), h.b.selectedName())
	h = drive(t, h, keys("enter")...)
	assert.Equal(t, dir, h.b.Dir())
	h = drive(t, h, keys("right")...)
	assert.Equal(t, filepath.Join(dir, "certs"), h.b.Dir())
	assert.Equal(t, []string{"chain.pem", "root.pem"}, names(h))
	h = drive(t, h, keys("right", "backspace")...)
	assert.Equal(t, dir, h.b.Dir())
	assert.Equal(t, "certs", h.b.selectedName())
	assert.Empty(t, h.sent)

	// a browser can start on an entry
	focused := open(t, BrowserOptions{Dir: dir, Focus: "crypto.yaml"})
	assert.Equal(t, "crypto.yaml", focused.b.selectedName())
	focused = open(t, BrowserOptions{Dir: dir, Focus: "gone.yaml"})
	assert.Equal(t, "certs", focused.b.selectedName())

	// the root has no parent
	root := open(t, BrowserOptions{Dir: "/"})
	before := root.b.seq
	root = drive(t, root, keys("left")...)
	assert.Equal(t, "/", root.b.Dir())
	assert.Equal(t, before, root.b.seq, "nothing is loaded")
}

func TestBrowserPick(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	h := open(t, BrowserOptions{Dir: dir, ShowAll: true, Describe: describeByName})

	// a file that is not asked for is not picked
	h = drive(t, h, keys("end", "enter")...)
	assert.Empty(t, h.sent)
	assert.Contains(t, view(h, dir), "This file is not what is asked for. The entries with * are.")
	h = drive(t, h, keys("up")...)
	assert.NotContains(t, view(h, dir), "not what is asked for", "the next key takes the hint away")
	// s picks a folder only when a folder is asked for
	h = drive(t, h, keys("s")...)
	assert.Empty(t, h.sent)

	h = drive(t, h, keys("up", "enter")...)
	require.Len(t, h.sent, 1)
	assert.Equal(t, PickedMsg{
		ID:   "test",
		Path: filepath.Join(dir, "crypto.yaml"),
		Info: FileInfo{Kind: "crypto config", Summary: "default softhsm.yaml, 2 providers", Wanted: true},
	}, h.sent[0])

	h = drive(t, h, keys("esc")...)
	require.Len(t, h.sent, 2)
	assert.Equal(t, BrowserClosedMsg{ID: "test"}, h.sent[1])

	// without a Describe every file can be picked, and no folder
	plain := open(t, BrowserOptions{ID: "plain", Dir: dir})
	plain = drive(t, plain, keys("enter")...)
	assert.Equal(t, filepath.Join(dir, "certs"), plain.b.Dir())
	plain = drive(t, plain, keys("enter")...)
	require.Len(t, plain.sent, 1)
	assert.Equal(t, PickedMsg{ID: "plain", Path: filepath.Join(dir, "certs", "chain.pem"), Info: FileInfo{Wanted: true}}, plain.sent[0])
}

func TestBrowserFolders(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	h := open(t, BrowserOptions{Title: "Pick the output folder", Dir: dir, Folders: true, Describe: describeByName})
	assert.Equal(t, []string{"s", "g", "enter", "esc", "left", "/", ".", "up/down"}, helps(h.b.Keys()))

	// only folders are in the navigation list
	assert.Equal(t, []string{"certs", "Plans", "zeta"}, names(h))
	text := view(h, dir)
	assert.Contains(t, text+"\n", "3 folders, 5 files (1 hidden)\n")
	assert.Less(t, strings.Index(text, "crypto.yaml"), strings.Index(text, "Notes.txt"), "wanted files lead the preview")
	assert.NotContains(t, text, "*")
	h = drive(t, h, keys("m")...)
	assert.Equal(t, text, view(h, dir), "checking more files cannot clear a folder preview")
	h = drive(t, h, keys("enter")...)
	assert.Equal(t, filepath.Join(dir, "certs"), h.b.Dir())
	assert.Empty(t, names(h), "a folder with files only")
	assert.Empty(t, h.sent)

	// a typed file opens its parent and stays in the preview
	h = drive(t, h, keys("left", "end")...)
	require.Equal(t, dir, h.b.Dir())
	// the location starts with the folder the browser is in
	h = drive(t, h, append(keys("g"), tuitest.Text("certs/root.pem")...)...)
	h = drive(t, h, keys("enter")...)
	assert.False(t, h.b.Typing())
	assert.Equal(t, filepath.Join(dir, "certs"), h.b.Dir())
	assert.Empty(t, names(h), "root.pem cannot be selected")
	h = drive(t, h, keys("left")...)
	assert.Equal(t, dir, h.b.Dir())
	assert.Equal(t, []string{"certs", "Plans", "zeta"}, names(h))
	assert.Equal(t, dir+string(filepath.Separator)+"certs"+string(filepath.Separator), completePath(dir, dir+string(filepath.Separator)+"c", BrowserOptions{Folders: true}))
	assert.Equal(t, "certs"+string(filepath.Separator), completePath(dir, "c", BrowserOptions{Folders: true}), "crypto.yaml is not a folder")
	assert.Equal(t, "c", completePath(dir, "c", BrowserOptions{}), "certs and crypto.yaml")

	// enter opens a folder, s picks the one the browser is in
	h = drive(t, h, keys("home", "enter")...)
	h = drive(t, h, keys("s")...)
	require.Len(t, h.sent, 1)
	assert.Equal(t, PickedMsg{ID: "test", Path: filepath.Join(dir, "certs"), Info: FileInfo{Wanted: true}}, h.sent[0])
}

func TestBrowserFilter(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	h := open(t, BrowserOptions{Dir: dir, ShowAll: true, Describe: describeByName})

	h = drive(t, h, append(keys("/"), tuitest.Text("ROOT")...)...)
	assert.Equal(t, []string{"root.pem"}, names(h), "the filter does not look at the case")
	assert.Equal(t, []string{"enter", "esc"}, helps(h.b.Keys()))
	text := view(h, dir)
	assert.Contains(t, text, " /work   filter: ROOT_\n")
	assert.Contains(t, text+"\n", "1 of 7 entries, 1 hidden\n")

	// letters are text while the filter is typed: s picks nothing
	h = drive(t, h, append(keys("backspace", "backspace", "backspace", "backspace"), tuitest.Text("s")...)...)
	assert.Equal(t, []string{"certs", "Plans", "aws-kms.yaml", "Notes.txt"}, names(h))
	assert.Empty(t, h.sent)
	h = drive(t, h, keys("backspace", "backspace")...)
	assert.Len(t, names(h), 7, "an empty filter shows everything")

	assert.True(t, h.b.Typing(), "keys are text while a filter is typed")

	// the arrows move while the filter is typed
	h = drive(t, h, append(tuitest.Text("s"), keys("down", "down", "down", "down", "up")...)...)
	assert.Equal(t, "aws-kms.yaml", h.b.selectedName())
	h = drive(t, h, keys("up", "up", "up", "backspace")...)
	assert.Equal(t, "certs", h.b.selectedName())

	// enter keeps the filter and gives the keys back to the list
	h = drive(t, h, append(tuitest.Text("yaml"), keys("enter", "down", "enter")...)...)
	assert.Contains(t, view(h, dir), " /work   filter: yaml\n")
	require.Len(t, h.sent, 1)
	assert.Equal(t, filepath.Join(dir, "crypto.yaml"), h.sent[0].(PickedMsg).Path)

	// esc clears it; a second esc closes the browser
	h = drive(t, h, keys("/", "esc")...)
	assert.Len(t, names(h), 7)
	assert.NotContains(t, view(h, dir), "filter:")
	assert.Len(t, h.sent, 1)

	// a filter does not follow into another folder
	h = drive(t, h, append(append(keys("/"), tuitest.Text("cert")...), keys("enter", "enter")...)...)
	assert.Equal(t, filepath.Join(dir, "certs"), h.b.Dir())
	assert.Equal(t, []string{"chain.pem", "root.pem"}, names(h))

	// nothing matches
	h = drive(t, h, append(keys("/"), tuitest.Text("zzz")...)...)
	assert.Empty(t, names(h))
	h = drive(t, h, keys("enter", "enter", "right", "down", "end")...)
	assert.Len(t, h.sent, 1, "nothing more was picked")
	assert.Contains(t, view(h, dir)+"\n", "0 of 2 entries\n")
}

// TestBrowserTypeAhead checks that a key typed while a folder is read does
// not act on the folder that is being left.
func TestBrowserTypeAhead(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	h := open(t, BrowserOptions{Dir: dir, Folders: true})

	// enter opens certs, and the keys after it arrive before its listing:
	// they are given without the command of the listing having run
	next, listing := h.Update(tuitest.Key("enter"))
	h = next.(host)
	require.NotNil(t, listing)
	for _, name := range []string{"s", "end", "enter"} {
		var cmd tea.Cmd
		next, cmd = h.Update(tuitest.Key(name))
		h = next.(host)
		assert.Nil(t, cmd, "%s does nothing while the folder is read", name)
	}
	h = drive(t, h, tuitest.Run(listing)...)
	assert.Empty(t, h.sent, "the folder that was left is not picked")
	assert.Equal(t, filepath.Join(dir, "certs"), h.b.Dir())
	assert.Empty(t, h.b.selectedName(), "a folder of files, and the browser picks a folder")

	// esc closes at any time
	h = drive(t, h, keys("left", "esc")...)
	require.Len(t, h.sent, 1)
	assert.Equal(t, BrowserClosedMsg{ID: "test"}, h.sent[0])
}

func TestBrowserErrors(t *testing.T) {
	t.Parallel()
	dir := tree(t)

	// a folder that does not exist: the error is shown and the parent can
	// be reached
	gone := filepath.Join(dir, "gone")
	h := open(t, BrowserOptions{Dir: gone})
	assert.Equal(t, gone, h.b.Dir())
	assert.Contains(t, view(h, dir), "no such file or directory")
	h = drive(t, h, keys("enter", "left")...)
	assert.Equal(t, dir, h.b.Dir())
	assert.NotContains(t, view(h, dir), "no such file")

	// no folder: the working directory
	wd, err := os.Getwd()
	require.NoError(t, err)
	h = open(t, BrowserOptions{})
	assert.Equal(t, wd, h.b.Dir())
	assert.Contains(t, names(h), "browser.go")

	// a listing that is late, or of another browser, is dropped
	h = open(t, BrowserOptions{Dir: dir})
	late := browserLoadedMsg{id: "test", seq: h.b.seq - 1, dir: "/late"}
	other := browserLoadedMsg{id: "other", seq: h.b.seq, dir: "/other"}
	h = drive(t, h, late, other)
	assert.Equal(t, dir, h.b.Dir())

	// before the first listing
	fresh := NewBrowser(NewTheme(true), BrowserOptions{Title: "Pick", Dir: dir})
	assert.Contains(t, fresh.View(78, 19), "Reading the folder...")
	_, ok := fresh.selected()
	assert.False(t, ok)
}

// TestBrowserHostileNames checks that the name of a file and what is said
// about it cannot draw.
func TestBrowserHostileNames(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	name := "a\x1b[2J\x1b[H\nb.pem"
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600))
	h := open(t, BrowserOptions{
		Title:   "Pick\x1b[2J",
		ShowAll: true,
		Dir:     dir,
		Describe: func(string) FileInfo {
			return FileInfo{Kind: "certificate", Summary: "CN=evil\x1b[31m\r\nspoofed line"}
		},
	})
	raw := h.b.View(120, 19)
	assert.NotContains(t, raw, "\x1b[2J")
	assert.NotContains(t, raw, "\x1b[31m")
	assert.NotContains(t, raw, "\r")
	text := tuitest.Plain(raw)
	assert.Contains(t, text, `a\x1b[2J\x1b[H\x0ab.pem`)
	assert.Contains(t, text, `CN=evil\x1b[31m\x0d\x0aspoofed line`)
	assert.Contains(t, text, `Pick\x1b[2J`)
	assert.Len(t, strings.Split(text, "\n"), 19, "no entry adds a line")
}

func TestBrowserLinks(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	require.NoError(t, os.Symlink(filepath.Join(dir, "certs"), filepath.Join(dir, "alink")))
	require.NoError(t, os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, "broken")))
	h := open(t, BrowserOptions{Dir: dir})
	assert.Equal(t, []string{"alink", "certs", "Plans", "zeta", "aws-kms.yaml", "broken", "crypto.yaml", "Notes.txt", "root.pem"}, names(h))
	h = drive(t, h, keys("enter")...)
	assert.Equal(t, filepath.Join(dir, "alink"), h.b.Dir())
	assert.Equal(t, []string{"chain.pem", "root.pem"}, names(h))
}

func TestBrowserLargeFolder(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const extra = 3
	for i := range maxBrowserEntries + extra {
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%05d.pem", i)), nil, 0o600))
	}
	described := 0
	h := open(t, BrowserOptions{Dir: dir, ShowAll: true, Describe: func(string) FileInfo {
		described++
		return FileInfo{Kind: "certificate", Wanted: true}
	}})
	assert.Len(t, names(h), maxBrowserEntries)
	assert.Equal(t, maxBrowserDescribed, described, "the content of the first entries is looked at")
	assert.Contains(t, tuitest.Plain(h.b.View(78, 19))+"\n", fmt.Sprintf("%d entries, %d more are not listed\n", maxBrowserEntries, extra))

	// the list scrolls with the cursor
	h = drive(t, h, keys("end")...)
	text := tuitest.Plain(h.b.View(78, 19))
	assert.Contains(t, text, fmt.Sprintf(">  f%05d.pem", maxBrowserEntries-1))
	assert.NotContains(t, text, "f00000.pem")
	assert.Len(t, strings.Split(text, "\n"), 19)

	// the last entry was not looked at with the others: it is when enter
	// is pressed on it, and is picked then
	last := fmt.Sprintf("f%05d.pem", maxBrowserEntries-1)
	assert.NotContains(t, text, ">* "+last)
	h = drive(t, h, keys("enter")...)
	assert.Equal(t, maxBrowserDescribed+1, described)
	require.Len(t, h.sent, 1)
	assert.Equal(t, PickedMsg{ID: "test", Path: filepath.Join(dir, last), Info: FileInfo{Kind: "certificate", Wanted: true}}, h.sent[0])
	assert.Contains(t, tuitest.Plain(h.b.View(78, 19)), ">* "+last, "what was found out is shown")

	// one that turns out not to be asked for gets the hint
	reject := open(t, BrowserOptions{Dir: dir, ShowAll: true, Describe: func(path string) FileInfo {
		return FileInfo{Kind: "certificate", Wanted: !strings.HasSuffix(path, last)}
	}})
	reject = drive(t, reject, keys("end")...)
	reject = drive(t, reject, keys("enter")...)
	assert.Empty(t, reject.sent)
	assert.Contains(t, tuitest.Plain(reject.b.View(78, 19)), "This file is not what is asked for.")

	// what is found out about an entry of a folder that was left is dropped
	stale := browserDescribedMsg{id: "test", seq: h.b.seq - 1, name: last, info: FileInfo{Wanted: true}}
	gone := browserDescribedMsg{id: "test", seq: h.b.seq, name: "gone.pem", info: FileInfo{Wanted: true}}
	h = drive(t, h, stale, gone)
	assert.Len(t, h.sent, 1)
}

// typeLocation types a location on the line of the browser, after the text that
// is on it was erased, and presses enter.
func typeLocation(t *testing.T, h host, location string) host {
	t.Helper()
	h = drive(t, h, keys("g", "ctrl+u")...)
	h = drive(t, h, tuitest.Text(location)...)
	return drive(t, h, keys("enter")...)
}

func TestBrowserGoTo(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	h := open(t, BrowserOptions{Dir: dir, ShowAll: true, Describe: describeByName})

	// the line starts with the folder the browser is in
	assert.False(t, h.b.Typing())
	h = drive(t, h, keys("g")...)
	assert.True(t, h.b.going)
	assert.True(t, h.b.Typing(), "keys are text while a location is typed")
	assert.Equal(t, dir+string(filepath.Separator), h.b.path.Value())
	assert.Equal(t, []string{"enter", "tab", "esc"}, helps(h.b.Keys()))
	assert.Contains(t, view(h, dir), "Go to: /work/")

	// a name is typed after it: the folder is opened
	h = drive(t, h, tuitest.Text("certs")...)
	h = drive(t, h, keys("enter")...)
	assert.False(t, h.b.going)
	assert.Equal(t, filepath.Join(dir, "certs"), h.b.Dir())
	assert.Equal(t, []string{"chain.pem", "root.pem"}, names(h))

	// the location of a file: its folder, with the cursor on the file
	h = typeLocation(t, h, filepath.Join(dir, "crypto.yaml"))
	assert.Equal(t, dir, h.b.Dir())
	assert.Equal(t, "crypto.yaml", h.b.selectedName())
	assert.Empty(t, h.sent, "going to a file does not pick it")

	// a location that is not absolute is in the folder of the browser
	h = typeLocation(t, h, "certs/../zeta")
	assert.Equal(t, filepath.Join(dir, "zeta"), h.b.Dir())
	h = typeLocation(t, h, "..")
	assert.Equal(t, dir, h.b.Dir())

	// a location that does not exist: the line stays, to be corrected
	h = typeLocation(t, h, "nothing/here")
	assert.True(t, h.b.going)
	assert.Equal(t, dir, h.b.Dir())
	assert.Contains(t, view(h, dir), "There is no such file or folder: nothing/here")
	h = drive(t, h, keys("backspace", "backspace", "backspace", "backspace", "backspace", "backspace", "backspace", "backspace", "backspace", "backspace", "backspace", "backspace")...)
	h = drive(t, h, tuitest.Text("Plans")...)
	h = drive(t, h, keys("enter")...)
	assert.Equal(t, filepath.Join(dir, "Plans"), h.b.Dir())

	// esc leaves the line and the folder; another esc closes the browser
	h = drive(t, h, keys("g")...)
	h = drive(t, h, tuitest.Text("zzz")...)
	h = drive(t, h, keys("esc")...)
	assert.False(t, h.b.going)
	assert.Equal(t, filepath.Join(dir, "Plans"), h.b.Dir())
	assert.Empty(t, h.sent)

	// an empty line goes nowhere
	h = drive(t, h, keys("g", "ctrl+u", "enter")...)
	assert.False(t, h.b.going)
	assert.Equal(t, filepath.Join(dir, "Plans"), h.b.Dir())

	// a location is pasted through the terminal
	h = drive(t, h, keys("g", "ctrl+u")...)
	h = drive(t, h, tea.PasteMsg{Content: filepath.Join(dir, "certs") + "\n"})
	assert.Equal(t, filepath.Join(dir, "certs")+" ", h.b.path.Value(), "a line feed is not taken as enter")
	h = drive(t, h, keys("enter")...)
	assert.Equal(t, filepath.Join(dir, "certs"), h.b.Dir())

	// a paste outside the line does nothing
	h = drive(t, h, tea.PasteMsg{Content: dir})
	assert.Equal(t, filepath.Join(dir, "certs"), h.b.Dir())
	assert.False(t, h.b.going)
}

func TestBrowserGoToComplete(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	h := open(t, BrowserOptions{Dir: dir, ShowAll: true, Describe: describeByName})
	sep := string(filepath.Separator)

	complete := func(typed string) string {
		t.Helper()
		g := drive(t, h, keys("g", "ctrl+u")...)
		g = drive(t, g, tuitest.Text(typed)...)
		g = drive(t, g, keys("tab")...)
		return g.b.path.Value()
	}
	// one match that is a folder gets its separator
	assert.Equal(t, "certs"+sep, complete("ce"))
	assert.Equal(t, dir+sep+"zeta"+sep, complete(dir+sep+"z"))
	// one match that is a file
	assert.Equal(t, "aws-kms.yaml", complete("a"))
	assert.Equal(t, "certs"+sep+"chain.pem", complete("certs"+sep+"ch"))
	// several matches: as far as they agree
	assert.Equal(t, "c", complete("c"))
	assert.Equal(t, "certs"+sep, complete("cer"))
	assert.Equal(t, "root.pem", complete("ro"))
	// a hidden name is completed when its dot was typed
	assert.Equal(t, ".hidden.yaml", complete("."))
	// nothing to complete
	assert.Equal(t, "nothing", complete("nothing"))
	assert.Equal(t, "nowhere"+sep+"x", complete("nowhere"+sep+"x"))
	assert.Empty(t, complete(""))
	assert.Equal(t, "~", complete("~"))

	// a completion that arrives after the line has changed is dropped
	g := drive(t, h, keys("g", "ctrl+u")...)
	g = drive(t, g, tuitest.Text("ce")...)
	g = drive(t, g, browserCompletedMsg{id: "test", typed: "c", value: "crypto.yaml"})
	assert.Equal(t, "ce", g.b.path.Value())
	g = drive(t, g, browserCompletedMsg{id: "other", typed: "ce", value: "certs" + sep})
	assert.Equal(t, "ce", g.b.path.Value())
}

func TestBrowserGoToHostile(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	h := open(t, BrowserOptions{Dir: dir, ShowAll: true, Describe: describeByName})

	// a character that cannot be drawn is not taken, typed or pasted
	h = drive(t, h, keys("g", "ctrl+u")...)
	h = drive(t, h, tea.PasteMsg{Content: "a\x1b[2Jb\U0000202ec\U0000feff\U0000009b"})
	assert.Equal(t, "a[2Jbc", h.b.path.Value())
	h = drive(t, h, tea.KeyPressMsg{Code: 0x202e, Text: "\U0000202e"})
	assert.Equal(t, "a[2Jbc", h.b.path.Value())

	// what was typed is in the hint, and nothing else
	h = drive(t, h, keys("enter")...)
	text := h.b.View(78, 19)
	assert.Contains(t, tuitest.Plain(text), "There is no such file or folder: a[2Jbc")
	assert.NotContains(t, text, "\U0000202e")

	// ctrl+v does not read the clipboard: no program is run for it
	before := h.b.path.Value()
	h = drive(t, h, keys("ctrl+v")...)
	assert.Equal(t, before, h.b.path.Value())

	// a result of a folder that was left is dropped
	h = drive(t, h, browserGoFailedMsg{id: "test", seq: h.b.seq - 1, text: "late"})
	assert.NotContains(t, tuitest.Plain(h.b.View(78, 19)), "late")

	// nothing is typed while the location is looked for, but esc cancels
	h.b.loading = true
	h = drive(t, h, tuitest.Text("x")...)
	h = drive(t, h, tea.PasteMsg{Content: "y"})
	assert.Equal(t, before, h.b.path.Value())
	h = drive(t, h, keys("esc")...)
	assert.False(t, h.b.going)
}

func TestResolvePath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	sep := string(filepath.Separator)

	assert.Equal(t, home, resolvePath("/work", "~"))
	assert.Equal(t, filepath.Join(home, "ca"), resolvePath("/work", "~"+sep+"ca"))
	assert.Equal(t, filepath.Join(sep+"work", "~user"), resolvePath(sep+"work", "~user"), "only the home of the operator is known")
	assert.Equal(t, sep+"work"+sep+"a", resolvePath(sep+"work", "a"))
	assert.Equal(t, sep+"etc", resolvePath(sep+"work", sep+"etc"+sep))
	assert.Equal(t, sep, resolvePath(sep+"work", ".."))

	// completion in the home folder
	require.NoError(t, os.Mkdir(filepath.Join(home, "ceremony"), 0o700))
	assert.Equal(t, "~"+sep+"ceremony"+sep, completePath(sep+"work", "~"+sep+"cer", BrowserOptions{}))
}

// TestBrowserSelected checks what a browser tells about the entry under
// its cursor, for a pane that shows more of it.
func TestBrowserSelected(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	h := host{b: NewBrowser(NewTheme(false), BrowserOptions{ID: "test", Dir: dir, ShowAll: true, Describe: describeByName})}
	// while the folder is read there is no entry
	_, _, ok := h.b.Selected()
	assert.False(t, ok)

	h = drive(t, h, tuitest.Run(h.Init())...)
	path, info, ok := h.b.Selected()
	require.True(t, ok)
	assert.Equal(t, filepath.Join(dir, "certs"), path)
	assert.Equal(t, "folder", info.Kind)

	h = drive(t, h, keys("end")...)
	path, info, ok = h.b.Selected()
	require.True(t, ok)
	assert.Equal(t, filepath.Join(dir, "root.pem"), path)
	assert.Equal(t, "certificate", info.Kind)
	assert.Equal(t, "CN=Test Root CA, CA, expires 2046-12-08", info.Summary)

	// a filter that leaves nothing
	h = drive(t, h, append(keys("/"), tuitest.Text("nothing-has-this")...)...)
	_, _, ok = h.b.Selected()
	assert.False(t, ok)
}

// TestBrowserFixed checks the browser that is the first page of a
// workspace: it is not closed.
func TestBrowserFixed(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	h := open(t, BrowserOptions{Dir: dir, Fixed: true})
	assert.NotContains(t, helps(h.b.Keys()), "esc")
	h = drive(t, h, keys("esc")...)
	assert.Empty(t, h.sent, "esc does not close it")
	// the keys of its lines still end with esc
	h = drive(t, h, keys("/")...)
	assert.Contains(t, helps(h.b.Keys()), "esc")
	h = drive(t, h, keys("x", "esc")...)
	assert.False(t, h.b.Typing())
	assert.Empty(t, h.sent)

	// another browser is closed
	h = open(t, BrowserOptions{Dir: dir})
	assert.Contains(t, helps(h.b.Keys()), "esc")
	h = drive(t, h, keys("esc")...)
	assert.Equal(t, []tea.Msg{BrowserClosedMsg{ID: "test"}}, h.sent)
}

// TestBrowserFoldersLimit checks the limit of a listing of folders: the
// files are not counted, and the folders after the limit are.
func TestBrowserFoldersLimit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const extra = 2
	for i := range maxBrowserEntries + extra {
		require.NoError(t, os.Mkdir(filepath.Join(dir, fmt.Sprintf("d%05d", i)), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%05d.pem", i)), nil, 0o600))
	}
	msg := listFolder(BrowserOptions{Folders: true}, 1, dir, "")
	require.NoError(t, msg.err)
	assert.Len(t, msg.entries, maxBrowserEntries)
	assert.Equal(t, extra, msg.more)
	assert.Len(t, msg.preview, maxBrowserEntries)
	assert.Equal(t, extra, msg.extraFiles)
	for _, e := range msg.entries {
		assert.True(t, e.dir, e.name)
	}
	// with files, the entries after the limit are not looked at
	msg = listFolder(BrowserOptions{}, 1, dir, "")
	assert.Len(t, msg.entries, maxBrowserEntries)
	assert.Equal(t, maxBrowserEntries+2*extra, msg.more)
}

// TestCompleteFolderLink checks that a link is completed as a folder when
// its target is one, and not when it is a file.
func TestCompleteFolderLink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "target"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "file.pem"), nil, 0o600))
	require.NoError(t, os.Symlink(filepath.Join(dir, "target"), filepath.Join(dir, "linkdir")))
	require.NoError(t, os.Symlink(filepath.Join(dir, "file.pem"), filepath.Join(dir, "linkfile")))
	sep := string(filepath.Separator)
	assert.Equal(t, "linkdir"+sep, completePath(dir, "link", BrowserOptions{Folders: true}))
	assert.Equal(t, "link", completePath(dir, "link", BrowserOptions{}), "both links")
	assert.Equal(t, "fi", completePath(dir, "fi", BrowserOptions{Folders: true}), "a file is not a folder")
}

// TestBrowserMatch checks that filtering and typed locations cannot offer
// files of another kind, even when they would otherwise be the only match.
func TestBrowserMatch(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	opts := BrowserOptions{
		Dir:      dir,
		Describe: describeByName,
	}
	h := open(t, opts)
	h = drive(t, h, keys("/", "p", "e", "m", "enter", "enter")...)
	assert.Empty(t, names(h))
	assert.Empty(t, h.sent)
	assert.Contains(t, view(h, dir), "No matching names")
	assert.Equal(t, "ro", completePath(dir, "ro", opts))
	assert.Equal(t, "crypto.yaml", completePath(dir, "cr", opts))

	h = typeLocation(t, h, "root.pem")
	assert.True(t, h.b.Typing())
	assert.Contains(t, view(h, dir), "not available in this picker")
	h = drive(t, h, keys("esc")...)
	h = typeLocation(t, h, ".hidden.yaml")
	assert.Equal(t, ".hidden.yaml", h.b.selectedName())
	h = typeLocation(t, h, "crypto.yaml")
	assert.Equal(t, "crypto.yaml", h.b.selectedName())
	h = drive(t, h, keys("enter")...)
	require.Len(t, h.sent, 1)
	assert.Equal(t, filepath.Join(dir, "crypto.yaml"), h.sent[0].(PickedMsg).Path)
}

func TestBrowserPreview(t *testing.T) {
	t.Parallel()
	dir := tree(t)
	h := open(t, BrowserOptions{Dir: dir, Folders: true})
	assert.NotContains(t, view(h, dir), ".hidden.yaml")
	h = drive(t, h, keys(".", "end", "down")...)
	assert.Contains(t, view(h, dir), ".hidden.yaml")
	assert.Equal(t, "zeta", h.b.selectedName())
	// A narrow screen with room for only one row per section.
	text := tuitest.Plain(h.b.View(40, 8))
	assert.Contains(t, text, ">  zeta/")
	assert.Contains(t, text, "Files (1 of 5)  preview only")
	assert.Contains(t, text, ".hidden.yaml")
	assert.Len(t, strings.Split(text, "\n"), 8)
	h = drive(t, h, keys("/", "p", "e", "m", "enter", "end", "enter", "right")...)
	assert.Contains(t, view(h, dir), "root.pem")
	assert.NotContains(t, view(h, dir), "crypto.yaml")
	assert.Contains(t, view(h, dir), "3 folders, 5 files total")
	_, _, ok := h.b.Selected()
	assert.False(t, ok)
	assert.Empty(t, h.sent)
	h = drive(t, h, keys("s")...)
	require.Len(t, h.sent, 1)
	assert.Equal(t, dir, h.sent[0].(PickedMsg).Path)

	empty := t.TempDir()
	h = open(t, BrowserOptions{Dir: empty, Folders: true})
	assert.Contains(t, view(h, empty), "Empty folder")
	require.NoError(t, os.WriteFile(filepath.Join(empty, ".bad\x1b[2J"), nil, 0o600))
	h = open(t, BrowserOptions{Dir: empty, Folders: true})
	assert.Contains(t, view(h, empty), "Only hidden entries")
	assert.Contains(t, view(h, empty), "1 file (1 hidden)")
	h = drive(t, h, keys(".")...)
	assert.Contains(t, view(h, empty), `.bad\x1b[2J`)
}

func TestBrowserCheckMore(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for i := range maxBrowserDescribed {
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("a%d.pem", i)), nil, 0o600))
	}
	const last = "z.yaml"
	require.NoError(t, os.WriteFile(filepath.Join(dir, last), nil, 0o600))
	h := open(t, BrowserOptions{Dir: dir, Describe: describeByName})
	assert.Empty(t, names(h))
	assert.Contains(t, view(h, dir), "1 unchecked")
	assert.Contains(t, helps(h.b.Keys()), "m")
	more := drive(t, h, keys("/", "z", "enter", "m")...)
	assert.Equal(t, []string{last}, names(more))
	assert.Equal(t, "z", more.b.filter)
	assert.NotContains(t, helps(more.b.Keys()), "m")
	assert.Empty(t, names(h))
	assert.False(t, h.b.entries[maxBrowserDescribed].described)
	h = typeLocation(t, h, last)
	assert.Equal(t, last, h.b.selectedName())
}

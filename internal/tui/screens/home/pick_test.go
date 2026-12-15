package home

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	cryptoConfig = "default: softhsm.yaml\nproviders:\n  - aws-kms.yaml\n"
	tokenConfig  = "manufacturer: SoftHSM\nmodel: SoftHSM v2\npin: 4321-the-pin\n"
	caConfig     = "profiles:\n  ROOT:\n    expiry: 87600h\n"
	planFile     = "version: 1\nname: root-2026\nrequests:\n  - id: root\n"
)

// workFolder makes a folder with one file of each kind the tests pick.
func workFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"crypto.yaml":            cryptoConfig,
		"softhsm.yaml":           tokenConfig,
		"ca-config.yaml":         caConfig,
		"plan.yaml":              planFile,
		"notes.txt":              "notes\n",
		"profiles/root_ca.yaml":  "common_name: Root CA\nkey:\n  algo: ECDSA\n  size: 384\n",
		"profiles/l1_ca.yaml":    "common_name: L1 CA\nkey:\n  algo: ECDSA\n  size: 384\n",
		"out/.keep":              "",
		"profiles/nested/x.yaml": "common_name: x\n",
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	return dir
}

// host is a program around the workspace, without a frame: the text of a
// test has no path that a border cuts. It keeps the notices the workspace
// sends, and the working folders it tells the other workspaces.
type host struct {
	w       kit.Workspace
	notices []kit.NoticeMsg
	told    []kit.WorkDirMsg
}

func (h host) Init() tea.Cmd { return h.w.Init() }

func (h host) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if notice, ok := msg.(kit.NoticeMsg); ok {
		h.notices = append(h.notices, notice)
		return h, nil
	}
	if dir, ok := msg.(kit.WorkDirMsg); ok {
		// a copy: the host of the step before keeps its own
		h.told = append(slices.Clone(h.told), dir)
		return h, nil
	}
	var cmd tea.Cmd
	h.w, cmd = h.w.Update(msg)
	return h, cmd
}

func (h host) View() tea.View { return tea.NewView(h.w.View(200, 22)) }

// program returns Home with the first check of the files done.
func program(t *testing.T, store *state.Store) tea.Model {
	t.Helper()
	h := host{w: New(kit.NewTheme(false), store)}
	return tuitest.Drive(t, h, tuitest.Run(h.Init())...)
}

func press(t *testing.T, m tea.Model, names ...string) tea.Model {
	t.Helper()
	for _, name := range names {
		// one key at a time: the listing of a folder arrives before the
		// next key, as it does for a person
		m = tuitest.Drive(t, m, tuitest.Key(name))
	}
	return m
}

func screen(m tea.Model, dir string) string {
	return strings.ReplaceAll(tuitest.Plain(m.View().Content), dir, "/work")
}

// footer returns the keys the workspace offers.
func footer(m tea.Model) string {
	var out []string
	for _, k := range m.(host).w.Keys() {
		if help := k.Help(); help.Key != "" {
			out = append(out, help.Key+" "+help.Desc)
		}
	}
	return strings.Join(out, ", ")
}

func notices(m tea.Model) []kit.NoticeMsg {
	return m.(host).notices
}

func TestPickFile(t *testing.T) {
	t.Parallel()
	dir := workFolder(t)
	statePath := filepath.Join(t.TempDir(), "xpkitui", state.FileName)
	store := state.New(statePath)
	store.SetFolder(state.KindCrypto, dir)

	m := program(t, store)
	assert.Equal(t, "enter pick, o browse, x clear, up/down move", footer(m))

	// the browser opens in the folder that was used last for the kind
	m = press(t, m, "enter")
	tuitest.Golden(t, "pick_crypto", screen(m, dir))
	text := screen(m, dir)
	assert.Contains(t, text, "Pick a crypto configuration, or the configuration of one token")
	assert.Contains(t, text, "* crypto.yaml")
	assert.Contains(t, text, "* softhsm.yaml")
	assert.NotContains(t, text, "ca-config.yaml")
	assert.NotContains(t, text, "4321-the-pin", "the PIN of a token configuration is not shown")
	assert.Equal(t, "enter open or pick, g go to, esc close, left parent, / filter, . hidden, up/down move", footer(m))

	m = press(t, m, "down", "down", "enter")
	picked := filepath.Join(dir, "crypto.yaml")
	assert.Equal(t, picked, store.Selected(state.KindCrypto))
	text = screen(m, dir)
	assert.Contains(t, text, " > Crypto configuration  /work/crypto.yaml")
	assert.NotContains(t, text, "[missing]")
	assert.Equal(t, "enter pick, o browse, x clear, up/down move", footer(m))
	assert.Empty(t, notices(m))

	// the state file was written: a second start shows the selection
	raw, err := os.ReadFile(statePath)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "the-pin")
	second, err := state.Load(statePath)
	require.NoError(t, err)
	assert.Equal(t, picked, second.Selected(state.KindCrypto))
	assert.Contains(t, screen(program(t, second), dir), " > Crypto configuration  /work/crypto.yaml")

	// x clears the selection; the file stays in the list of the files
	// used last
	m = press(t, m, "x")
	assert.Empty(t, store.Selected(state.KindCrypto))
	text = screen(m, dir)
	assert.Contains(t, text, " > Crypto configuration  (none)")
	assert.Contains(t, text, "Used last")
	third, err := state.Load(statePath)
	require.NoError(t, err)
	assert.Empty(t, third.Selected(state.KindCrypto))
	assert.Equal(t, []string{picked}, third.Recent(state.KindCrypto))

	// x on an empty selection does nothing
	m = press(t, m, "x")
	assert.Contains(t, screen(m, dir), " > Crypto configuration  (none)")
}

func TestPickFolder(t *testing.T) {
	t.Parallel()
	dir := workFolder(t)
	store := state.New(filepath.Join(t.TempDir(), state.FileName))
	// without a folder of its own, the browser starts next to the file in
	// use
	store.Select(state.KindCSRProfile, filepath.Join(dir, "old-profiles"))
	store.SetFolder(state.KindCSRProfile, "")

	m := program(t, store)
	assert.Contains(t, screen(m, dir), "CSR profile folder    /work/old-profiles  [missing]")

	// the cursor stops at both ends
	m = press(t, m, "up", "down", "down")
	assert.Contains(t, screen(m, dir), " > CSR profile folder ")
	m = press(t, m, "enter")
	text := screen(m, dir)
	assert.Contains(t, text, "Pick the folder with the CSR profiles")
	assert.Equal(t, "s pick folder, g go to, enter open, esc close, left parent, / filter, . hidden, up/down move", footer(m))
	assert.NotContains(t, text, "*", "no file is marked when a folder is asked for")

	// into the folder, then s
	m = press(t, m, "down", "enter")
	assert.Contains(t, screen(m, dir), " /work/profiles\n")
	m = press(t, m, "s")
	assert.Equal(t, filepath.Join(dir, "profiles"), store.Selected(state.KindCSRProfile))
	assert.Equal(t, filepath.Join(dir, "profiles"), store.Folder(state.KindCSRProfile))
	text = screen(m, dir)
	assert.Contains(t, text, " > CSR profile folder    /work/profiles\n")

	m = press(t, m, "down", "down", "down", "down")
	assert.Contains(t, screen(m, dir), " > Output folder ")
}

func TestCloseBrowser(t *testing.T) {
	t.Parallel()
	dir := workFolder(t)
	statePath := filepath.Join(t.TempDir(), state.FileName)
	store := state.New(statePath)
	store.SetFolder(state.KindPlan, dir)

	m := program(t, store)
	m = press(t, m, "down", "down", "down", "enter")
	assert.Contains(t, screen(m, dir), "Pick a ceremony plan")
	assert.Contains(t, screen(m, dir), "* plan.yaml")

	// a pick of another browser, or one that is late, changes nothing
	m = tuitest.Drive(t, m, kit.PickedMsg{ID: "other", Path: "/other"}, kit.BrowserClosedMsg{ID: "other"})
	assert.Contains(t, screen(m, dir), "Pick a ceremony plan")

	m = press(t, m, "enter", "esc")
	assert.Empty(t, store.Selected(state.KindPlan))
	assert.Contains(t, screen(m, dir), " > Ceremony plan         (none)")
	// the folder the browser was left in is where the next pick starts
	assert.Equal(t, filepath.Join(dir, "out"), store.Folder(state.KindPlan))
	saved, err := state.Load(statePath)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(dir, "out"), saved.Folder(state.KindPlan))

	// without a browser its messages are not for Home
	m = tuitest.Drive(t, m, kit.PickedMsg{ID: browserID, Path: "/late"}, kit.BrowserClosedMsg{ID: browserID})
	assert.Empty(t, store.Selected(state.KindPlan))
	assert.Equal(t, filepath.Join(dir, "out"), store.Folder(state.KindPlan))
}

func TestLook(t *testing.T) {
	t.Parallel()
	dir := workFolder(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "root.pem"), []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), 0o600))
	statePath := filepath.Join(t.TempDir(), state.FileName)
	store := state.New(statePath)
	store.SetFolder(state.KindFolder, dir)

	m := program(t, store)
	m = press(t, m, "o")
	text := screen(m, dir)
	tuitest.Golden(t, "look", text)
	for _, name := range []string{"ca-config.yaml", "crypto.yaml", "plan.yaml", "softhsm.yaml"} {
		assert.Contains(t, text, "* "+name, "a configuration can be picked")
	}
	assert.Contains(t, text, "  root.pem")
	assert.NotContains(t, text, "* root.pem", "a certificate is shown, and is not for Home to use")

	// a CA configuration becomes the CA configuration in use, and the
	// cursor of Home is on it
	m = press(t, m, "down", "down", "enter")
	assert.Equal(t, filepath.Join(dir, "ca-config.yaml"), store.Selected(state.KindCAConfig))
	assert.Contains(t, screen(m, dir), " > CA configuration      /work/ca-config.yaml\n")
	saved, err := state.Load(statePath)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(dir, "ca-config.yaml"), saved.Selected(state.KindCAConfig))

	// the next look starts in the folder the last one was left in
	m = press(t, m, "o", "enter")
	assert.Contains(t, screen(m, dir), " /work/out\n")
	m = press(t, m, "esc")
	assert.Equal(t, filepath.Join(dir, "out"), store.Folder(state.KindFolder))
	assert.Equal(t, dir, store.Folder(state.KindCAConfig), "the folder of a kind is its own")

	// a pick of a kind Home has no use for changes no selection
	m = press(t, m, "o")
	m = tuitest.Drive(t, m, kit.PickedMsg{ID: browserID, Path: "/x/root.pem", Info: kit.FileInfo{ID: "certificate"}})
	assert.Contains(t, screen(m, dir), "Files in use")
	assert.NotContains(t, screen(m, dir), "/x/root.pem")
}

// TestLookAtStart checks the start with a path of the command line: the
// browser is open, with the cursor on the file.
func TestLookAtStart(t *testing.T) {
	t.Parallel()
	dir := workFolder(t)
	store := state.New("")
	h := host{w: New(kit.NewTheme(false), store).Look(dir, "plan.yaml")}
	m := tuitest.Drive(t, h, tuitest.Run(h.Init())...)

	text := screen(m, dir)
	assert.Contains(t, text, "Look at a folder")
	assert.Contains(t, text, " >* plan.yaml")

	m = press(t, m, "enter")
	assert.Equal(t, filepath.Join(dir, "plan.yaml"), store.Selected(state.KindPlan))
	assert.Contains(t, screen(m, dir), " > Ceremony plan         /work/plan.yaml\n")
	assert.NotContains(t, screen(m, dir), "[missing]", "the files were looked at")
}

// browserDir returns the folder the browser of Home is in.
func browserDir(t *testing.T, m tea.Model) string {
	t.Helper()
	home := m.(host).w.(Model)
	require.True(t, home.browsing, "the browser is open")
	return home.browser.Dir()
}

// TestWorkingFolder checks that, when the program was given a folder, every
// file is picked from it.
func TestWorkingFolder(t *testing.T) {
	t.Parallel()
	dir := workFolder(t)
	other := workFolder(t)
	store := state.New("")
	// an earlier run picked its files somewhere else
	store.SetFolder(state.KindCrypto, other)
	store.SetFolder(state.KindCAConfig, other)
	store.Select(state.KindPlan, filepath.Join(other, "plan.yaml"))

	h := host{w: New(kit.NewTheme(false), store).Look(dir, "")}
	m := tuitest.Drive(t, h, tuitest.Run(h.Init())...)
	m = press(t, m, "esc")
	assert.Contains(t, screen(m, dir), "\n   Working folder        /work\n")

	for _, s := range selections {
		m = press(t, m, "enter")
		assert.Equal(t, dir, browserDir(t, m), s.name)
		m = press(t, m, "esc", "down")
		assert.Equal(t, dir, store.Folder(s.kind), "%s: the folder is remembered for the next run", s.name)
	}
	m = press(t, m, "up", "up", "up", "up")

	// the browser of a selection comes back to where it was left
	m = press(t, m, "enter", "enter")
	assert.Equal(t, filepath.Join(dir, "out"), browserDir(t, m))
	m = press(t, m, "esc", "enter")
	assert.Equal(t, filepath.Join(dir, "out"), browserDir(t, m))
	// and the one of another selection is in the working folder
	m = press(t, m, "esc", "down", "enter")
	assert.Equal(t, dir, browserDir(t, m))
	m = press(t, m, "esc", "up")

	// the cursor is on the file in use
	m = press(t, m, "enter", "left", "down", "down", "enter")
	require.Equal(t, filepath.Join(dir, "crypto.yaml"), store.Selected(state.KindCrypto))
	m = press(t, m, "enter")
	assert.Equal(t, dir, browserDir(t, m))
	assert.Contains(t, screen(m, dir), " >* crypto.yaml")
	m = press(t, m, "esc")

	// another folder is looked at: the files are picked from it now
	m = press(t, m, "o")
	assert.Equal(t, dir, browserDir(t, m), "a look starts in the working folder")
	m = press(t, m, "down", "enter", "esc")
	profiles := filepath.Join(dir, "profiles")
	assert.Contains(t, screen(m, dir), "\n   Working folder        /work/profiles\n")
	m = press(t, m, "enter")
	assert.Equal(t, profiles, browserDir(t, m))
	m = press(t, m, "esc", "down", "enter")
	assert.Equal(t, profiles, browserDir(t, m))
	m = press(t, m, "esc")

	// The other workspaces are told the folder when a look ends, and
	// not when a file was picked for one selection. Each change has the
	// next number: the root model knows the last one by it.
	assert.Equal(t, []kit.WorkDirMsg{
		{Dir: dir, Seq: 1},
		{Dir: profiles, Seq: 2},
	}, m.(host).told)
	// a look that ends with a pick tells it too
	// (the cursor is on the folder that was left)
	m = press(t, m, "o", "left", "down", "enter")
	require.Equal(t, filepath.Join(dir, "ca-config.yaml"), store.Selected(state.KindCAConfig))
	assert.Equal(t, kit.WorkDirMsg{Dir: dir, Seq: 3}, m.(host).told[2])
	require.Len(t, m.(host).told, 3)
}

// TestStartFolder checks where a browser starts when the program was not
// given a folder.
func TestStartFolder(t *testing.T) {
	t.Parallel()
	dir := workFolder(t)
	other := workFolder(t)
	store := state.New("")
	store.SetFolder(state.KindCAConfig, dir)
	store.Select(state.KindPlan, filepath.Join(other, "plan.yaml"))
	m := program(t, store)
	assert.NotContains(t, screen(m, dir), "Working folder")

	// nothing is remembered: the folder the program was started in
	cwd, err := os.Getwd()
	require.NoError(t, err)
	m = press(t, m, "enter")
	assert.Equal(t, cwd, browserDir(t, m))
	m = tuitest.Drive(t, m, kit.BrowserClosedMsg{ID: browserID})

	// the folder that was used last for the selection
	m = press(t, m, "down", "enter")
	assert.Equal(t, dir, browserDir(t, m))
	m = press(t, m, "esc")

	// the folder of the file in use, with the cursor on it
	m = press(t, m, "down", "down", "enter")
	assert.Equal(t, other, browserDir(t, m))
	assert.Contains(t, screen(m, other), " >* plan.yaml")
	m = press(t, m, "esc")

	// nothing is remembered for the output folder: where the browser was
	// left last
	m = press(t, m, "down", "enter")
	assert.Equal(t, other, browserDir(t, m))
	m = press(t, m, "esc")

	// a look starts there too
	m = press(t, m, "o")
	assert.Equal(t, other, browserDir(t, m))
}

// TestStateNotSaved checks that the program works when the state file
// cannot be written, and says so once.
func TestStateNotSaved(t *testing.T) {
	t.Parallel()
	dir := workFolder(t)
	blocker := filepath.Join(t.TempDir(), "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	store := state.New(filepath.Join(blocker, state.FileName))
	store.SetFolder(state.KindCAConfig, dir)

	m := program(t, store)
	m = press(t, m, "down", "enter", "down", "down", "enter")
	assert.Equal(t, filepath.Join(dir, "ca-config.yaml"), store.Selected(state.KindCAConfig), "the pick holds for the run")
	require.Len(t, notices(m), 1)
	assert.True(t, notices(m)[0].Error)
	assert.Contains(t, notices(m)[0].Text, "create state directory")

	m = press(t, m, "x")
	assert.Empty(t, store.Selected(state.KindCAConfig))
	assert.Len(t, notices(m), 1, "it is said once")
}

// TestInTheFrame checks Home as the workspace of the root model: its keys
// and those of the browser are in the footer of an 80 column screen, whole.
func TestInTheFrame(t *testing.T) {
	t.Parallel()
	store := state.New("")
	store.SetFolder(state.KindOutput, workFolder(t))
	theme := kit.NewTheme(false)
	var m tea.Model = tui.New(tui.Options{Version: "v0.1.2", Theme: theme, Workspaces: []kit.Workspace{New(theme, store), New(theme, store)}})
	m = tuitest.Drive(t, m, append([]tea.Msg{tuitest.Small}, tuitest.Run(m.Init())...)...)
	last := func() string {
		lines := strings.Split(tuitest.Plain(m.View().Content), "\n")
		return lines[len(lines)-1]
	}
	assert.Equal(t, " enter pick  o browse  x clear  ? help  tab next workspace  ctrl+c quit", last())
	// the border of the small screen cuts no sentence
	assert.Contains(t, tuitest.Plain(m.View().Content), "or o to browse a folder. ")

	m = press(t, m, "down", "down", "down", "down", "enter")
	assert.Contains(t, tuitest.Plain(m.View().Content), "Pick the folder for the files that are written")
	assert.Equal(t, " s pick folder  g go to  enter open  ? help  tab next workspace  ctrl+c quit", last())

	// the list of the keys has the ones the footer has no room for
	m = press(t, m, "?")
	text := tuitest.Plain(m.View().Content)
	assert.Contains(t, text, "Shortcuts for Home")
	for _, line := range []string{"s                pick folder", "g                go to", "esc              close", "left             parent", "/                filter", ".                hidden"} {
		assert.Contains(t, text, "   "+line)
	}
	assert.Equal(t, " any key back  ctrl+c quit", last())
	m = press(t, m, "esc")
	assert.Contains(t, tuitest.Plain(m.View().Content), "Pick the folder for the files that are written", "the key that closed the list did nothing else")

	// while a location is typed, a question mark is text, and f1 is help
	m = press(t, m, "g", "ctrl+u", "?")
	text = tuitest.Plain(m.View().Content)
	assert.Contains(t, text, "Go to: ?")
	assert.NotContains(t, text, "Shortcuts for Home")
	m = press(t, m, "f1")
	text = tuitest.Plain(m.View().Content)
	assert.Contains(t, text, "Shortcuts for Home")
	assert.Contains(t, text, "   tab              complete")
	assert.NotContains(t, text, "Next or previous workspace")
	m = press(t, m, "x")
	assert.Contains(t, tuitest.Plain(m.View().Content), "Go to: ?", "the key that closed the list was not typed")

	// tab completes what is typed there: it is not a key of the bar
	bar := func() string {
		return strings.TrimRight(strings.Split(tuitest.Plain(m.View().Content), "\n")[1], " ")
	}
	m = press(t, m, "tab")
	assert.Equal(t, " [1 Home]   2 Home", bar())

	// and so it is in the filter, where a digit is text too
	m = press(t, m, "esc", "/", "?", "2", "tab", "shift+tab")
	assert.Contains(t, tuitest.Plain(m.View().Content), "filter: ?2_")
	assert.Equal(t, " [1 Home]   2 Home", bar())
	assert.Contains(t, last(), "  ? help  alt+1-2 workspaces  ctrl+c quit", "the footer has the key that opens a workspace from here")

	// alt with the digit opens the other workspace also then, and the
	// filter is as it was left
	m = press(t, m, "alt+2")
	assert.Equal(t, "  1 Home   [2 Home]", bar())
	assert.NotContains(t, tuitest.Plain(m.View().Content), "filter:")
	m = press(t, m, "shift+tab")
	assert.Equal(t, " [1 Home]   2 Home", bar())
	assert.Contains(t, tuitest.Plain(m.View().Content), "filter: ?2_")

	// in the list of the browser, tab and a digit are keys of the bar
	m = press(t, m, "esc")
	assert.Contains(t, tuitest.Plain(m.View().Content), "Pick the folder for the files that are written")
	assert.Contains(t, last(), "  ? help  tab next workspace  ctrl+c quit")
	m = press(t, m, "tab")
	assert.Equal(t, "  1 Home   [2 Home]", bar())
	m = press(t, m, "1")
	assert.Equal(t, " [1 Home]   2 Home", bar())
	assert.Contains(t, tuitest.Plain(m.View().Content), "Pick the folder for the files that are written", "the browser stayed open")
}

func TestPickCAConfig(t *testing.T) {
	t.Parallel()
	dir := workFolder(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "issuer.data"), []byte(caConfig), 0o600))
	store := state.New("")
	store.SetFolder(state.KindCAConfig, dir)
	m := press(t, program(t, store), "down", "enter")
	text := screen(m, dir)
	assert.Contains(t, text, "profiles/")
	assert.Contains(t, text, "Files (2)")
	assert.Contains(t, text, "* ca-config.yaml")
	assert.Contains(t, text, "* issuer.data")
	for _, name := range []string{"crypto.yaml", "softhsm.yaml", "plan.yaml", "notes.txt"} {
		assert.NotContains(t, text, name)
	}
	m = press(t, m, "end", "enter")
	assert.Equal(t, filepath.Join(dir, "issuer.data"), store.Selected(state.KindCAConfig))
	assert.Contains(t, screen(m, dir), "/work/issuer.data")
}

func TestPickProfileFolder(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{"client", "peer", "server"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name+".yaml"), []byte("common_name: "+name+"\n"), 0o600))
	}
	store := state.New("")
	store.SetFolder(state.KindCSRProfile, dir)
	m := press(t, program(t, store), "down", "down", "enter")
	tuitest.Golden(t, "pick_profiles", screen(m, dir))
	assert.Contains(t, screen(m, dir), "0 folders, 3 files")
	assert.NotContains(t, screen(m, dir), "*")
	m = press(t, m, "end", "enter", "right")
	assert.Empty(t, store.Selected(state.KindCSRProfile))
	assert.Equal(t, dir, browserDir(t, m))
	press(t, m, "s")
	assert.Equal(t, dir, store.Selected(state.KindCSRProfile))
}

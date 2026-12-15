package profiles

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// trusty is the folder of the profiles of trustyca, the test data of the
// check.
const trusty = "../../../pkiconf/testdata/trustyca"

// The files of the folder of a test.
const (
	serverFile  = "server.yaml"
	rootFile    = "root.yaml"
	configFile  = "ca-config.yaml"
	hostileFile = "hostile.yaml"
	brokenFile  = "broken.yaml"
	noteFile    = "note.txt"
	jsonFile    = "plain.json"
)

// serverText is a CSR profile with one key in capitals.
const serverText = `# the profile of a server
common_name: server.example.com
names:
  - c: US
    O: Example
san:
  - server.example.com
  - 127.0.0.1
key:
  algo: ECDSA
  size: 256
`

// otherText is a CSR profile nothing is wrong with, and editedText what
// the editor of a test makes of a profile.
const (
	otherText  = "common_name: other\nkey:\n  algo: ECDSA\n  size: 384\n"
	editedText = "common_name: edited\nkey:\n  algo: ECDSA\n  size: 384\n"
)

// hostileText is a CSR profile whose values would move the cursor of a
// terminal and change the direction of the text.
const hostileText = "common_name: \"evil\\e[2J\"\n# \x1b[31mred\x1b[0m \U0000202eabc\nnames:\n  - o: \"x\x07y\"\n"

var wide = tea.WindowSizeMsg{Width: 110, Height: 34}

var (
	capitalKey = regexp.MustCompile(`(?m)^\s*(?:- )?([A-Z]+):`)
	spaces     = regexp.MustCompile(`(?m) +$`)
	// what a certificate has that differs from run to run
	varying = regexp.MustCompile(`\b(SKID|IKID|Serial|Issued|Expires): [^\n|]*`)
	hexID   = regexp.MustCompile(`\b[0-9a-f]{40}\b`)
	beside  = regexp.MustCompile(`(<dir>\S*) +`)
)

// fixture is a workspace over a folder with profiles.
type fixture struct {
	t     *testing.T
	dir   string
	store *state.Store
	size  tea.WindowSizeMsg
	opts  Options
	// ran are the commands the workspace gave to the terminal, and edit
	// what the editor of the test does with the copy it gets.
	ran  []*exec.Cmd
	edit func(file string) error
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	f := &fixture{
		t:     t,
		dir:   filepath.Join(base, "pki"),
		store: state.New(filepath.Join(base, state.FileName)),
		size:  wide,
	}
	require.NoError(t, os.Mkdir(f.dir, 0o700))
	f.write(serverFile, serverText)
	f.write(rootFile, lower(t, "csr_profile/trustyca_root.yaml"))
	f.write(configFile, read(t, "ca-config.bootstrap.yaml"))
	f.write(noteFile, "not a profile\n")
	f.opts = Options{
		Store:  f.store,
		Runner: ops.New(nil, ops.Options{}),
		Dir:    f.dir,
		Exec:   f.exec,
	}
	return f
}

// read returns a file of trustyca.
func read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(trusty, name))
	require.NoError(t, err)
	return string(data)
}

// lower returns a profile of trustyca with its keys as the library reads
// them.
func lower(t *testing.T, name string) string {
	t.Helper()
	return capitalKey.ReplaceAllStringFunc(read(t, name), strings.ToLower)
}

// exec is the terminal of the test: it runs no program, and does with
// the last argument of the command what the editor of the test does.
func (f *fixture) exec(cmd *exec.Cmd, done func(error) tea.Msg) tea.Cmd {
	f.ran = append(f.ran, cmd)
	return func() tea.Msg {
		var err error
		if f.edit != nil {
			err = f.edit(cmd.Args[len(cmd.Args)-1])
		}
		return done(err)
	}
}

// write puts a file into the folder of the fixture and returns its path.
func (f *fixture) write(name, text string) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	require.NoError(f.t, os.WriteFile(path, []byte(text), 0o600))
	return path
}

// path is the path of a file of the folder.
func (f *fixture) path(name string) string {
	return filepath.Join(f.dir, name)
}

// text is the content of a file of the folder.
func (f *fixture) text(name string) string {
	f.t.Helper()
	data, err := os.ReadFile(f.path(name))
	require.NoError(f.t, err)
	return string(data)
}

// workspace returns the workspace at the size of the fixture, shown: its
// browser has listed the folder.
func (f *fixture) workspace() kit.Workspace {
	f.t.Helper()
	w, _ := screentest.Drive(f.t, New(kit.NewTheme(false), f.opts), f.size, kit.ShownMsg{})
	return w
}

// opened returns the workspace with a file of the folder.
func (f *fixture) opened(name string) kit.Workspace {
	f.t.Helper()
	w, msgs := screentest.Drive(f.t, f.workspace(), kit.PickedMsg{ID: browseID, Path: f.path(name)})
	texts, failed := screentest.Notices(msgs)
	require.False(f.t, failed, texts)
	require.Equal(f.t, stageFile, w.(Model).stage)
	return w
}

// view is the workspace as the operator reads it, without what differs
// from run to run.
func (f *fixture) view(w kit.Workspace) string {
	text := tuitest.Plain(w.View(f.size.Width, f.size.Height))
	text = strings.ReplaceAll(text, f.dir, "<dir>")
	text = varying.ReplaceAllString(text, "$1: ...")
	text = hexID.ReplaceAllString(text, "<id>")
	text = beside.ReplaceAllString(text, "$1 ")
	return spaces.ReplaceAllString(text, "")
}

// press gives keys to the workspace and returns it with the notices that
// followed.
func (f *fixture) press(w kit.Workspace, names ...string) (kit.Workspace, []string) {
	f.t.Helper()
	w, msgs := screentest.Drive(f.t, w, screentest.Keys(names...)...)
	texts, _ := screentest.Notices(msgs)
	return w, texts
}

// typed gives a text to the workspace as key presses.
func (f *fixture) typed(w kit.Workspace, text string) kit.Workspace {
	f.t.Helper()
	w, _ = screentest.Drive(f.t, w, tuitest.Text(text)...)
	return w
}

// helps are the keys of the footer.
func helps(bindings []key.Binding) []string {
	var out []string
	for _, b := range bindings {
		if help := b.Help().Key; help != "" {
			out = append(out, help)
		}
	}
	return out
}

// reviewed is in the title of the review page of a form.
const reviewed = ": review"

// confirm goes through the fields of the form that is shown to its review
// page, and confirms it there. A form that cannot be confirmed is left as
// it is.
func (f *fixture) confirm(w kit.Workspace) (kit.Workspace, []string) {
	f.t.Helper()
	for range 16 {
		if w.(Model).stage != stageForm {
			return w, nil
		}
		view := tuitest.Plain(w.View(f.size.Width, f.size.Height))
		switch {
		case !strings.Contains(view, reviewed):
			// tab leaves a field; the last choice of a form is left
			// with enter, which on a file would open its browser
			w, _ = f.press(w, "tab")
			if w.(Model).stage == stageForm && tuitest.Plain(w.View(f.size.Width, f.size.Height)) == view {
				w, _ = f.press(w, "enter")
			}
		case strings.Contains(view, "Press enter to"):
			return f.press(w, "enter")
		default:
			return w, nil
		}
	}
	require.Fail(f.t, "the form does not come to its review page", f.view(w))
	return w, nil
}

// pick gives the form that is shown the file of the field it is at, as
// the browser of the field does.
func (f *fixture) pick(w kit.Workspace, field, path string) kit.Workspace {
	f.t.Helper()
	m := w.(Model)
	require.Equal(f.t, stageForm, m.stage)
	w, _ = f.press(w, "enter")
	w, _ = screentest.Drive(f.t, w, kit.PickedMsg{ID: m.formID + "/" + field, Path: path})
	return w
}

// golden compares the workspace with a golden file.
func (f *fixture) golden(name string, w kit.Workspace) {
	f.t.Helper()
	tuitest.Golden(f.t, name, f.view(w))
}

func TestBrowse(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var w kit.Workspace = New(kit.NewTheme(false), Options{Store: f.store, Dir: f.dir})
	assert.Equal(t, "Profiles", w.Title())
	assert.Nil(t, w.Init())
	// no folder is read before the workspace is shown
	w, _ = screentest.Drive(t, w, f.size)
	assert.Contains(t, f.view(w), "The folder is read when the workspace is shown.")
	assert.Empty(t, w.(Model).Keys())
	w, _ = screentest.Drive(t, w, kit.WorkDirMsg{Dir: f.dir}, kit.WorkDirMsg{Dir: filepath.Dir(f.dir)})
	assert.False(t, w.(Model).started)

	w, _ = screentest.Drive(t, w, kit.ShownMsg{})
	assert.Contains(t, f.view(w), "pki/")
	// the folder the run works in is the one that is looked at
	w, _ = screentest.Drive(t, w, kit.WorkDirMsg{Dir: f.dir}, kit.ShownMsg{}, kit.WorkDirMsg{})
	f.golden("browse", w)
	assert.Contains(t, helps(w.(Model).Keys()), "enter")
	assert.False(t, w.(Model).Typing())
	assert.False(t, w.(Model).Modal())

	// a file that cannot be read stays in the folder
	w, msgs := screentest.Drive(t, w, kit.PickedMsg{ID: browseID, Path: f.path("none.yaml")})
	texts, failed := screentest.Notices(msgs)
	assert.True(t, failed)
	require.Len(t, texts, 1)
	assert.Equal(t, stageBrowse, w.(Model).stage)

	// a pick of another browser is not for the workspace
	w, _ = screentest.Drive(t, w, kit.PickedMsg{ID: "other", Path: f.path(serverFile)})
	assert.Equal(t, stageBrowse, w.(Model).stage)

	// a file is read in a command: esc leaves the read, and its result
	// is late
	w, cmd := w.Update(kit.PickedMsg{ID: browseID, Path: f.path(serverFile)})
	assert.Contains(t, f.view(w), "Reading. esc goes back.")
	assert.Equal(t, []string{"esc"}, helps(w.(Model).Keys()))
	w, _ = w.Update(tuitest.Key("x"))
	w, _ = w.Update(tuitest.Key("esc"))
	require.NotNil(t, cmd)
	w, _ = screentest.Drive(t, w, cmd())
	assert.Equal(t, stageBrowse, w.(Model).stage)
	assert.NotContains(t, f.view(w), "Reading.")

	// the folder of the profile that was opened is where the next run starts
	w = f.opened(serverFile)
	assert.Equal(t, f.dir, f.store.Folder(state.KindCSRProfile))
	assert.Equal(t, []string{f.path(serverFile)}, f.store.Recent(state.KindCSRProfile))
	again, _ := screentest.Drive(t, New(kit.NewTheme(false), Options{Store: f.store}), f.size, kit.ShownMsg{})
	assert.Equal(t, f.dir, again.(Model).browser.Dir())
	_ = w
}

func TestFile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.opened(serverFile)
	f.golden("file", w)
	assert.Equal(t,
		[]string{"e", "t", "p", "s", "up/down", "ctrl+e", "u", "pgup/pgdn", "r", "esc"},
		helps(w.(Model).Keys()))
	assert.False(t, w.(Model).Typing())
	assert.False(t, w.(Model).Modal())

	// what the certificate is for brings the rules of that use
	w, _ = f.press(w, "u")
	assert.Contains(t, f.view(w), "checked as the profile of a leaf certificate")
	w, _ = f.press(w, "u", "u")
	view := f.view(w)
	assert.Contains(t, view, "checked as the profile of a root")
	assert.Contains(t, view, "1 error, 2 warnings")
	assert.Contains(t, view, "an ECDSA P-256 key is small for a root")
	// the finding that is chosen has its line marked
	assert.Contains(t, view, ">   3 names:")
	w, _ = f.press(w, "down")
	assert.Contains(t, f.view(w), ">   5     O: Example")
	w, _ = f.press(w, "down", "down", "down")
	assert.Contains(t, f.view(w), ">   9 key:")
	w, _ = f.press(w, "up", "up", "up", "up")
	assert.Contains(t, f.view(w), ">   3 names:")
	w, _ = f.press(w, "u")
	assert.Contains(t, f.view(w), "checked as the profile of any certificate")

	// the file is read again
	f.write(serverFile, otherText)
	w, _ = f.press(w, "r")
	view = f.view(w)
	assert.Contains(t, view, "   1 common_name: other")
	assert.Contains(t, view, "no findings")
	assert.Contains(t, view, "Nothing is wrong with the file.")
	w, _ = f.press(w, "up", "down")
	assert.Zero(t, w.(Model).cursor)

	// an empty file
	f.write(serverFile, "")
	w, _ = f.press(w, "r")
	assert.Contains(t, f.view(w), "The file is empty.")

	// a long file scrolls
	w = f.opened(configFile)
	assert.Equal(t, filekind.CAConfig, w.(Model).kind)
	assert.Contains(t, f.view(w), "   1 ")
	w, _ = f.press(w, "pgdown")
	assert.Equal(t, pageLines, w.(Model).top)
	assert.Contains(t, f.view(w), "  11 ")
	w, _ = f.press(w, "pgup", "pgup")
	assert.Zero(t, w.(Model).top)
	for range 40 {
		w, _ = f.press(w, "pgdown")
	}
	m := w.(Model)
	assert.Equal(t, m.lineCount()-m.sourceHeight(), m.top)

	// a file that is not a profile is checked as one, and is not
	// remembered as one
	w = f.opened(noteFile)
	assert.Equal(t, filekind.CSRProfile, w.(Model).kind)
	assert.Contains(t, f.view(w), "error")
	assert.NotContains(t, f.store.Recent(state.KindCSRProfile), f.path(noteFile))
	assert.Equal(t, []string{f.path(configFile)}, f.store.Recent(state.KindCAConfig))
	// esc is back in the folder
	w, texts := f.press(w, "esc")
	assert.Empty(t, texts)
	assert.Equal(t, stageBrowse, w.(Model).stage)
}

func TestFields(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.opened(serverFile)

	w, _ = f.press(w, "e")
	f.golden("form-csr", w)
	assert.True(t, w.(Model).Modal())
	assert.True(t, w.(Model).Typing())
	assert.NotEmpty(t, w.(Model).Keys())
	// esc leaves the form, and a form that changes nothing says so
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageFile, w.(Model).stage)
	w, _ = f.press(w, "e")
	w, texts := f.confirm(w)
	assert.Equal(t, []string{notChangedText}, texts)
	assert.False(t, w.(Model).changed())

	// one field changes one line, in memory
	w, _ = f.press(w, "e")
	w = f.typed(w, ".test")
	w, texts = f.confirm(w)
	assert.Empty(t, texts)
	m := w.(Model)
	assert.Equal(t, strings.Replace(serverText, "server.example.com\n", "server.example.com.test\n", 1), string(m.content))
	assert.Equal(t, serverText, f.text(serverFile))
	assert.Contains(t, f.view(w), "changed, not saved")

	// the difference is shown before the file is written
	w, _ = f.press(w, "s")
	f.golden("save", w)
	assert.True(t, w.(Model).Modal())
	assert.Equal(t, []string{"enter", "pgup/pgdn", "esc"}, helps(w.(Model).Keys()))
	w, _ = f.press(w, "down", "pgdown", "up", "pgup", "x")
	assert.Zero(t, w.(Model).scroll)
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageFile, w.(Model).stage)
	assert.Equal(t, serverText, f.text(serverFile))

	w, texts = f.press(w, "s", "enter")
	require.Len(t, texts, 1)
	assert.Equal(t, "Saved "+f.path(serverFile)+". The file before is kept as server.yaml.bak.", texts[0])
	assert.Equal(t, string(m.content), f.text(serverFile))
	assert.Equal(t, serverText, f.text(serverFile+pkiconf.BackupSuffix))
	assert.Equal(t, stageFile, w.(Model).stage)
	assert.Contains(t, f.view(w), "as it was read")
	w, texts = f.press(w, "s")
	assert.Equal(t, []string{nothingToSave}, texts)

	// a file that changed since it was read is not written over
	w, _ = f.press(w, "e")
	w = f.typed(w, "x")
	w, _ = f.confirm(w)
	w, _ = f.press(w, "s")
	f.write(serverFile, "common_name: another\n")
	w, msgs := screentest.Drive(t, w, tuitest.Key("enter"))
	texts, failed := screentest.Notices(msgs)
	assert.True(t, failed, texts)
	assert.Equal(t, stageSave, w.(Model).stage)
	assert.Equal(t, "common_name: another\n", f.text(serverFile))

	// a profile the library does not read has no fields
	f.write(brokenFile, "common_name: [\n")
	w = f.opened(brokenFile)
	w, texts = f.press(w, "e")
	assert.Equal(t, []string{noRequestText}, texts)
	assert.Equal(t, stageFile, w.(Model).stage)

	// a change the text of the file does not take is written from its
	// structure, and the operator is told
	f.write(jsonFile, `{"common_name": "a", "names": [{"o": "b"}]}`)
	w = f.opened(jsonFile)
	w, _ = f.press(w, "e")
	w = f.typed(w, "c")
	w, texts = f.confirm(w)
	assert.Equal(t, []string{rewrittenText}, texts)
	assert.True(t, w.(Model).rewritten)
	assert.Contains(t, f.view(w), "written from its structure")
	assert.Contains(t, string(w.(Model).content), `"ac"`)
	w, _ = f.press(w, "s")
	assert.Contains(t, f.view(w), "A change was written from the structure of the file")
	w, _ = f.press(w, "enter")
	assert.False(t, w.(Model).rewritten)
	assert.Contains(t, f.text(jsonFile), `"ac"`)
}

func TestCAFields(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.opened(configFile)
	before := f.text(configFile)

	w, _ = f.press(w, "e")
	f.golden("profiles", w)
	assert.True(t, w.(Model).Modal())
	assert.Equal(t, []string{"enter", "up/down", "esc"}, helps(w.(Model).Keys()))
	w, _ = f.press(w, "up", "down", "down", "up", "x")
	assert.Equal(t, 1, w.(Model).choice)
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageFile, w.(Model).stage)
	for range 20 {
		w, _ = f.press(w, "down")
	}
	// the list is where it was left
	w, _ = f.press(w, "e")
	assert.Equal(t, 1, w.(Model).choice)

	w, _ = f.press(w, "enter")
	name := w.(Model).profile
	assert.Equal(t, w.(Model).names[1], name)
	f.golden("form-ca", w)
	w = f.typed(w, " of the test")
	w, texts := f.confirm(w)
	assert.Empty(t, texts)
	after := string(w.(Model).content)
	removed, added := pkiconf.Changed(pkiconf.Diff([]byte(before), []byte(after)))
	// the profile had no description: it has one line more
	assert.Equal(t, []int{0, 1}, []int{removed, added}, after)
	assert.Contains(t, after, " of the test")
	assert.False(t, w.(Model).rewritten)

	// one profile is asked for at once, and none is said
	f.write(configFile, "profiles:\n  only:\n    expiry: 720h\n    usages: [signing]\n")
	w = f.opened(configFile)
	w, _ = f.press(w, "e")
	assert.Equal(t, stageForm, w.(Model).stage)
	assert.Equal(t, "only", w.(Model).profile)
	assert.Contains(t, f.view(w), "Certificate profile only")
	f.write(configFile, "authority:\n  issuers: []\n")
	w = f.opened(configFile)
	w, texts = f.press(w, "e")
	assert.Equal(t, []string{noProfilesText}, texts)
	assert.Equal(t, stageFile, w.(Model).stage)
}

func TestChanges(t *testing.T) {
	t.Parallel()
	before := form.Values{
		fieldCN:      "a",
		fieldCountry: "US",
		fieldSAN:     "a.test, b.test",
		fieldSize:    "256",
		fieldLabel:   "label",
	}
	edits, err := changes(before, before, csrPlaces)
	require.NoError(t, err)
	assert.Empty(t, edits)

	edits, err = changes(before, form.Values{
		fieldCN:      " b ",
		fieldCountry: "US",
		fieldOrg:     "Org",
		fieldSAN:     "a.test b.test,c.test",
		fieldSize:    "384",
	}, csrPlaces)
	require.NoError(t, err)
	assert.Equal(t, []pkiconf.Edit{
		pkiconf.Set("b", fieldCN),
		pkiconf.Set("Org", keyNames, firstName, fieldOrg),
		pkiconf.SetList([]string{"a.test", "b.test", "c.test"}, fieldSAN),
		pkiconf.Set(384, keyKey, fieldSize),
		pkiconf.Remove(keyKey, fieldLabel),
	}, edits)

	_, err = changes(before, form.Values{fieldSize: "large"}, csrPlaces)
	require.EqualError(t, err, `size: "large" is not a whole number`)

	// a usage has a space in it; a flag is written when it is taken away
	places := caPlaces("p")
	edits, err = changes(form.Values{
		fieldUsages: "cert sign, crl sign",
		fieldIsCA:   yes,
		fieldExpiry: "720h",
	}, form.Values{
		fieldUsages:  "cert sign,crl sign , signing",
		fieldIsCA:    no,
		fieldPathLen: "1",
		fieldExpiry:  "",
	}, places)
	require.NoError(t, err)
	assert.Equal(t, []pkiconf.Edit{
		pkiconf.Remove(keyProfiles, "p", fieldExpiry),
		pkiconf.SetList([]string{"cert sign", "crl sign", "signing"}, keyProfiles, "p", fieldUsages),
		pkiconf.Set(false, keyProfiles, "p", keyConstraint, fieldIsCA),
		pkiconf.Set(1, keyProfiles, "p", keyConstraint, fieldPathLen),
	}, edits)

	require.NoError(t, number(""))
	require.NoError(t, number(" 12 "))
	require.Error(t, number("-1"))
	require.Error(t, number("x"))
	require.NoError(t, pathLength(""))
	require.NoError(t, pathLength("-1"))
	require.NoError(t, pathLength("2"))
	require.Error(t, pathLength("-2"))
	require.Error(t, pathLength("x"))
	assert.Empty(t, duration(0))
	assert.Equal(t, "720h", duration(720*time.Hour))
	assert.Equal(t, "30m", duration(30*time.Minute))
	assert.Equal(t, "1h30m", duration(90*time.Minute))
	assert.Equal(t, "1m30s", duration(90*time.Second))
}

func TestText(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.opened(serverFile)

	w, _ = f.press(w, "t")
	f.golden("source", w)
	assert.True(t, w.(Model).Typing())
	assert.False(t, w.(Model).Modal())
	assert.Equal(t, []string{"esc"}, helps(w.(Model).Keys()))

	// the cursor is on the line of the finding: the line is made a
	// comment, and the check follows what is typed
	w = f.typed(w, "#")
	m := w.(Model)
	assert.Equal(t, strings.Replace(serverText, "    O: Example", "#    O: Example", 1), string(m.content))
	assert.Contains(t, f.view(w), "no findings")
	w, _ = f.press(w, "backspace")
	assert.Equal(t, serverText, string(w.(Model).content))
	assert.Contains(t, f.view(w), "1 error")

	// tab types spaces, a character that is not text is not typed, and
	// what is pasted loses what a terminal would act on
	w, _ = f.press(w, "tab")
	assert.Contains(t, string(w.(Model).content), "\n      O: Example")
	w, _ = screentest.Drive(t, w, tea.KeyPressMsg{Code: 0x1b, Text: "\x1b"}, tea.KeyPressMsg{Code: 0x202e, Text: "\U0000202e"})
	w, _ = screentest.Drive(t, w, tea.PasteMsg{Content: "# a\x1b[2Jb\U0000202e\r\n\tc: d\rx\n"})
	text := string(w.(Model).content)
	assert.Contains(t, text, "\n  # a[2Jb\n  c: dx\n    O: Example")
	assert.True(t, drawable(text), text)
	// a window of another size keeps the text
	w, _ = screentest.Drive(t, w, tea.WindowSizeMsg{Width: 60, Height: 20}, f.size)
	assert.Equal(t, text, w.(Model).area.Value())

	// esc is back at the file, with the text as the content
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageFile, w.(Model).stage)
	assert.Equal(t, text, string(w.(Model).content))
	assert.Contains(t, f.view(w), "changed, not saved")
	assert.Equal(t, serverText, f.text(serverFile))

	// a text that is typed is saved as one that a form made
	w, texts := f.press(w, "s", "enter")
	require.Len(t, texts, 1)
	assert.Equal(t, text, f.text(serverFile))

	// a file with what a terminal would act on is not put into the text
	// area, and one with more lines than it takes neither
	f.write(hostileFile, hostileText)
	w = f.opened(hostileFile)
	w, texts = f.press(w, "t")
	assert.Equal(t, []string{notTextText}, texts)
	assert.Equal(t, stageFile, w.(Model).stage)
	f.write(jsonFile, "{\n\t\"common_name\": \"a\"\n}\n")
	w = f.opened(jsonFile)
	w, texts = f.press(w, "t")
	assert.Equal(t, []string{notTextText}, texts)
	f.write(serverFile, strings.Repeat("#\n", 10001))
	w = f.opened(serverFile)
	w, texts = f.press(w, "t")
	assert.Equal(t, []string{tooLargeText}, texts)
	assert.Equal(t, stageFile, w.(Model).stage)

	// a file without findings starts at its first line
	w = f.opened(rootFile)
	w, _ = f.press(w, "t")
	assert.Zero(t, w.(Model).area.Line())
	assert.NotContains(t, f.view(w), "error")
}

func TestEditor(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.opened(serverFile)

	// no editor is set
	w, texts := f.press(w, "ctrl+e")
	assert.Equal(t, []string{noEditorText}, texts)
	assert.Empty(t, f.ran)

	// the editor gets a copy of the content, which only the operator
	// reads, and what it leaves there is the content
	f.opts.Editor = "vi -n"
	w = f.opened(serverFile)
	var copies []string
	f.edit = func(file string) error {
		copies = append(copies, file)
		stat, err := os.Stat(file)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(pkiconf.FileMode), stat.Mode().Perm())
		dir, err := os.Stat(filepath.Dir(file))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), dir.Mode().Perm())
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.Equal(t, serverText, string(data))
		return os.WriteFile(file, []byte(editedText), pkiconf.FileMode)
	}
	w, texts = f.press(w, "ctrl+e")
	assert.Empty(t, texts)
	require.Len(t, f.ran, 1)
	require.Len(t, copies, 1)
	assert.Equal(t, []string{"vi", "-n", copies[0]}, f.ran[0].Args)
	assert.Equal(t, serverFile, filepath.Base(copies[0]))
	assert.NotEqual(t, f.dir, filepath.Dir(copies[0]))
	assert.NoDirExists(t, filepath.Dir(copies[0]))
	m := w.(Model)
	assert.Equal(t, editedText, string(m.content))
	assert.Empty(t, m.checked.findings)
	assert.False(t, m.reading)
	assert.Equal(t, serverText, f.text(serverFile))
	assert.Contains(t, f.view(w), "changed, not saved")

	// an editor that fails changes nothing
	f.edit = func(file string) error {
		copies = append(copies, file)
		return errors.New("exit status 1")
	}
	w, msgs := screentest.Drive(t, w, tuitest.Key("ctrl+e"))
	texts, failed := screentest.Notices(msgs)
	assert.True(t, failed)
	require.Len(t, texts, 1)
	assert.Contains(t, texts[0], "the editor vi: exit status 1")
	assert.Equal(t, editedText, string(w.(Model).content))
	assert.NoDirExists(t, filepath.Dir(copies[1]))

	// an editor that takes the copy away
	f.edit = func(file string) error {
		copies = append(copies, file)
		return os.Remove(file)
	}
	w, msgs = screentest.Drive(t, w, tuitest.Key("ctrl+e"))
	texts, failed = screentest.Notices(msgs)
	assert.True(t, failed)
	require.Len(t, texts, 1)
	assert.Contains(t, texts[0], "read the copy the editor had")
	assert.NoDirExists(t, filepath.Dir(copies[2]))
	assert.False(t, w.(Model).reading)

	// a copy that is late is removed, and the editor is not started
	dir := t.TempDir()
	late := filepath.Join(dir, "copy", serverFile)
	require.NoError(t, os.Mkdir(filepath.Dir(late), 0o700))
	require.NoError(t, os.WriteFile(late, []byte("x"), 0o600))
	w, _ = screentest.Drive(t, w, copiedMsg{seq: -1, file: late})
	assert.NoDirExists(t, filepath.Dir(late))
	assert.Len(t, f.ran, 3)
	// and so is the copy of an editor that ends late
	require.NoError(t, os.Mkdir(filepath.Dir(late), 0o700))
	require.NoError(t, os.WriteFile(late, []byte("common_name: late\n"), 0o600))
	w, _ = screentest.Drive(t, w, ranMsg{seq: -1, file: late})
	assert.NoDirExists(t, filepath.Dir(late))
	assert.Equal(t, editedText, string(w.(Model).content))
	assert.Nil(t, removeCopy(""))
	// a copy that cannot be written
	w, msgs = screentest.Drive(t, w, copiedMsg{seq: w.(Model).seq, err: errors.New("no space")})
	_, failed = screentest.Notices(msgs)
	assert.True(t, failed)
	assert.Len(t, f.ran, 3)

	// without Options.Exec the editor runs in the terminal of the program
	plain := New(kit.NewTheme(false), Options{Store: f.store, Editor: "vi"})
	assert.NotNil(t, plain.exec(exec.Command("true"), func(error) tea.Msg { return nil }))
}

func TestPreview(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.opened(rootFile)

	// the other file and the certificate profile are asked for
	w, _ = f.press(w, "p")
	assert.Equal(t, stageForm, w.(Model).stage)
	assert.Contains(t, f.view(w), "CA configuration")
	// the form is not confirmed without what the preview needs
	require.EqualError(t, previewProblem(form.Values{}, "CA configuration"), "the CA configuration is needed")
	require.EqualError(t, previewProblem(form.Values{fieldOther: "f"}, ""), "the CA configuration has no certificate profile to choose")
	need := form.Values{
		fieldOther:   "f",
		fieldProfile: "p",
		fieldSigned:  signedCA,
	}
	require.EqualError(t, previewProblem(need, ""), "a CA signs: the CSR profile of that CA is needed")
	need[fieldIssuerCSR] = "c"
	require.NoError(t, previewProblem(need, ""))
	w = f.pick(w, fieldOther, f.path(configFile))
	f.golden("preview-form", w)
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageFile, w.(Model).stage)

	// a root: the certificate is shown as Inspect shows one
	root := form.Values{
		fieldOther:   f.path(configFile),
		fieldProfile: "ROOT",
		fieldSigned:  signedSelf,
	}
	preview := func(w kit.Workspace, values form.Values) (kit.Workspace, []string, bool) {
		t.Helper()
		w, _ = f.press(w, "p")
		require.Equal(t, stageForm, w.(Model).stage)
		w, msgs := screentest.Drive(t, w, form.SubmittedMsg{ID: previewID, Values: values})
		texts, failed := screentest.Notices(msgs)
		return w, texts, failed
	}
	w, texts, _ := preview(w, root)
	assert.Empty(t, texts)
	require.Equal(t, stagePreview, w.(Model).stage)
	f.golden("preview", w)
	// the view is as high as the window
	assert.Equal(t, f.size.Height, strings.Count(w.View(f.size.Width, f.size.Height), "\n")+1)
	assert.Contains(t, helps(w.(Model).Keys()), "esc")
	assert.False(t, w.(Model).Modal())
	// the files are remembered for the next preview
	assert.Equal(t, f.path(configFile), f.store.Recent(state.KindCAConfig)[0])
	w, _ = f.press(w, "pgdown", "esc")
	assert.Equal(t, stageFile, w.(Model).stage)
	w, _ = f.press(w, "p")
	assert.Contains(t, f.view(w), "<dir>/ca-config.yaml")
	w, _ = f.press(w, "esc")

	// the content in memory is what is previewed, not the file
	w, _ = f.press(w, "e")
	w = f.typed(w, " Typed")
	w, _ = f.confirm(w)
	require.True(t, w.(Model).changed())
	w, texts, _ = preview(w, root)
	assert.Empty(t, texts)
	assert.Contains(t, f.view(w), "CN=Test Trusty Root CA Typed")
	assert.NotContains(t, f.text(rootFile), "Typed")
	w, _ = f.press(w, "esc")

	// a profile the library does not sign with: the reason is a notice
	w, texts, failed := preview(w, form.Values{
		fieldOther:   f.path(configFile),
		fieldProfile: "server",
		fieldSigned:  signedSelf,
	})
	assert.True(t, failed)
	require.Len(t, texts, 1)
	assert.Contains(t, texts[0], "is not the profile of a CA")
	assert.Equal(t, stageFile, w.(Model).stage)
	assert.Empty(t, w.(Model).busy)

	// a certificate a CA of the preview signs, with what the check says
	// about the files and about the profiles together
	w = f.opened(serverFile)
	w, texts, _ = preview(w, form.Values{
		fieldOther:         f.path(configFile),
		fieldProfile:       "server",
		fieldSigned:        signedCA,
		fieldIssuerCSR:     f.path(rootFile),
		fieldIssuerProfile: "L2_CA",
		fieldNames:         "www.example.com, 10.0.0.1",
	})
	assert.Empty(t, texts)
	view := f.view(w)
	assert.Contains(t, view, "PREVIEW")
	assert.Contains(t, view, `server.yaml:5  unknown key "O"`)
	assert.Contains(t, view, "Issuer: C=US, L=WA, O=trusty.com, CN=Test Trusty Root CA")
	assert.Contains(t, view, "www.example.com")
	w, _ = f.press(w, "esc")

	// from a CA configuration the CSR profile is the other file
	w = f.opened(configFile)
	w, _ = f.press(w, "p")
	assert.Contains(t, f.view(w), "CSR profile")
	w, _ = f.press(w, "esc")
	w, texts, _ = preview(w, form.Values{
		fieldOther:   f.path(rootFile),
		fieldProfile: "ROOT",
		fieldSigned:  signedSelf,
	})
	assert.Empty(t, texts)
	assert.Contains(t, f.view(w), "Subject: C=US, L=WA, O=trusty.com, CN=Test Trusty Root CA")
	w, _ = f.press(w, "esc")

	// the preview is an operation: it is cancelled with esc, and its
	// result is a notice
	w, _ = f.press(w, "p")
	w, cmd := w.Update(form.SubmittedMsg{ID: previewID, Values: root})
	assert.Equal(t, opPreview, w.(Model).busy)
	assert.Contains(t, f.view(w), "Preview the certificate: in progress. esc cancels.")
	assert.Equal(t, []string{"esc"}, helps(w.(Model).Keys()))
	var op kit.Operation
	for _, msg := range tuitest.Run(cmd) {
		if start, ok := msg.(kit.StartOperationMsg); ok {
			op = start.Operation
		}
	}
	require.NotNil(t, op.Failed)
	assert.Equal(t, opPreview, op.Title)
	w, _ = w.Update(tuitest.Key("x"))
	w, msgs := screentest.Drive(t, w, tuitest.Key("esc"))
	require.Len(t, msgs, 1)
	assert.IsType(t, kit.CancelOperationMsg{}, msgs[0])
	w, msgs = screentest.Drive(t, w, op.Failed(errors.New("cancelled")))
	texts, failed = screentest.Notices(msgs)
	assert.True(t, failed)
	assert.Equal(t, []string{"cancelled"}, texts)
	assert.Empty(t, w.(Model).busy)
	assert.Equal(t, stageFile, w.(Model).stage)

	// a form that is not the one that is shown is not taken
	w, _ = screentest.Drive(t, w, form.SubmittedMsg{ID: previewID, Values: root}, form.CancelledMsg{ID: previewID})
	assert.Equal(t, stageFile, w.(Model).stage)
}

func TestReadOnly(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.opts.Editor = "vi"
	f.opts.ReadOnly = func(path string) string {
		if filepath.Base(path) == serverFile {
			return "the session root-2026 was started with it\x1b[2J"
		}
		return ""
	}
	w := f.opened(serverFile)
	f.golden("read-only", w)
	assert.NotContains(t, w.View(f.size.Width, f.size.Height), "\x1b[2J")

	for _, name := range []string{"e", "t", "ctrl+e", "s"} {
		var texts []string
		w, texts = f.press(w, name)
		require.Len(t, texts, 1, name)
		assert.Contains(t, texts[0], `the session root-2026 was started with it\x1b[2J`, name)
		assert.Contains(t, texts[0], "the file is not changed here", name)
		assert.Equal(t, stageFile, w.(Model).stage, name)
	}
	assert.Empty(t, f.ran)
	assert.False(t, w.(Model).changed())
	assert.Equal(t, serverText, f.text(serverFile))
	assert.NoFileExists(t, f.path(serverFile+pkiconf.BackupSuffix))

	// it is looked at and previewed as another
	w, _ = f.press(w, "down", "u", "p")
	assert.Equal(t, stageForm, w.(Model).stage)

	// another file of the folder is changed
	w = f.opened(rootFile)
	assert.NotContains(t, f.view(w), "read-only")
	w, texts := f.press(w, "t")
	assert.Empty(t, texts)
	assert.Equal(t, stageSource, w.(Model).stage)
}

// TestHostile draws a file whose name and content would repaint the
// screen: both come out escaped.
func TestHostile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	name := "evil\x1b[31m\U0000202e.yaml"
	f.write(name, hostileText)
	w := f.opened(name)
	for _, raw := range []string{
		w.View(f.size.Width, f.size.Height),
		f.workspace().View(f.size.Width, f.size.Height),
	} {
		assert.NotContains(t, raw, "\x1b[31m")
		assert.NotContains(t, raw, "\x1b[2J")
		assert.NotContains(t, raw, "\x07")
		assert.NotContains(t, raw, "\U0000202e")
	}
	f.golden("hostile", w)

	// the difference of a save and the list of profiles are escaped too
	m := w.(Model)
	m.edited = pkiconf.NewContent(m.path, m.disk, []byte("a: \x1b[2J\n"))
	m.stage = stageSave
	raw := m.View(f.size.Width, f.size.Height)
	assert.NotContains(t, raw, "\x1b[2J")
	assert.Contains(t, raw, `\x1b[2J`)
	m.names, m.stage = []string{"p\x1b[2J"}, stageProfile
	raw = m.View(f.size.Width, f.size.Height)
	assert.NotContains(t, raw, "\x1b[2J")
	m.edited, m.stage = nil, stageSave
	assert.NotEmpty(t, m.View(f.size.Width, f.size.Height))
}

func TestLeave(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.opened(serverFile)
	w, _ = f.press(w, "t")
	w = f.typed(w, "#")
	w, _ = f.press(w, "esc")

	// unsaved changes are left with a second esc
	w, texts := f.press(w, "esc")
	assert.Equal(t, []string{unsavedText}, texts)
	assert.Equal(t, stageFile, w.(Model).stage)
	// another key between the two asks again
	w, _ = f.press(w, "down")
	w, texts = f.press(w, "esc")
	assert.Equal(t, []string{unsavedText}, texts)
	w, texts = f.press(w, "esc")
	assert.Empty(t, texts)
	assert.Equal(t, stageBrowse, w.(Model).stage)
	assert.Equal(t, serverText, f.text(serverFile))

	// the file is opened again as it is on the disk
	w, _ = screentest.Drive(t, w, kit.PickedMsg{ID: browseID, Path: f.path(serverFile)})
	assert.False(t, w.(Model).changed())
}

// handOver returns the message Open gives the workspace, through the root
// model, which opens it.
func handOver(t *testing.T, path string, kind filekind.Kind, line int, use pkiconf.Use) tea.Msg {
	t.Helper()
	msgs := tuitest.Run(Open(path, kind, line, use))
	require.Len(t, msgs, 1)
	show, ok := msgs[0].(kit.ShowMsg)
	require.True(t, ok, "%T", msgs[0])
	assert.Equal(t, title, show.Title)
	return show.Msg
}

// A file that another workspace hands over is opened with what its
// certificate is for and the finding of its line chosen. What the operator
// has open is not dropped for it.
func TestOpen(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.workspace()

	w, msgs := screentest.Drive(t, w, handOver(t, f.path(serverFile), filekind.CSRProfile, 5, pkiconf.UseRoot))
	texts, failed := screentest.Notices(msgs)
	require.False(t, failed, texts)
	m := w.(Model)
	require.Equal(t, stageFile, m.stage)
	assert.Equal(t, f.path(serverFile), m.path)
	assert.Equal(t, pkiconf.UseRoot, m.use)
	view := f.view(w)
	assert.Contains(t, view, "checked as the profile of a root")
	assert.Contains(t, view, ">   5     O: Example", "the finding of the line is chosen")

	// a line without a finding is shown
	w, _ = screentest.Drive(t, w, handOver(t, f.path(configFile), filekind.CAConfig, 30, pkiconf.UseUnknown))
	m = w.(Model)
	assert.Equal(t, filekind.CAConfig, m.kind)
	assert.Zero(t, m.cursor)
	assert.Positive(t, m.top)
	assert.Contains(t, f.view(w), ">  30 ", "the line that was asked for is marked")
	w, _ = f.press(w, "down")
	assert.NotContains(t, f.view(w), ">  30 ", "a finding is chosen")

	// a file that cannot be read is said, and the open one stays as it was
	w, msgs = screentest.Drive(t, w, handOver(t, f.path("missing.yaml"), filekind.CSRProfile, 0, pkiconf.UseCA))
	_, failed = screentest.Notices(msgs)
	assert.True(t, failed)
	assert.Equal(t, f.path(configFile), w.(Model).path)
	assert.Equal(t, pkiconf.UseUnknown, w.(Model).use)

	// changes that are not saved are not dropped
	w = f.opened(serverFile)
	w, _ = f.press(w, "t")
	w = f.typed(w, "#")
	w, msgs = screentest.Drive(t, w, handOver(t, f.path(rootFile), filekind.CSRProfile, 0, pkiconf.UseRoot))
	texts, _ = screentest.Notices(msgs)
	assert.Equal(t, []string{openFormText}, texts)
	assert.Equal(t, stageSource, w.(Model).stage)
	w, _ = f.press(w, "esc")
	w, msgs = screentest.Drive(t, w, handOver(t, f.path(rootFile), filekind.CSRProfile, 0, pkiconf.UseRoot))
	texts, _ = screentest.Notices(msgs)
	assert.Equal(t, []string{unsavedOtherText}, texts)
	assert.Equal(t, f.path(serverFile), w.(Model).path)

	// nor is a read
	w = f.workspace()
	w, _ = w.Update(kit.PickedMsg{ID: browseID, Path: f.path(serverFile)})
	require.True(t, w.(Model).reading)
	_, cmd := w.Update(handOver(t, f.path(rootFile), filekind.CSRProfile, 0, pkiconf.UseRoot))
	texts, _ = screentest.Notices(tuitest.Run(cmd))
	assert.Equal(t, []string{busyText}, texts)
}

// The kind of a file is asked for only when nothing tells it: a CA
// configuration is not checked as a CSR profile, whose check finds no key of
// it known.
func TestKind(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	const unknown = `unknown key "profiles"`

	w := f.opened(configFile)
	before := f.view(w)
	assert.NotContains(t, helps(w.(Model).Keys()), "k")
	w, _ = f.press(w, "k")
	assert.Equal(t, filekind.CAConfig, w.(Model).kind)
	assert.Equal(t, before, f.view(w), "k changes nothing")
	assert.NotContains(t, f.view(w), unknown)

	// the kind of a file the content does not tell is said by the operator
	f.write(serverFile, "bogus: 1\n")
	w = f.opened(serverFile)
	assert.Contains(t, helps(w.(Model).Keys()), "k")
	w, _ = f.press(w, "k")
	view := f.view(w)
	assert.Contains(t, view, "CA configuration")
	assert.NotContains(t, view, "checked as the profile of")
	assert.NotContains(t, helps(w.(Model).Keys()), "u")
	w, _ = f.press(w, "u")
	assert.Equal(t, pkiconf.UseUnknown, w.(Model).use)
	w, _ = f.press(w, "r")
	assert.Equal(t, filekind.CAConfig, w.(Model).kind, "read again, it is what the operator said")
	w, _ = f.press(w, "k")
	assert.Equal(t, filekind.CSRProfile, w.(Model).kind)

	// the content of a broken file does not tell its kind: the one another
	// workspace names is kept, also when the file is read again
	f.write(configFile, "profiles: [\n")
	for _, keys := range [][]string{{}, {"k"}, {"r"}} {
		w, _ = screentest.Drive(t, f.workspace(), handOver(t, f.path(configFile), filekind.CAConfig, 0, pkiconf.UseUnknown))
		w, _ = f.press(w, keys...)
		m := w.(Model)
		assert.Equal(t, filekind.CAConfig, m.kind, keys)
		assert.True(t, m.checked.findings.HasErrors(), keys)
		assert.NotContains(t, f.view(w), unknown, keys)
		assert.NotContains(t, helps(m.Keys()), "k", keys)
	}

	// what the content tells is the kind
	f.write(configFile, f.text(rootFile))
	w, _ = f.press(w, "r")
	assert.Equal(t, filekind.CSRProfile, w.(Model).kind)
}

// The profile whose line another workspace asks for is the one e offers
// first.
func TestOpenProfile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	report, err := pkiconf.LintCAConfig(f.path(configFile), pkiconf.CAOptions{})
	require.NoError(t, err)
	require.Greater(t, len(report.Profiles), 1)
	last := report.Profiles[len(report.Profiles)-1]
	w, _ := screentest.Drive(t, f.workspace(), handOver(t, f.path(configFile), filekind.CAConfig, last.Line, pkiconf.UseUnknown))
	w, _ = f.press(w, "e")
	assert.Contains(t, f.view(w), " > "+last.Name)
}

// TestLate gives the workspace results of commands it does not wait for
// any more: nothing changes.
func TestLate(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.opened(serverFile)
	before := f.view(w)
	late := -1
	edited := pkiconf.NewContent(f.path(serverFile), []byte(serverText), []byte("x: y\n"))
	w, msgs := screentest.Drive(t, w,
		openedMsg{seq: late, path: f.path(rootFile), data: []byte("x")},
		checkedMsg{seq: late},
		editedMsg{seq: late, edited: edited},
		returnedMsg{seq: late, data: []byte("x")},
		diffMsg{seq: late, edited: edited},
		writtenMsg{seq: late, content: []byte("x")},
		previewedMsg{seq: late, text: "x"},
		tea.PasteMsg{Content: "x"},
		savedMsg{},
	)
	assert.Empty(t, msgs)
	assert.Equal(t, before, f.view(w))
	assert.Equal(t, serverText, string(w.(Model).content))

	// an edit that failed is said
	w, msgs = screentest.Drive(t, w, editedMsg{seq: w.(Model).seq, err: pkiconf.ErrEdit})
	_, failed := screentest.Notices(msgs)
	assert.True(t, failed)

	// keys wait while a file is read or changed
	m := w.(Model)
	m.reading = true
	assert.Empty(t, m.Keys())
	w, _ = f.press(m, "t", "e", "esc")
	assert.Equal(t, stageFile, w.(Model).stage)

	// that the state is not saved is said once
	w, msgs = screentest.Drive(t, w, savedMsg{err: errors.New("no space")}, savedMsg{err: errors.New("no space")})
	texts, failed := screentest.Notices(msgs)
	assert.True(t, failed)
	assert.Len(t, texts, 1)
}

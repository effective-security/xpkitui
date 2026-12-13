package inspect

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkitest"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// The sizes the workspace is drawn at: the bodies of the two screens of
// the tests, and one that is wide, so that no path of a temporary folder
// is cut.
var (
	small = tea.WindowSizeMsg{Width: 78, Height: 19}
	large = tea.WindowSizeMsg{Width: 118, Height: 35}
	wide  = tea.WindowSizeMsg{Width: 170, Height: 30}
)

// The names of the files of the folder of a test.
const (
	chainFile = "chain.pem"
	leafFile  = "leaf.pem"
	caFile    = "ca.pem"
	rootsFile = "roots.pem"
	csrFile   = "request.csr"
	crlFile   = "ca.crl"
	ocspFile  = "leaf.ocsp"
	keyFile   = "plain.key"
	noteFile  = "notes.txt"
	// otherFile has the root of another PKI, when a test writes it.
	otherFile = "other.pem"
)

// revokedSerial is the serial number the CRL of the folder has.
const revokedSerial = 4711

// What differs from run to run in a view: the identifiers of the keys,
// the serial numbers and the times of a certificate, a CRL and a response,
// and the names of files that are made of an identifier.
var (
	varying = regexp.MustCompile(`\b(SKID|IKID|Serial|Issued|Expires|Updated|Responder key hash): [^\n|]*`)
	entry   = regexp.MustCompile(`(- \d+ \| )[^\n]*`)
	hexID   = regexp.MustCompile(`\b[0-9a-f]{40}\b`)
	spaces  = regexp.MustCompile(`(?m) +$`)
	// the year a certificate of the folder expires in, in its listing
	expiry = regexp.MustCompile(`expires [0-9~-]+`)
	// the folder of a test has a name of another length in every run:
	// what is drawn next to it does not start in the same column
	beside = regexp.MustCompile(`(<dir>\S*) +`)
)

// fixture is a workspace over a folder with one file of every kind.
type fixture struct {
	t      *testing.T
	world  *pkitest.World
	dir    string
	out    string
	store  *state.Store
	runner *ops.Runner
	size   tea.WindowSizeMsg
}

// write puts a file into the folder of the fixture and returns its path.
func (f *fixture) write(name string, data []byte) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	require.NoError(f.t, os.WriteFile(path, data, 0o600))
	return path
}

// path is the path of a file of the folder.
func (f *fixture) path(name string) string {
	return filepath.Join(f.dir, name)
}

func newFixture(t *testing.T, size tea.WindowSizeMsg) *fixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	f := &fixture{
		t:      t,
		world:  pkitest.New(t),
		dir:    filepath.Join(base, "pki"),
		out:    filepath.Join(base, "out"),
		store:  state.New(filepath.Join(base, state.FileName)),
		runner: ops.New(nil, ops.Options{}),
		size:   size,
	}
	require.NoError(t, os.Mkdir(f.dir, 0o700))
	require.NoError(t, os.Mkdir(f.out, 0o700))
	w := f.world
	f.write(chainFile, pkitest.PEM(w.Leaf, w.CA, w.Root))
	f.write(leafFile, pkitest.PEM(w.Leaf))
	f.write(caFile, pkitest.PEM(w.CA))
	f.write(rootsFile, pkitest.PEM(w.Root))
	f.write(csrFile, pkitest.RequestPEM(pkitest.Request(t)))
	f.write(ocspFile, w.OCSP(t))
	f.write(noteFile, []byte("not a certificate\n"))
	w.Revoked.Store(bigInt(revokedSerial))
	f.write(crlFile, w.CRL(t))
	w.Revoked.Store(nil)
	plain, err := testca.GenerateECDSAKeyInPEM(rand.Reader, elliptic.P256())
	require.NoError(t, err)
	f.write(keyFile, plain)
	return f
}

// workspace returns the workspace at the size of the fixture, shown: its
// browser has listed the folder.
func (f *fixture) workspace() kit.Workspace {
	f.t.Helper()
	m := New(kit.NewTheme(false), Options{
		Store:  f.store,
		Runner: f.runner,
		Dir:    f.dir,
	})
	w, _ := screentest.Drive(f.t, m, f.size, kit.ShownMsg{})
	return w
}

// opened returns the workspace with the view of a file of the folder.
func (f *fixture) opened(name string) kit.Workspace {
	f.t.Helper()
	w, msgs := screentest.Drive(f.t, f.workspace(), kit.PickedMsg{ID: browseID, Path: f.path(name)})
	texts, failed := screentest.Notices(msgs)
	require.False(f.t, failed, texts)
	require.Equal(f.t, stageView, w.(Model).stage)
	return w
}

// scrub returns a text without what differs from run to run.
func (f *fixture) scrub(text string) string {
	text = strings.ReplaceAll(text, f.world.Server.URL, "http://ca.test")
	text = strings.ReplaceAll(text, f.dir, "<dir>")
	text = strings.ReplaceAll(text, f.out, "<out>")
	text = varying.ReplaceAllString(text, "$1: ...")
	text = entry.ReplaceAllString(text, "$1...")
	text = hexID.ReplaceAllString(text, "<id>")
	text = expiry.ReplaceAllString(text, "expires ...")
	text = beside.ReplaceAllString(text, "$1 ")
	return spaces.ReplaceAllString(text, "")
}

// view is the workspace as the operator reads it, without what differs
// from run to run.
func (f *fixture) view(w kit.Workspace) string {
	return f.scrub(tuitest.Plain(w.View(f.size.Width, f.size.Height)))
}

// press gives keys to the workspace and returns it with the notices that
// followed.
func (f *fixture) press(w kit.Workspace, names ...string) (kit.Workspace, []string) {
	f.t.Helper()
	w, msgs := screentest.Drive(f.t, w, screentest.Keys(names...)...)
	texts, _ := screentest.Notices(msgs)
	return w, texts
}

// one runs a command that returns one message at once, and returns the
// message.
func one(t *testing.T, cmd tea.Cmd) tea.Msg {
	t.Helper()
	msgs := tuitest.Run(cmd)
	require.Len(t, msgs, 1)
	return msgs[0]
}

// read runs the command that reads a file to its end, however long it
// takes, and returns its message. The driver of the tests takes a command
// that is slow for a timer and drops it; printing every extension of a
// chain is slow enough for that under the race detector on a busy machine.
func read(t *testing.T, cmd tea.Cmd) tea.Msg {
	t.Helper()
	require.NotNil(t, cmd)
	msg := cmd()
	_, batch := msg.(tea.BatchMsg)
	require.False(t, batch, "the read is one command")
	return msg
}

// again presses a key that reads the file of the view again, and waits
// for the read.
func (f *fixture) again(w kit.Workspace, name string) kit.Workspace {
	f.t.Helper()
	w, cmd := w.Update(tuitest.Key(name))
	w, _ = screentest.Drive(f.t, w, read(f.t, cmd))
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
// page, and confirms it there. A form that cannot be confirmed, because a
// value is refused or a file is missing, is left as it is.
func (f *fixture) confirm(w kit.Workspace) (kit.Workspace, []string) {
	f.t.Helper()
	for range 12 {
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

// pick gives the form that is shown the file or folder of a field, as its
// browser does.
func (f *fixture) pick(w kit.Workspace, field, path string) kit.Workspace {
	f.t.Helper()
	m := w.(Model)
	require.Equal(f.t, stageForm, m.stage)
	w, _ = f.press(w, "enter")
	w, _ = screentest.Drive(f.t, w, kit.PickedMsg{ID: m.formID + "/" + field, Path: path})
	return w
}

func TestBrowse(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	var w kit.Workspace = New(kit.NewTheme(false), Options{Store: f.store, Runner: f.runner, Dir: f.dir})
	assert.Equal(t, "Inspect", w.Title())
	assert.Nil(t, w.Init())
	// no folder is read before the workspace is shown
	w, _ = screentest.Drive(t, w, f.size)
	assert.Contains(t, f.view(w), "The folder is read when the workspace is shown.")
	assert.Empty(t, w.Keys())
	assert.False(t, w.(Model).started)

	w, _ = screentest.Drive(t, w, kit.ShownMsg{})
	assert.Equal(t, []string{"enter", "p", "g", "left", "/", ".", "up/down"}, helps(w.Keys()))
	// what the workspace shows has a mark; a key and a text have none
	view := f.view(w)
	for _, name := range []string{chainFile, leafFile, caFile, rootsFile, csrFile, crlFile, ocspFile} {
		assert.Regexp(t, `\* `+regexp.QuoteMeta(name), view)
	}
	assert.Regexp(t, `  `+regexp.QuoteMeta(keyFile)+` +PLAIN KEY`, view)
	assert.NotRegexp(t, `\* `+regexp.QuoteMeta(noteFile), view)

	// the preview shows the file under the cursor as its view does
	for w.(Model).preview.path != f.path(chainFile) {
		w, _ = f.press(w, "down")
	}
	tuitest.Golden(t, "browse", f.view(w))
	assert.Contains(t, f.view(w), "Subject: CN=server.example.com")

	// a key is not read for the preview, and not shown
	for w.(Model).preview.path != f.path(keyFile) {
		w, _ = f.press(w, "down")
	}
	assert.Contains(t, f.view(w), "A key is not shown.")
	assert.NotContains(t, f.view(w), "BEGIN")
	w, _ = f.press(w, "enter")
	assert.Equal(t, stageBrowse, w.(Model).stage)
	assert.Contains(t, f.view(w), "This file is not what is asked for.")

	// esc does not leave the folder, and showing the workspace again
	// reads nothing
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageBrowse, w.(Model).stage)
	again, cmd := w.Update(kit.ShownMsg{})
	assert.Nil(t, cmd)
	assert.Equal(t, w.(Model).browser.Dir(), again.(Model).browser.Dir())

	// enter opens the file under the cursor
	for w.(Model).preview.path != f.path(csrFile) {
		w, _ = f.press(w, "down")
	}
	w, texts := f.press(w, "enter")
	assert.Empty(t, texts)
	assert.Equal(t, stageView, w.(Model).stage)
	assert.Contains(t, f.view(w), "Certificate request  <dir>/"+csrFile)
	// the file and its folder are remembered
	assert.Equal(t, []string{f.path(csrFile)}, f.store.Recent(state.KindRequest))
	assert.Equal(t, f.dir, f.store.Folder(state.KindFolder))
	reloaded, err := state.Load(f.store.Path())
	require.NoError(t, err)
	assert.Equal(t, f.dir, reloaded.Folder(state.KindFolder))
}

// On a screen that has no room for it there is no preview, and no file is
// read for one.
func TestBrowseNarrow(t *testing.T) {
	t.Parallel()
	f := newFixture(t, small)
	w := f.workspace()
	w, _ = f.press(w, "down", "down")
	m := w.(Model)
	assert.Empty(t, m.preview.path)
	assert.NotContains(t, f.view(w), "Preview")
	for _, line := range strings.Split(tuitest.Plain(w.View(small.Width, small.Height)), "\n") {
		assert.LessOrEqual(t, len([]rune(line)), small.Width)
	}

	// the preview comes with the room for it
	w, _ = screentest.Drive(t, w, large)
	assert.NotEmpty(t, w.(Model).preview.path)
	assert.Contains(t, tuitest.Plain(w.View(large.Width, large.Height)), "Preview")
}

// The folder the run works in is the one that is looked at.
func TestWorkDir(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	other := filepath.Join(filepath.Dir(f.dir), "out")

	// before the workspace is shown the folder is only kept
	var w kit.Workspace = New(kit.NewTheme(false), Options{Store: f.store, Runner: f.runner})
	w, _ = screentest.Drive(t, w, f.size, kit.WorkDirMsg{Dir: other})
	assert.False(t, w.(Model).started)
	w, _ = screentest.Drive(t, w, kit.ShownMsg{})
	assert.Equal(t, other, w.(Model).browser.Dir())

	// afterwards the browser goes there, also under a view
	w, _ = screentest.Drive(t, w, kit.WorkDirMsg{Dir: f.dir})
	assert.Equal(t, f.dir, w.(Model).browser.Dir())
	w, _ = screentest.Drive(t, w, kit.PickedMsg{ID: browseID, Path: f.path(chainFile)})
	require.Equal(t, stageView, w.(Model).stage)
	w, _ = screentest.Drive(t, w, kit.WorkDirMsg{Dir: other})
	assert.Equal(t, stageView, w.(Model).stage)
	assert.Equal(t, other, w.(Model).browser.Dir(), "the listing arrives while the view is shown")
	// the same folder, and none, change nothing
	_, cmd := w.Update(kit.WorkDirMsg{Dir: other})
	assert.Nil(t, cmd)
	_, cmd = w.Update(kit.WorkDirMsg{})
	assert.Nil(t, cmd)

	// without a folder of the run the browser starts where a file was
	// opened last
	f.store.SetFolder(state.KindFolder, f.dir)
	w = New(kit.NewTheme(false), Options{Store: f.store, Runner: f.runner})
	w, _ = screentest.Drive(t, w, f.size, kit.ShownMsg{})
	assert.Equal(t, f.dir, w.(Model).browser.Dir())
}

func TestPaste(t *testing.T) {
	t.Parallel()
	f := newFixture(t, small)
	w := f.workspace()
	chain := string(pkitest.PEM(f.world.Leaf, f.world.CA, f.world.Root))

	w, _ = f.press(w, "p")
	assert.Equal(t, stagePaste, w.(Model).stage)
	assert.True(t, w.(kit.Typist).Typing(), "a digit does not open another workspace while a text is waited for")
	assert.Equal(t, []string{"esc"}, helps(w.Keys()))
	tuitest.Golden(t, "paste", f.view(w))
	// a key is not what is waited for
	w, texts := f.press(w, "x", "enter", "1")
	assert.Empty(t, texts)
	assert.Equal(t, stagePaste, w.(Model).stage)

	w, msgs := screentest.Drive(t, w, tea.PasteMsg{Content: chain})
	texts, _ = screentest.Notices(msgs)
	assert.Empty(t, texts)
	require.Equal(t, stageView, w.(Model).stage)
	tuitest.Golden(t, "certificates_small", f.view(w))
	// nothing of a paste is remembered
	assert.Empty(t, f.store.Recent(state.KindCertificate))
	assert.Empty(t, f.store.Folder(state.KindFolder))

	// esc goes back to the folder, and the text is dropped
	w, _ = f.press(w, "esc")
	m := w.(Model)
	assert.Equal(t, stageBrowse, m.stage)
	assert.Empty(t, m.input.Text)
	assert.Nil(t, m.result)

	// a text is taken in the folder as well
	w, _ = screentest.Drive(t, w, tea.PasteMsg{Content: chain})
	assert.Equal(t, stageView, w.(Model).stage)
	w, _ = f.press(w, "esc")

	// a terminal gives the lines of a paste with carriage returns
	for _, end := range []string{"\r", "\r\n"} {
		w, msgs = screentest.Drive(t, w, tea.PasteMsg{Content: strings.ReplaceAll(chain, "\n", end)})
		texts, _ = screentest.Notices(msgs)
		assert.Empty(t, texts)
		require.Equal(t, stageView, w.(Model).stage)
		assert.Contains(t, f.view(w), "3 certificates.")
		w, _ = f.press(w, "esc")
	}

	// but not while a location is typed: it is pasted into its line
	w, _ = f.press(w, "g")
	w, _ = screentest.Drive(t, w, tea.PasteMsg{Content: chain})
	assert.Equal(t, stageBrowse, w.(Model).stage)
	w, _ = f.press(w, "esc")

	// an empty text is nothing
	w, msgs = screentest.Drive(t, w, tea.PasteMsg{Content: " \n"})
	assert.Empty(t, msgs)
	assert.Equal(t, stageBrowse, w.(Model).stage)

	// a text that is too long is a file
	w, msgs = screentest.Drive(t, w, tea.PasteMsg{Content: strings.Repeat("a", maxPaste+1)})
	texts, failed := screentest.Notices(msgs)
	assert.True(t, failed)
	assert.Equal(t, []string{pasteTooLarge}, texts)
	assert.Equal(t, stageBrowse, w.(Model).stage)

	// what is not one of the four kinds
	w, msgs = screentest.Drive(t, w, tea.PasteMsg{Content: "just words"})
	texts, failed = screentest.Notices(msgs)
	assert.True(t, failed)
	require.Len(t, texts, 1)
	assert.Contains(t, texts[0], "pasted text is not recognized")
	assert.Equal(t, stageBrowse, w.(Model).stage)
}

// A chain on the larger screen: the whole text of a certificate fits.
func TestCertificatesLarge(t *testing.T) {
	t.Parallel()
	f := newFixture(t, large)
	chain := string(pkitest.PEM(f.world.Leaf, f.world.CA, f.world.Root))
	w, _ := screentest.Drive(t, f.workspace(), tea.PasteMsg{Content: chain})
	require.Equal(t, stageView, w.(Model).stage)
	tuitest.Golden(t, "certificates_large", f.view(w))
	lines := strings.Split(tuitest.Plain(w.View(large.Width, large.Height)), "\n")
	assert.LessOrEqual(t, len(lines), large.Height)
}

// A private key that is pasted is not shown, not kept and not repeated in
// the error.
func TestPastedKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t, small)
	plain, err := os.ReadFile(f.path(keyFile))
	require.NoError(t, err)
	body := strings.Split(string(plain), "\n")[1]

	for _, start := range [][]string{nil, {"p"}} {
		w, _ := f.press(f.workspace(), start...)
		w, msgs := screentest.Drive(t, w, tea.PasteMsg{Content: string(plain)})
		texts, failed := screentest.Notices(msgs)
		assert.True(t, failed)
		require.Len(t, texts, 1)
		assert.Contains(t, texts[0], "pasted text is plain key")
		assert.NotContains(t, texts[0], body)
		m := w.(Model)
		assert.NotEqual(t, stageView, m.stage)
		assert.Empty(t, m.input.Text)
		assert.NotContains(t, w.View(small.Width, small.Height), body)
	}
}

func TestCertificates(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.opened(chainFile)
	tuitest.Golden(t, "certificates", f.view(w))
	assert.Equal(t, []string{"v", "c", "o", "s", "f", "x", "left/right", "esc", "/"}, helps(w.Keys()))
	assert.Equal(t, []string{f.path(chainFile)}, f.store.Recent(state.KindCertificate))

	// the tree has the root first, and the cursor is on the first
	// certificate of the file
	view := f.view(w)
	assert.Contains(t, view, "   O=Example, CN=Test Root  [self-signed]")
	assert.Regexp(t, ` >    \S+ CN=server\.example\.com`, view)
	assert.Contains(t, view, "Subject: CN=server.example.com")
	assert.NotContains(t, view, "Subject: O=Example, CN=Test Root")

	// left moves up the tree, and the text follows
	w, _ = f.press(w, "left")
	assert.Contains(t, f.view(w), "Subject: O=Example, CN=Test CA")
	w, _ = f.press(w, "left")
	view = f.view(w)
	assert.Contains(t, view, " > O=Example, CN=Test Root  [self-signed]")
	assert.Contains(t, view, "Subject: O=Example, CN=Test Root")
	w, _ = f.press(w, "left")
	assert.Equal(t, 0, w.(Model).cursor)
	w, _ = f.press(w, "right", "right", "right")
	assert.Equal(t, 2, w.(Model).cursor)
	w, _ = f.press(w, "left", "left")

	// every extension, and the cursor stays where it is
	w, _ = f.press(w, "right")
	assert.NotContains(t, f.view(w), "Extensions:")
	w = f.again(w, "x")
	view = f.view(w)
	assert.Equal(t, 1, w.(Model).cursor)
	assert.Contains(t, view, "Every extension is shown.")
	w, _ = f.press(w, "/")
	w, _ = screentest.Drive(t, w, tuitest.Text("extensions:")...)
	w, _ = f.press(w, "enter")
	assert.Contains(t, f.view(w), ">Extensions:")
	assert.Contains(t, f.view(w), `Match 1 of 1 for "extensions:".`)
	w = f.again(w, "x")
	assert.NotContains(t, f.view(w), "Every extension is shown.")
	// the file was read again for each, and is remembered once
	assert.Equal(t, []string{f.path(chainFile)}, f.store.Recent(state.KindCertificate))

	// the keys of the search are text while it is typed
	w, _ = f.press(w, "/")
	assert.True(t, w.(kit.Typist).Typing())
	assert.Equal(t, []string{"enter", "esc"}, helps(w.Keys()))
	w, _ = f.press(w, "v", "c", "esc")
	assert.Equal(t, stageView, w.(Model).stage)
	assert.False(t, w.(kit.Typist).Typing())

	// esc leaves the view
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageBrowse, w.(Model).stage)
}

// The filter of a list of certificates: cert info --no-expired and
// --not-after.
func TestFilter(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.opened(chainFile)

	w, _ = f.press(w, "f")
	m := w.(Model)
	require.Equal(t, stageForm, m.stage)
	assert.True(t, w.(kit.Modal).Modal())
	assert.True(t, w.(kit.Typist).Typing())
	assert.Contains(t, f.view(w), "Filter of the certificates")

	// a time that is not one is not taken
	w, _ = screentest.Drive(t, w, tuitest.Text("soon")...)
	w, _ = f.press(w, "enter", "enter")
	assert.Equal(t, stageForm, w.(Model).stage)
	assert.Contains(t, f.view(w), "is a duration such as 720h")
	// back to the fields, and a time of an hour: no certificate of the
	// folder expires that soon
	w, _ = f.press(w, "esc")
	for range "soon" {
		w, _ = f.press(w, "backspace")
	}
	w, _ = screentest.Drive(t, w, tuitest.Text("1h")...)
	w, _ = f.press(w, "enter", "down", "enter")
	assert.Contains(t, f.view(w), "show the certificates")
	w, texts := f.press(w, "enter")
	assert.Empty(t, texts)
	require.Equal(t, stageView, w.(Model).stage)
	view := f.view(w)
	assert.Contains(t, view, "0 of 3 certificates left by the filter: not expired, not valid after 1h from now.")
	assert.NotContains(t, view, "Subject:")
	// a view without a certificate has nothing to validate or to save
	assert.Equal(t, []string{"f", "x", "esc", "/"}, helps(w.Keys()))
	w, texts = f.press(w, "v", "c", "o", "s", "left", "right")
	assert.Empty(t, texts)
	assert.Equal(t, stageView, w.(Model).stage)

	// the form starts with the filter in use; a filter that leaves all
	w, _ = f.press(w, "f")
	assert.Contains(t, f.view(w), "1h")
	w, _ = f.press(w, "backspace", "backspace")
	w, _ = f.confirm(w)
	require.Equal(t, stageView, w.(Model).stage)
	assert.Contains(t, f.view(w), "3 of 3 certificates left by the filter: not expired.")

	// esc leaves a form as it was
	w, _ = f.press(w, "f", "esc")
	assert.Equal(t, stageView, w.(Model).stage)
	assert.True(t, w.(Model).options.current)
}

// A certificate that has expired, or is not valid yet, says so before it
// is read: in the tree, and for a file of one certificate in the state.
func TestExpired(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	now := time.Now()
	issue := func(name string, from, to time.Time) *testca.Entity {
		return f.world.CA.Issue(
			testca.Subject(pkix.Name{CommonName: name}),
			testca.PrivateKey(pkitest.Key(t)),
			testca.NotBefore(from),
			testca.NotAfter(to),
		)
	}
	old := issue("old.example.com", now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	early := issue("early.example.com", now.Add(24*time.Hour), now.Add(48*time.Hour))
	f.write("old.pem", pkitest.PEM(old))
	f.write("early.pem", pkitest.PEM(early))
	f.write("all.pem", pkitest.PEM(old, early, f.world.CA, f.world.Root))

	w := f.opened("old.pem")
	assert.Contains(t, f.view(w), "1 certificate. The certificate has EXPIRED.")
	w = f.opened("early.pem")
	assert.Contains(t, f.view(w), "1 certificate. The certificate is NOT VALID YET.")

	w = f.opened("all.pem")
	view := f.view(w)
	assert.Contains(t, view, "4 certificates.")
	assert.Contains(t, view, "CN=old.example.com  [expired]")
	assert.Contains(t, view, "CN=early.example.com  [not valid yet]")
	assert.NotContains(t, view, "EXPIRED")

	// the filter leaves the expired one out, and the tree is built of
	// what is left
	w, _ = f.press(w, "f", "tab", "down", "enter")
	w, _ = f.confirm(w)
	require.Equal(t, stageView, w.(Model).stage)
	view = f.view(w)
	assert.Contains(t, view, "3 of 4 certificates left by the filter: not expired.")
	assert.NotContains(t, view, "old.example.com")
	assert.Contains(t, view, "CN=early.example.com  [not valid yet]")
	// a certificate that is left out is not validated either
	c, ok := w.(Model).selected()
	require.True(t, ok)
	assert.Equal(t, "CN=early.example.com", c.Subject)
}

func TestRequest(t *testing.T) {
	t.Parallel()
	f := newFixture(t, small)
	w := f.workspace()
	csr, err := os.ReadFile(f.path(csrFile))
	require.NoError(t, err)
	w, _ = screentest.Drive(t, w, tea.PasteMsg{Content: string(csr)})
	require.Equal(t, stageView, w.(Model).stage)
	tuitest.Golden(t, "request_small", f.view(w))
	assert.Equal(t, []string{"esc", "/"}, helps(w.Keys()))
	// the keys of a certificate do nothing here
	w, texts := f.press(w, "v", "c", "o", "s", "f", "x", "i")
	assert.Empty(t, texts)
	assert.Equal(t, stageView, w.(Model).stage)

	// a request that was changed after it was signed
	block, _ := pem.Decode(csr)
	changed := []byte(strings.Replace(string(block.Bytes), "requested", "requestee", 1))
	w, _ = f.press(w, "esc")
	w, _ = screentest.Drive(t, w, tea.PasteMsg{Content: string(pkitest.RequestPEM(changed))})
	require.Equal(t, stageView, w.(Model).stage)
	assert.Contains(t, f.view(w), "The signature is NOT the one of the key of the request")
}

func TestCRL(t *testing.T) {
	t.Parallel()
	f := newFixture(t, large)
	w := f.opened(crlFile)
	view := f.view(w)
	assert.Contains(t, view, "CRL  ")
	assert.Contains(t, view, "1 revoked certificate. The signature is not checked: this view has no issuer.")
	assert.Contains(t, view, "Issuer: CN=Test CA,O=Example")
	assert.Contains(t, view, "- 4711 | ...")
	assert.Equal(t, []string{f.path(crlFile)}, f.store.Recent(state.KindCRL))

	// at the size of the smallest screen, from a paste
	f.size = small
	w = f.workspace()
	der, err := os.ReadFile(f.path(crlFile))
	require.NoError(t, err)
	w, _ = screentest.Drive(t, w, tea.PasteMsg{Content: string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))})
	require.Equal(t, stageView, w.(Model).stage)
	tuitest.Golden(t, "crl_small", f.view(w))
}

func TestOCSP(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.opened(ocspFile)
	view := f.view(w)
	assert.Contains(t, view, "OCSP response  <dir>/"+ocspFile)
	assert.Contains(t, view, "Not verified: i picks the certificate of the issuer.")
	assert.Contains(t, view, "Status: good")
	assert.Equal(t, []string{"i", "esc", "/"}, helps(w.Keys())[:3])

	// the issuer is picked in a form; without one the form does not end
	w, _ = f.press(w, "i")
	require.Equal(t, stageForm, w.(Model).stage)
	assert.Contains(t, f.view(w), "Verify the OCSP response")
	w, _ = f.press(w, "tab")
	assert.Contains(t, f.view(w), "the certificate of the issuer is required")

	// the browser of the field starts in the folder of the response
	w, _ = f.press(w, "enter")
	assert.Contains(t, f.view(w), "Pick the certificate of the issuer")
	assert.Contains(t, f.view(w), "<dir>")
	w, _ = f.press(w, "esc")
	w = f.pick(w, fieldIssuer, f.path(caFile))
	w, texts := f.confirm(w)
	assert.Empty(t, texts)
	require.Equal(t, stageView, w.(Model).stage)
	tuitest.Golden(t, "ocsp", f.view(w))
	assert.Contains(t, f.view(w), "Verified: signed by, or for, O=Example, CN=Test CA.")

	// another certificate: the response is shown, and what is wrong
	w, _ = f.press(w, "i")
	assert.Contains(t, f.view(w), caFile, "the form starts with the issuer in use")
	w = f.pick(w, fieldIssuer, f.path(rootsFile))
	w, _ = f.confirm(w)
	require.Equal(t, stageView, w.(Model).stage)
	view = f.view(w)
	assert.Contains(t, view, "NOT verified with O=Example, CN=Test Root:")
	assert.Contains(t, view, "Status: good")

	// a file that is gone: the view stays as it is, with its issuer
	require.NoError(t, os.Remove(f.path(rootsFile)))
	w, _ = f.press(w, "i")
	w, _ = f.confirm(w)
	// the review page does not confirm a file that is missing
	require.Equal(t, stageForm, w.(Model).stage)
	assert.Contains(t, f.view(w), "A file or folder is missing.")
	w, _ = f.press(w, "enter", "esc", "esc")
	assert.Equal(t, stageView, w.(Model).stage)
	assert.Contains(t, f.view(w), "NOT verified with O=Example, CN=Test Root:")
}

// A file that cannot be shown leaves the folder on the screen, with the
// reason in the footer.
func TestOpenFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.workspace()
	for _, name := range []string{keyFile, noteFile, "none.pem"} {
		var msgs []tea.Msg
		w, msgs = screentest.Drive(t, w, kit.PickedMsg{ID: browseID, Path: f.path(name)})
		texts, failed := screentest.Notices(msgs)
		assert.True(t, failed, name)
		require.Len(t, texts, 1, name)
		assert.Equal(t, stageBrowse, w.(Model).stage, name)
		assert.Empty(t, w.(Model).input.Path, name)
	}
	// the pick of another browser is not taken
	w, msgs := screentest.Drive(t, w, kit.PickedMsg{ID: "other", Path: f.path(chainFile)})
	assert.Empty(t, msgs)
	assert.Equal(t, stageBrowse, w.(Model).stage)
}

// A read that was left is not shown when it ends, and a key typed while a
// file is read does nothing.
func TestReading(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.workspace()

	w, cmd := w.Update(kit.PickedMsg{ID: browseID, Path: f.path(chainFile)})
	require.NotNil(t, cmd)
	assert.True(t, w.(Model).reading)
	assert.Equal(t, []string{"esc"}, helps(w.Keys()))
	assert.Contains(t, f.view(w), "Reading. esc goes back.")
	// a second pick, a key and a paste wait for the read
	again, none := w.Update(kit.PickedMsg{ID: browseID, Path: f.path(csrFile)})
	assert.Nil(t, none)
	assert.Equal(t, w.(Model).seq, again.(Model).seq)
	again, none = w.Update(tuitest.Key("down"))
	assert.Nil(t, none)
	assert.Equal(t, w.View(wide.Width, wide.Height), again.View(wide.Width, wide.Height))
	_, none = w.Update(tea.PasteMsg{Content: "x"})
	assert.Nil(t, none)

	// esc leaves the read; its result is late
	left, _ := w.Update(tuitest.Key("esc"))
	assert.False(t, left.(Model).reading)
	opened := read(t, cmd)
	left, _ = left.Update(opened)
	assert.Equal(t, stageBrowse, left.(Model).stage)

	// without esc it is the view
	w, _ = w.Update(opened)
	assert.Equal(t, stageView, w.(Model).stage)
	assert.False(t, w.(Model).reading)

	// a view that is read again can be left as well
	w, cmd = w.Update(tuitest.Key("x"))
	require.NotNil(t, cmd)
	assert.True(t, w.(Model).reading)
	_, none = w.Update(tuitest.Key("v"))
	assert.Nil(t, none)
	w, _ = w.Update(tuitest.Key("esc"))
	assert.False(t, w.(Model).reading)
	w, _ = w.Update(read(t, cmd))
	assert.False(t, w.(Model).options.extensions, "the result of the read that was left is not taken")

	// the preview of a file the cursor has left is late too
	m := w.(Model)
	late, _ := w.Update(previewMsg{seq: m.preview.seq - 1, path: m.preview.path, lines: []string{"late"}})
	assert.NotContains(t, late.(Model).preview.lines, "late")
	late, _ = w.Update(previewMsg{seq: m.preview.seq, path: "other", lines: []string{"late"}})
	assert.NotContains(t, late.(Model).preview.lines, "late")
}

// The state file that cannot be written is said once.
func TestStateNotSaved(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	f.store = state.New(filepath.Join(f.dir, noteFile, state.FileName))
	w := f.workspace()
	w, msgs := screentest.Drive(t, w, kit.PickedMsg{ID: browseID, Path: f.path(chainFile)})
	texts, failed := screentest.Notices(msgs)
	assert.True(t, failed)
	assert.Len(t, texts, 1)
	assert.Equal(t, stageView, w.(Model).stage)

	w, _ = f.press(w, "esc")
	_, msgs = screentest.Drive(t, w, kit.PickedMsg{ID: browseID, Path: f.path(csrFile)})
	assert.Empty(t, msgs)
}

// bigInt returns a number as a serial number.
func bigInt(n int64) *big.Int {
	return big.NewInt(n)
}

// hostile returns a certificate whose names have escape sequences and
// characters that change the direction of text, with its CA.
func hostile(t *testing.T, w *pkitest.World) []byte {
	t.Helper()
	evil := w.CA.Issue(
		testca.Subject(pkix.Name{
			CommonName:   "evil\x1b[2J\x1b]0;owned\x07\U0000202e",
			Organization: []string{"line\nfeed\ttab"},
		}),
		testca.PrivateKey(pkitest.Key(t)),
		testca.KeyUsage(x509.KeyUsageDigitalSignature),
		testca.CrlDpURL("http://crl.invalid/\x1b[31mred\U0000202e.crl"),
		testca.OCSPServer("http://ocsp.invalid/\x1b[1;1H"),
	)
	return pkitest.PEM(evil, w.CA)
}

// A file that another workspace hands over is opened as a picked one. What
// the operator has open is not dropped for it.
func TestOpen(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	msgs := tuitest.Run(Open(f.path(caFile)))
	require.Len(t, msgs, 1)
	show, ok := msgs[0].(kit.ShowMsg)
	require.True(t, ok, "%T", msgs[0])
	assert.Equal(t, title, show.Title)

	// before the workspace was shown, as the root model gives it: shown,
	// then the file
	m := New(kit.NewTheme(false), Options{
		Store:  f.store,
		Runner: f.runner,
		Dir:    f.dir,
	})
	w, msgs := screentest.Drive(t, m, f.size, kit.ShownMsg{}, show.Msg)
	texts, failed := screentest.Notices(msgs)
	require.False(t, failed, texts)
	assert.Equal(t, stageView, w.(Model).stage)
	assert.Equal(t, f.path(caFile), w.(Model).input.Path)

	// a view is replaced by the file
	w, _ = screentest.Drive(t, w, show.Msg)
	assert.Equal(t, stageView, w.(Model).stage)

	// not while a file is read, an operation runs or a form is open
	for name, busy := range map[string]func(Model) Model{
		"reading": func(m Model) Model { m.reading = true; return m },
		"busy":    func(m Model) Model { m.busy = opValidate; return m },
		"form":    func(m Model) Model { m.stage = stageForm; return m },
		"confirm": func(m Model) Model { m.stage = stageConfirm; return m },
	} {
		before := busy(f.opened(chainFile).(Model))
		after, cmd := before.Update(show.Msg)
		msgs := tuitest.Run(cmd)
		texts, _ := screentest.Notices(msgs)
		assert.Equal(t, []string{busyText}, texts, name)
		assert.Equal(t, f.path(chainFile), after.(Model).input.Path, name)
	}
}

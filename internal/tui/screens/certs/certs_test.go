package certs

import (
	"context"
	"crypto/x509"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/review"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// The size the workspace is drawn at: wide, so that no line with a path
// of a temporary folder is cut or wrapped, whatever the length of the
// path is, and high, so that a page is whole.
const (
	viewWidth  = 200
	viewHeight = 40
)

// The files of the tests, in the folder of a fixture.
const (
	caConfigFile = "ca.yaml"
	rootProfile  = "root_profile.yaml"
	leafProfile  = "server_profile.yaml"
	fileMode     = 0o600
)

// The places of the certificate profiles of caConfigText in the choice of
// a form, which has them in the order of their names.
const (
	profileRoot = iota
	profileServer
)

const caConfigText = `profiles:
  root:
    description: the root of the test hierarchy
    expiry: 43800h
    backdate: 30m
    usages:
      - cert sign
      - crl sign
    ca_constraint:
      is_ca: true
      max_path_len: 1
  server:
    description: a TLS server
    expiry: 2190h
    backdate: 30m
    usages:
      - signing
      - server auth
    allowed_extensions:
      - 1.3.6.1.5.5.7.1.1
      - 2.5.29.17
`

const rootProfileText = `common_name: "Test Root CA"
names:
  - c: US
    o: example.org
key:
  algo: ECDSA
  size: 256
`

const leafProfileText = `san:
  - localhost
  - 127.0.0.1
common_name: localhost
names:
  - c: US
    o: example.org
key:
  algo: ECDSA
  size: 256
`

// What differs from run to run in a view: a time, a digest or the ID of
// a key, the serial number of a certificate.
var (
	timeText   = regexp.MustCompile(`\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC`)
	idText     = regexp.MustCompile(`\b[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\b`)
	hexText    = regexp.MustCompile(`\b[0-9a-f]{16,}\b`)
	serialText = regexp.MustCompile(`Serial(\s+)\S+`)
	// the dates in the text of a certificate, which are in the time of the
	// machine and say how far they are from now
	datedText = regexp.MustCompile(`(Issued|Expires): .*`)
)

// fixture is a workspace over the providers of a manager.
type fixture struct {
	t       *testing.T
	dir     string
	store   *state.Store
	hsm     *providertest.HSM
	manager *provider.Manager
	runner  *ops.Runner
	// replace says that the forms are filled so that a file that exists
	// is replaced.
	replace bool
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	f := &fixture{
		t:     t,
		dir:   dir,
		store: state.New(filepath.Join(dir, "state.yaml")),
		hsm:   &providertest.HSM{},
	}
	f.manager = provider.New(provider.Options{Loaders: f.hsm.Loaders()})
	// the clock of the machine: the library dates a certificate with it
	f.runner = ops.New(f.manager, ops.Options{})
	t.Cleanup(func() { _ = f.manager.Close() })

	f.write(caConfigFile, caConfigText)
	f.write(rootProfile, rootProfileText)
	f.write(leafProfile, leafProfileText)
	f.store.Use(state.KindCAConfig, f.path(caConfigFile))
	f.store.Select(state.KindOutput, f.dir)
	return f
}

// path is the path of a file of the fixture.
func (f *fixture) path(name string) string {
	return filepath.Join(f.dir, name)
}

// write writes a file of the fixture.
func (f *fixture) write(name, text string) {
	f.t.Helper()
	require.NoError(f.t, os.WriteFile(f.path(name), []byte(text), fileMode))
}

// open opens a configuration, as the Providers workspace does.
func (f *fixture) open(src provider.Source) {
	f.t.Helper()
	ctx := context.Background()
	plan, err := f.manager.Inspect(ctx, src)
	require.NoError(f.t, err)
	_, err = f.manager.Open(ctx, plan, plan.Confirm())
	require.NoError(f.t, err)
}

// memory opens the provider that keeps its keys in memory.
func (f *fixture) memory() {
	f.t.Helper()
	f.open(provider.Source{Config: provider.InMemory})
}

// token opens a token that needs no module and no PIN.
func (f *fixture) token() {
	f.t.Helper()
	module, err := providertest.WriteModule(f.dir)
	require.NoError(f.t, err)
	config, err := providertest.WriteConfig(f.dir, module, "ceremony")
	require.NoError(f.t, err)
	f.open(provider.Source{Config: config})
}

// workspace returns the workspace at the size of the tests, told which
// providers are open.
func (f *fixture) workspace() kit.Workspace {
	f.t.Helper()
	m := New(kit.NewTheme(false), Options{
		Store:   f.store,
		Manager: f.manager,
		Runner:  f.runner,
		Dir:     f.dir,
	})
	w, _ := screentest.Drive(f.t, m,
		tea.WindowSizeMsg{Width: viewWidth, Height: viewHeight},
		kit.ProviderMsg{},
		kit.ShownMsg{},
	)
	return w
}

// view is the workspace as the operator reads it, without what differs
// from run to run: the folder of the test, the times, the digests, the
// IDs of the keys and the serial numbers.
func (f *fixture) view(w kit.Workspace) string {
	return f.clean(tuitest.Plain(w.View(viewWidth, viewHeight)))
}

// trimmed returns a text without the spaces at the ends of its lines.
func trimmed(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " ")
	}
	return strings.Join(lines, "\n")
}

// whole is the page of an approval from its first line to its last, as
// the operator reads it who scrolls: without what differs from run to run.
func (f *fixture) whole(w kit.Workspace) string {
	f.t.Helper()
	return f.clean(trimmed(tuitest.Plain(strings.Join(w.(Model).reviewLines(viewWidth), "\n"))))
}

// clean takes out of a text what differs from run to run.
func (f *fixture) clean(text string) string {
	text = strings.ReplaceAll(text, f.dir, "<dir>")
	text = timeText.ReplaceAllString(text, "<time>")
	text = serialText.ReplaceAllString(text, "Serial${1}<serial>")
	text = datedText.ReplaceAllString(text, "${1}: <time>")
	text = idText.ReplaceAllString(text, "<id>")
	text = hexText.ReplaceAllString(text, "<hex>")
	// the lines are shorter now: no space is left at their ends
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " ")
	}
	return strings.Join(lines, "\n")
}

// press gives keys to the workspace, each when the one before has had
// its effect, and returns what the workspace told the root model.
func (f *fixture) press(w kit.Workspace, names ...string) (kit.Workspace, []tea.Msg) {
	f.t.Helper()
	return screentest.Drive(f.t, w, screentest.Keys(names...)...)
}

// typed gives a text to the workspace as key presses.
func (f *fixture) typed(w kit.Workspace, text string) kit.Workspace {
	f.t.Helper()
	w, _ = screentest.Drive(f.t, w, tuitest.Text(text)...)
	return w
}

// line types a text into a field of a form and leaves the field.
func (f *fixture) line(w kit.Workspace, text string) kit.Workspace {
	f.t.Helper()
	w = f.typed(w, text)
	w, _ = f.press(w, "enter")
	return w
}

// choose takes the option at a place of a choice and leaves the field.
func (f *fixture) choose(w kit.Workspace, place int) kit.Workspace {
	f.t.Helper()
	w, _ = f.press(w, "home")
	for range place {
		w, _ = f.press(w, "down")
	}
	w, _ = f.press(w, "enter")
	return w
}

// picked opens the browser of a field, takes the file the cursor is on,
// and leaves the field.
func (f *fixture) picked(w kit.Workspace) kit.Workspace {
	f.t.Helper()
	w, _ = f.press(w, "enter", "enter", "tab")
	return w
}

// kept leaves a field for a file or a folder with the value it has.
func (f *fixture) kept(w kit.Workspace) kit.Workspace {
	f.t.Helper()
	w, _ = f.press(w, "tab")
	return w
}

// output fills the fields of the output files: the folder in use, the
// name, and that a file that exists is kept, or replaced (replace).
func (f *fixture) output(w kit.Workspace, name string) kit.Workspace {
	f.t.Helper()
	w = f.kept(w)
	w = f.line(w, name)
	existing := 0
	if f.replace {
		existing = 1
	}
	return f.choose(w, existing)
}

// submit confirms the review page of a form: the files are read.
func (f *fixture) submit(w kit.Workspace) (kit.Workspace, []tea.Msg) {
	f.t.Helper()
	return f.press(w, "enter")
}

// request fills the form of a new request, up to its review page: the
// profile, the label of the key, the place of its store in the list, and
// the name of the files.
func (f *fixture) request(w kit.Workspace, profile, label string, store int, name string) kit.Workspace {
	f.t.Helper()
	f.store.Use(state.KindCSRProfile, f.path(profile))
	w, _ = f.press(w, "home", "enter")
	require.Equal(f.t, stageForm, stageOf(w))
	w = f.picked(w)
	w = f.line(w, label)
	w = f.choose(w, store)
	return f.output(w, name)
}

// sign fills the form of a signature, up to its review page: the request
// and the certificate of the CA are the files used last, and the key of
// the CA is the one next to its certificate.
func (f *fixture) sign(w kit.Workspace, profile int, san, name string) kit.Workspace {
	f.t.Helper()
	w, _ = f.press(w, "home", "down", "enter")
	require.Equal(f.t, stageForm, stageOf(w))
	// the request, the certificate of the CA, its key
	w = f.kept(w)
	w = f.kept(w)
	w = f.picked(w)
	// the configuration, the profile, the names
	w = f.kept(w)
	w = f.choose(w, profile)
	w = f.line(w, san)
	// the three URLs
	w = f.line(w, "http://ca.example.org/:ISSUER_ID.crt")
	w = f.line(w, "")
	w = f.line(w, "http://ca.example.org/crl")
	// the certificate file with comments
	w = f.choose(w, 1)
	return f.output(w, name)
}

// issue fills the form of Issue, up to its review page. A root signs
// itself; another certificate is signed by the CA whose certificate was
// used last.
func (f *fixture) issue(w kit.Workspace, root bool, csrProfile, label string, store, profile int, name string) kit.Workspace {
	f.t.Helper()
	f.store.Use(state.KindCSRProfile, f.path(csrProfile))
	w, _ = f.press(w, "home", "end", "enter")
	require.Equal(f.t, stageForm, stageOf(w))
	signer := 0
	if root {
		signer = 1
	}
	w = f.choose(w, signer)
	w = f.kept(w)
	w = f.line(w, label)
	w = f.choose(w, store)
	// the configuration, the profile, the names
	w = f.kept(w)
	w = f.choose(w, profile)
	w = f.line(w, "")
	// the certificate of the CA and its key
	if root {
		w = f.kept(w)
		w = f.kept(w)
	} else {
		w = f.kept(w)
		w = f.picked(w)
	}
	w = f.choose(w, 0)
	return f.output(w, name)
}

// hold gives a message to the workspace as press does, but does not run
// the operation the workspace starts: it returns it, so that a test can
// look at the workspace while the operation runs.
func (f *fixture) hold(w kit.Workspace, first tea.Msg) (kit.Workspace, kit.Operation) {
	f.t.Helper()
	var started *kit.Operation
	queue := []tea.Msg{first}
	for len(queue) > 0 && started == nil {
		var cmd tea.Cmd
		w, cmd = w.Update(queue[0])
		queue = queue[1:]
		for _, msg := range tuitest.Run(cmd) {
			if start, ok := msg.(kit.StartOperationMsg); ok {
				started = &start.Operation
				continue
			}
			queue = append(queue, msg)
		}
	}
	require.NotNil(f.t, started, "no operation was started")
	return w, *started
}

// approve types the word and confirms it.
func (f *fixture) approve(w kit.Workspace) (kit.Workspace, []tea.Msg) {
	f.t.Helper()
	require.Equal(f.t, stageApprove, stageOf(w))
	w = f.typed(w, ops.ApprovalWord)
	return f.press(w, "enter")
}

// files returns the names of the files of the fixture that an operation
// writes: the certificates, the requests and the keys.
func (f *fixture) files() []string {
	f.t.Helper()
	entries, err := os.ReadDir(f.dir)
	require.NoError(f.t, err)
	var out []string
	for _, entry := range entries {
		switch filepath.Ext(entry.Name()) {
		case ops.ExtCertificate, ops.ExtRequest, ops.ExtKey:
			out = append(out, entry.Name())
		}
	}
	return out
}

// keys returns the number of keys of the provider in use.
func (f *fixture) keys() int {
	f.t.Helper()
	res, err := f.runner.ListKeys(context.Background(), &ops.ListKeysRequest{AllTypes: true})
	require.NoError(f.t, err)
	return len(res.Keys)
}

// mode returns the mode of a file of the fixture.
func (f *fixture) mode(name string) os.FileMode {
	f.t.Helper()
	stat, err := os.Stat(f.path(name))
	require.NoError(f.t, err)
	return stat.Mode().Perm()
}

// certificate reads a certificate of the fixture.
func (f *fixture) certificate(name string) *x509.Certificate {
	f.t.Helper()
	data, err := os.ReadFile(f.path(name))
	require.NoError(f.t, err)
	crt, err := certutil.ParseFromPEM(data)
	require.NoError(f.t, err)
	return crt
}

func helps(bindings []key.Binding) []string {
	var out []string
	for _, b := range bindings {
		out = append(out, b.Help().Key+" "+b.Help().Desc)
	}
	return out
}

func stageOf(w kit.Workspace) stage {
	return w.(Model).stage
}

// promptOf returns the ID of the prompt of a workspace: the one of the
// review it showed last.
func promptOf(w kit.Workspace) string {
	return w.(Model).prompt.ID()
}

// quiet requires that the workspace told the root model of no problem.
func quiet(t *testing.T, out []tea.Msg) {
	t.Helper()
	notices, failed := screentest.Notices(out)
	assert.Empty(t, notices)
	assert.False(t, failed)
}

func TestMenu(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.workspace()
	assert.Equal(t, title, w.Title())
	assert.Nil(t, w.(Model).Init())
	assert.False(t, w.(kit.Typist).Typing())
	assert.False(t, w.(kit.Modal).Modal())
	assert.Empty(t, w.Keys())

	// without a provider no action is opened, as in Keys
	tuitest.Golden(t, "menu_none", tuitest.Plain(w.View(tuitest.Small.Width, tuitest.Small.Height)))
	w, out := f.press(w, "enter")
	notices, failed := screentest.Notices(out)
	assert.Equal(t, []string{noProviderText}, notices)
	assert.False(t, failed)
	assert.Equal(t, stageMenu, stageOf(w))

	f.memory()
	w, _ = screentest.Drive(t, w, kit.ProviderMsg{})
	assert.Equal(t, []string{"enter open", "up/down move"}, helps(w.Keys()))
	tuitest.Golden(t, "menu", tuitest.Plain(w.View(tuitest.Small.Width, tuitest.Small.Height)))

	// the cursor stays on the list
	w, _ = f.press(w, "up")
	assert.Equal(t, 0, w.(Model).cursor)
	w, _ = f.press(w, "down", "down", "down", "down")
	assert.Equal(t, len(menu)-1, w.(Model).cursor)
	assert.Contains(t, f.view(w), "> Issue a certificate")
	w, _ = f.press(w, "home")
	assert.Equal(t, 0, w.(Model).cursor)
	w, _ = f.press(w, "end")
	assert.Equal(t, len(menu)-1, w.(Model).cursor)

	f.token()
	w, _ = screentest.Drive(t, w, kit.ProviderMsg{})
	w, _ = f.press(w, "home", "down")
	tuitest.Golden(t, "menu_providers", tuitest.Plain(w.View(tuitest.Small.Width, tuitest.Small.Height)))
}

// TestNewRequest creates a key in the provider that keeps its keys in
// memory, and the request the key signs.
func TestNewRequest(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	w := f.workspace()

	w, _ = f.press(w, "enter")
	require.Equal(t, stageForm, stageOf(w))
	assert.True(t, w.(kit.Modal).Modal())
	tuitest.Golden(t, "request_form", f.view(w))
	w, _ = f.press(w, "esc")
	require.Equal(t, stageMenu, stageOf(w))

	w = f.request(w, leafProfile, "server", 0, "server")
	tuitest.Golden(t, "request_form_review", f.view(w))
	w, out := f.submit(w)
	quiet(t, out)
	require.Equal(t, stageApprove, stageOf(w))
	assert.True(t, w.(kit.Typist).Typing())
	assert.False(t, w.(kit.Modal).Modal())
	assert.Equal(t, []string{"enter confirm", "esc cancel", "up/down scroll", "pgup/pgdn scroll"}, helps(w.Keys()))
	tuitest.Golden(t, "request_approve", f.view(w))
	assert.Empty(t, f.files())
	assert.Zero(t, f.keys())
	assert.Equal(t, f.path(leafProfile), f.store.Recent(state.KindCSRProfile)[0])

	w, out = f.approve(w)
	quiet(t, out)
	require.Equal(t, stageResult, stageOf(w))
	assert.False(t, w.(kit.Typist).Typing())
	assert.Equal(t, []string{"enter back to the actions", "up/down scroll", "pgup/pgdn scroll"}, helps(w.Keys()))
	tuitest.Golden(t, "request_result", f.view(w))
	assert.Equal(t, []string{"server.csr", "server.key"}, f.files())
	assert.Equal(t, os.FileMode(0o600), f.mode("server.key"))
	assert.Equal(t, os.FileMode(0o644), f.mode("server.csr"))
	assert.Equal(t, 1, f.keys())
	// the request is the one a signature starts with
	assert.Equal(t, f.path("server.csr"), f.store.Recent(state.KindRequest)[0])

	w, _ = f.press(w, "enter")
	require.Equal(t, stageMenu, stageOf(w))

	// a file that exists is not replaced: the form says that it exists,
	// and the review of the request refuses it
	w = f.request(w, leafProfile, "other", 0, "server")
	assert.Contains(t, f.view(w), "exists already")
	w, out = f.submit(w)
	require.Equal(t, stageFailed, stageOf(w))
	notices, failed := screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	assert.Equal(t, []string{"enter back to the form", "up/down scroll"}, helps(w.Keys()))
	tuitest.Golden(t, "request_failed", f.view(w))
	assert.Equal(t, 1, f.keys())

	// the form comes back with what it had
	w, _ = f.press(w, "enter")
	require.Equal(t, stageForm, stageOf(w))
	assert.Contains(t, f.view(w), "> other")
	// and the form that is opened from the list asks for the label again
	w, _ = f.press(w, "esc", "enter")
	require.Equal(t, stageForm, stageOf(w))
	assert.NotContains(t, f.view(w), "> other")
}

// TestRootInPlain creates a root whose key is written to a file: the
// operator is warned before the approval and after it.
func TestRootInPlain(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	w := f.workspace()

	w, _ = f.press(w, "end", "enter")
	tuitest.Golden(t, "issue_form", f.view(w))
	w, _ = f.press(w, "esc")

	// a file, the store after the provider
	w = f.issue(w, true, rootProfile, "root", 1, profileRoot, "root")
	tuitest.Golden(t, "root_form_review", f.view(w))
	w, out := f.submit(w)
	quiet(t, out)
	require.Equal(t, stageApprove, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "The key of this CA is written to a file in plain: no token protects it.")
	tuitest.Golden(t, "root_approve", view)
	// the certificate in full is under the first page
	full := f.whole(w)
	assert.Contains(t, full, "since the key of the root does not exist yet")
	assert.Contains(t, full, "   Subject: C=US, O=example.org, CN=Test Root CA\n")
	assert.Contains(t, full, "Max Path: 1")
	tuitest.Golden(t, "root_approve_full", full)
	assert.Empty(t, f.files())

	w, out = f.approve(w)
	quiet(t, out)
	require.Equal(t, stageResult, stageOf(w))
	view = f.view(w)
	assert.Contains(t, view, "The key of this CA is in a file in plain: no token protects it.")
	tuitest.Golden(t, "root_result", view)
	assert.Equal(t, []string{"root.csr", "root.key", "root.pem"}, f.files())
	assert.Equal(t, os.FileMode(0o600), f.mode("root.key"))
	assert.Equal(t, os.FileMode(0o644), f.mode("root.pem"))

	root := f.certificate("root.pem")
	assert.True(t, root.IsCA)
	assert.Equal(t, "Test Root CA", root.Subject.CommonName)
	require.NoError(t, root.CheckSignatureFrom(root))
	// the root is the CA the next signature starts with
	assert.Equal(t, f.path("root.pem"), f.store.Recent(state.KindCertificate)[0])
}

// TestSign signs a request with the key of a CA that is in a file.
func TestSign(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	w := f.workspace()

	// a root in plain, and a request whose key the provider keeps
	w = f.issue(w, true, rootProfile, "root", 1, profileRoot, "root")
	w, _ = f.submit(w)
	w, _ = f.approve(w)
	require.Equal(t, stageResult, stageOf(w))
	w, _ = f.press(w, "enter")
	w = f.request(w, leafProfile, "server", 0, "server")
	w, _ = f.submit(w)
	w, _ = f.approve(w)
	require.Equal(t, stageResult, stageOf(w))
	w, _ = f.press(w, "enter")

	w, _ = f.press(w, "home", "down", "enter")
	tuitest.Golden(t, "sign_form", f.view(w))
	w, _ = f.press(w, "esc")

	w = f.sign(w, profileServer, "www.example.org, 10.0.0.1", "server")
	tuitest.Golden(t, "sign_form_review", f.view(w))
	w, out := f.submit(w)
	quiet(t, out)
	require.Equal(t, stageApprove, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "www.example.org, 10.0.0.1")
	assert.NotContains(t, view, "localhost, 127.0.0.1")
	tuitest.Golden(t, "sign_approve", view)
	assert.NotContains(t, f.files(), "server.pem")
	// the certificate in full is under the first page
	full := f.whole(w)
	assert.Contains(t, full, "with the public key of the CA and did not sign it")
	assert.Contains(t, full, "   Issuer: C=US, O=example.org, CN=Test Root CA\n")
	assert.Contains(t, full, "- www.example.org")
	assert.Contains(t, full, "- server auth")
	tuitest.Golden(t, "sign_approve_full", full)

	w, out = f.approve(w)
	quiet(t, out)
	require.Equal(t, stageResult, stageOf(w))
	view = f.view(w)
	assert.Contains(t, view, "The certificate was signed with the key of a CA that is in a file in plain.")
	tuitest.Golden(t, "sign_result", view)
	assert.Equal(t, os.FileMode(0o644), f.mode("server.pem"))

	crt := f.certificate("server.pem")
	assert.Equal(t, []string{"www.example.org"}, crt.DNSNames)
	assert.Equal(t, []string{"http://ca.example.org/crl"}, crt.CRLDistributionPoints)
	assert.Empty(t, crt.OCSPServer)
	require.Len(t, crt.IssuingCertificateURL, 1)
	assert.NotContains(t, crt.IssuingCertificateURL[0], "ISSUER_ID")
	require.NoError(t, crt.CheckSignatureFrom(f.certificate("root.pem")))
	// the comments that were asked for
	text, err := os.ReadFile(f.path("server.pem"))
	require.NoError(t, err)
	assert.Contains(t, string(text), "#")
}

// TestIssueInAToken makes a hierarchy in a token: a root, and a
// certificate the root signs, which takes two approvals.
func TestIssueInAToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.token()
	w := f.workspace()

	w = f.issue(w, true, rootProfile, "root", 0, profileRoot, "root")
	w, out := f.submit(w)
	quiet(t, out)
	view := f.view(w)
	assert.NotContains(t, view, "in plain")
	tuitest.Golden(t, "token_root_approve", view)
	w, out = f.approve(w)
	quiet(t, out)
	require.Equal(t, stageResult, stageOf(w))
	view = f.view(w)
	assert.NotContains(t, view, "in plain")
	tuitest.Golden(t, "token_root_result", view)
	assert.Equal(t, 1, f.keys())
	uri, err := os.ReadFile(f.path("root.key"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(uri), "pkcs11:"), "the file has the URI of the key, and not the key")
	w, _ = f.press(w, "enter")

	// the certificate of the server: the request first
	w = f.issue(w, false, leafProfile, "server", 0, profileServer, "server")
	tuitest.Golden(t, "issue_form_review", f.view(w))
	w, out = f.submit(w)
	quiet(t, out)
	require.Equal(t, stageApprove, stageOf(w))
	require.NotNil(t, w.(Model).pending.csr)
	assert.Contains(t, f.view(w), "Approve: create a certificate request")
	assert.Equal(t, 1, f.keys())

	// the approval of the request does not sign the certificate
	w, out = f.approve(w)
	quiet(t, out)
	require.Equal(t, stageApprove, stageOf(w))
	require.NotNil(t, w.(Model).pending.sign)
	assert.Equal(t, 2, f.keys())
	assert.Equal(t, []string{"root.csr", "root.key", "root.pem", "server.csr", "server.key"}, f.files())
	view = f.view(w)
	assert.Contains(t, view, "Approve: sign a certificate")
	assert.NotContains(t, view, ops.ApprovalWord+"_", "the word of the first approval is not kept")
	tuitest.Golden(t, "issue_sign_approve", view)

	w, out = f.approve(w)
	quiet(t, out)
	require.Equal(t, stageResult, stageOf(w))
	tuitest.Golden(t, "issue_result", f.view(w))
	assert.Equal(t, 2, f.keys())

	server, root := f.certificate("server.pem"), f.certificate("root.pem")
	assert.Equal(t, []string{"localhost"}, server.DNSNames)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	_, err = server.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	require.NoError(t, err)
}

// TestIssueIsNotSigned leaves Issue after its request was made: the
// request is shown, and the operator is told that no certificate was
// signed.
func TestIssueIsNotSigned(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.token()
	w := f.workspace()
	w = f.issue(w, true, rootProfile, "root", 0, profileRoot, "root")
	w, _ = f.submit(w)
	w, _ = f.approve(w)
	w, _ = f.press(w, "enter")

	second := func(name string) kit.Workspace {
		w := f.issue(w, false, leafProfile, name, 0, profileServer, name)
		w, _ = f.submit(w)
		w, _ = f.approve(w)
		require.Equal(t, stageApprove, stageOf(w))
		require.NotNil(t, w.(Model).pending.sign)
		return w
	}

	t.Run("esc at the second approval", func(t *testing.T) {
		w, out := f.press(second("declined"), "esc")
		quiet(t, out)
		require.Equal(t, stageResult, stageOf(w))
		view := f.view(w)
		assert.Contains(t, view, "The request was created")
		assert.Contains(t, view, unsignedText)
		assert.Contains(t, view, filepath.Join("<dir>", "declined.csr"))
		assert.NotContains(t, f.files(), "declined.pem")
		tuitest.Golden(t, "issue_declined", view)
	})

	t.Run("the providers change before the second approval", func(t *testing.T) {
		w := second("changed")
		asked := promptOf(w)
		w, out := screentest.Drive(t, w, kit.ProviderMsg{})
		quiet(t, out)
		require.Equal(t, stageResult, stageOf(w))
		assert.Contains(t, f.view(w), changedText)
		assert.NotContains(t, f.files(), "changed.pem")
		// the word has nothing to approve any more
		w, _ = screentest.Drive(t, w, kit.PromptMsg{ID: asked, Text: ops.ApprovalWord})
		require.Equal(t, stageResult, stageOf(w))
		assert.NotContains(t, f.files(), "changed.pem")
	})

	t.Run("the CA is gone when its signature is reviewed", func(t *testing.T) {
		w := f.issue(w, false, leafProfile, "late", 0, profileServer, "late")
		w, _ = f.submit(w)
		w = f.typed(w, ops.ApprovalWord)
		// the request is made, and the files of its signature are not
		// read yet
		w, create := f.hold(w, tuitest.Key("enter"))
		require.Equal(t, opRequest, create.Title)
		w, review := f.hold(w, create.Run(context.Background()))
		require.Equal(t, opReview, review.Title)
		kept, err := os.ReadFile(f.path("root.pem"))
		require.NoError(t, err)
		require.NoError(t, os.Remove(f.path("root.pem")))
		w, out := screentest.Drive(t, w, review.Run(context.Background()))
		require.NoError(t, os.WriteFile(f.path("root.pem"), kept, fileMode))

		notices, failed := screentest.Notices(out)
		require.Len(t, notices, 1)
		assert.True(t, failed)
		require.Equal(t, stageResult, stageOf(w))
		view := f.view(w)
		assert.Contains(t, view, "The request was created")
		assert.Contains(t, view, notReviewText)
		assert.Contains(t, view, filepath.Join("<dir>", "late.csr"))
		assert.NotContains(t, f.files(), "late.pem")
	})

	t.Run("the request changes before the second approval", func(t *testing.T) {
		w := second("edited")
		other, err := os.ReadFile(f.path("declined.csr"))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(f.path("edited.csr"), other, fileMode))
		w, out := f.approve(w)
		notices, failed := screentest.Notices(out)
		require.Len(t, notices, 1)
		assert.True(t, failed)
		require.Equal(t, stageResult, stageOf(w))
		view := f.view(w)
		assert.Contains(t, view, "What is described here exists, and what followed failed.")
		assert.Contains(t, view, "an input file changed after the request was reviewed")
		assert.Contains(t, view, unsignedText)
		assert.NotContains(t, f.files(), "edited.pem")
	})
}

// TestIssueChecksTheCAFirst makes no key for a certificate that the CA
// can not sign.
func TestIssueChecksTheCAFirst(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.token()
	w := f.workspace()
	w = f.issue(w, true, rootProfile, "root", 0, profileRoot, "root")
	w, _ = f.submit(w)
	w, _ = f.approve(w)
	w, _ = f.press(w, "enter")
	require.Equal(t, 1, f.keys())

	// the file of the key of the CA names a token that is not there
	f.write("root.key", "pkcs11:manufacturer=SoftHSM;model=ceremony;serial=9999;token=other;id=1;type=private\n")
	w = f.issue(w, false, leafProfile, "server", 0, profileServer, "server")
	w, out := f.submit(w)
	notices, failed := screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	require.Equal(t, stageFailed, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "No key was created and nothing was signed.")
	assert.Contains(t, view, "9999")
	assert.Equal(t, 1, f.keys())
	assert.Equal(t, []string{"root.csr", "root.key", "root.pem"}, f.files())
}

// TestIssueKeepsTheCA asks Issue for files with the name of the CA that
// signs, in its folder, and to replace the ones that exist: the key of the
// request would be written over the key of the CA, which is in no other
// place. Nothing is made, and the files of the CA are as they were.
func TestIssueKeepsTheCA(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	w := f.workspace()
	// in the provider in memory the key of the root is its file
	w = f.issue(w, true, rootProfile, "root", 0, profileRoot, "root")
	w, _ = f.submit(w)
	w, _ = f.approve(w)
	w, _ = f.press(w, "enter")
	made := []string{"root.csr", "root.key", "root.pem"}
	require.Equal(t, made, f.files())
	content := func() []string {
		var out []string
		for _, name := range made {
			data, err := os.ReadFile(f.path(name))
			require.NoError(t, err)
			out = append(out, string(data))
		}
		return out
	}
	before := content()

	f.replace = true
	w = f.issue(w, false, leafProfile, "server", 0, profileServer, "root")
	w, out := f.submit(w)
	notices, failed := screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	require.Equal(t, stageFailed, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "No key was created and nothing was signed.")
	assert.Contains(t, view, ops.ErrOutputIsInput.Error())
	assert.Equal(t, made, f.files())
	assert.Equal(t, before, content())

	// another name for the files, and the certificate is issued
	w, _ = f.press(w, "enter")
	require.Equal(t, stageForm, stageOf(w))
	w, _ = f.press(w, "esc")
	w = f.issue(w, false, leafProfile, "server", 0, profileServer, "server")
	w, _ = f.submit(w)
	w, _ = f.approve(w)
	w, _ = f.approve(w)
	require.Equal(t, stageResult, stageOf(w))
	assert.Contains(t, f.files(), "server.pem")
	assert.Equal(t, before, content())
}

// TestWordOfAnotherReview confirms the word at the first approval of Issue
// with two enters. The prompt sends the word twice, and the second message
// arrives when the request is made and its signature waits for a word of
// its own: it approves nothing there, and an esc of the first prompt
// declines nothing.
func TestWordOfAnotherReview(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.token()
	w := f.workspace()
	w = f.issue(w, true, rootProfile, "root", 0, profileRoot, "root")
	w, _ = f.submit(w)
	w, _ = f.approve(w)
	w, _ = f.press(w, "enter")

	w = f.issue(w, false, leafProfile, "server", 0, profileServer, "server")
	w, _ = f.submit(w)
	require.NotNil(t, w.(Model).pending.csr)
	first := promptOf(w)
	w = f.typed(w, ops.ApprovalWord)
	var once, again tea.Cmd
	w, once = w.Update(tuitest.Key("enter"))
	w, again = w.Update(tuitest.Key("enter"))
	late := tuitest.Run(again)
	word := kit.PromptMsg{
		ID:   first,
		Text: ops.ApprovalWord,
	}
	require.Equal(t, []tea.Msg{word}, late)

	// the first message: the request is made, and its signature reviewed
	w, out := screentest.Drive(t, w, tuitest.Run(once)...)
	quiet(t, out)
	require.Equal(t, stageApprove, stageOf(w))
	require.NotNil(t, w.(Model).pending.sign)
	assert.NotEqual(t, first, promptOf(w))
	made := []string{"root.csr", "root.key", "root.pem", "server.csr", "server.key"}
	require.Equal(t, made, f.files())

	// the second one, and an esc of the prompt it is of
	w, out = screentest.Drive(t, w, append(late, kit.PromptCancelledMsg{ID: first})...)
	quiet(t, out)
	require.Equal(t, stageApprove, stageOf(w))
	assert.Empty(t, w.(Model).busy)
	require.NotNil(t, w.(Model).pending.sign, "the signature still waits")
	assert.Equal(t, made, f.files(), "nothing was signed")
	assert.NotContains(t, f.view(w), refusedText)

	// the word that is typed at this prompt signs
	w, _ = f.approve(w)
	require.Equal(t, stageResult, stageOf(w))
	assert.Contains(t, f.files(), "server.pem")
}

// TestOnlyTheWordSigns tries everything but the word at the approval of
// each operation: no key is made and no file is written.
func TestOnlyTheWordSigns(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.token()
	w := f.workspace()

	// what is tried in place of the word
	attempts := []struct {
		name string
		msgs []tea.Msg
	}{
		{
			name: "enter on an empty line",
			msgs: screentest.Keys("enter"),
		},
		{
			name: "another word",
			msgs: append(tuitest.Text("yes"), tuitest.Key("enter")),
		},
		{
			name: "the word and more",
			msgs: append(tuitest.Text(ops.ApprovalWord+"d"), tuitest.Key("enter")),
		},
		{
			name: "the word with a letter of another alphabet",
			msgs: append(tuitest.Text("\u0430pprove"), tuitest.Key("enter")),
		},
		{
			name: "the word pasted",
			msgs: []tea.Msg{tea.PasteMsg{Content: ops.ApprovalWord}, tuitest.Key("enter")},
		},
		{
			name: "the word of another prompt",
			msgs: []tea.Msg{kit.PromptMsg{ID: "keys/destroy", Text: ops.ApprovalWord}},
		},
		{
			name: "the keys that confirm elsewhere",
			msgs: screentest.Keys("y", "enter", "space", "tab", "ctrl+s", "enter"),
		},
		{
			name: "the result of an operation that was not started",
			msgs: []tea.Msg{
				madeMsg{step: stepSign, sign: &ops.SignCSRResult{}},
				reviewedMsg{pending: pending{sign: &ops.SignReview{}}},
			},
		},
	}
	refused := func(t *testing.T, w kit.Workspace, files []string, keys int) kit.Workspace {
		t.Helper()
		for _, attempt := range attempts {
			var out []tea.Msg
			w, out = screentest.Drive(t, w, attempt.msgs...)
			quiet(t, out)
			require.Equal(t, stageApprove, stageOf(w), attempt.name)
			assert.Empty(t, w.(Model).busy, attempt.name)
			assert.Equal(t, files, f.files(), attempt.name)
			assert.Equal(t, keys, f.keys(), attempt.name)
			// the line is empty for the next attempt
			w, _ = f.press(w, "backspace", "backspace", "backspace", "backspace")
		}
		w, _ = f.press(w, "enter")
		assert.Contains(t, f.view(w), refusedText)
		return w
	}

	// a root
	w = f.issue(w, true, rootProfile, "root", 0, profileRoot, "root")
	w, _ = f.submit(w)
	w = refused(t, w, nil, 0)
	// esc leaves the approval: the form is back, and the word typed then
	// goes into a field
	left := promptOf(w)
	w, _ = f.press(w, "esc")
	require.Equal(t, stageForm, stageOf(w))
	w, _ = f.press(w, "esc")
	require.Equal(t, stageMenu, stageOf(w))
	w = f.typed(w, ops.ApprovalWord)
	w, _ = screentest.Drive(t, w, kit.PromptMsg{ID: left, Text: ops.ApprovalWord})
	require.Equal(t, stageMenu, stageOf(w))
	assert.Empty(t, f.files())
	assert.Zero(t, f.keys())

	w = f.issue(w, true, rootProfile, "root", 0, profileRoot, "root")
	w, _ = f.submit(w)
	assert.NotEqual(t, left, promptOf(w), "each review has a prompt of its own")
	left = promptOf(w)
	w, _ = f.approve(w)
	require.Equal(t, stageResult, stageOf(w))
	// the word that was typed approves nothing else
	w, _ = screentest.Drive(t, w, kit.PromptMsg{ID: left, Text: ops.ApprovalWord})
	require.Equal(t, stageResult, stageOf(w))
	w, _ = f.press(w, "enter")
	made := []string{"root.csr", "root.key", "root.pem"}
	require.Equal(t, made, f.files())

	// a request
	w = f.request(w, leafProfile, "server", 0, "server")
	w, _ = f.submit(w)
	w = refused(t, w, made, 1)
	w, _ = f.approve(w)
	require.Equal(t, stageResult, stageOf(w))
	w, _ = f.press(w, "enter")
	made = append(made, "server.csr", "server.key")
	require.Equal(t, made, f.files())

	// a signature
	w = f.sign(w, profileServer, "", "server")
	w, _ = f.submit(w)
	w = refused(t, w, made, 2)
	w, _ = f.approve(w)
	require.Equal(t, stageResult, stageOf(w))
	assert.Equal(t, append(made, "server.pem"), f.files())
}

// TestSignaturesStartInOnePlace reads the source of the package: the
// functions of ops in which a key signs are called in approve, which gets
// the approval from ops, and nowhere else.
func TestSignaturesStartInOnePlace(t *testing.T) {
	t.Parallel()
	signing := []string{"Approve", "CreateCSR", "CreateRoot", "SignCSR"}
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	found := map[string][]string{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && slices.Contains(signing, sel.Sel.Name) {
					found[sel.Sel.Name] = append(found[sel.Sel.Name], fn.Name.Name)
				}
				return true
			})
		}
	}
	for _, name := range signing {
		assert.Equal(t, []string{"approve"}, found[name], name)
	}
}

// The texts of TestHostileText: an escape sequence that clears the
// screen, one that sets the title of the terminal, and a character that
// changes the direction of text.
const (
	hostileClear    = "\x1b[2J"
	hostileTitle    = "\x1b]0;owned\a"
	hostileReversed = "\U0000202e"
	hostile         = "evil" + hostileClear + hostileTitle + hostileReversed + "name"
)

// harmless draws the workspace and requires that the view has none of the
// hostile texts as they are.
func (f *fixture) harmless(w kit.Workspace) string {
	f.t.Helper()
	view := w.View(viewWidth, viewHeight)
	assert.NotContains(f.t, view, hostileClear)
	assert.NotContains(f.t, view, hostileTitle)
	assert.NotContains(f.t, view, hostileReversed)
	return f.clean(tuitest.Plain(view))
}

// TestHostileText creates a request whose subject has escape sequences
// and a character that changes the direction of text.
func TestHostileText(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	f.write("hostile.yaml", "common_name: \"evil\\e[2J\\u202Ename\"\nnames:\n  - o: \"org\\e]0;owned\\a\"\n")
	w := f.workspace()

	w = f.request(w, "hostile.yaml", "evil", 0, "evil")
	f.harmless(w)
	w, _ = f.submit(w)
	require.Equal(t, stageApprove, stageOf(w))
	assert.Contains(t, f.harmless(w), `CN=evil\x1b[2J\u202ename`)

	w, _ = f.approve(w)
	require.Equal(t, stageResult, stageOf(w))
	assert.Contains(t, f.harmless(w), `CN=evil\x1b[2J\u202ename`)

	// an error has the text of a file too
	f.write("broken.yaml", "common_name: x\n\"key\\e[2J\": 1\n")
	w, _ = f.press(w, "enter")
	w = f.request(w, "broken.yaml", "broken", 0, "broken")
	w, _ = f.submit(w)
	require.Equal(t, stageFailed, stageOf(w))
	assert.Contains(t, f.harmless(w), `\x1b[2J`)
}

// TestReviewShowsTheWholeCertificate draws what a review has only
// sometimes: the extensions of a request, and a certificate whose text is
// longer than the page is wide. What is approved is shown whole.
func TestReviewShowsTheWholeCertificate(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	const octet = "c7"
	long := strings.Repeat(octet, 100)
	m := f.workspace().(Model)
	m.stage = stageApprove

	m.pending = pending{csr: &ops.CSRReview{
		Request: &ops.CreateCSRRequest{},
		Subject: "CN=leaf",
		Extensions: []ops.Extension{
			{
				OID:   "1.2.3.4",
				Value: "0500",
			},
			{
				OID:      "1.3.6.1.5.5.7.1.1",
				Name:     "Authority Info Access",
				Critical: true,
				Value:    long,
			},
		},
	}}
	// the view as it is drawn: the content of an extension is hex, which
	// the view of the other tests replaces
	drawn := tuitest.Plain(m.View(viewWidth, viewHeight))
	assert.Contains(t, drawn, "Has          extension 1.2.3.4: 0500")
	assert.Contains(t, drawn, "Has          extension 1.3.6.1.5.5.7.1.1 (Authority Info Access), critical: "+octet)
	assert.Equal(t, len(long)/len(octet), strings.Count(drawn, octet), "a long content is shown whole, on several lines")

	// the certificate of a signature, as ops prints it
	certificate := strings.Join([]string{
		"SKID: 0102",
		"Subject: ",
		"Extensions:",
		"  - id: 1.2.3.5",
		"    critical: true",
		"    content: " + long,
		"",
	}, "\n")
	m.pending = pending{sign: &ops.SignReview{
		Request: &ops.SignCSRRequest{},
		Preview: ops.CertPreview{
			Text: certificate,
		},
		Profile: ops.ProfileInfo{
			Name:        "marked",
			Description: "sets an extension of its own",
		},
	}}
	// the page is longer than the screen: all of it
	lines := m.reviewLines(viewWidth)
	drawn = tuitest.Plain(strings.Join(lines, "\n"))
	assert.Contains(t, drawn, "Profile      marked: sets an extension of its own")
	assert.Contains(t, drawn, "The certificate as the library signs it now.")
	assert.Contains(t, drawn, "with the public key of the CA and did not sign it")
	assert.Contains(t, drawn, "\n   SKID: 0102\n   Subject:\n   Extensions:\n     - id: 1.2.3.5\n       critical: true\n       content: "+octet)
	assert.Contains(t, strings.Join(strings.Fields(drawn), ""), "content:"+long,
		"a long line of the certificate is shown whole, on several lines")
	assert.Contains(t, drawn, "Subject      "+review.NoSubject)
	for _, line := range strings.Split(drawn, "\n") {
		assert.LessOrEqual(t, len(line), viewWidth, line)
	}
	tuitest.Golden(t, "sign_approve_long", f.clean(trimmed(drawn)))

	// a root says what of its certificate is not the root
	m.pending = pending{root: &ops.RootReview{
		Request: &ops.CreateRootRequest{},
		Preview: ops.CertPreview{
			Text: "Subject: CN=root\n",
		},
	}}
	drawn = tuitest.Plain(strings.Join(m.reviewLines(viewWidth), "\n"))
	assert.True(t, strings.HasSuffix(drawn, "\n   Subject: CN=root"), drawn)
	assert.Contains(t, drawn, "since the key of the root does not exist yet")
	assert.Contains(t, drawn, "(SKID,")

	// a failure of more than one thing has a line for each
	m.pending = pending{}
	m.stage, m.approved = stageFailed, true
	m.failure = "the file of the key was not written\nits certificate was not written"
	view := f.view(m)
	assert.Contains(t, view, "Reason       the file of the key was not written\n")
	assert.Contains(t, view, "             its certificate was not written")
}

// TestHostileValues draws every page with hostile text in each value that
// ops returns: a subject, a name, a label, a path, a warning, an error.
func TestHostileValues(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	key := ops.CreatedKey{
		Provider: provider.Ref{Manufacturer: hostile, Model: hostile},
		KeyID:    hostile,
		Label:    hostile,
		URI:      hostile,
		File:     hostile,
	}
	newKey := ops.NewKey{
		Provider:    provider.Ref{Manufacturer: hostile, Model: hostile},
		Token:       hostile,
		TokenSerial: hostile,
		Label:       hostile,
		Algo:        hostile,
		File:        hostile,
	}
	extensions := []ops.Extension{{
		OID:      hostile,
		Name:     hostile,
		Critical: true,
		Value:    hostile,
	}}
	profile := ops.ProfileInfo{
		Name:        hostile,
		Description: hostile,
	}
	// the text of a certificate has what its request and its profile say
	preview := ops.CertPreview{
		Text: "Subject: " + hostile + "\n  - " + hostile + "\n",
	}
	crt := ops.CertInfo{
		Subject: hostile,
		Issuer:  hostile,
		Serial:  hostile,
		SKID:    hostile,
		IKID:    hostile,
		Names:   []string{hostile},
	}
	pages := map[string]func(m Model) Model{
		"the approval of a request": func(m Model) Model {
			m.stage = stageApprove
			m.pending.csr = &ops.CSRReview{
				Request:    &ops.CreateCSRRequest{},
				Digest:     hostile,
				Subject:    hostile,
				Names:      []string{hostile},
				Extensions: extensions,
				Key:        newKey,
				Writes:     []string{hostile},
			}
			return m
		},
		"the approval of a root": func(m Model) Model {
			m.stage = stageApprove
			m.pending.root = &ops.RootReview{
				Request:  &ops.CreateRootRequest{},
				Digest:   hostile,
				Preview:  preview,
				Key:      newKey,
				Profile:  profile,
				Writes:   []string{hostile},
				Warnings: []string{hostile},
			}
			return m
		},
		"the approval of a signature": func(m Model) Model {
			m.stage = stageApprove
			m.pending.sign = &ops.SignReview{
				Request:       &ops.SignCSRRequest{},
				Digest:        hostile,
				Preview:       preview,
				RequestDigest: hostile,
				PublicKey:     hostile,
				Profile:       profile,
				Issuer:        crt,
				Key: ops.IssuerKey{
					Provider: provider.Ref{Manufacturer: hostile, Model: hostile},
					ID:       hostile,
					Label:    hostile,
					File:     hostile,
				},
				Writes:   []string{hostile},
				Warnings: []string{hostile},
			}
			return m
		},
		"the approval of a signature by a key in a file": func(m Model) Model {
			m.stage = stageApprove
			m.pending.sign = &ops.SignReview{
				Request: &ops.SignCSRRequest{},
				Key: ops.IssuerKey{
					Plain: true,
					File:  hostile,
				},
			}
			return m
		},
		"a failure": func(m Model) Model {
			m.stage, m.failure = stageFailed, hostile
			return m
		},
		"the result of a request": func(m Model) Model {
			m.stage = stageResult
			m.made = outcome{
				csr: &ops.CreateCSRResult{
					Key:           key,
					Subject:       hostile,
					Names:         []string{hostile},
					RequestDigest: hostile,
					RequestFile:   hostile,
				},
				warnings: []string{hostile},
				failure:  hostile,
				note:     hostile,
			}
			return m
		},
		"the result of a root": func(m Model) Model {
			m.stage = stageResult
			m.made = outcome{
				root: &ops.CreateRootResult{
					Key:             key,
					Certificate:     crt,
					CertificateFile: hostile,
					RequestFile:     hostile,
				},
			}
			return m
		},
		"the result of a signature": func(m Model) Model {
			m.stage = stageResult
			m.made = outcome{
				sign: &ops.SignCSRResult{
					Certificate:     crt,
					CertificateFile: hostile,
				},
			}
			return m
		},
		"the providers of the list": func(m Model) Model {
			m.infos = []provider.Info{
				{
					Ref: provider.Ref{Manufacturer: hostile, Model: hostile},
				},
			}
			return m
		},
	}
	for name, page := range pages {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := page(f.workspace().(Model))
			view := m.View(viewWidth, viewHeight)
			assert.NotContains(t, view, hostileClear)
			assert.NotContains(t, view, hostileTitle)
			assert.NotContains(t, view, hostileReversed)
			assert.Contains(t, tuitest.Plain(view), `evil\x1b[2J`)

			// and the whole of a page that is longer than the screen
			whole := strings.Join(m.reviewLines(viewWidth), "\n")
			assert.NotContains(t, whole, hostileClear)
			assert.NotContains(t, whole, hostileTitle)
			assert.NotContains(t, whole, hostileReversed)
			if m.pending.root != nil || m.pending.sign != nil && m.pending.sign.Preview.Text != "" {
				assert.Contains(t, tuitest.Plain(whole), `Subject: evil\x1b[2J`)
				assert.Contains(t, tuitest.Plain(whole), `- evil\x1b[2J`)
			}
		})
	}
}

// TestSmallScreen draws the approval on a small screen: what is approved
// scrolls, and the line the word is typed in stays.
func TestSmallScreen(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	w := f.workspace()
	w = f.issue(w, true, rootProfile, "root", 0, profileRoot, "root")
	w, _ = f.submit(w)
	require.Equal(t, stageApprove, stageOf(w))

	width, height := tuitest.Small.Width, 12
	w, _ = screentest.Drive(t, w, tea.WindowSizeMsg{Width: width, Height: height})
	draw := func(w kit.Workspace) []string {
		t.Helper()
		lines := strings.Split(tuitest.Plain(w.View(width, height)), "\n")
		assert.LessOrEqual(t, len(lines), height)
		for _, line := range lines {
			assert.LessOrEqual(t, len([]rune(line)), width, line)
		}
		return lines
	}
	lines := draw(w)
	assert.Contains(t, strings.Join(lines, "\n"), "Lines 1 to ")
	assert.Contains(t, lines[len(lines)-1], "> _")

	w = f.typed(w, "appr")
	w, _ = f.press(w, "down", "pgdown")
	lines = draw(w)
	assert.NotZero(t, w.(Model).scroll)
	assert.NotContains(t, strings.Join(lines, "\n"), "Lines 1 to ")
	assert.Contains(t, lines[len(lines)-1], "> appr_", "what was typed stays while the text scrolls")
	w, _ = f.press(w, "end")
	page := w.(Model).reviewLines(width)
	last := strings.TrimSpace(tuitest.Plain(page[len(page)-1]))
	require.NotEmpty(t, last)
	assert.Contains(t, strings.Join(draw(w), "\n"), last, "the last line of the certificate")
	w, _ = f.press(w, "pgup", "up", "home")
	assert.Zero(t, w.(Model).scroll)

	w = f.typed(w, "ove")
	w, _ = f.press(w, "enter")
	require.Equal(t, stageResult, stageOf(w))
	lines = draw(w)
	assert.Contains(t, strings.Join(lines, "\n"), "The root was created")
	w, _ = f.press(w, "end")
	assert.NotZero(t, w.(Model).scroll)
	draw(w)
}

// TestBusy looks at the workspace while an operation runs: it says so,
// esc cancels, and no other key does anything.
func TestBusy(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	w := f.workspace()
	w = f.issue(w, true, rootProfile, "root", 0, profileRoot, "root")

	// the review page of the form is confirmed, and the operation that
	// reads the files is not run
	m, started := f.hold(w, tuitest.Key("enter"))
	assert.Equal(t, opReview, started.Title)
	assert.Equal(t, opReview, m.(Model).busy)
	assert.False(t, m.(kit.Typist).Typing())
	assert.Equal(t, []string{"esc cancel"}, helps(m.Keys()))
	assert.Contains(t, f.view(m), opReview+": in progress. esc cancels.")

	// keys do nothing but esc, which asks the root model to cancel
	m, cmd := m.Update(tuitest.Key("enter"))
	assert.Nil(t, cmd)
	m, cmd = m.Update(tuitest.Key("esc"))
	msgs := tuitest.Run(cmd)
	require.Len(t, msgs, 1)
	assert.IsType(t, kit.CancelOperationMsg{}, msgs[0])
	assert.Equal(t, opReview, m.(Model).busy)

	// the result of an older operation is dropped
	late := started.Failed(context.Canceled).(reviewedMsg)
	late.seq--
	m, _ = m.Update(late)
	assert.Equal(t, opReview, m.(Model).busy)

	// the root model reports the end of the one that was cancelled
	m, cmd = m.Update(started.Failed(context.Canceled))
	assert.Nil(t, cmd, "the footer has the error already")
	require.Equal(t, stageFailed, stageOf(m))
	assert.Empty(t, m.(Model).busy)
	assert.Contains(t, f.view(m), "context canceled")
	assert.Empty(t, f.files())
}

// TestFailsAfterTheApproval changes a file between the review and the
// approval: the operation refuses it, and the page does not say more than
// the reason does.
func TestFailsAfterTheApproval(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	w := f.workspace()
	w = f.request(w, leafProfile, "server", 0, "server")
	w, _ = f.submit(w)
	require.Equal(t, stageApprove, stageOf(w))

	f.write(leafProfile, rootProfileText)
	w, out := f.approve(w)
	notices, failed := screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	require.Equal(t, stageFailed, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "The operation failed after it was approved.")
	assert.Contains(t, view, "an input file changed after the request was reviewed")
	assert.NotContains(t, view, "No key was created")
	assert.Empty(t, f.files())
	assert.Zero(t, f.keys())
	tuitest.Golden(t, "request_refused", view)

	// the form comes back, and a new review reads the file as it is now
	w, _ = f.press(w, "enter")
	require.Equal(t, stageForm, stageOf(w))
	w, _ = f.press(w, "tab", "enter", "enter", "tab", "enter", "enter")
	w, _ = f.submit(w)
	require.Equal(t, stageApprove, stageOf(w))
	assert.Contains(t, f.view(w), "CN=Test Root CA")
}

// TestOperationIsNotStarted gives the workspace the answer of the root
// model that another operation runs: nothing was made, and the footer has
// the reason.
func TestOperationIsNotStarted(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	w := f.workspace()

	// each of the three operations in which a key signs
	steps := map[string]func(w kit.Workspace) kit.Workspace{
		opRequest: func(w kit.Workspace) kit.Workspace {
			return f.request(w, leafProfile, "server", 0, "server")
		},
		opRoot: func(w kit.Workspace) kit.Workspace {
			return f.issue(w, true, rootProfile, "root", 0, profileRoot, "root")
		},
	}
	for title, fill := range steps {
		w, _ := f.submit(fill(w))
		require.Equal(t, stageApprove, stageOf(w), title)
		w = f.typed(w, ops.ApprovalWord)
		w, op := f.hold(w, tuitest.Key("enter"))
		require.Equal(t, title, op.Title)

		// while the key signs, the page has no line to type in
		view := f.view(w)
		assert.Contains(t, view, title+": in progress. esc cancels.")
		assert.NotContains(t, view, "Type "+ops.ApprovalWord)
		assert.False(t, w.(kit.Typist).Typing())

		w, cmd := w.Update(op.Failed(kit.ErrBusy))
		assert.Nil(t, cmd, "the footer has the reason already")
		require.Equal(t, stageFailed, stageOf(w), title)
		assert.Contains(t, f.view(w), kit.ErrBusy.Error())
		assert.Empty(t, f.files(), title)
		assert.Zero(t, f.keys(), title)
	}

	// and the signature of a request
	w = f.issue(w, true, rootProfile, "root", 1, profileRoot, "root")
	w, _ = f.submit(w)
	w, _ = f.approve(w)
	w, _ = f.press(w, "enter")
	w = f.request(w, leafProfile, "server", 0, "server")
	w, _ = f.submit(w)
	w, _ = f.approve(w)
	w, _ = f.press(w, "enter")
	w = f.sign(w, profileServer, "", "server")
	w, _ = f.submit(w)
	w = f.typed(w, ops.ApprovalWord)
	w, op := f.hold(w, tuitest.Key("enter"))
	require.Equal(t, opSign, op.Title)
	w, cmd := w.Update(op.Failed(kit.ErrBusy))
	assert.Nil(t, cmd)
	require.Equal(t, stageFailed, stageOf(w))
	assert.NotContains(t, f.files(), "server.pem")
}

// TestProvidersChange drops a review when the providers it was made with
// are not the ones that are open any more.
func TestProvidersChange(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.memory()
	w := f.workspace()
	w = f.request(w, leafProfile, "server", 0, "server")
	w, _ = f.submit(w)
	require.Equal(t, stageApprove, stageOf(w))
	asked := promptOf(w)

	require.NoError(t, f.manager.Close())
	w, out := screentest.Drive(t, w, kit.ProviderMsg{})
	notices, failed := screentest.Notices(out)
	assert.Equal(t, []string{changedText}, notices)
	assert.False(t, failed)
	require.Equal(t, stageMenu, stageOf(w))
	assert.Contains(t, f.view(w), "No provider is open")
	w, _ = screentest.Drive(t, w, kit.PromptMsg{ID: asked, Text: ops.ApprovalWord})
	require.Equal(t, stageMenu, stageOf(w))
	assert.Empty(t, f.files())

	// a form that is open stays as it is
	f.memory()
	w, _ = screentest.Drive(t, w, kit.ProviderMsg{})
	w, _ = f.press(w, "enter")
	require.Equal(t, stageForm, stageOf(w))
	require.NoError(t, f.manager.Close())
	w, _ = screentest.Drive(t, w, kit.ProviderMsg{}, kit.WorkDirMsg{Dir: f.dir}, tea.WindowSizeMsg{Width: viewWidth, Height: viewHeight})
	require.Equal(t, stageForm, stageOf(w))
	w, _ = f.press(w, "esc")

	// the providers change while the files are read: what is read is
	// dropped when it arrives
	f.memory()
	w, _ = screentest.Drive(t, w, kit.ProviderMsg{})
	w = f.request(w, leafProfile, "server", 0, "server")
	w, op := f.hold(w, tuitest.Key("enter"))
	w, _ = screentest.Drive(t, w, kit.ProviderMsg{})
	assert.Equal(t, opReview, w.(Model).busy, "the operation still runs")
	w, out = screentest.Drive(t, w, op.Run(context.Background()))
	notices, _ = screentest.Notices(out)
	assert.Equal(t, []string{changedText}, notices)
	require.Equal(t, stageMenu, stageOf(w))
	assert.Empty(t, w.(Model).busy)

	// they change while a key signs: what the key made is shown
	w = f.request(w, leafProfile, "server", 0, "server")
	w, _ = f.submit(w)
	require.Equal(t, stageApprove, stageOf(w))
	w = f.typed(w, ops.ApprovalWord)
	w, op = f.hold(w, tuitest.Key("enter"))
	assert.Equal(t, opRequest, op.Title)
	assert.Empty(t, f.files())
	w, _ = screentest.Drive(t, w, kit.ProviderMsg{})
	assert.Equal(t, opRequest, w.(Model).busy)
	w, out = screentest.Drive(t, w, op.Run(context.Background()))
	quiet(t, out)
	require.Equal(t, stageResult, stageOf(w))
	assert.Equal(t, []string{"server.csr", "server.key"}, f.files())
}

// TestStateIsNotSaved tells the operator once that the state file can not
// be written.
func TestStateIsNotSaved(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.store = state.New(filepath.Join(f.dir, "missing", "state.yaml"))
	f.store.Use(state.KindCAConfig, f.path(caConfigFile))
	f.store.Select(state.KindOutput, f.dir)
	require.NoError(t, os.WriteFile(f.path("missing"), nil, fileMode))

	f.memory()
	w := f.workspace()
	w = f.issue(w, true, rootProfile, "root", 0, profileRoot, "root")
	w, out := f.submit(w)
	notices, failed := screentest.Notices(out)
	require.Len(t, notices, 1)
	assert.True(t, failed)
	require.Equal(t, stageApprove, stageOf(w))

	w, out = f.approve(w)
	quiet(t, out)
	require.Equal(t, stageResult, stageOf(w))
}

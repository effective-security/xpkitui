package ceremony

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screens/profiles"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// The sizes of the golden files.
var (
	small = tea.WindowSizeMsg{Width: 80, Height: 24}
	large = tea.WindowSizeMsg{Width: 120, Height: 40}
)

// planName is the name of the plans of the tests.
const planName = "test-ca"

// literalPIN is a PIN written in a token configuration of a test.
const literalPIN = "4711-secret-pin"

var spaces = regexp.MustCompile(`(?m) +$`)

// fixture is a workspace over a folder of its own.
type fixture struct {
	t     *testing.T
	dir   string
	store *state.Store
	size  tea.WindowSizeMsg
	// scratch is where the sessions of a rehearsal are made.
	scratch string
	// manager has the providers of a session: the one in memory, and an
	// HSM of the tests in the place of a PKCS#11 module.
	manager *provider.Manager
	hsm     *providertest.HSM

	// tweak changes the options of the workspace of a test.
	tweak func(*Options)

	mu       sync.Mutex
	redacted []string
	// keptLines are the lines the workspace gave to keep after the
	// screen (Options.Keep), since kept was called last.
	keptLines []string
	// early are the PINs a token got before the redactor had them.
	early []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	f := &fixture{
		t:     t,
		dir:   filepath.Join(base, "plans"),
		store: state.New(filepath.Join(base, state.FileName)),
		size:  large,
		// the sessions of a rehearsal are made and removed in the
		// folder of the test
		scratch: filepath.Join(base, "scratch"),
	}
	require.NoError(t, os.Mkdir(f.dir, 0o700))
	require.NoError(t, os.Mkdir(f.scratch, 0o700))
	// the output folder, as Home has it
	f.store.Select(state.KindOutput, f.dir)
	f.hsm = &providertest.HSM{PIN: hsmPIN}
	f.manager = provider.New(provider.Options{
		Redact: f.redact,
		Loaders: map[cryptoprov.ProviderType]cryptoprov.ProviderLoader{
			cryptoprov.ProviderTypePKCS11:   f.load,
			cryptoprov.ProviderTypeInMemory: inmemcrypto.Loader,
		},
	})
	t.Cleanup(func() { _ = f.manager.Close() })
	return f
}

// hsmPIN is the PIN of the token of the HSM of the tests.
const hsmPIN = "2468-token-pin"

// testTool is what the program is in the evidence of a session of a test.
var testTool = evidence.Tool{
	Version: "v0.0.0-test",
	Go:      "go1.test",
	SHA256:  strings.Repeat("ab", 32),
}

// redact takes a secret for the redactor of the log.
func (f *fixture) redact(secret string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.redacted = append(f.redacted, secret)
}

// load is the loader of the token of the HSM: it notes a PIN the redactor
// does not know yet.
func (f *fixture) load(cfg cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
	f.mu.Lock()
	if p := cfg.Pin(); p != "" && !slices.Contains(f.redacted, p) {
		f.early = append(f.early, p)
	}
	f.mu.Unlock()
	return f.hsm.Load(cfg)
}

// options are the options of the workspace of the fixture: the time the
// plans are checked for is fixed.
func (f *fixture) options() Options {
	opts := Options{
		Store:   f.store,
		Dir:     f.dir,
		Redact:  f.redact,
		Now:     func() time.Time { return testNow },
		Scratch: f.scratch,
		Manager: f.manager,
		Machine: func() (evidence.Tool, evidence.Host, error) {
			return testTool, evidence.Host{Hostname: "test", OS: "test/test"}, nil
		},
		Keep: func(lines []string) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.keptLines = append(f.keptLines, lines...)
		},
	}
	if f.tweak != nil {
		f.tweak(&opts)
	}
	return opts
}

// workspace returns the workspace at the size of the fixture, shown.
func (f *fixture) workspace() kit.Workspace {
	f.t.Helper()
	w, _ := screentest.Drive(f.t, New(kit.NewTheme(false), f.options()), f.size, kit.ShownMsg{})
	return w
}

// view is the workspace as the operator reads it, with the folder of the
// test as <dir>.
func (f *fixture) view(w kit.Workspace) string {
	return f.viewAt(w, f.size)
}

// viewAt is view at a size.
func (f *fixture) viewAt(w kit.Workspace, size tea.WindowSizeMsg) string {
	text := tuitest.Plain(w.View(size.Width, size.Height))
	text = strings.ReplaceAll(text, f.dir, "<dir>")
	return spaces.ReplaceAllString(text, "")
}

// golden compares the view with a golden file at both sizes.
func (f *fixture) golden(name string, w kit.Workspace) {
	f.t.Helper()
	for _, size := range []tea.WindowSizeMsg{small, large} {
		sized, _ := screentest.Drive(f.t, w, size)
		tuitest.Golden(f.t, name+"_"+goldenSize(size), f.viewAt(sized, size))
	}
}

// goldenSize names a size in the name of a golden file.
func goldenSize(size tea.WindowSizeMsg) string {
	if size == small {
		return "80x24"
	}
	return "120x40"
}

// press gives keys to the workspace and returns it with the notices that
// followed.
func (f *fixture) press(w kit.Workspace, names ...string) (kit.Workspace, []string) {
	f.t.Helper()
	w, msgs := screentest.Drive(f.t, w, screentest.Keys(names...)...)
	texts, _ := screentest.Notices(msgs)
	return w, texts
}

// pressed gives keys to the workspace and returns the messages for the
// root model.
func (f *fixture) pressed(w kit.Workspace, names ...string) (kit.Workspace, []tea.Msg) {
	f.t.Helper()
	return screentest.Drive(f.t, w, screentest.Keys(names...)...)
}

// write puts a file into the folder of the fixture and returns its path.
func (f *fixture) write(name, text string) string {
	f.t.Helper()
	path := filepath.Join(f.dir, filepath.FromSlash(name))
	require.NoError(f.t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(f.t, os.WriteFile(path, []byte(text), 0o600))
	return path
}

// answers are the values of the form of the wizard for a plan of a
// template on the provider in memory.
func (f *fixture) answers(template plan.Template) form.Values {
	values := form.Values{
		fieldFolder:       f.dir,
		fieldName:         planName,
		fieldOrganization: "Example",
		fieldCountry:      "US",
		fieldWhere:        whereMemory,
	}
	defaults, err := plan.NewPlan(template)
	require.NoError(f.t, err)
	for i, ca := range defaults.CAs {
		values[caField(i, partAlgo)] = ca.KeyAlgo
		values[caField(i, partSize)] = strconv.Itoa(ca.KeySize)
		values[caField(i, partProvider)] = ca.Provider
		if ca.Expiry > 0 {
			values[caField(i, partValidity)] = formatValidity(ca.Expiry)
		}
	}
	return values
}

// wizardAt returns the workspace with the form of a template, filled with
// the answers.
func (f *fixture) wizardAt(template plan.Template, answers form.Values) kit.Workspace {
	f.t.Helper()
	m := f.workspace().(Model)
	for i, info := range plan.Templates() {
		if info.Template == template {
			m.wizard.cursor, m.wizard.info = i, info
		}
	}
	m.stage = stageTemplate
	w, cmd := m.editWizard(answers)
	w2, _ := screentest.Drive(f.t, w, tuitest.Run(cmd)...)
	require.Equal(f.t, stageForm, w2.(Model).stage)
	return w2
}

// reviewed is in the title of the review page of a form.
const reviewed = ": review"

// confirm goes through the fields of the form to its review page and
// confirms it there, and returns the workspace with the notices.
func (f *fixture) confirm(w kit.Workspace) (kit.Workspace, []string) {
	f.t.Helper()
	for range 64 {
		if w.(Model).stage != stageForm {
			return w, nil
		}
		view := tuitest.Plain(w.View(f.size.Width, f.size.Height))
		switch {
		case !strings.Contains(view, reviewed):
			// tab leaves a field; the last choice of a page is left
			// with enter, which on a file would open its browser
			w, _ = f.press(w, "tab")
			if w.(Model).stage == stageForm && tuitest.Plain(w.View(f.size.Width, f.size.Height)) == view {
				w, _ = f.press(w, "enter")
			}
		case strings.Contains(view, "Press enter to"):
			return f.press(w, "enter")
		default:
			require.Fail(f.t, "the form is not confirmed", view)
		}
	}
	require.Fail(f.t, "the form does not come to its review page", f.view(w))
	return w, nil
}

// drafted returns the workspace with the draft of a plan of the template.
func (f *fixture) drafted(template plan.Template, answers form.Values) kit.Workspace {
	f.t.Helper()
	w, texts := f.confirm(f.wizardAt(template, answers))
	require.Equal(f.t, stageDraft, w.(Model).stage, texts)
	require.NotNil(f.t, w.(Model).wizard.draft)
	return w
}

// made returns the workspace with a new plan of the hierarchy on the
// provider in memory, written and open.
func (f *fixture) made() kit.Workspace {
	f.t.Helper()
	w := f.drafted(plan.TemplateHierarchy, f.answers(plan.TemplateHierarchy))
	w, texts := f.press(w, "enter")
	require.Equal(f.t, stagePlan, w.(Model).stage, texts)
	return w
}

// planPath is the plan file of the plan the fixture makes.
func (f *fixture) planPath() string {
	return filepath.Join(f.dir, planName, plan.PlanFile)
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

// shown returns the message a command of the workspace asks the root model
// to give the workspace with the title.
func shown(t *testing.T, msgs []tea.Msg, title string) tea.Msg {
	t.Helper()
	for _, msg := range msgs {
		if show, ok := msg.(kit.ShowMsg); ok {
			require.Equal(t, title, show.Title)
			return show.Msg
		}
	}
	require.Fail(t, "no workspace is asked to show something", "%v", msgs)
	return nil
}

// at returns the workspace with the cursor of the plan on an item.
func (f *fixture) at(w kit.Workspace, item int) kit.Workspace {
	m := w.(Model)
	m.cursor = item
	return m
}

// inProfiles gives what the workspace hands over to a Profiles
// workspace and returns that workspace, as the root model would.
func (f *fixture) inProfiles(msg tea.Msg) kit.Workspace {
	f.t.Helper()
	w, msgs := screentest.Drive(f.t, profiles.New(kit.NewTheme(false), profiles.Options{
		Store:  f.store,
		Runner: ops.New(nil, ops.Options{}),
		Dir:    f.dir,
	}), f.size, kit.ShownMsg{}, msg)
	texts, failed := screentest.Notices(msgs)
	require.False(f.t, failed, texts)
	return w
}

func TestStart(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var w kit.Workspace = New(kit.NewTheme(false), f.options())
	assert.Equal(t, "Ceremony", w.Title())
	assert.Nil(t, w.Init())
	w, _ = screentest.Drive(t, w, f.size, kit.ShownMsg{})

	f.golden("start", w)
	assert.Equal(t, []string{"n", "o", "i"}, helps(w.Keys()))
	assert.False(t, w.(Model).Modal())
	assert.False(t, w.(Model).Typing())

	// enter without a plan in use says what to do
	w, texts := f.press(w, "enter")
	assert.Equal(t, []string{noPlanText}, texts)
	assert.Equal(t, stageStart, w.(Model).stage)

	// the templates of a new plan
	w, _ = f.press(w, "n")
	assert.Equal(t, stageTemplate, w.(Model).stage)
	assert.False(t, w.(Model).Modal(), "a list keeps no key of the bar")
	f.golden("templates", w)
	w, _ = f.press(w, "down", "down", "down", "down", "down", "down")
	assert.Equal(t, len(plan.Templates())-1, w.(Model).wizard.cursor)
	w, _ = f.press(w, "up")
	assert.Equal(t, len(plan.Templates())-2, w.(Model).wizard.cursor)
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageStart, w.(Model).stage)

	// the plan in use is on the start page, and enter opens it
	path := filepath.Join(f.dir, "remembered", plan.PlanFile)
	f.store.Select(state.KindPlan, path)
	w, _ = screentest.Drive(t, w, kit.ShownMsg{})
	assert.Contains(t, f.view(w), "<dir>/remembered/ceremony.yaml")
	assert.Equal(t, []string{"enter", "o", "n", "i"}, helps(w.Keys()))
	w, msgs := f.pressed(w, "enter")
	texts, failed := screentest.Notices(msgs)
	assert.True(t, failed, "a plan that is not there cannot be read: %v", texts)
	assert.Equal(t, stageStart, w.(Model).stage)
}

func TestWizard(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	// the template is chosen from the list
	w := f.workspace()
	w, _ = f.press(w, "n", "enter")
	m := w.(Model)
	require.Equal(t, stageForm, m.stage)
	assert.Equal(t, plan.TemplateHierarchy, m.wizard.info.Template)
	assert.True(t, m.Modal())
	f.golden("form", w)
	// what is typed goes to the form: the folder is first, the name next
	w, _ = f.press(w, "tab")
	w, _ = screentest.Drive(t, w, tuitest.Text("typed-name")...)
	assert.True(t, w.(Model).Typing())
	assert.Contains(t, f.view(w), "typed-name")
	// esc on a page leaves the form for the list of templates
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageTemplate, w.(Model).stage)

	// the draft: nothing is written yet
	w = f.drafted(plan.TemplateHierarchy, f.answers(plan.TemplateHierarchy))
	assert.NoDirExists(t, filepath.Join(f.dir, planName))
	assert.False(t, w.(Model).Modal())
	assert.Equal(t, []string{"enter", "esc", "up/down", "i"}, helps(w.Keys()))
	f.golden("draft", w)
	view := f.view(w)
	assert.Contains(t, view, "<dir>/test-ca")
	w, _ = f.press(w, "pgdown", "pgdown", "down")
	assert.Equal(t, 2*draftPage+1, w.(Model).wizard.scroll)
	for range 50 {
		w, _ = f.press(w, "pgdown")
	}
	end := f.view(w)
	assert.Contains(t, end, "Nothing was written yet. enter writes the plan")
	assert.Contains(t, end, "Check  ", "the check is at the end")
	w, _ = f.press(w, "pgup", "up")
	assert.Less(t, w.(Model).wizard.scroll, len(w.(Model).draftLines(f.size.Width))-f.size.Height)

	// esc goes back to the form with the answers
	w, _ = f.press(w, "esc")
	require.Equal(t, stageForm, w.(Model).stage)
	assert.Contains(t, f.view(w), planName)
	w, _ = f.confirm(w)
	require.Equal(t, stageDraft, w.(Model).stage)

	// enter writes the plan, which is opened and is the plan in use
	w, texts := f.press(w, "enter")
	require.Equal(t, stagePlan, w.(Model).stage, texts)
	assert.Equal(t, []string{"Saved the plan " + planName + ": it is the plan in use."}, texts)
	assert.FileExists(t, f.planPath())
	assert.Equal(t, f.planPath(), f.store.Selected(state.KindPlan))
	assert.Equal(t, f.dir, f.store.Folder(state.KindPlan))
	assert.Equal(t, plan.Version, w.(Model).report.Plan.Version)

	// a plan of that name is there now: the wizard says so in the form
	w = f.wizardAt(plan.TemplateHierarchy, f.answers(plan.TemplateHierarchy))
	w, texts = f.confirm(w)
	assert.Equal(t, stageForm, w.(Model).stage)
	require.Len(t, texts, 1)
	assert.Contains(t, texts[0], "a new plan gets a folder of its own")
}

// Each template has its form, and its plan is written.
func TestWizardTemplates(t *testing.T) {
	t.Parallel()
	for _, info := range plan.Templates() {
		t.Run(string(info.Template), func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			answers := f.answers(info.Template)
			if info.ExistingIssuer {
				// the key of the CA that signs is on a token
				answers[fieldIssuerCert], answers[fieldIssuerKey] = f.issuer()
				answers[fieldWhere], answers[fieldCrypto] = whereFile, f.write("tokens/softhsm.json", tokenText)
			}
			if info.Sign {
				answers[fieldOrganization], answers[fieldCountry] = "", ""
				answers[fieldCSR] = f.write("media/l1.csr", f.csr())
				answers[fieldIssuerConfig] = f.write("outside/ca-config.root.yaml", signConfig)
				answers[fieldProfile] = "L1_CA"
			}
			w := f.drafted(info.Template, answers)
			draft := w.(Model).wizard.draft
			assert.Equal(t, info.Template, draft.Request.Template)
			assert.False(t, draft.Report.BlocksRehearsal(), "%v", draft.Report.Findings)
			w, texts := f.press(w, "enter")
			require.Equal(t, stagePlan, w.(Model).stage, texts)
			assert.Len(t, w.(Model).rows, len(draft.Report.Plan.Roots)+len(draft.Report.Plan.Requests)+
				len(draft.Report.Plan.Signings)+len(draft.Report.Plan.Bundles)+len(draft.Report.Plan.CRLs))
		})
	}
}

// The values of the form are checked by the request the form fills.
func TestWizardValues(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	info := plan.Templates()[0]

	for name, change := range map[string]func(form.Values){
		"no name":          func(v form.Values) { v[fieldName] = "" },
		"bad country":      func(v form.Values) { v[fieldCountry] = "usa" },
		"no configuration": func(v form.Values) { v[fieldWhere] = whereFile },
		"bad size":         func(v form.Values) { v[caField(0, partSize)] = "big" },
		"bad validity":     func(v form.Values) { v[caField(1, partValidity)] = "forever" },
		"escape":           func(v form.Values) { v[fieldOrganization] = "Ex\x1b[2Jample" },
	} {
		values := f.answers(info.Template)
		change(values)
		req, err := planRequest(info, values)
		if err == nil {
			err = req.Validate()
		}
		assert.Error(t, err, name)
	}

	values := f.answers(info.Template)
	values[fieldWhere] = whereFile
	values[fieldCrypto] = "/etc/crypto.yaml"
	values[caField(2, partValidity)] = "1800d"
	req, err := planRequest(info, values)
	require.NoError(t, err)
	assert.Equal(t, "/etc/crypto.yaml", req.Crypto)
	assert.Equal(t, 1800*day, req.CAs[2].Expiry)

	for text, want := range map[string]time.Duration{
		"20y":    20 * year,
		"90d":    90 * day,
		"43800h": 43800 * time.Hour,
		" 5y ":   5 * year,
	} {
		got, err := parseValidity(text)
		require.NoError(t, err, text)
		assert.Equal(t, want, got, text)
	}
	for _, text := range []string{"", "0y", "-1d", "y", "1000y", "1.5y", "soon", "-5h"} {
		_, err := parseValidity(text)
		assert.Error(t, err, text)
	}
	assert.Equal(t, "20y", formatValidity(20*year))
	assert.Equal(t, "90d", formatValidity(90*day))
	assert.Equal(t, "5h", formatValidity(5*time.Hour))
	assert.Empty(t, formatValidity(0))
	assert.Equal(t, "ML-DSA-65", sizeName("ML-DSA", 65))
	assert.Equal(t, "P-384", sizeName("ECDSA", 384))
	assert.Equal(t, "4096 bits", sizeName("RSA", 4096))
	assert.Equal(t, "7", sizeName("other", 7))
}

// testNow is the time the plans of the tests are checked for.
var testNow = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

// tokenText is a token configuration of a module that is not on the
// machine, without a PIN.
const tokenText = `{"Manufacturer":"SoftHSM","Model":"xpki_ceremony","Path":"/nowhere/libsofthsm2.so","TokenLabel":"ceremony"}`

// issuer writes the files of a CA that is not in the plan, whose key is
// on the token of tokenText: its certificate, valid for 30 years, and the
// reference of its key.
func (f *fixture) issuer() (cert, keyRef string) {
	f.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(f.t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Outside Root"},
		NotBefore:             testNow.AddDate(0, 0, -1),
		NotAfter:              testNow.AddDate(30, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(f.t, err)
	cert = f.write("outside/root.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	keyRef = f.write("outside/root.key", "pkcs11:manufacturer=SoftHSM;model=xpki_ceremony;serial=5d2c;id=0102;type=private\n")
	return cert, keyRef
}

// signConfig is the CA configuration of the CA of issuer.
const signConfig = `profiles:
  L1_CA:
    expiry: 87600h
    usages:
      - cert sign
      - crl sign
    ca_constraint:
      is_ca: true
      max_path_len: 0
`

// csr returns the request of a CA whose key is on another machine.
func (f *fixture) csr() string {
	f.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(f.t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "Outside Level 1 CA"},
	}, key)
	require.NoError(f.t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// The plan of a signature takes its request and its issuer from its own
// files: its session needs no sealed session, and says so.
func TestSignPlanNeedsNoInput(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// the module of the token is a file, so that a session may open
	module, err := providertest.WriteModule(f.dir)
	require.NoError(t, err)
	token, err := providertest.WriteConfig(f.dir, module, "xpki_ceremony")
	require.NoError(t, err)
	answers := f.answers(plan.TemplateSign)
	answers[fieldOrganization], answers[fieldCountry] = "", ""
	answers[fieldWhere], answers[fieldCrypto] = whereFile, token
	answers[fieldIssuerCert], answers[fieldIssuerKey] = f.issuer()
	answers[fieldCSR] = f.write("media/l1.csr", f.csr())
	answers[fieldIssuerConfig] = f.write("outside/ca-config.root.yaml", signConfig)
	answers[fieldProfile] = "L1_CA"
	w := f.drafted(plan.TemplateSign, answers)
	w, _ = f.press(w, "enter")
	require.Equal(t, stagePlan, w.(Model).stage)
	view := f.view(w)
	assert.Contains(t, view, "request/l1.csr")
	assert.Contains(t, view, "L1_CA")

	w, _ = f.press(w, "s")
	m := w.(Model)
	require.Equal(t, evidence.SessionSigning, m.start.typ)
	assert.Contains(t, f.view(w), "None, and none is needed")
	_, texts := f.press(w, "enter")
	assert.NotContains(t, texts, noInputText)
}

// A PIN that is written in a token configuration the plan copies is not
// drawn, and the redactor of the log has it before anything is shown.
func TestWizardPIN(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	token := f.write("tokens/softhsm.json",
		`{"Manufacturer":"SoftHSM","Model":"ceremony","Path":"/nowhere/libsofthsm2.so","TokenLabel":"ceremony","Pin":"`+literalPIN+`"}`)
	answers := f.answers(plan.TemplateRoot)
	answers[fieldWhere], answers[fieldCrypto] = whereFile, token
	w := f.drafted(plan.TemplateRoot, answers)

	f.mu.Lock()
	assert.Contains(t, f.redacted, literalPIN)
	f.mu.Unlock()
	m := w.(Model)
	assert.NotContains(t, strings.Join(m.draftLines(f.size.Width), "\n"), literalPIN)
	// the copy has the PIN in its place, as the JSON encoder writes it
	assert.Contains(t, strings.Join(m.draftLines(f.size.Width), "\n"), "redacted")
	// the module is not on this machine: the plan is written all the same
	assert.False(t, m.wizard.draft.Report.BlocksRehearsal())
	assert.True(t, m.wizard.draft.Report.BlocksSession())
	assert.Contains(t, strings.Join(m.draftLines(f.size.Width), "\n"), "Its errors are about this machine")

	w, _ = f.press(w, "enter")
	require.Equal(t, stagePlan, w.(Model).stage)
	assert.NotContains(t, w.View(f.size.Width, f.size.Height), literalPIN)
	assert.Contains(t, f.view(w), "rehearsed, and not run on this machine")
}

func TestPlan(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	m := w.(Model)
	assert.Equal(t, []string{"enter", "h", "s", "l", "up/down", "c", "r", "i", "esc"}, helps(m.Keys()))
	assert.False(t, m.Modal())
	f.golden("plan", w)

	// the entries, in the order of the plan
	var ids []string
	for _, r := range m.rows {
		ids = append(ids, r.kind+" "+r.id)
	}
	assert.Equal(t, []string{"root root", "request l1_ca", "request l2_ca", "signing l1_ca", "signing l2_ca", "bundle cabundle"}, ids)

	// enter on the root opens its CSR profile in Profiles, checked as
	// the one of a root
	_, msgs := f.pressed(w, "enter")
	p := f.inProfiles(shown(t, msgs, "Profiles"))
	view := tuitest.Plain(p.View(f.size.Width, f.size.Height))
	assert.Contains(t, view, "csr_profile/root.yaml")
	assert.Contains(t, view, "checked as the profile of a root")

	// a request is the one of a CA
	w, _ = f.press(w, "down")
	_, msgs = f.pressed(w, "enter")
	p = f.inProfiles(shown(t, msgs, "Profiles"))
	view = tuitest.Plain(p.View(f.size.Width, f.size.Height))
	assert.Contains(t, view, "csr_profile/l1_ca.yaml")
	assert.Contains(t, view, "checked as the profile of a CA")

	// c on it has no certificate profile: the whole CA configuration
	assert.Contains(t, f.view(w), "c opens the CA configuration")

	// a signing has its certificate profile in the CA configuration, at its
	// line, for enter and for c
	w, _ = f.press(w, "down", "down")
	assert.Contains(t, f.view(w), "enter opens the certificate profile L1_CA in the CA configuration")
	for _, name := range []string{"enter", "c"} {
		_, msgs = f.pressed(w, name)
		p = f.inProfiles(shown(t, msgs, "Profiles"))
		view = tuitest.Plain(p.View(f.size.Width, f.size.Height))
		assert.Contains(t, view, "ca-config.yaml", name)
		assert.Contains(t, view, "CA configuration", name)
		assert.Regexp(t, `>\s+\d+\s+L1_CA:`, view, name)
	}

	// c on a root opens its own
	_, msgs = f.pressed(f.at(w, 0), "c")
	p = f.inProfiles(shown(t, msgs, "Profiles"))
	assert.Regexp(t, `>\s+\d+\s+ROOT:`, tuitest.Plain(p.View(f.size.Width, f.size.Height)))

	// a bundle has no file
	w, _ = f.press(w, "down", "down")
	assert.Equal(t, "bundle", w.(Model).rows[w.(Model).cursor].kind)
	_, msgs = f.pressed(w, "enter")
	assert.Empty(t, msgs)

	// the cursor stays in the list
	w, _ = f.press(w, "pgdown", "pgdown")
	assert.Equal(t, w.(Model).items()-1, w.(Model).cursor)
	w, _ = f.press(w, "pgup", "pgup", "up")
	assert.Zero(t, w.(Model).cursor)

	// esc goes to the start page, with the plan in use
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageStart, w.(Model).stage)
	assert.Contains(t, f.view(w), "<dir>/test-ca/ceremony.yaml")
	w, _ = f.press(w, "enter")
	assert.Equal(t, stagePlan, w.(Model).stage)
}

// A finding of a file Profiles opens leads there, to its line; the
// plan is checked again when the workspace is shown and with r.
func TestPlanFindings(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	rows := len(w.(Model).rows)

	// a key the CSR profile does not have, at its end
	profile := filepath.Join(f.dir, planName, "csr_profile", "l1_ca.yaml")
	data, err := os.ReadFile(profile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(profile, append(data, []byte("bogus: 1\n")...), 0o600))
	line := strings.Count(string(data), "\n") + 1

	w, _ = screentest.Drive(t, w, kit.ShownMsg{})
	m := w.(Model)
	require.NotEmpty(t, m.report.Findings)
	at := -1
	for i, finding := range m.report.Findings {
		if finding.File == profile && finding.Line == line {
			at = i
		}
	}
	require.NotEqual(t, -1, at, "%v", m.report.Findings)
	assert.Contains(t, f.view(w), "csr_profile/l1_ca.yaml:")

	for range rows + at {
		w, _ = f.press(w, "down")
	}
	assert.Contains(t, f.view(w), "enter opens the file of the finding")
	f.golden("finding", w)
	_, msgs := f.pressed(w, "enter")
	p := f.inProfiles(shown(t, msgs, "Profiles"))
	assert.Contains(t, tuitest.Plain(p.View(f.size.Width, f.size.Height)), "bogus")

	// a finding of the plan file is not opened there
	require.NoError(t, os.WriteFile(profile, data, 0o600))
	planFile := f.planPath()
	text, err := os.ReadFile(planFile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(planFile, append(text, []byte("unknown: 1\n")...), 0o600))
	w, _ = f.press(w, "r")
	m = w.(Model)
	assert.Less(t, m.cursor, m.items(), "the cursor stays in the list")
	unknown := slices.IndexFunc(m.report.Findings, func(f pkiconf.Finding) bool { return f.Severity == pkiconf.Error })
	require.NotEqual(t, -1, unknown, "%v", m.report.Findings)
	assert.Equal(t, planFile, m.report.Findings[unknown].File)
	w, _ = f.press(w, "pgup", "pgup")
	for range rows + unknown {
		w, _ = f.press(w, "down")
	}
	w, texts := f.press(w, "enter")
	assert.Equal(t, []string{notLinkedText}, texts)

	// a plan that is not read has findings only
	require.NoError(t, os.WriteFile(planFile, []byte("version: [\n"), 0o600))
	w, _ = f.press(w, "r")
	m = w.(Model)
	assert.Nil(t, m.report.Plan)
	assert.Empty(t, m.rows)
	assert.Zero(t, m.cursor)
	assert.Contains(t, f.view(w), "not rehearsed or run until the errors are put right")
	_, texts = f.press(w, "c")
	assert.Equal(t, []string{notReadText}, texts)

	// a plan that is gone: the start page, and why
	require.NoError(t, os.Remove(planFile))
	w, msgs = f.pressed(w, "r")
	_, failed := screentest.Notices(msgs)
	assert.True(t, failed)
	assert.Equal(t, stageStart, w.(Model).stage)
}

// A plan without a CA configuration: one of a request only, whose CA signs
// nothing.
func TestPlanWithoutCA(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.drafted(plan.TemplateRequest, f.answers(plan.TemplateRequest))
	w, _ = f.press(w, "enter")
	require.Equal(t, stagePlan, w.(Model).stage)
	path := w.(Model).report.Path
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte(strings.Replace(string(data), "ca_config: ca-config.l1.yaml\n", "", 1)), 0o600))
	w, _ = f.press(w, "r")
	require.Empty(t, w.(Model).report.Plan.CAConfig)
	_, texts := f.press(w, "c")
	assert.Equal(t, []string{noCAText}, texts)
	assert.Equal(t, pkiconf.UseUnknown, w.(Model).rows[0].use, "no signing says what the request is for")
}

func TestBrowse(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.made()

	w := f.workspace()
	w, _ = f.press(w, "o")
	m := w.(Model)
	require.Equal(t, stageBrowse, m.stage)
	view := f.view(w)
	assert.Contains(t, view, "Open a ceremony plan")
	assert.Contains(t, view, planName)

	// esc leaves the browser
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageStart, w.(Model).stage)

	// a plan that is picked is opened
	w, _ = f.press(w, "o")
	w, _ = screentest.Drive(t, w, kit.PickedMsg{ID: browseID, Path: f.planPath()})
	assert.Equal(t, stagePlan, w.(Model).stage)
	assert.Equal(t, f.planPath(), w.(Model).report.Path)

	// the browser starts in the folder of the plans, on the plan in use
	w, _ = f.press(w, "esc", "o")
	assert.Contains(t, f.view(w), ">  "+planName+"/")

	// the working folder of the run is where the browser starts
	w, _ = screentest.Drive(t, w, kit.WorkDirMsg{Dir: filepath.Join(f.dir, planName), Seq: 1})
	w, _ = f.press(w, "esc", "o")
	assert.Contains(t, f.view(w), "ceremony.yaml")
}

// The pickers of the form mark the files of the kinds they ask for.
func TestPickers(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	token := f.write("tokens/softhsm.json", tokenText)
	cert, keyRef := f.issuer()
	config := only(filekind.Crypto, filekind.Token)
	assert.True(t, config(token).Wanted)
	assert.False(t, config(cert).Wanted)
	assert.Equal(t, string(filekind.Token), config(token).ID)
	assert.True(t, only(filekind.Certificate)(cert).Wanted)
	assert.True(t, only(filekind.KeyRef)(keyRef).Wanted)
	assert.False(t, only(filekind.KeyRef)(cert).Wanted)

	// the browser of plans picks a plan file and nothing else
	f.made()
	assert.True(t, describe(f.planPath()).Wanted)
	assert.False(t, describe(token).Wanted)
}

// A draft with an error a rehearsal meets is not written, and nothing
// runs while a plan is read.
func TestNotWritten(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.drafted(plan.TemplateHierarchy, f.answers(plan.TemplateHierarchy))
	m := w.(Model)
	m.wizard.draft.Report.Findings = append(m.wizard.draft.Report.Findings, pkiconf.Finding{
		Severity: pkiconf.Error,
		Rule:     "plan-id",
		File:     m.wizard.draft.Path,
		Message:  "made up for the test",
	})
	assert.Equal(t, []string{"esc", "up/down", "i"}, helps(m.Keys()))
	assert.Contains(t, strings.Join(m.draftLines(f.size.Width), "\n"), "is not written")
	w, _ = f.press(m, "enter")
	assert.Equal(t, stageDraft, w.(Model).stage)
	assert.NoDirExists(t, filepath.Join(f.dir, planName))

	// while a plan is read the keys wait
	m.reading = true
	assert.Empty(t, m.Keys())
	assert.Contains(t, f.view(m), "Reading...")
}

// What comes from a plan is escaped where it is drawn.
func TestHostile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	planFile := f.planPath()
	text, err := os.ReadFile(planFile)
	require.NoError(t, err)
	hostile := strings.Replace(string(text), "description: ", "description: \"evil\\e[31m\\u202e\\a\" # ", 1)
	require.NoError(t, os.WriteFile(planFile, []byte(hostile), 0o600))
	w, _ = f.press(w, "r")
	require.NotNil(t, w.(Model).report.Plan)
	assert.Contains(t, w.(Model).report.Plan.Description, "\x1b[31m")
	raw := w.View(f.size.Width, f.size.Height)
	assert.NotContains(t, raw, "\x1b[31m")
	assert.NotContains(t, raw, "\U0000202e")
	assert.NotContains(t, raw, "\x07")
	assert.Contains(t, raw, `\x1b[31m`)

	// the form drops what cannot be drawn from an answer
	answers := f.answers(plan.TemplateRoot)
	answers[fieldName] = "other"
	answers[fieldOrganization] = "Ex\U0000202eample"
	w = f.drafted(plan.TemplateRoot, answers)
	assert.Equal(t, "Example", w.(Model).wizard.draft.Request.Organization)

	// a file the plan copies is drawn escaped in the review of the draft
	token := f.write("tokens/hostile.json", strings.Replace(tokenText, `"ceremony"`, `"cere\u202emony\u001b[2J"`, 1))
	answers = f.answers(plan.TemplateRoot)
	answers[fieldName] = "third"
	answers[fieldWhere], answers[fieldCrypto] = whereFile, token
	w = f.drafted(plan.TemplateRoot, answers)
	raw = strings.Join(w.(Model).draftLines(f.size.Width), "\n")
	assert.NotContains(t, raw, "\U0000202e")
	assert.NotContains(t, raw, "\x1b[2J")
	assert.Contains(t, raw, `cere\u202emony`)
}

// Results the workspace does not wait for any more change nothing.
func TestLate(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	m := w.(Model)
	before := f.view(w)
	for _, msg := range []tea.Msg{
		lintedMsg{seq: m.seq - 1, path: "/elsewhere/ceremony.yaml"},
		draftMsg{seq: m.seq + 1},
		writtenMsg{seq: m.seq - 1, path: "/elsewhere/ceremony.yaml"},
		form.SubmittedMsg{ID: wizardID},
		form.CancelledMsg{ID: wizardID},
		kit.PickedMsg{ID: browseID, Path: "/elsewhere/ceremony.yaml"},
		kit.BrowserClosedMsg{ID: browseID},
	} {
		w, _ = screentest.Drive(t, w, msg)
	}
	assert.Equal(t, before, f.view(w))

	// the state file that cannot be written is said once
	w, msgs := screentest.Drive(t, w, savedMsg{err: os.ErrPermission}, savedMsg{err: os.ErrPermission})
	texts, _ := screentest.Notices(msgs)
	assert.Len(t, texts, 1)
	_ = w
}

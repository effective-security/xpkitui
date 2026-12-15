package providers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// The places of the kinds of provider in the list of the wizard.
const (
	kindPKCS11 = iota
	kindAWS
	kindGCP
	kindMemory
)

// wizard opens the form of a kind of provider.
func (f *fixture) wizard(w kit.Workspace, kind int) kit.Workspace {
	f.t.Helper()
	w, _ = f.press(w, "n")
	require.Equal(f.t, stageKind, stageOf(w))
	for range kind {
		w, _ = f.press(w, "down")
	}
	w, _ = f.press(w, "enter")
	require.Equal(f.t, stageWizard, stageOf(w))
	return w
}

// pick picks a file of the folder of the test in the browser a field of
// the form opens, and goes to the next field.
func (f *fixture) pick(w kit.Workspace, name string) kit.Workspace {
	f.t.Helper()
	w, _ = f.press(w, "enter", "/")
	w = f.typed(w, name)
	// the filter is kept, the file picked, the field left
	w, _ = f.press(w, "enter", "enter", "tab")
	return w
}

// tokenPage fills the page of the module and the token.
func (f *fixture) tokenPage(w kit.Workspace, model, label string) kit.Workspace {
	f.t.Helper()
	w = f.pick(w, filepath.Base(f.module))
	// the manufacturer as it is
	w, _ = f.press(w, "enter")
	w = f.typed(w, model)
	w, _ = f.press(w, "enter")
	w = f.typed(w, label)
	// the label, and no serial number
	w, _ = f.press(w, "enter", "enter")
	return w
}

// filePage leaves the fields of the page of the file as they are, but
// the name when one is given. The review page of the form follows.
func (f *fixture) filePage(w kit.Workspace, name string) kit.Workspace {
	f.t.Helper()
	// the format, the folder
	w, _ = f.press(w, "enter", "tab")
	if name != "" {
		for range 40 {
			w, _ = f.press(w, "backspace")
		}
		w = f.typed(w, name)
	}
	// the name, a file that exists, no crypto configuration
	w, _ = f.press(w, "enter", "enter", "enter", "tab", "enter")
	return w
}

func noticeText(out []tea.Msg) string {
	texts, _ := screentest.Notices(out)
	return strings.Join(texts, "\n")
}

// TestWizardPKCS11 writes the configuration of a token with the wizard,
// opens it and checks it at the three levels.
func TestWizardPKCS11(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.workspace()

	w, _ = f.press(w, "n")
	require.Equal(t, stageKind, stageOf(w))
	tuitest.Golden(t, "wizard-kinds", f.view(w))
	assert.Equal(t, []string{"enter choose", "up/down move", "esc leave"}, helps(w.Keys()))
	assert.False(t, w.(kit.Modal).Modal())
	assert.Equal(t, f.dir, w.(Model).wizard.modules, "the folder of the modules was looked for")

	// the cursor stays in the list
	w, _ = f.press(w, "up", "down", "down", "down", "down", "down")
	assert.Equal(t, kindMemory, w.(Model).wizard.cursor)
	w, _ = f.press(w, "up", "up", "up", "x")
	assert.Equal(t, kindPKCS11, w.(Model).wizard.cursor)

	w, _ = f.press(w, "enter")
	require.Equal(t, stageWizard, stageOf(w))
	tuitest.Golden(t, "wizard-form", f.view(w))
	assert.True(t, w.(kit.Modal).Modal(), "tab is a key of the form")
	assert.NotEmpty(t, w.Keys())

	// the browser of the module starts in the folder of the modules
	w, _ = f.press(w, "enter")
	assert.Contains(t, f.view(w), "Pick the PKCS#11 module")
	assert.Contains(t, f.view(w), filepath.Base(f.module))
	assert.NotContains(t, f.view(w), filepath.Base(f.config))
	// and is left without a pick
	w, _ = f.press(w, "esc")
	require.Equal(t, stageWizard, stageOf(w))

	w = f.tokenPage(w, "root", "ceremony")
	assert.Contains(t, f.view(w), "The PIN (page 2 of 3)")
	// the PIN is asked for; no file and no PIN to write
	w, _ = f.press(w, "enter", "tab", "enter")
	assert.Contains(t, f.view(w), "The file (page 3 of 3)")
	w = f.filePage(w, "")
	tuitest.Golden(t, "wizard-answers", f.view(w))

	path := filepath.Join(f.dir, "pkcs11-token.yaml")
	w, out := f.press(w, "enter")
	require.Equal(t, stagePlan, stageOf(w))
	assert.Empty(t, out)
	tuitest.Golden(t, "wizard-review", f.view(w))
	assert.Equal(t, []string{"enter save", "esc back to the form", "up/down scroll"}, helps(w.Keys()))
	assert.False(t, w.(kit.Modal).Modal())
	assert.False(t, w.(kit.Typist).Typing())
	// nothing is written by the review, and nothing was loaded
	_, err := os.Stat(path)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Zero(t, f.hsm.Logins())

	// a key that is no answer, and the keys that scroll
	w, _ = f.press(w, "x", "down", "pgdown", "up", "pgup")
	require.Equal(t, stagePlan, stageOf(w))

	w, out = f.press(w, "enter")
	require.Equal(t, stageList, stageOf(w))
	assert.Equal(t, "Saved "+path+".", noticeText(out))
	assert.Equal(t, path, f.store.Selected(state.KindCrypto))
	assert.Equal(t, f.dir, f.store.Folder(state.KindCrypto))
	saved, err := state.Load(f.store.Path())
	require.NoError(t, err)
	assert.Equal(t, path, saved.Selected(state.KindCrypto), "the state file was written")

	stat, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, pkiconf.FileMode, stat.Mode().Perm())
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "manufacturer: SoftHSM\nmodel: root\npath: "+f.module+"\ntoken_label: ceremony\n", string(content))
	assert.Nil(t, f.manager.Session())
	assert.Zero(t, f.hsm.Logins())
	assert.Equal(t, wizard{modules: f.dir}, w.(Model).wizard, "the wizard keeps nothing")

	// the check of the files, without a provider
	w, out = f.press(w, "v")
	require.Equal(t, stageFindings, stageOf(w))
	assert.Empty(t, out)
	tuitest.Golden(t, "validation-static", f.view(w))
	assert.Equal(t, []string{"esc back", "v validate again", "up/down scroll"}, helps(w.Keys()))
	assert.Zero(t, f.hsm.Logins(), "a check opens nothing")
	w, _ = f.press(w, "down", "x", "esc")
	require.Equal(t, stageList, stageOf(w))

	// the configuration of the wizard opens as any other
	w, _ = f.press(w, "enter")
	require.Equal(t, stageConfirm, stageOf(w))
	w, _ = f.press(w, "y")
	require.Equal(t, stagePIN, stageOf(w))
	w, out = f.login(w, pin)
	text, ok := screentest.Provider(out)
	require.True(t, ok)
	assert.Equal(t, "SoftHSM/root (pkcs11, local)", text)

	// and the live level asks the providers
	f.hsm.Tokens = []cryptoprov.TokenInfo{
		{SlotID: 7, Label: "ceremony", Serial: "a1", Model: "SoftHSM v2", Current: true},
	}
	w, out = f.press(w, "v")
	require.Equal(t, stageFindings, stageOf(w))
	assert.Empty(t, out)
	tuitest.Golden(t, "validation-live", f.view(w))
	assert.Equal(t, 1, f.hsm.Logins(), "the check logs in to nothing")

	// what a provider does not answer is a finding of the live level
	f.hsm.TokensErr = assert.AnError
	w, _ = f.press(w, "v")
	require.Equal(t, stageFindings, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "Live                    1 error")
	assert.Contains(t, view, "SoftHSM root did not list its tokens")
	w, _ = f.press(w, "esc")
	require.Equal(t, stageList, stageOf(w))
	require.NotNil(t, f.manager.Session(), "the providers stay open")
}

// TestWizardWritesAPIN checks the PIN that is written into a
// configuration: it is in the file and nowhere else.
func TestWizardWritesAPIN(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.wizard(f.workspace(), kindPKCS11)
	w = f.tokenPage(w, "root", "ceremony")
	// the PIN is written into the configuration; no file of a PIN
	w, _ = f.press(w, "down", "down", "enter", "tab")
	w = f.typed(w, pin)
	w, _ = f.press(w, "enter")
	w = f.filePage(w, "with-pin")
	assert.Contains(t, f.view(w), "PIN to write          (set, not shown)")
	assert.Contains(t, f.view(w), "is written into the configuration")

	w, _ = f.press(w, "enter")
	require.Equal(t, stagePlan, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "pin: '"+pkiconf.PINMask+"'")
	assert.Contains(t, view, "Check  1 warning")
	assert.Contains(t, view, "with-pin.yaml:5")
	assert.Contains(t, f.redacted, pin, "the redactor has the PIN")

	// back to the form: the PIN is gone, the other answers are there
	back, _ := f.press(w, "esc")
	require.Equal(t, stageWizard, stageOf(back))
	assert.Empty(t, screentest.Holds(back, pin, f.manager))
	assert.Contains(t, f.view(back), filepath.Join("<dir>", filepath.Base(f.module)))
	// and the form is left
	back, _ = f.press(back, "esc")
	require.Equal(t, stageKind, stageOf(back))
	back, _ = f.press(back, "esc")
	require.Equal(t, stageList, stageOf(back))
	assert.Empty(t, screentest.Holds(back, pin, f.manager))

	// a warning does not keep a configuration from its file
	path := filepath.Join(f.dir, "with-pin.yaml")
	w, out := f.press(w, "enter")
	require.Equal(t, stageList, stageOf(w))
	assert.Equal(t, "Saved "+path+".", noticeText(out))
	assert.Empty(t, screentest.Holds(w, pin, f.manager))
	assert.Empty(t, screentest.Holds(out, pin))
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(content), "pin: "+pin+"\n")
	stat, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, pkiconf.FileMode, stat.Mode().Perm())

	// it opens without a question for the PIN
	w, _ = f.press(w, "enter", "y")
	require.Equal(t, stageList, stageOf(w))
	require.NotNil(t, f.manager.Session())
	assert.Empty(t, f.early, "the redactor had the PIN before the token")
	w, _ = f.press(w, "v")
	require.Equal(t, stageFindings, stageOf(w))
	assert.Contains(t, f.view(w), "Static rules            1 warning")

	require.NoError(t, f.store.Save())
	saved, err := os.ReadFile(f.store.Path())
	require.NoError(t, err)
	assert.NotContains(t, string(saved), pin)
	for _, view := range f.views {
		assert.NotContains(t, view, pin)
	}
}

// TestWizardRefusesErrors checks that a configuration whose check has an
// error is not written.
func TestWizardRefusesErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// a module others can write
	require.NoError(t, os.Chmod(f.module, 0o666))
	w := f.wizard(f.workspace(), kindPKCS11)
	w = f.tokenPage(w, "root\x1b[2J", "ceremony")
	w, _ = f.press(w, "enter", "tab", "enter")
	w = f.filePage(w, "")
	w, _ = f.press(w, "enter")
	require.Equal(t, stagePlan, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "Check  1 error")
	assert.Contains(t, view, "A configuration with an error is not written.")
	assert.Equal(t, []string{"esc back to the form", "up/down scroll"}, helps(w.Keys()))

	// a control character that is typed does not get into a field
	assert.Contains(t, view, "model: root[2J")
	assert.NotContains(t, w.View(viewWidth, viewHeight), "\x1b[2J")

	w, out := f.press(w, "enter")
	require.Equal(t, stagePlan, stageOf(w))
	assert.Empty(t, out)
	_, err := os.Stat(filepath.Join(f.dir, "pkcs11-token.yaml"))
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Empty(t, f.store.Selected(state.KindCrypto))

	// the form comes back with its answers
	w, _ = f.press(w, "esc")
	require.Equal(t, stageWizard, stageOf(w))
	assert.Contains(t, f.view(w), filepath.Join("<dir>", filepath.Base(f.module)))
	assert.Contains(t, f.view(w), "ceremony")
}

// TestWizardCrypto adds configurations to a crypto configuration: a new
// one, then one that exists.
func TestWizardCrypto(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.wizard(f.workspace(), kindMemory)
	assert.Contains(t, f.view(w), "The file")
	// JSON, the folder, the name, a file that exists
	w, _ = f.press(w, "down", "enter", "tab", "enter", "enter")
	// the default provider of a new crypto configuration
	w, _ = f.press(w, "down", "down", "enter", "tab")
	w = f.typed(w, "crypto")
	w, _ = f.press(w, "enter")
	view := f.view(w)
	assert.Contains(t, view, filepath.Join("<dir>", "inmem.json")+"  new")
	assert.Contains(t, view, filepath.Join("<dir>", "crypto.json")+"  new")

	w, _ = f.press(w, "enter")
	require.Equal(t, stagePlan, stageOf(w))
	tuitest.Golden(t, "wizard-crypto", f.view(w))
	token, crypto := filepath.Join(f.dir, "inmem.json"), filepath.Join(f.dir, "crypto.json")
	w, out := f.press(w, "enter")
	require.Equal(t, stageList, stageOf(w))
	assert.Equal(t, "Saved "+token+" and "+crypto+".", noticeText(out))
	assert.Equal(t, crypto, f.store.Selected(state.KindCrypto), "the crypto configuration is the one to open")
	cfg, err := loader.LoadConfig(crypto)
	require.NoError(t, err)
	assert.Equal(t, token, cfg.Default)

	// a provider of AWS KMS is added to a crypto configuration with
	// comments
	original := "# the providers of the service\ndefault: inmem\n"
	existing := filepath.Join(f.dir, "service.yaml")
	require.NoError(t, os.WriteFile(existing, []byte(original), 0o600))
	w = f.wizard(w, kindAWS)
	assert.Contains(t, f.view(w), "The service.")
	// the model as it is, a region, no endpoint
	w, _ = f.press(w, "enter")
	w = f.typed(w, "eu-west-1")
	w, _ = f.press(w, "enter", "enter")
	assert.Contains(t, f.view(w), "Advanced: how keys are found by their label")
	// scan, tag search on, no tagging endpoint, 4 at once, no cache size
	w, _ = f.press(w, "down", "down", "enter", "down", "enter", "enter")
	w = f.typed(w, "4")
	w, _ = f.press(w, "enter", "enter")
	// YAML, the folder, the name, a file that exists
	w, _ = f.press(w, "enter", "tab", "enter", "enter")
	// another provider of the crypto configuration that exists
	w, _ = f.press(w, "down", "enter")
	w = f.pick(w, "service.yaml")
	w, _ = f.press(w, "enter")
	assert.Contains(t, f.view(w), filepath.Join("<dir>", "service.yaml")+"  exists already")

	w, _ = f.press(w, "enter")
	require.Equal(t, stagePlan, stageOf(w))
	tuitest.Golden(t, "wizard-diff", f.view(w))
	w, out = f.press(w, "enter")
	require.Equal(t, stageList, stageOf(w))
	assert.Contains(t, noticeText(out), "Saved ")
	assert.Equal(t, existing, f.store.Selected(state.KindCrypto))
	changed, err := os.ReadFile(existing)
	require.NoError(t, err)
	assert.Equal(t, original+"providers:\n  - aws-kms.yaml\n", string(changed))
	kept, err := os.ReadFile(existing + pkiconf.BackupSuffix)
	require.NoError(t, err)
	assert.Equal(t, original, string(kept))
	content, err := os.ReadFile(filepath.Join(f.dir, "aws-kms.yaml"))
	require.NoError(t, err)
	assert.Equal(t, "manufacturer: AWSKMS\nmodel: KMS\nattributes: Region=eu-west-1,TagSearch=true,LabelSearch=scan,DescribeConcurrency=4\n", string(content))
}

// TestWizardGCP checks the form of a key ring.
func TestWizardGCP(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.wizard(f.workspace(), kindGCP)
	// the model, then a key ring that is none
	w, _ = f.press(w, "enter")
	w = f.typed(w, "ring")
	w, _ = f.press(w, "enter")
	assert.Contains(t, f.view(w), "not the resource name of a key ring")
	assert.Contains(t, f.view(w), "The key ring.")
	for range len("ring") {
		w, _ = f.press(w, "backspace")
	}
	w = f.typed(w, "projects/p/locations/us/keyRings/r")
	w, _ = f.press(w, "enter", "enter")
	w = f.filePage(w, "ring")
	w, _ = f.press(w, "enter")
	require.Equal(t, stagePlan, stageOf(w))
	assert.Contains(t, f.view(w), "attributes: Keyring=projects/p/locations/us/keyRings/r")
	assert.Contains(t, f.view(w), "Check  no findings")
	w, _ = f.press(w, "enter")
	require.Equal(t, stageList, stageOf(w))
	assert.Equal(t, filepath.Join(f.dir, "ring.yaml"), f.store.Selected(state.KindCrypto))
}

// TestWizardKeepsAFile checks that a file that exists is not replaced
// unasked, and is kept when it is replaced.
func TestWizardKeepsAFile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	path := filepath.Join(f.dir, "inmem.yaml")
	require.NoError(t, os.WriteFile(path, []byte("manufacturer: inmem\nmodel: old\n"), 0o644))

	w := f.wizard(f.workspace(), kindMemory)
	w = f.filePage(w, "")
	assert.Contains(t, f.view(w), filepath.Join("<dir>", "inmem.yaml")+"  exists already")
	w, out := f.press(w, "enter")
	require.Equal(t, stageWizard, stageOf(w), "the form is shown again")
	assert.Contains(t, noticeText(out), "file exists")
	_, failed := screentest.Notices(out)
	assert.True(t, failed)

	// the file is replaced when the form says so
	w, _ = f.press(w, "enter", "tab", "enter", "down", "enter", "enter", "tab", "enter")
	w, _ = f.press(w, "enter")
	require.Equal(t, stagePlan, stageOf(w))
	assert.Contains(t, f.view(w), "The file exists. It is replaced, and kept as inmem.yaml.bak.")

	// a file that changes after the review is not replaced: the form
	// comes back
	require.NoError(t, os.WriteFile(path, []byte("manufacturer: inmem\nmodel: newer\n"), 0o644))
	late, out := f.press(w, "enter")
	require.Equal(t, stageWizard, stageOf(late))
	assert.Contains(t, noticeText(out), "changed after it was read")

	require.NoError(t, os.WriteFile(path, []byte("manufacturer: inmem\nmodel: old\n"), 0o644))
	w, _ = f.press(w, "enter")
	require.Equal(t, stageList, stageOf(w))
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "manufacturer: inmem\n", string(content))
	kept, err := os.ReadFile(path + pkiconf.BackupSuffix)
	require.NoError(t, err)
	assert.Equal(t, "manufacturer: inmem\nmodel: old\n", string(kept))
}

func TestWizardRequest(t *testing.T) {
	t.Parallel()
	values := form.Values{
		fieldModule:       "/lib/token.so",
		fieldManufacturer: " Acme ",
		fieldModel:        " hsm ",
		fieldLabel:        "a label ",
		fieldSerial:       " 01 ",
		fieldPINSource:    pinFile,
		fieldPINFile:      "/secure/pin",
		fieldPIN:          "ignored",
		fieldFormat:       string(pkiconf.JSON),
		fieldFolder:       "/etc/pki",
		fieldName:         " token ",
		fieldForce:        forceYes,
		fieldCrypto:       cryptoDefault,
		fieldCryptoName:   "crypto",
	}
	req, err := wizardRequest(cryptoprov.ProviderTypePKCS11, values)
	require.NoError(t, err)
	assert.Equal(t, pkiconf.NewConfigRequest{
		Token: pkiconf.TokenSpec{
			Type:         cryptoprov.ProviderTypePKCS11,
			Manufacturer: "Acme",
			Model:        "hsm",
			Module:       "/lib/token.so",
			TokenLabel:   "a label ",
			TokenSerial:  "01",
			PINFile:      "/secure/pin",
		},
		Format:  pkiconf.JSON,
		Folder:  "/etc/pki",
		Name:    "token",
		Force:   true,
		Crypto:  "/etc/pki/crypto.json",
		Default: true,
	}, req)
	require.NoError(t, req.Validate())

	change := func(name, value string) form.Values {
		out := make(form.Values, len(values))
		for k, v := range values {
			out[k] = v
		}
		out[name] = value
		return out
	}
	for name, tc := range map[string]struct {
		values form.Values
		say    string
	}{
		"no PIN file":   {values: change(fieldPINFile, ""), say: "file of the PIN is not picked"},
		"no PIN":        {values: change(fieldPIN, "") /* with the source below */, say: ""},
		"two cryptos":   {values: change(fieldCryptoFile, "/etc/pki/other.yaml"), say: "not both"},
		"no crypto":     {values: change(fieldCryptoName, ""), say: "is not named"},
		"no folder":     {values: change(fieldFolder, ""), say: "folder of the configuration is required"},
		"a literal PIN": {values: change(fieldPINSource, pinLiteral), say: ""},
	} {
		_, err := wizardRequest(cryptoprov.ProviderTypePKCS11, tc.values)
		if tc.say == "" {
			require.NoError(t, err, name)
			continue
		}
		require.ErrorContains(t, err, tc.say, name)
	}
	empty := change(fieldPINSource, pinLiteral)
	empty[fieldPIN] = ""
	_, err = wizardRequest(cryptoprov.ProviderTypePKCS11, empty)
	require.ErrorContains(t, err, "PIN to write is empty")

	// a crypto configuration that exists is taken as it is
	picked := change(fieldCryptoFile, "/srv/crypto.yaml")
	picked[fieldCryptoName] = ""
	picked[fieldCrypto] = cryptoAdd
	req, err = wizardRequest(cryptoprov.ProviderTypeGCP, picked)
	require.NoError(t, err)
	assert.Equal(t, "/srv/crypto.yaml", req.Crypto)
	assert.False(t, req.Default)
	assert.Empty(t, req.Token.Module, "what belongs to another kind is not taken")
}

// TestWizardMessagesOfOthers checks that the wizard takes only what is
// its own.
func TestWizardMessagesOfOthers(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.workspace()

	// results without a wizard
	for _, msg := range []tea.Msg{
		plannedMsg{seq: w.(Model).seq},
		writtenMsg{seq: w.(Model).seq},
		form.SubmittedMsg{ID: wizardID},
		form.CancelledMsg{ID: wizardID},
	} {
		next, cmd := w.Update(msg)
		assert.Equal(t, stageList, stageOf(next))
		assert.Nil(t, cmd)
	}

	// a late plan, in the review
	w = f.wizard(w, kindMemory)
	w = f.filePage(w, "")
	w, _ = f.press(w, "enter")
	require.Equal(t, stagePlan, stageOf(w))
	plan := w.(Model).wizard.plan
	require.NotNil(t, plan)
	next, cmd := w.Update(plannedMsg{seq: w.(Model).seq - 1})
	assert.Same(t, plan, next.(Model).wizard.plan)
	assert.Nil(t, cmd)
	next, cmd = w.Update(writtenMsg{seq: w.(Model).seq - 1, selection: "/x"})
	assert.Equal(t, stagePlan, stageOf(next))
	assert.Nil(t, cmd)

	// while the plan is worked out, and while the files are written, no
	// key does anything
	m := w.(Model)
	m.wizard.plan = nil
	assert.Contains(t, tuitest.Plain(m.View(viewWidth, viewHeight)), "Checking the configuration...")
	assert.Empty(t, m.Keys())
	next, cmd = m.Update(tuitest.Key("enter"))
	assert.Equal(t, stagePlan, stageOf(next))
	assert.Nil(t, cmd)
	m = w.(Model)
	m.wizard.saving = true
	assert.Contains(t, tuitest.Plain(m.View(viewWidth, viewHeight)), "Writing...")
	assert.Empty(t, m.Keys())
	next, cmd = m.Update(tuitest.Key("esc"))
	assert.Equal(t, stagePlan, stageOf(next))
	assert.Nil(t, cmd)

	// a window of another size, in the form and in the review
	small, _ := screentest.Drive(t, w, tea.WindowSizeMsg{Width: 80, Height: 8})
	small, _ = f.press(small, "down", "down")
	assert.Equal(t, 2, small.(Model).wizard.scroll)
	assert.NotContains(t, tuitest.Plain(small.View(80, 8)), "New configuration: review")
	small, _ = f.press(small, "pgup")
	assert.Zero(t, small.(Model).wizard.scroll)
	form, _ := f.press(w, "esc")
	require.Equal(t, stageWizard, stageOf(form))
	form, _ = screentest.Drive(t, form, tea.WindowSizeMsg{Width: 100, Height: 40})
	assert.Equal(t, stageWizard, stageOf(form))
}

// tokenValues are the values of the form of a PKCS#11 configuration that
// leaves the token to be chosen from the module.
func (f *fixture) tokenValues() form.Values {
	return form.Values{
		fieldModule:       f.module,
		fieldManufacturer: softHSM,
		fieldModel:        "root",
		fieldFormat:       string(pkiconf.YAML),
		fieldFolder:       f.dir,
		fieldName:         "chosen",
	}
}

// submit gives the form of the wizard that is shown its values, as the
// form does when it is confirmed.
func (f *fixture) submit(w kit.Workspace, values form.Values) (kit.Workspace, []tea.Msg) {
	f.t.Helper()
	require.Equal(f.t, stageWizard, stageOf(w))
	w, out := screentest.Drive(f.t, w, form.SubmittedMsg{ID: wizardID, Values: values})
	f.view(w)
	return w, out
}

// TestWizardTokens leaves the token of a PKCS#11 configuration empty: the
// module is shown, loaded when the operator says so, and the token is
// chosen from the ones it reports.
func TestWizardTokens(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.hsm.Tokens = []cryptoprov.TokenInfo{
		{SlotID: 1, Label: "ceremony", Serial: "0001", Manufacturer: "SoftHSM project", Model: "SoftHSM v2"},
		{SlotID: 7, Label: "root\x1b[2J", Serial: "0002", Manufacturer: "SoftHSM project", Model: "SoftHSM v2"},
	}
	w := f.wizard(f.workspace(), kindPKCS11)
	assert.Contains(t, f.view(w), "Leave both empty to choose from the tokens the module reports.")
	assert.Contains(t, f.view(w), "The wizard loads it only to list its tokens, and asks first.")

	// the form, with no label and no serial number
	w = f.tokenPage(w, "root", "")
	w, _ = f.press(w, "enter", "tab", "enter")
	w = f.filePage(w, "chosen")
	w, _ = f.press(w, "enter")
	require.Equal(t, stageModule, stageOf(w))
	tuitest.Golden(t, "wizard-module", f.view(w))
	assert.Equal(t, []string{"y load the module and list its tokens", "esc back to the form"}, helps(w.Keys()))
	assert.False(t, w.(kit.Modal).Modal())
	assert.Zero(t, f.hsm.Listed(), "nothing is loaded before the answer")

	// esc: the token is typed in the form, which has its answers
	w, out := f.press(w, "x", "esc")
	assert.Empty(t, out)
	require.Equal(t, stageWizard, stageOf(w))
	assert.Contains(t, f.view(w), filepath.Join("<dir>", filepath.Base(f.module)))
	assert.Zero(t, f.hsm.Listed())
	assert.Empty(t, w.(Model).confirmed)

	// y: the module is asked for its tokens, and for nothing else
	w, _ = f.submit(w, f.tokenValues())
	require.Equal(t, stageModule, stageOf(w))
	w, _ = f.press(w, "y")
	require.Equal(t, stageTokens, stageOf(w))
	assert.Equal(t, 1, f.hsm.Listed())
	assert.Zero(t, f.hsm.Logins())
	assert.Nil(t, f.manager.Session())
	tuitest.Golden(t, "wizard-tokens", f.view(w))
	assert.NotContains(t, w.View(viewWidth, viewHeight), "\x1b[2J", "a label of a token is sanitized")
	assert.Equal(t, []string{"enter choose", "up/down move", "esc back to the form"}, helps(w.Keys()))
	w, _ = f.press(w, "up", "down", "down", "down", "x")
	assert.Equal(t, 1, w.(Model).wizard.token)
	w, _ = f.press(w, "up", "enter")

	// the token that was chosen is in the configuration
	require.Equal(t, stagePlan, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "token_label: ceremony")
	assert.Contains(t, view, "token_serial: \"0001\"")
	assert.Contains(t, view, "no findings")
	m := w.(Model)
	assert.Nil(t, m.wizard.pending)
	assert.Equal(t, "ceremony", m.wizard.answers[fieldLabel])
	// and the form has it when the operator goes back
	w, _ = f.press(w, "esc")
	assert.Contains(t, f.view(w), "> ceremony")
	w, _ = f.press(w, "esc", "esc")
	require.Equal(t, stageList, stageOf(w))

	// a module that was confirmed in this run is not asked about again,
	// while its file is the same; esc in the list goes back to the form
	w = f.wizard(w, kindPKCS11)
	w, _ = f.submit(w, f.tokenValues())
	require.Equal(t, stageTokens, stageOf(w))
	assert.Equal(t, 2, f.hsm.Listed())
	w, _ = f.press(w, "esc")
	require.Equal(t, stageWizard, stageOf(w))
	assert.Contains(t, f.view(w), "Leave both empty to choose")

	// a literal PIN of the form waits with the other values: the log
	// knows it before the module is called, and it goes with the choice
	secret := f.tokenValues()
	secret[fieldPINSource], secret[fieldPIN] = pinLiteral, "pin-of-the-wizard"
	w, _ = f.submit(w, secret)
	require.Equal(t, stageTokens, stageOf(w))
	assert.Contains(t, f.redacted, "pin-of-the-wizard")
	assert.NotEmpty(t, screentest.Holds(w, "pin-of-the-wizard", f.manager))
	back, _ := f.press(w, "esc")
	assert.Empty(t, screentest.Holds(back, "pin-of-the-wizard", f.manager))
	w, _ = f.press(w, "enter")
	require.Equal(t, stagePlan, stageOf(w))
	assert.Contains(t, f.view(w), "pin: '"+pkiconf.PINMask+"'")
	assert.Nil(t, w.(Model).wizard.pending)
	assert.NotContains(t, w.(Model).wizard.answers, fieldPIN)
	w, _ = f.press(w, "esc", "esc", "esc")
	require.Equal(t, stageList, stageOf(w))

	// the file of the module changed since it was confirmed: it is asked
	// about again, and one that changes after the answer is not loaded
	require.NoError(t, os.WriteFile(f.module, []byte("another module"), 0o600))
	w = f.wizard(w, kindPKCS11)
	w, _ = f.submit(w, f.tokenValues())
	require.Equal(t, stageModule, stageOf(w))
	require.NoError(t, os.WriteFile(f.module, []byte("a third module"), 0o600))
	listed := f.hsm.Listed()
	w, out = f.press(w, "y")
	require.Equal(t, stageWizard, stageOf(w))
	assert.Contains(t, noticeText(out), "PKCS#11 module changed after it was confirmed")
	assert.Equal(t, listed, f.hsm.Listed())
	assert.Contains(t, f.view(w), whyNotListed+hintTyped)
	// the form is not sent to the module a second time: it says what is
	// missing
	w, out = f.submit(w, f.tokenValues())
	require.Equal(t, stageWizard, stageOf(w))
	assert.Equal(t, pkiconf.ErrNoToken.Error(), noticeText(out))
	assert.Equal(t, listed, f.hsm.Listed())
}

// TestWizardTokensNotListed goes through the reasons the token is typed:
// the module answers with an error or with no token, its file is gone,
// the build has no PKCS#11 provider.
func TestWizardTokensNotListed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	listed := func(w kit.Workspace) (kit.Workspace, []tea.Msg) {
		t.Helper()
		w = f.wizard(w, kindPKCS11)
		w, _ = f.submit(w, f.tokenValues())
		if stageOf(w) != stageModule {
			return w, nil
		}
		return f.press(w, "y")
	}
	leave := func(w kit.Workspace) kit.Workspace {
		t.Helper()
		w, _ = f.press(w, "esc", "esc")
		require.Equal(t, stageList, stageOf(w))
		return w
	}

	// the module answers with an error
	f.hsm.TokensErr = errors.New("CKR_DEVICE_ERROR\x1b[2J")
	w, out := listed(f.workspace())
	require.Equal(t, stageWizard, stageOf(w))
	texts, failed := screentest.Notices(out)
	assert.True(t, failed)
	require.Len(t, texts, 1)
	assert.Contains(t, texts[0], "list the tokens of PKCS#11 module")
	assert.Contains(t, f.view(w), whyNotListed+hintTyped)
	assert.Empty(t, w.(Model).busy)
	f.hsm.TokensErr = nil
	w = leave(w)

	// no token
	f.list = func(context.Context, string) ([]cryptoprov.TokenInfo, error) {
		return nil, nil
	}
	w, out = listed(w)
	require.Equal(t, stageWizard, stageOf(w))
	assert.Empty(t, out)
	assert.Contains(t, f.view(w), whyNoTokens+hintTyped)
	w = leave(w)

	// a build without the provider, as the library says it
	f.list = func(context.Context, string) ([]cryptoprov.TokenInfo, error) {
		return nil, errors.WithStack(cryptoprov.ErrProviderExcluded)
	}
	w, out = listed(w)
	require.Equal(t, stageWizard, stageOf(w))
	assert.Empty(t, out)
	assert.Contains(t, f.view(w), "This build has no PKCS#11 provider (it was left out)")
	f.list = nil
	w = leave(w)

	// the reason holds for the form it is in, not for the next wizard
	w = f.wizard(w, kindPKCS11)
	assert.Contains(t, f.view(w), "Leave both empty to choose")

	// a module that is not there
	gone := f.tokenValues()
	gone[fieldModule] = filepath.Join(f.dir, "none.so")
	w, out = f.submit(w, gone)
	require.Equal(t, stageWizard, stageOf(w))
	_, failed = screentest.Notices(out)
	assert.True(t, failed)
	assert.Contains(t, f.view(w), whyNotListed)
	w = leave(w)

	// the file of the module is read in a command: keys wait for it,
	// and a late answer is dropped
	w = f.wizard(w, kindPKCS11)
	w, cmd := w.Update(form.SubmittedMsg{ID: wizardID, Values: f.tokenValues()})
	require.Equal(t, stageModule, stageOf(w))
	assert.Contains(t, f.view(w), "Reading the file of the module.")
	assert.Empty(t, w.Keys())
	w, _ = f.press(w, "y", "esc")
	require.Equal(t, stageModule, stageOf(w))
	w, _ = screentest.Drive(t, w, moduleMsg{seq: -1}, tokensMsg{seq: -1})
	require.Equal(t, stageModule, stageOf(w))
	assert.Nil(t, w.(Model).wizard.module)
	w, _ = screentest.Drive(t, w, tuitest.Run(cmd)...)
	require.Equal(t, stageTokens, stageOf(w), "the module was confirmed before")
	w = leave(leaveTokens(t, f, w))

	// the listing is an operation: esc cancels it
	require.NoError(t, os.WriteFile(f.module, []byte("a new module"), 0o600))
	w = f.wizard(w, kindPKCS11)
	w, _ = f.submit(w, f.tokenValues())
	require.Equal(t, stageModule, stageOf(w))
	w, cmd = w.Update(tuitest.Key("y"))
	assert.Equal(t, opModuleTokens, w.(Model).busy)
	assert.Contains(t, f.view(w), "List the tokens of the module: in progress. esc cancels.")
	assert.Equal(t, []string{"esc cancel"}, helps(w.Keys()))
	var op kit.Operation
	for _, msg := range tuitest.Run(cmd) {
		if start, ok := msg.(kit.StartOperationMsg); ok {
			op = start.Operation
		}
	}
	require.NotNil(t, op.Failed)
	assert.Equal(t, opModuleTokens, op.Title)
	w, out = screentest.Drive(t, w, tuitest.Key("x"), tuitest.Key("esc"))
	require.Len(t, out, 1)
	assert.IsType(t, kit.CancelOperationMsg{}, out[0])
	w, out = screentest.Drive(t, w, op.Failed(context.Canceled))
	require.Equal(t, stageWizard, stageOf(w))
	_, failed = screentest.Notices(out)
	assert.True(t, failed)
	assert.Empty(t, w.(Model).busy)
}

// leaveTokens goes from the list of tokens back to the form.
func leaveTokens(t *testing.T, f *fixture, w kit.Workspace) kit.Workspace {
	t.Helper()
	w, _ = f.press(w, "esc")
	require.Equal(t, stageWizard, stageOf(w))
	return w
}

// TestWizardWithoutPKCS11 is the wizard of a build that has no PKCS#11
// provider: the token is typed, and the form says why.
func TestWizardWithoutPKCS11(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	m := New(kit.NewTheme(false), Options{
		Store:        f.store,
		Manager:      f.manager,
		Redact:       f.redact,
		Dir:          f.dir,
		ModuleFolder: func() string { return f.dir },
		NoPKCS11:     provider.ExcludedByTag,
	})
	w, _ := screentest.Drive(t, m, tea.WindowSizeMsg{Width: viewWidth, Height: viewHeight})
	w = f.wizard(w, kindPKCS11)
	view := f.view(w)
	assert.Contains(t, view, "This build has no PKCS#11 provider (build tag), so the tokens of a module cannot be")
	assert.Contains(t, view, "It is not loaded by the wizard.")
	tuitest.Golden(t, "wizard-form-typed", view)

	// a form without a token is refused, as its review page says before:
	// no module is loaded
	w = f.tokenPage(w, "root", "")
	w, _ = f.press(w, "enter", "tab", "enter")
	w = f.filePage(w, "typed")
	assert.Contains(t, f.view(w), pkiconf.ErrNoToken.Error())
	w, _ = f.press(w, "enter")
	require.Equal(t, stageWizard, stageOf(w))
	w, out := f.submit(w, f.tokenValues())
	require.Equal(t, stageWizard, stageOf(w))
	assert.Equal(t, pkiconf.ErrNoToken.Error(), noticeText(out))
	assert.Zero(t, f.hsm.Listed())
}

func TestModuleCandidate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, wanted := range map[string]bool{
		"token.so":      true,
		"token.so.1.2":  true,
		"token.dylib":   true,
		"token.DLL":     true,
		"token.so.yaml": false,
		"token.conf":    false,
	} {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		assert.Equal(t, wanted, moduleCandidate(path).Wanted, name)
	}
	folder := filepath.Join(dir, "folder.so")
	require.NoError(t, os.Mkdir(folder, 0o700))
	assert.False(t, moduleCandidate(folder).Wanted)
}

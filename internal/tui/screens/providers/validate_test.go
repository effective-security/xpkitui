package providers

import (
	"os"
	"path/filepath"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// TestValidateFindings checks a configuration with findings at every
// severity, and what a hostile key of it looks like.
func TestValidateFindings(t *testing.T) {
	t.Parallel()
	// a key the library does not know, with an escape sequence in it; a
	// PIN in the file; no way to select the token
	f := newFixture(t, `"Mod\u001b[2Jel": other`, "pin: "+pin)
	raw, err := os.ReadFile(f.config)
	require.NoError(t, err)
	require.Contains(t, string(raw), "token_label: ")
	f.store.Select(state.KindCrypto, f.config)
	w := f.workspace()

	w, out := f.press(w, "v")
	require.Equal(t, stageFindings, stageOf(w))
	assert.Empty(t, out)
	view := f.view(w)
	tuitest.Golden(t, "validation-findings", view)
	assert.Contains(t, view, `Mod\x1b[2Jel`)
	assert.NotContains(t, w.View(viewWidth, viewHeight), "\x1b[2J")
	assert.NotContains(t, view, pin, "a finding about a PIN does not have it")
	assert.Contains(t, f.redacted, pin, "the redactor has the PIN of the file")
	assert.Zero(t, f.hsm.Logins())
	assert.Nil(t, f.manager.Session())

	// a small window scrolls
	small, _ := screentest.Drive(t, w, tea.WindowSizeMsg{Width: 70, Height: 6})
	small, _ = f.press(small, "down", "down", "down")
	assert.Equal(t, 3, small.(Model).scroll)
	assert.NotContains(t, tuitest.Plain(small.View(70, 6)), "Validation")
	small, _ = f.press(small, "pgdown", "pgdown", "pgdown", "pgdown", "pgdown", "pgdown")
	lines := len(small.(Model).validationLines(70))
	assert.Equal(t, lines-6, small.(Model).scroll, "the text is not scrolled out of the window")
	small, _ = f.press(small, "pgup", "pgup", "pgup", "pgup", "pgup", "pgup", "up")
	assert.Zero(t, small.(Model).scroll)

	// the check runs again
	require.NoError(t, os.WriteFile(f.config, []byte("manufacturer: inmem\n"), 0o600))
	w, _ = f.press(w, "v")
	require.Equal(t, stageFindings, stageOf(w))
	assert.Contains(t, f.view(w), "Static rules            no findings")
}

// TestValidateFiles checks what is said about a file that is no
// configuration, with the token configurations that were added.
func TestValidateFiles(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.workspace()

	// nothing is picked: there is nothing to check
	w, out := f.press(w, "v")
	assert.Equal(t, stageList, stageOf(w))
	assert.Empty(t, out)

	other := filepath.Join(f.dir, "notes.yaml")
	require.NoError(t, os.WriteFile(other, []byte("just: text\n"), 0o600))
	second, err := providertest.WriteConfig(f.dir, f.module, "second", "token_serial: 01")
	require.NoError(t, err)
	f.store.Select(state.KindCrypto, other)
	m := w.(Model)
	m.additional = []string{second, filepath.Join(f.dir, "gone.yaml")}

	w, _ = f.press(m, "v")
	require.Equal(t, stageFindings, stageOf(w))
	view := f.view(w)
	assert.Contains(t, view, "Configuration         "+filepath.Join("<dir>", "notes.yaml"))
	assert.Contains(t, view, "Added tokens          "+filepath.Join("<dir>", "second.yaml"))
	assert.Contains(t, view, filepath.Join("<dir>", "gone.yaml"))
	assert.Contains(t, view, "Syntax                  2 errors")
	assert.Contains(t, view, "notes.yaml  the file is neither a crypto configuration nor a token configuration")
	assert.Contains(t, view, "gone.yaml  the file cannot be read: no such file or directory")
	assert.Contains(t, view, "Live                    not run: no provider is open")

	// a crypto configuration, with the token configurations it names
	crypto := filepath.Join(f.dir, "crypto.yaml")
	require.NoError(t, os.WriteFile(crypto, []byte("default: second.yaml\nproviders:\n  - inmem\n"), 0o600))
	f.store.Select(state.KindCrypto, crypto)
	m = w.(Model)
	m.additional = nil
	w, _ = f.press(m, "v")
	view = f.view(w)
	assert.Contains(t, view, "Names                 "+filepath.Join("<dir>", "second.yaml"))
	assert.Contains(t, view, "Syntax                  no findings")
}

// TestValidateInMemory checks the provider without a file, and the
// configuration that is checked while another one is open.
func TestValidateInMemory(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.store.Select(state.KindCrypto, f.config)
	w := f.workspace()
	w, _ = f.press(w, "m")
	require.NotNil(t, f.manager.Session())

	// what is open is what is checked, not the configuration of the
	// state file
	w, _ = f.press(w, "v")
	require.Equal(t, stageFindings, stageOf(w))
	tuitest.Golden(t, "validation-memory", f.view(w))
	w, _ = f.press(w, "esc")
	require.Equal(t, stageList, stageOf(w))
}

// TestValidateMessages checks the results of a check that are late, that
// failed and that were cancelled.
func TestValidateMessages(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.store.Select(state.KindCrypto, f.config)
	w := f.workspace()

	// the operation is started, and esc cancels it
	started, cmd := w.Update(tuitest.Key("v"))
	require.NotNil(t, cmd)
	m := started.(Model)
	assert.Equal(t, opValidate, m.busy)
	assert.Equal(t, []string{"esc cancel"}, helps(m.Keys()))
	assert.Contains(t, tuitest.Plain(m.View(viewWidth, viewHeight)), opValidate+": in progress.")
	start, ok := cmd().(kit.StartOperationMsg)
	require.True(t, ok)
	assert.Equal(t, opValidate, start.Operation.Title)

	// a result of another operation
	late, cmd := m.Update(validatedMsg{seq: m.seq - 1, result: &pkiconf.Validation{}})
	assert.Equal(t, opValidate, late.(Model).busy)
	assert.Nil(t, cmd)

	// the operation did not run to its end: the footer has the reason
	failed, cmd := m.Update(start.Operation.Failed(errors.New("cancelled")))
	assert.Empty(t, failed.(Model).busy)
	assert.Equal(t, stageList, stageOf(failed))
	assert.Nil(t, cmd)

	// an error of the check itself is told
	failed, cmd = m.Update(validatedMsg{seq: m.seq, err: errors.New("the context ended")})
	assert.Equal(t, stageList, stageOf(failed))
	require.NotNil(t, cmd)
	notice, ok := cmd().(kit.NoticeMsg)
	require.True(t, ok)
	assert.True(t, notice.Error)
	assert.Equal(t, "the context ended", notice.Text)

	// a result without a check draws nothing more than its title
	empty := m
	empty.stage, empty.validation = stageFindings, nil
	assert.Contains(t, tuitest.Plain(empty.View(viewWidth, viewHeight)), validateTitle)
}

func TestPlace(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "token.yaml:3", place(pkiconf.Finding{File: "/etc/pki/token.yaml", Line: 3}))
	assert.Equal(t, "token.yaml", place(pkiconf.Finding{File: "/etc/pki/token.yaml"}))
	assert.Empty(t, place(pkiconf.Finding{}))
	assert.Empty(t, place(pkiconf.Finding{File: "inmem", Line: 1}))
}

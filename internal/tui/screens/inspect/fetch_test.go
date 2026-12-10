package inspect

import (
	"context"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/pkitest"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// mode returns the permissions of a file.
func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	stat, err := os.Stat(path)
	require.NoError(t, err)
	return stat.Mode().Perm()
}

// saved goes through the save form that is shown: the folder of the
// output is picked, and the form is confirmed.
func (f *fixture) saved(w kit.Workspace) (kit.Workspace, []string) {
	f.t.Helper()
	require.Equal(f.t, saveID, w.(Model).formID)
	return f.confirm(f.pick(w, fieldFolder, f.out))
}

func TestValidate(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.opened(chainFile)

	w, _ = f.press(w, "v")
	require.Equal(t, stageForm, w.(Model).stage)
	assert.True(t, w.(kit.Modal).Modal())
	assert.Contains(t, f.view(w), "Validate CN=server.example.com")
	// the roots are the second file of the form
	w, _ = f.press(w, "tab")
	w = f.pick(w, fieldRoot, f.path(rootsFile))
	w, _ = f.press(w, "tab")
	assert.Contains(t, f.view(w), "is not checked: no request is made")
	w, texts := f.confirm(w)
	assert.Empty(t, texts)
	require.Equal(t, stageResult, w.(Model).stage)
	tuitest.Golden(t, "validated", f.view(w))
	assert.Equal(t, []string{"s", "esc", "/"}, helps(w.Keys())[:3])
	// a validation that was not asked to makes no request
	assert.Zero(t, f.world.Requests.Load())

	// the chain is saved without its root, under a name of the operator
	w, _ = f.press(w, "s")
	require.Equal(t, stageForm, w.(Model).stage)
	view := f.view(w)
	assert.Contains(t, view, "Save 1 file")
	assert.Contains(t, view, "chain.pem")
	w, texts = f.saved(w)
	assert.Equal(t, []string{"Written: " + filepath.Join(f.out, "chain.pem")}, texts)
	assert.Equal(t, stageResult, w.(Model).stage, "the result stays after it was saved")
	written, err := os.ReadFile(filepath.Join(f.out, "chain.pem"))
	require.NoError(t, err)
	chain, err := certutil.ParseChainFromPEM(written)
	require.NoError(t, err)
	require.Len(t, chain, 2)
	assert.True(t, chain[0].Equal(f.world.Leaf.Certificate))
	assert.True(t, chain[1].Equal(f.world.CA.Certificate))
	assert.EqualValues(t, 0o644, mode(t, filepath.Join(f.out, "chain.pem")))
	assert.Equal(t, f.out, f.store.Folder(state.KindOutput))

	// a file that exists is kept, and the review page says that it is
	// there
	w, _ = f.press(w, "s")
	assert.Contains(t, f.view(w), "<out>", "the form starts with the folder that was used")
	w, _ = f.press(w, "tab", "tab", "enter")
	assert.Contains(t, f.view(w), "exists already")
	w, texts = f.press(w, "enter")
	require.Len(t, texts, 1)
	assert.Contains(t, texts[0], "exists")
	// unless the form says that it is replaced
	w, _ = f.press(w, "s", "tab", "tab", "down", "enter")
	w, texts = f.press(w, "enter")
	assert.Equal(t, []string{"Written: " + filepath.Join(f.out, "chain.pem")}, texts)

	// esc goes back to the view; the form keeps its values, and with the
	// revocation the responder and the CRL of the chain are asked
	w, _ = f.press(w, "esc")
	require.Equal(t, stageView, w.(Model).stage)
	w, _ = f.press(w, "v")
	assert.Contains(t, f.view(w), rootsFile)
	w, _ = f.press(w, "tab", "tab", "down", "enter")
	w, _ = f.confirm(w)
	require.Equal(t, stageResult, w.(Model).stage)
	view = f.view(w)
	assert.Contains(t, view, "The chain is verified")
	assert.Contains(t, view, "Revocation   good, by OCSP: CN=server.example.com")
	assert.Contains(t, view, "Revocation   good, by CRL: CN=server.example.com")
	assert.Contains(t, view, "http://ca.test/ocsp")
	assert.Contains(t, view, "the certificate names no OCSP responder")
	assert.EqualValues(t, 2, f.world.Requests.Load())

	// a certificate that was revoked
	f.world.Revoked.Store(f.world.Leaf.Certificate.SerialNumber)
	w, _ = f.press(w, "esc", "v")
	w, _ = f.confirm(w)
	require.Equal(t, stageResult, w.(Model).stage)
	view = f.view(w)
	assert.Contains(t, view, "The chain is verified, and a certificate of it is REVOKED")
	assert.Contains(t, view, "Revocation   revoked, by OCSP: CN=server.example.com")

	// the search of the result page
	w, _ = f.press(w, "/")
	assert.True(t, w.(kit.Typist).Typing())
	w, _ = screentest.Drive(t, w, tea.PasteMsg{Content: "revoked, by crl"})
	w, _ = f.press(w, "s", "enter")
	assert.Equal(t, stageResult, w.(Model).stage, "a letter is text while the search is typed")
	assert.Contains(t, f.view(w), `No line has "revoked, by crls".`)
	w, _ = f.press(w, "/", "backspace", "enter")
	assert.Contains(t, f.view(w), `Match 1 of 1 for "revoked, by crl".`)
}

// A chain that is not verified is a result with its reason, and has
// nothing to save.
func TestValidateFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.opened(chainFile)

	// roots that do not have the root of the chain
	f.write(otherFile, pkitest.PEM(pkitest.New(t).Root))
	w, _ = f.press(w, "v", "tab")
	w = f.pick(w, fieldRoot, f.path(otherFile))
	w, texts := f.confirm(w)
	assert.Empty(t, texts)
	require.Equal(t, stageResult, w.(Model).stage)
	tuitest.Golden(t, "not_validated", f.view(w))
	assert.Equal(t, []string{"esc", "/"}, helps(w.Keys())[:2])
	w, _ = f.press(w, "s")
	assert.Equal(t, stageResult, w.(Model).stage)

	// without a file of roots the roots of the system are trusted, which
	// do not have the root of the test either
	w, _ = f.press(w, "esc", "v", "tab", "backspace")
	assert.Contains(t, f.view(w), "(none)")
	w, _ = f.confirm(w)
	require.Equal(t, stageResult, w.(Model).stage)
	assert.Contains(t, f.view(w), "The certificate is NOT verified")
	assert.Zero(t, f.world.Requests.Load())

	// the certificate of a CA is validated when the cursor is on it
	w, _ = f.press(w, "esc", "left", "v")
	assert.Contains(t, f.view(w), "Validate O=Example, CN=Test CA")
	w, _ = f.press(w, "tab")
	w = f.pick(w, fieldRoot, f.path(rootsFile))
	w, _ = f.confirm(w)
	require.Equal(t, stageResult, w.(Model).stage)
	view := f.view(w)
	assert.Contains(t, view, "The chain is verified")
	assert.Contains(t, view, "Certificate  O=Example, CN=Test CA")
	assert.Contains(t, view, "Chain        2 certificates")
}

// A certificate of a CA that the file does not have is read from a file
// of CAs, or fetched when the form says so.
func TestValidateMissingCA(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.opened(leafFile)
	assert.Contains(t, f.view(w), "Certificate  <dir>/"+leafFile)
	assert.Contains(t, f.view(w), "1 certificate.")

	w, _ = f.press(w, "v", "tab")
	w = f.pick(w, fieldRoot, f.path(rootsFile))
	w, _ = f.confirm(w)
	require.Equal(t, stageResult, w.(Model).stage)
	assert.Contains(t, f.view(w), "The certificate is NOT verified")
	assert.Zero(t, f.world.Requests.Load())

	// from a file
	w, _ = f.press(w, "esc", "v")
	w = f.pick(w, fieldCA, f.path(caFile))
	w, _ = f.confirm(w)
	require.Equal(t, stageResult, w.(Model).stage)
	assert.Contains(t, f.view(w), "Chain        3 certificates")
	assert.Zero(t, f.world.Requests.Load())

	// from the address the certificate names
	w, _ = f.press(w, "esc", "v", "backspace", "tab", "tab", "enter", "down", "enter")
	assert.Contains(t, f.view(w), "is fetched from the address of its issuer")
	w, _ = f.confirm(w)
	require.Equal(t, stageResult, w.(Model).stage)
	assert.Contains(t, f.view(w), "Chain        3 certificates")
	assert.EqualValues(t, 1, f.world.Requests.Load())
}

func TestFetchCRL(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.opened(chainFile)

	// the addresses are shown before one of them is asked
	w, texts := f.press(w, "c")
	assert.Empty(t, texts)
	require.Equal(t, stageConfirm, w.(Model).stage)
	tuitest.Golden(t, "fetch_confirm", f.view(w))
	assert.Equal(t, []string{"enter", "a", "esc"}, helps(w.Keys()))
	assert.Zero(t, f.world.Requests.Load())

	// esc asks nothing
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageView, w.(Model).stage)
	assert.Zero(t, f.world.Requests.Load())

	// every certificate: the CA and the root name no address
	w, _ = f.press(w, "c", "a")
	assert.True(t, w.(Model).asked.crl.All)
	assert.Contains(t, f.view(w), "The CRL of every certificate of the view that names one is asked for.")
	w, _ = f.press(w, "a")
	assert.False(t, w.(Model).asked.crl.All)

	w, texts = f.press(w, "enter")
	assert.Empty(t, texts)
	require.Equal(t, stageResult, w.(Model).stage)
	tuitest.Golden(t, "crl_fetched", f.view(w))
	assert.EqualValues(t, 1, f.world.Requests.Load())
	assert.Equal(t, []string{"s", "esc", "/"}, helps(w.Keys())[:3])

	// the CRL is saved under the name xpki-tool gives it
	w, _ = f.press(w, "s")
	assert.Contains(t, f.view(w), "Save 1 file")
	assert.NotContains(t, f.view(w), "Name of the file")
	w, texts = f.saved(w)
	name := certutil.GetIssuerID(f.world.Leaf.Certificate) + ".crl"
	assert.Equal(t, []string{"Written: " + filepath.Join(f.out, name)}, texts)
	der, err := os.ReadFile(filepath.Join(f.out, name))
	require.NoError(t, err)
	list, err := x509.ParseRevocationList(der)
	require.NoError(t, err)
	require.NoError(t, list.CheckSignatureFrom(f.world.CA.Certificate))

	// a certificate that names no address
	w, _ = f.press(w, "esc", "left", "c")
	assert.Equal(t, stageView, w.(Model).stage)
	_, texts = f.press(w, "c")
	assert.Equal(t, []string{noCRLText}, texts)

	// a CRL another key signed is shown, and said
	f.world.CRLSigner.Store(f.world.Root)
	w, _ = f.press(w, "right", "c", "enter")
	require.Equal(t, stageResult, w.(Model).stage)
	view := f.view(w)
	assert.Contains(t, view, "1 CRL was fetched, and a signature is NOT the one of the issuer")
	assert.Contains(t, view, "Signature    NOT the one of O=Example, CN=Test CA")
}

func TestFetchOCSP(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.opened(chainFile)

	w, texts := f.press(w, "o")
	assert.Empty(t, texts)
	require.Equal(t, stageConfirm, w.(Model).stage)
	view := f.view(w)
	assert.Contains(t, view, "Ask the OCSP responder?")
	assert.Contains(t, view, "http://ca.test/ocsp")
	assert.Equal(t, []string{"enter", "esc"}, helps(w.Keys()))
	// a is a key of the CRLs only
	w, _ = f.press(w, "a")
	assert.Equal(t, stageConfirm, w.(Model).stage)
	assert.Zero(t, f.world.Requests.Load())

	w, _ = f.press(w, "enter")
	require.Equal(t, stageResult, w.(Model).stage)
	tuitest.Golden(t, "ocsp_asked", f.view(w))
	assert.EqualValues(t, 1, f.world.Requests.Load())

	// the answer is saved under the name xpki-tool gives it
	w, _ = f.press(w, "s")
	w, texts = f.saved(w)
	name := certutil.GetIssuerID(f.world.Leaf.Certificate) + ".ocsp"
	assert.Equal(t, []string{"Written: " + filepath.Join(f.out, name)}, texts)
	assert.FileExists(t, filepath.Join(f.out, name))

	// a certificate that was revoked
	f.world.Revoked.Store(f.world.Leaf.Certificate.SerialNumber)
	w, _ = f.press(w, "esc", "o", "enter")
	require.Equal(t, stageResult, w.(Model).stage)
	assert.Contains(t, f.view(w), "OCSP: the certificate is REVOKED")
	assert.Contains(t, f.view(w), "Status       revoked")

	// a certificate that names no responder
	w, _ = f.press(w, "esc", "left")
	_, texts = f.press(w, "o")
	assert.Equal(t, []string{noOCSPText}, texts)
}

// Without the certificate of the issuer in the view, a file with it is
// asked for before the addresses are shown.
func TestFetchOCSPNeedsTheIssuer(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.opened(leafFile)

	w, _ = f.press(w, "o")
	require.Equal(t, stageForm, w.(Model).stage)
	assert.Contains(t, f.view(w), "Ask the OCSP responder about CN=server.example.com")
	// esc leaves the form, and nothing is asked
	w, _ = f.press(w, "esc")
	assert.Equal(t, stageView, w.(Model).stage)

	w, _ = f.press(w, "o")
	w = f.pick(w, fieldIssuer, f.path(caFile))
	w, _ = f.confirm(w)
	require.Equal(t, stageConfirm, w.(Model).stage)
	view := f.view(w)
	assert.Contains(t, view, "Issuer      <dir>/"+caFile)
	assert.Contains(t, view, "http://ca.test/ocsp")
	assert.Zero(t, f.world.Requests.Load())

	w, _ = f.press(w, "enter")
	require.Equal(t, stageResult, w.(Model).stage)
	assert.Contains(t, f.view(w), "OCSP: the certificate is good")

	// a file that does not have the issuer
	w, _ = f.press(w, "esc", "o")
	w = f.pick(w, fieldIssuer, f.path(rootsFile))
	w, _ = f.confirm(w)
	w, _ = f.press(w, "enter")
	require.Equal(t, stageResult, w.(Model).stage)
	view = f.view(w)
	assert.Contains(t, view, "No OCSP responder gave a valid answer")
	assert.Contains(t, view, "the certificate of the issuer was not found")
	assert.Equal(t, []string{"esc", "/"}, helps(w.Keys())[:2])
}

// The proxy and the timeout of a request are the settings of About.
func TestNetworkSettings(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.opened(chainFile)
	w, _ = f.press(w, "c")
	view := f.view(w)
	assert.Contains(t, view, "Proxy       the one of the environment, when it names one")
	assert.Contains(t, view, "Timeout     3s for a request")
	w, _ = f.press(w, "esc")

	// a proxy that does not answer: nothing reaches the server
	f.store.SetSettings(state.Settings{HTTPTimeout: 10, Proxy: "http://127.0.0.1:1"})
	w, _ = f.press(w, "c")
	view = f.view(w)
	assert.Contains(t, view, "Proxy       http://127.0.0.1:1")
	assert.Contains(t, view, "Timeout     10s for a request")
	w, _ = f.press(w, "enter")
	require.Equal(t, stageResult, w.(Model).stage)
	assert.Contains(t, f.view(w), "No CRL was fetched")
	assert.Zero(t, f.world.Requests.Load())

	// an address of the state file that is not one is refused, and drawn
	// without its escape sequence
	f.store.SetSettings(state.Settings{Proxy: "http://proxy\x1b[2J:3128"})
	w, _ = f.press(w, "esc", "o")
	raw := w.View(wide.Width, wide.Height)
	assert.NotContains(t, raw, "\x1b[2J")
	assert.Contains(t, raw, `http://proxy\x1b[2J:3128`)
	w, _ = f.press(w, "enter")
	require.Equal(t, stageResult, w.(Model).stage)
	assert.Contains(t, f.view(w), "the proxy is not a URL")
	assert.Zero(t, f.world.Requests.Load())
}

// An operation that runs can be cancelled, takes no other key, and its
// result is shown when it returns; the result of another one is late.
func TestOperation(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	w := f.opened(chainFile)
	w, _ = f.press(w, "c")

	w, cmd := w.Update(tuitest.Key("enter"))
	msgs := tuitest.Run(cmd)
	require.Len(t, msgs, 1)
	started, ok := msgs[0].(kit.StartOperationMsg)
	require.True(t, ok)
	assert.Equal(t, opFetchCRL, started.Operation.Title)
	m := w.(Model)
	assert.Equal(t, opFetchCRL, m.busy)
	assert.Equal(t, []string{"esc"}, helps(w.Keys()))
	assert.Contains(t, f.view(w), "Fetch the CRL: in progress. esc cancels.")

	// no key but esc, and no paste
	for _, name := range []string{"c", "v", "s", "x", "left", "enter"} {
		next, none := w.Update(tuitest.Key(name))
		assert.Nil(t, none, name)
		assert.Equal(t, m.seq, next.(Model).seq, name)
	}
	_, none := w.Update(tea.PasteMsg{Content: "x"})
	assert.Nil(t, none)
	_, cancel := w.Update(tuitest.Key("esc"))
	assert.Equal(t, []tea.Msg{kit.CancelOperationMsg{}}, tuitest.Run(cancel))

	// the result of an operation that is not the last one is late
	late, _ := w.Update(crlMsg{seq: m.seq - 1})
	assert.Equal(t, opFetchCRL, late.(Model).busy)
	late, _ = w.Update(ocspMsg{seq: m.seq - 1})
	assert.Equal(t, opFetchCRL, late.(Model).busy)
	late, _ = w.Update(validatedMsg{seq: m.seq - 1})
	assert.Equal(t, opFetchCRL, late.(Model).busy)

	// an operation the root model did not start: the footer has the
	// reason, and the view stays
	refused, _ := w.Update(started.Operation.Failed(kit.ErrBusy))
	assert.Empty(t, refused.(Model).busy)
	assert.Equal(t, stageView, refused.(Model).stage)

	// an operation that was cancelled returns, and says so
	ctx, stop := context.WithCancel(context.Background())
	stop()
	w, _ = w.Update(started.Operation.Run(ctx))
	assert.Empty(t, w.(Model).busy)
	require.Equal(t, stageResult, w.(Model).stage)
	view := f.view(w)
	assert.Contains(t, view, "No CRL was fetched")
	assert.Contains(t, view, "context canceled")
	assert.Zero(t, f.world.Requests.Load())

	// the same for the two other operations
	w, _ = f.press(w, "esc", "o")
	w, cmd = w.Update(tuitest.Key("enter"))
	started, ok = one(t, cmd).(kit.StartOperationMsg)
	require.True(t, ok)
	assert.Equal(t, opFetchOCSP, started.Operation.Title)
	refused, _ = w.Update(started.Operation.Failed(kit.ErrBusy))
	assert.Empty(t, refused.(Model).busy)
	w, _ = w.Update(started.Operation.Run(ctx))
	assert.Contains(t, f.view(w), "No OCSP responder gave a valid answer")

	w, _ = f.press(w, "esc", "v", "tab", "tab", "down", "enter", "enter")
	require.Contains(t, f.view(w), reviewed)
	w, cmd = w.Update(tuitest.Key("enter"))
	var op kit.StartOperationMsg
	for _, msg := range tuitest.Run(cmd) {
		w, cmd = w.Update(msg)
		for _, more := range tuitest.Run(cmd) {
			if start, ok := more.(kit.StartOperationMsg); ok {
				op = start
			}
		}
	}
	require.Equal(t, opValidate, op.Operation.Title)
	assert.Equal(t, opValidate, w.(Model).busy)
	refused, _ = w.Update(op.Operation.Failed(kit.ErrBusy))
	assert.Empty(t, refused.(Model).busy)
	assert.Equal(t, stageView, refused.(Model).stage)
}

// clean fails when a view has one of the sequences of the hostile
// certificate in it as it is.
func clean(t *testing.T, view string) {
	t.Helper()
	for _, bad := range []string{"\x1b[2J", "\x1b]0;", "\x07", "\U0000202e", "\x1b[31mred", "\x1b[1;1H", "feed\ttab"} {
		assert.NotContains(t, view, bad)
	}
}

// A certificate with escape sequences and characters that change the
// direction of text in its names and addresses is harmless on every page
// that shows them.
func TestHostileCertificate(t *testing.T) {
	t.Parallel()
	for _, size := range []tea.WindowSizeMsg{small, wide} {
		f := newFixture(t, size)
		raw := func(w kit.Workspace) string { return w.View(size.Width, size.Height) }
		w, _ := screentest.Drive(t, f.workspace(), tea.PasteMsg{Content: string(hostile(t, f.world))})
		require.Equal(t, stageView, w.(Model).stage)

		// the tree and the text
		view := raw(w)
		clean(t, view)
		assert.Contains(t, view, `evil\x1b[2J\x1b]0;owned\x07\u202e`)
		w = f.again(w, "x")
		clean(t, raw(w))

		// the addresses of a fetch, before and after
		w, _ = f.press(w, "c")
		require.Equal(t, stageConfirm, w.(Model).stage)
		view = raw(w)
		clean(t, view)
		assert.Contains(t, view, `\x1b[31mred`)
		w, _ = f.press(w, "enter")
		require.Equal(t, stageResult, w.(Model).stage)
		clean(t, raw(w))

		w, _ = f.press(w, "esc", "o")
		require.Equal(t, stageConfirm, w.(Model).stage)
		view = raw(w)
		clean(t, view)
		assert.Contains(t, view, `\x1b[1;1H`)
		w, _ = f.press(w, "enter")
		require.Equal(t, stageResult, w.(Model).stage)
		clean(t, raw(w))

		// the form of the validation and its result, which names the
		// certificate in its reason
		w, _ = f.press(w, "esc", "v")
		require.Equal(t, stageForm, w.(Model).stage)
		clean(t, raw(w))
		w, _ = f.confirm(w)
		require.Equal(t, stageResult, w.(Model).stage)
		view = raw(w)
		clean(t, view)
		assert.Contains(t, tuitest.Plain(view), "The certificate is NOT verified")
		assert.Zero(t, f.world.Requests.Load(), "the addresses of the certificate are not the server of the test")
	}
}

// A file whose name has an escape sequence is listed, previewed and
// opened without it.
func TestHostileFileName(t *testing.T) {
	t.Parallel()
	f := newFixture(t, wide)
	name := "evil\x1b[2J\U0000202e.pem"
	f.write(name, hostile(t, f.world))
	w := f.workspace()
	for w.(Model).preview.path != f.path(name) {
		w, _ = f.press(w, "down")
	}
	view := w.View(wide.Width, wide.Height)
	clean(t, view)
	assert.Contains(t, view, `evil\x1b[2J\u202e.pem`)
	assert.Contains(t, tuitest.Plain(view), "Preview")

	w, texts := f.press(w, "enter")
	assert.Empty(t, texts)
	require.Equal(t, stageView, w.(Model).stage)
	view = w.View(wide.Width, wide.Height)
	clean(t, view)
	assert.Contains(t, view, `evil\x1b[2J\u202e.pem`)

	// the name is in the form of the issuer and in what is saved
	w, _ = f.press(w, "s")
	view = w.View(wide.Width, wide.Height)
	clean(t, view)
	assert.NotContains(t, strings.ReplaceAll(view, "\x1b[", ""), "\x1b")
}

// The windows follow the size of the screen, on every page.
func TestResize(t *testing.T) {
	t.Parallel()
	f := newFixture(t, small)
	w := f.opened(chainFile)
	fits := func(w kit.Workspace, size tea.WindowSizeMsg) {
		t.Helper()
		// a form ends its last line
		lines := strings.Split(strings.TrimSuffix(tuitest.Plain(w.View(size.Width, size.Height)), "\n"), "\n")
		assert.LessOrEqual(t, len(lines), size.Height)
		for _, line := range lines {
			assert.LessOrEqual(t, len([]rune(line)), size.Width, line)
		}
	}
	fits(w, small)
	assert.Contains(t, f.view(w), "Lines 1 to")
	w, _ = screentest.Drive(t, w, large)
	fits(w, large)
	assert.NotContains(t, tuitest.Plain(w.View(large.Width, large.Height)), "Lines 1 to", "the text fits the larger window")

	// a form, the question before a fetch and a result
	w, _ = f.press(w, "v")
	w, _ = screentest.Drive(t, w, small)
	fits(w, small)
	require.Equal(t, stageForm, w.(Model).stage)
	w, _ = f.press(w, "esc", "c")
	fits(w, small)
	w, _ = f.press(w, "a", "enter")
	require.Equal(t, stageResult, w.(Model).stage)
	fits(w, small)
	w, _ = screentest.Drive(t, w, tea.WindowSizeMsg{Width: 40, Height: 10})
	fits(w, tea.WindowSizeMsg{Width: 40, Height: 10})
	narrow := tuitest.Plain(w.View(40, 10))
	assert.Contains(t, narrow, "Lines 1 to")
	w, _ = f.press(w, "end")
	assert.NotContains(t, tuitest.Plain(w.View(40, 10)), "Lines 1 to")
	w, _ = screentest.Drive(t, w, large)
	fits(w, large)

	// the tree of a file with more certificates than it has lines shows
	// the ones around the cursor
	var many []byte
	for range 4 {
		many = append(many, pkitest.PEM(pkitest.New(t).Leaf)...)
	}
	many = append(many, pkitest.PEM(f.world.Leaf, f.world.CA, f.world.Root)...)
	f.write("many.pem", many)
	f.size = small
	w = f.opened("many.pem")
	fits(w, small)
	m := w.(Model)
	assert.Len(t, m.branches, 7)
	assert.Equal(t, 0, m.branches[m.cursor].Index, "the cursor is on the first certificate of the file")
	for range 7 {
		w, _ = f.press(w, "right")
		fits(w, small)
		c, ok := w.(Model).selected()
		require.True(t, ok)
		assert.Contains(t, tuitest.Plain(w.View(small.Width, small.Height)), " > ", c.Subject)
	}
	assert.Equal(t, 6, w.(Model).cursor)
}

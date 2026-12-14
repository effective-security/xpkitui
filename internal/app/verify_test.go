package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
)

// testPIN is the PIN of the token of the tests of verify.
const testPIN = "2468-verify-pin"

// fakeAsker answers the questions of a command with what a test gives.
type fakeAsker struct {
	answer    string
	pin       string
	questions []string
	closed    bool
}

func (a *fakeAsker) Line(question string) (string, error) {
	a.questions = append(a.questions, question)
	return a.answer, nil
}

func (a *fakeAsker) Secret(question string) (string, error) {
	a.questions = append(a.questions, question)
	return a.pin, nil
}

func (a *fakeAsker) Close() { a.closed = true }

func hexSHA(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// keptLoaders load the token of hsm once and give it again to each later
// login with the PIN: the keys of a token of providertest are gone with
// the provider of its load.
func keptLoaders(hsm *providertest.HSM) map[cryptoprov.ProviderType]cryptoprov.ProviderLoader {
	var mu sync.Mutex
	var kept cryptoprov.Provider
	return map[cryptoprov.ProviderType]cryptoprov.ProviderLoader{
		cryptoprov.ProviderTypePKCS11: func(cfg cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
			p, err := hsm.Load(cfg)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			defer mu.Unlock()
			if kept == nil {
				kept = p
			}
			return kept, nil
		},
	}
}

// tokenSession is a sealed request session whose request was made with a
// key of the token that loaders load, and the configuration of that token.
func tokenSession(t *testing.T, loaders map[cryptoprov.ProviderType]cryptoprov.ProviderLoader) (dir, config string) {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	module, err := providertest.WriteModule(base)
	require.NoError(t, err)
	config, err = providertest.WriteConfig(base, module, "token")
	require.NoError(t, err)

	m := provider.New(provider.Options{Loaders: loaders})
	plan, err := m.Inspect(ctx, provider.Source{Config: config})
	require.NoError(t, err)
	answers := plan.Confirm()
	answers.PINs[0] = testPIN
	_, err = m.Open(ctx, plan, answers)
	require.NoError(t, err)
	p, err := m.Provider(provider.Ref{})
	require.NoError(t, err)
	prv, err := p.GenerateKey(ctx, &cryptoprov.GenerateKeyRequest{
		Label: "verify-l1",
		Type:  "ECDSA",
		Size:  256,
	})
	require.NoError(t, err)
	id, _, err := p.IdentifyKey(ctx, prv)
	require.NoError(t, err)
	uri, _, err := p.ExportKey(ctx, id)
	require.NoError(t, err)
	signer := prv.(crypto.Signer)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "L1"},
	}, signer)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(signer.Public())
	require.NoError(t, err)
	require.NoError(t, m.Close())

	key := evidence.Key{
		Provider:   providertest.Manufacturer + "/token",
		KeyID:      id,
		URI:        uri,
		SPKISHA256: hexSHA(spki),
	}
	s, err := evidence.Create(evidence.Options{
		Folder: base,
		Type:   evidence.SessionRequest,
		Name:   "verify",
		Steps:  []string{"l1"},
		Plan: []evidence.File{{
			Path: "ceremony.yaml",
			Data: []byte("version: 1\n"),
		}},
		Redactor: &logcapture.Redactor{},
	})
	require.NoError(t, err)
	req := &ops.CreateCSRRequest{}
	require.NoError(t, s.Record("l1", evidence.Approval{Operation: req.Operation(), Key: key, Request: ops.Digest(req)}))
	require.NoError(t, s.Record("l1", evidence.StepStart{Kind: evidence.KindRequest, Operation: req.Operation(), Request: req}))
	require.NoError(t, s.Record("l1", evidence.KeyCreated{Key: key}))
	require.NoError(t, s.WriteFile("l1", "out/l1.csr", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})))
	require.NoError(t, s.Record("l1", evidence.StepFinish{Subject: "CN=L1", Key: key, SHA256: hexSHA(csr)}))
	_, err = s.Close()
	require.NoError(t, err)
	return s.Dir(), config
}

// verifyRun runs the program with a command line and returns what it
// printed.
func verifyRun(t *testing.T, ask asker, loaders map[cryptoprov.ProviderType]cryptoprov.ProviderLoader, args ...string) result {
	t.Helper()
	res := result{logs: t.TempDir()}
	var out, errOut bytes.Buffer
	res.code = run(config{
		args:   append([]string{"xpkitui"}, args...),
		out:    &out,
		errOut: &errOut,
		open: func() (terminal, error) {
			res.opened++
			return terminal{}, errors.New("no terminal")
		},
		harden:  func() error { return nil },
		logBase: res.logs,
		ask: func() (asker, error) {
			if ask == nil {
				return nil, errors.New("no terminal")
			}
			return ask, nil
		},
		loaders: loaders,
	})
	res.out, res.errOut = out.String(), errOut.String()
	return res
}

// TestVerifyCommand verifies a session without the screen, and with its
// key read back from the token.
func TestVerifyCommand(t *testing.T) {
	t.Parallel()
	hsm := &providertest.HSM{PIN: testPIN}
	loaders := keptLoaders(hsm)
	dir, config := tokenSession(t, loaders)
	m, err := os.ReadFile(filepath.Join(dir, evidence.ManifestFile))
	require.NoError(t, err)

	res := verifyRun(t, nil, nil, "ceremony", "verify", dir)
	assert.Equal(t, exitOK, res.code, res.out+res.errOut)
	assert.Zero(t, res.opened, "no screen")
	assert.Contains(t, res.out, dir+": verified\n  request session of verify, closed\n")
	assert.Contains(t, res.out, "  Manifest digest: "+hexSHA(m)+"\n")
	assert.Contains(t, res.out, "  Not checked: the keys were not read back from their providers\n")
	assert.NotContains(t, res.out, "Keys read back")
	assert.Empty(t, res.errOut)

	// the key read back, once the module is confirmed and the PIN typed
	ask := &fakeAsker{answer: "YES", pin: testPIN}
	res = verifyRun(t, ask, loaders, "ceremony", "verify", "--crypto", config, dir)
	assert.Equal(t, exitOK, res.code, res.out+res.errOut)
	assert.NotContains(t, res.out, "Not checked")
	assert.Contains(t, res.out, "  Keys read back: 1, each the key of its result\n")
	require.Len(t, ask.questions, 2)
	assert.Contains(t, ask.questions[0], "PKCS#11 module "+filepath.Join(filepath.Dir(config), providertest.ModuleName))
	assert.Contains(t, ask.questions[0], "Type yes to load it: ")
	assert.Equal(t, "PIN of the token token of "+providertest.Manufacturer+": ", ask.questions[1])
	assert.True(t, ask.closed)
	assertNoPIN(t, res)

	// a module that is not confirmed is not loaded
	ask = &fakeAsker{answer: "no", pin: testPIN}
	logins := hsm.Logins()
	res = verifyRun(t, ask, loaders, "ceremony", "verify", "--crypto", config, dir)
	assert.Equal(t, exitError, res.code)
	assert.Contains(t, res.errOut, "PKCS#11 module is not confirmed")
	assert.Len(t, ask.questions, 1)
	assert.Equal(t, logins, hsm.Logins())

	// a wrong PIN
	ask = &fakeAsker{answer: "yes", pin: "1111"}
	res = verifyRun(t, ask, loaders, "ceremony", "verify", "--crypto", config, dir)
	assert.Equal(t, exitError, res.code)
	assert.Contains(t, res.errOut, "CKR_PIN_INCORRECT")

	// without a terminal to ask on
	res = verifyRun(t, nil, loaders, "ceremony", "verify", "--crypto", config, dir)
	assert.Equal(t, exitError, res.code)
	assert.Contains(t, res.errOut, "xpkitui: no terminal")
}

// TestVerifyHardens: core files are disabled before the PIN of a token is
// asked, and a limit that cannot be set is reported and does not stop the
// verification.
func TestVerifyHardens(t *testing.T) {
	t.Parallel()
	hsm := &providertest.HSM{PIN: testPIN}
	loaders := keptLoaders(hsm)
	dir, tokenConfig := tokenSession(t, loaders)

	ask := &fakeAsker{answer: "yes", pin: testPIN}
	var asked []int
	var out, errOut bytes.Buffer
	code := run(config{
		args:   []string{"xpkitui", "ceremony", "verify", "--crypto", tokenConfig, dir},
		out:    &out,
		errOut: &errOut,
		open: func() (terminal, error) {
			return terminal{}, errors.New("no terminal")
		},
		harden: func() error {
			// the questions asked by then
			asked = append(asked, len(ask.questions))
			return errors.New("not permitted")
		},
		logBase: t.TempDir(),
		ask: func() (asker, error) {
			return ask, nil
		},
		loaders: loaders,
	})
	assert.Equal(t, exitOK, code, out.String()+errOut.String())
	assert.Equal(t, []int{0}, asked, "once, before any question")
	assert.Len(t, ask.questions, 2, "the module and the PIN")
	assert.Equal(t, "xpkitui: core files are not disabled: not permitted\n", errOut.String())
}

// assertNoPIN checks that the PIN is in no output and no log of a run.
func assertNoPIN(t *testing.T, res result) {
	t.Helper()
	assert.NotContains(t, res.out+res.errOut, testPIN)
	require.NoError(t, filepath.WalkDir(res.logs, func(name string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(name)
		assert.NotContains(t, string(data), testPIN, name)
		return err
	}))
}

// TestVerifyCommandFails: a session that does not verify, with a name
// that has an escape sequence.
func TestVerifyCommandFails(t *testing.T) {
	t.Parallel()
	dir, _ := tokenSession(t, keptLoaders(&providertest.HSM{PIN: testPIN}))
	hostile := filepath.Join(filepath.Dir(dir), "x\x1b[2Jy")
	require.NoError(t, os.Rename(dir, hostile))
	require.NoError(t, os.WriteFile(filepath.Join(hostile, "out", "l1.csr"), []byte("changed\n"), 0o600))
	gone := filepath.Join(t.TempDir(), "gone")

	res := verifyRun(t, nil, nil, "ceremony", "verify", hostile, gone)
	assert.Equal(t, exitError, res.code)
	assert.NotContains(t, res.out, "\x1b", "an escape sequence is not printed")
	assert.Contains(t, res.out, ": NOT VERIFIED\n")
	assert.Contains(t, res.out, "  FAIL files: out/l1.csr is not the file of the manifest\n")
	assert.Contains(t, res.out, gone+": NOT VERIFIED\n  FAIL files: the folder cannot be opened")
	assert.Equal(t, 2, strings.Count(res.out, "NOT VERIFIED"))
}

// TestVerifyCommandLine: what the command takes.
func TestVerifyCommandLine(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"ceremony"},
		{"ceremony", "verify"},
		{"ceremony", "verify", "--nosuchflag", "x"},
	} {
		res := verifyRun(t, nil, nil, args...)
		assert.NotEqual(t, exitOK, res.code, args)
		assert.Contains(t, res.errOut, "xpkitui: error:", args)
		assert.Zero(t, res.opened, args)
	}
	res := verifyRun(t, nil, nil, "ceremony", "verify", "--help")
	assert.Equal(t, exitOK, res.code)
	assert.Contains(t, res.out, "Usage: xpkitui ceremony verify <session> ...")
	assert.Contains(t, res.out, "--crypto=CONFIGURATION")
}

// TestPrintKeysRead: with --crypto, the number of keys read back is
// printed, 0 included; without it, the line is not there.
func TestPrintKeysRead(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	printVerified(&out, &evidence.Verified{Dir: "s", KeysChecked: true, Notes: []string{"the key of the step root has no URI: it is not read back"}})
	assert.Contains(t, out.String(), "  Keys read back: 0, each the key of its result\n")
	out.Reset()
	printVerified(&out, &evidence.Verified{Dir: "s"})
	assert.NotContains(t, out.String(), "Keys read back")
}

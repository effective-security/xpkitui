package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	rightPIN   = "4711-right"
	wrongPIN   = "0000-wrong"
	moduleName = "module.so"
	moduleBody = "not a real module"
)

// errPIN is what a token answers to a wrong PIN.
var errPIN = errors.New("pkcs11: 0xA0: CKR_PIN_INCORRECT")

// hsm stands for a PKCS#11 module: its loader counts the logins and takes
// one PIN.
type hsm struct {
	t        *testing.T
	redacted *[]string
	// logins has the PIN of every login, in order.
	logins []string
	// closed has the model of every provider that was closed, in order.
	closed   []string
	closeErr error
	tokenErr error
	// same makes every provider have one manufacturer and model.
	same bool
}

// load is the loader of the fake module.
func (h *hsm) load(cfg cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
	pin := cfg.Pin()
	h.logins = append(h.logins, pin)
	if pin != "" {
		assert.Contains(h.t, *h.redacted, pin, "the PIN reached the loader before the redactor")
	}
	if pin != rightPIN {
		return nil, errors.WithMessage(errPIN, "login into PKCS#11 token")
	}
	inner, err := inmemcrypto.Loader(cfg)
	if err != nil {
		return nil, err
	}
	return &token{
		Provider: inner.(*inmemcrypto.Provider),
		hsm:      h,
	}, nil
}

// token is a provider of the fake module.
type token struct {
	*inmemcrypto.Provider
	hsm *hsm
}

func (p *token) Model() string {
	if p.hsm.same {
		return "same"
	}
	return p.Provider.Model()
}

func (p *token) Type() cryptoprov.ProviderType {
	return cryptoprov.ProviderTypePKCS11
}

func (p *token) Close() error {
	p.hsm.closed = append(p.hsm.closed, p.Provider.Model())
	return p.hsm.closeErr
}

func (p *token) ListTokens(context.Context) ([]cryptoprov.TokenInfo, error) {
	if p.hsm.tokenErr != nil {
		return nil, p.hsm.tokenErr
	}
	return []cryptoprov.TokenInfo{
		{
			SlotID:  7,
			Label:   "first",
			Current: true,
		},
		{
			SlotID: 8,
			Label:  "second",
		},
	}, nil
}

func (p *token) Token(uint) (cryptoprov.KeyManager, error) {
	return p.Provider, nil
}

// fixture is a manager with a fake PKCS#11 loader and a folder of
// configurations.
type fixture struct {
	t        *testing.T
	dir      string
	manager  *Manager
	hsm      *hsm
	redacted []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{
		t:   t,
		dir: t.TempDir(),
	}
	f.hsm = &hsm{
		t:        t,
		redacted: &f.redacted,
	}
	f.manager = New(Options{
		Redact: func(secret string) {
			f.redacted = append(f.redacted, secret)
		},
	})
	f.manager.loaders[cryptoprov.ProviderTypePKCS11] = f.hsm.load
	t.Cleanup(func() {
		f.hsm.closeErr = nil
		assert.NoError(t, f.manager.Close())
	})
	f.write(moduleName, moduleBody)
	return f
}

// write creates a file of the fixture and returns its path.
func (f *fixture) write(name, content string) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	require.NoError(f.t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// module returns the path of the fake module.
func (f *fixture) module() string {
	return filepath.Join(f.dir, moduleName)
}

// tokenConfig writes the configuration of a token of the fake module.
// lines are added to it: a PIN, for example.
func (f *fixture) tokenConfig(model string, lines ...string) string {
	f.t.Helper()
	text := []string{
		"manufacturer: SoftHSM",
		"model: " + model,
		"path: " + f.module(),
		"token_label: " + model,
	}
	return f.write(model+".yaml", strings.Join(append(text, lines...), "\n")+"\n")
}

// inspect reads a source that must be good.
func (f *fixture) inspect(src Source) *Plan {
	f.t.Helper()
	plan, err := f.manager.Inspect(context.Background(), src)
	require.NoError(f.t, err)
	return plan
}

// digest returns the SHA-256 of text as Module has it.
func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func TestInMemory(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()

	for _, config := range []string{"", InMemory} {
		plan := f.inspect(Source{Config: config})
		assert.Equal(t, InMemory, plan.Config)
		assert.False(t, plan.Crypto)
		assert.Empty(t, plan.Modules())
		require.Len(t, plan.Tokens, 1)
		only := plan.Tokens[0]
		only.config = nil
		assert.Equal(t, Token{
			Location:     InMemory,
			Manufacturer: inmemcrypto.ProviderName,
			Type:         cryptoprov.ProviderTypeInMemory,
			Default:      true,
		}, only)

		session, err := f.manager.Open(ctx, plan, plan.Confirm())
		require.NoError(t, err)
		assert.Same(t, session, f.manager.Session())
		assert.Equal(t, InMemory, session.Config())
		assert.Equal(t, []Info{
			{
				Ref: Ref{
					Manufacturer: inmemcrypto.ProviderName,
				},
				Location: InMemory,
				Type:     cryptoprov.ProviderTypeInMemory,
				Region:   cryptoprov.RegionLocal,
				Default:  true,
				HasKeys:  true,
			},
		}, session.Providers())

		crypto, err := session.Crypto()
		require.NoError(t, err)
		def, err := session.Provider(Ref{})
		require.NoError(t, err)
		assert.Same(t, crypto.Default(), def)
		named, err := session.Provider(session.Providers()[0].Ref)
		require.NoError(t, err)
		assert.Same(t, def, named)

		_, err = session.Provider(Ref{Manufacturer: "nobody", Model: "none"})
		assert.ErrorContains(t, err, `provider for "nobody" and model "none" not found`)
		_, err = session.Tokens(ctx, Ref{})
		assert.ErrorIs(t, err, cryptoprov.ErrNotSupported)

		require.NoError(t, f.manager.Close())
		assert.Nil(t, f.manager.Session())
		require.NoError(t, session.Close(), "a second Close does nothing")
		_, err = session.Crypto()
		assert.ErrorIs(t, err, ErrClosed)
		_, err = session.Provider(Ref{})
		assert.ErrorIs(t, err, ErrClosed)
		_, err = session.Tokens(ctx, Ref{})
		assert.ErrorIs(t, err, ErrClosed)
	}
	assert.Empty(t, f.redacted)
	assert.Empty(t, f.hsm.logins)
}

func TestInspectToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	require.NoError(t, os.Chmod(f.module(), 0o640))
	link := filepath.Join(f.dir, "link.so")
	require.NoError(t, os.Symlink(f.module(), link))
	resolved, err := filepath.EvalSymlinks(f.module())
	require.NoError(t, err)

	config := f.write("hsm.json", `{
		"Manufacturer": "SoftHSM",
		"Model": "json",
		"Path": "`+link+`",
		"TokenLabel": "label",
		"TokenSerial": "serial"
	}`)
	plan := f.inspect(Source{Config: config})
	assert.Equal(t, config, plan.Config)
	assert.False(t, plan.Crypto)
	require.Len(t, plan.Tokens, 1)

	got := plan.Tokens[0]
	require.NotNil(t, got.Module)
	assert.Equal(t, Module{
		Path:     link,
		Resolved: resolved,
		Owner:    got.Module.Owner,
		UID:      strconv.Itoa(os.Getuid()),
		Mode:     0o640,
		Size:     int64(len(moduleBody)),
		SHA256:   digest(moduleBody),
	}, *got.Module)
	assert.False(t, got.Module.OthersCanWrite())
	assert.Equal(t, []Module{*got.Module}, plan.Modules())

	got.Module, got.config = nil, nil
	assert.Equal(t, Token{
		Location:     config,
		Manufacturer: softHSM,
		Model:        "json",
		Type:         cryptoprov.ProviderTypePKCS11,
		Default:      true,
		TokenLabel:   "label",
		TokenSerial:  "serial",
		AsksPIN:      true,
	}, got)

	require.NoError(t, os.Chmod(f.module(), 0o664))
	plan = f.inspect(Source{Config: config})
	assert.True(t, plan.Tokens[0].Module.OthersCanWrite())
	assert.Empty(t, f.redacted)
}

func TestInspectCrypto(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.tokenConfig("first")
	f.write("vendor.yaml", "manufacturer: Acme\nmodel: hsm\npath: "+f.module()+"\ntoken_serial: 12\npin: "+rightPIN+"\n")
	f.write("kms.yaml", "manufacturer: AWSKMS\nmodel: kms\nattributes: Endpoint=http://localhost:1,Region=us-west-2\n")
	f.write("gcp.yaml", "manufacturer: GCPKMS\nmodel: gcp\n")
	config := f.write("crypto.yaml", strings.Join([]string{
		"default: first.yaml",
		"providers:",
		"  - vendor.yaml",
		"  - " + filepath.Join(f.dir, "kms.yaml"),
		"  - gcp.yaml",
		"  - inmem",
		"pkcs11_manufacturers:",
		"  - Acme",
		"",
	}, "\n"))

	plan := f.inspect(Source{Config: config})
	assert.True(t, plan.Crypto)
	require.Len(t, plan.Tokens, 5)
	type row struct {
		location string
		kind     cryptoprov.ProviderType
		def      bool
		asks     bool
		module   bool
	}
	var rows []row
	for _, tk := range plan.Tokens {
		rows = append(rows, row{
			location: tk.Location,
			kind:     tk.Type,
			def:      tk.Default,
			asks:     tk.AsksPIN,
			module:   tk.Module != nil,
		})
	}
	assert.Equal(t, []row{
		{location: filepath.Join(f.dir, "first.yaml"), kind: cryptoprov.ProviderTypePKCS11, def: true, asks: true, module: true},
		{location: filepath.Join(f.dir, "vendor.yaml"), kind: cryptoprov.ProviderTypePKCS11, module: true},
		{location: filepath.Join(f.dir, "kms.yaml"), kind: cryptoprov.ProviderTypeAWS},
		{location: filepath.Join(f.dir, "gcp.yaml"), kind: cryptoprov.ProviderTypeGCP},
		{location: InMemory, kind: cryptoprov.ProviderTypeInMemory},
	}, rows)
	assert.Len(t, plan.Modules(), 1, "one module path is confirmed once")
	assert.Equal(t, []string{rightPIN}, f.redacted, "the PIN of a configuration is redacted when it is read")

	t.Run("no default is the in-memory provider", func(t *testing.T) {
		config := f.write("nodefault.yaml", "providers:\n  - first.yaml\n")
		plan := f.inspect(Source{Config: config})
		require.Len(t, plan.Tokens, 2)
		assert.Equal(t, InMemory, plan.Tokens[0].Location)
		assert.True(t, plan.Tokens[0].Default)
		assert.False(t, plan.Tokens[1].Default)
	})

	bad := map[string]struct {
		text string
		is   error
		says string
	}{
		"manufacturer that is not listed": {
			text: "default: vendor.yaml\n",
			is:   ErrUnknownManufacturer,
			says: `"Acme" is not listed in pkcs11_manufacturers of the crypto configuration`,
		},
		"provider listed as PKCS#11": {
			text: "default: first.yaml\npkcs11_manufacturers: [AWSKMS]\n",
			says: "manufacturer AWSKMS is not a PKCS#11 provider",
		},
		"empty PKCS#11 name": {
			text: "default: first.yaml\npkcs11_manufacturers: ['']\n",
			says: "PKCS#11 manufacturer name is empty",
		},
		"unknown key": {
			text: "default: first.yaml\nprovider: [vendor.yaml]\npkcs11_manufacturers: [Acme]\n",
			says: "unable to decode crypto config",
		},
		"missing token configuration": {
			text: "default: first.yaml\nproviders: [gone.yaml]\n",
			is:   os.ErrNotExist,
			says: "gone.yaml",
		},
		"same provider twice": {
			text: "default: first.yaml\nproviders: [inmem, first.yaml]\n",
			is:   cryptoprov.ErrDuplicateProvider,
			says: `are both "SoftHSM" with model "first"`,
		},
	}
	for name, tc := range bad {
		t.Run(name, func(t *testing.T) {
			config := f.write("bad.yaml", tc.text)
			_, err := f.manager.Inspect(context.Background(), Source{Config: config})
			require.Error(t, err)
			if tc.is != nil {
				assert.ErrorIs(t, err, tc.is)
			}
			assert.ErrorContains(t, err, tc.says)
		})
	}

	_, err := f.manager.Inspect(context.Background(), Source{
		Config:     config,
		Additional: []string{filepath.Join(f.dir, "kms.yaml")},
	})
	assert.ErrorContains(t, err, "it names its own providers and takes no other")
}

func TestInspectErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	good := f.tokenConfig("good")

	cases := map[string]struct {
		src  func() Source
		is   error
		says string
	}{
		"missing file": {
			src:  func() Source { return Source{Config: filepath.Join(f.dir, "absent.yaml")} },
			is:   ErrNotConfiguration,
			says: "absent.yaml",
		},
		"folder": {
			src: func() Source { return Source{Config: f.dir} },
			is:  ErrNotConfiguration,
		},
		"another file": {
			src: func() Source { return Source{Config: f.write("notes.txt", "hello\n")} },
			is:  ErrNotConfiguration,
		},
		"module path that is not absolute": {
			src: func() Source {
				return Source{Config: f.write("relative.yaml", "manufacturer: SoftHSM\npath: libsofthsm2.so\n")}
			},
			is:   ErrModulePath,
			says: `"libsofthsm2.so"`,
		},
		"module that is gone": {
			src: func() Source {
				return Source{Config: f.write("nomodule.yaml", "manufacturer: SoftHSM\npath: "+filepath.Join(f.dir, "gone.so")+"\n")}
			},
			is:   os.ErrNotExist,
			says: "find PKCS#11 module",
		},
		"module that is a folder": {
			src: func() Source {
				return Source{Config: f.write("folder.yaml", "manufacturer: SoftHSM\npath: "+f.dir+"\n")}
			},
			says: "is not a regular file",
		},
		"manufacturer without a module": {
			src: func() Source {
				return Source{Config: f.write("unknown.yaml", "manufacturer: Acme\nmodel: hsm\n")}
			},
			is:   ErrUnknownManufacturer,
			says: `"Acme"`,
		},
		"PIN file that is gone": {
			src: func() Source {
				return Source{Config: f.tokenConfig("nopin", "pin: file:gone.txt")}
			},
			is:   os.ErrNotExist,
			says: "unable to load PIN for configuration",
		},
		"additional configuration that is gone": {
			src: func() Source {
				return Source{Config: good, Additional: []string{filepath.Join(f.dir, "absent.yaml")}}
			},
			is: os.ErrNotExist,
		},
		"additional configuration that is a folder": {
			src: func() Source {
				return Source{Config: good, Additional: []string{f.dir}}
			},
			is:   ErrNotConfiguration,
			says: "is not a regular file",
		},
		"additional configuration that is too large": {
			src: func() Source {
				return Source{Config: good, Additional: []string{f.write("large.yaml", strings.Repeat("#", maxConfig+1))}}
			},
			is:   ErrNotConfiguration,
			says: "bytes",
		},
		"additional configuration that is not YAML": {
			src: func() Source {
				return Source{Config: good, Additional: []string{f.write("broken.yaml", "manufacturer: [\n")}}
			},
			says: "failed to decode file",
		},
		"additional configuration without a manufacturer": {
			src: func() Source {
				return Source{Config: good, Additional: []string{f.write("empty.yaml", "model: x\npath: "+f.module()+"\n")}}
			},
			is:   ErrUnknownManufacturer,
			says: `""`,
		},
		"the default provider twice": {
			src: func() Source {
				return Source{Config: good, Additional: []string{good}}
			},
			is: cryptoprov.ErrDuplicateProvider,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			plan, err := f.manager.Inspect(ctx, tc.src())
			require.Error(t, err)
			assert.Nil(t, plan)
			if tc.is != nil {
				assert.ErrorIs(t, err, tc.is)
			}
			if tc.says != "" {
				assert.ErrorContains(t, err, tc.says)
			}
		})
	}

	t.Run("cancelled", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, err := f.manager.Inspect(cancelled, Source{Config: good})
		assert.ErrorIs(t, err, context.Canceled)
	})
	assert.Empty(t, f.hsm.logins, "Inspect loads nothing")
}

func TestVendorModule(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	// a token configuration that was picked by itself has no list of
	// PKCS#11 manufacturers: its module makes it PKCS#11
	config := f.write("vendor.yaml", "manufacturer: Acme\nmodel: hsm\npath: "+f.module()+"\ntoken_label: x\n")
	plan := f.inspect(Source{Config: config})
	require.Len(t, plan.Tokens, 1)
	assert.Equal(t, cryptoprov.ProviderTypePKCS11, plan.Tokens[0].Type)
	assert.True(t, plan.Tokens[0].AsksPIN)
	require.NotNil(t, plan.Tokens[0].Module)
}

func TestOpenWithPIN(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	f.write("pin.txt", rightPIN+"\n")
	typed := f.tokenConfig("typed")
	inFile := f.tokenConfig("infile", "pin: file:pin.txt")
	inConfig := f.tokenConfig("inconfig", "pin: "+rightPIN)

	plan := f.inspect(Source{
		Config:     typed,
		Additional: []string{inFile, inConfig, InMemory},
	})
	assert.Equal(t, []string{rightPIN, rightPIN}, f.redacted, "one for each configuration with a PIN")
	asks := make([]bool, len(plan.Tokens))
	for i, tk := range plan.Tokens {
		asks[i] = tk.AsksPIN
	}
	assert.Equal(t, []bool{true, false, false, false}, asks)

	answers := plan.Confirm()
	answers.PINs[0] = rightPIN
	// a PIN for a token that has one is not used
	answers.PINs[1] = wrongPIN
	answers.PINs[3] = wrongPIN
	session, err := f.manager.Open(ctx, plan, answers)
	require.NoError(t, err)
	assert.Equal(t, []string{rightPIN, rightPIN, rightPIN}, f.hsm.logins, "one login for each token")
	assert.NotContains(t, f.redacted, wrongPIN)

	infos := session.Providers()
	require.Len(t, infos, 4)
	assert.Equal(t, Info{
		Ref: Ref{
			Manufacturer: softHSM,
			Model:        "typed",
		},
		Location:  typed,
		Type:      cryptoprov.ProviderTypePKCS11,
		Region:    cryptoprov.RegionLocal,
		Default:   true,
		Module:    plan.Tokens[0].Module,
		HasTokens: true,
		HasKeys:   true,
	}, infos[0])
	assert.False(t, infos[3].HasTokens)
	infos[0].Location = "changed"
	assert.Equal(t, typed, session.Providers()[0].Location, "Providers returns a copy")

	tokens, err := session.Tokens(ctx, infos[1].Ref)
	require.NoError(t, err)
	require.Len(t, tokens, 2)
	assert.True(t, tokens[0].Current)
	assert.Equal(t, "second", tokens[1].Label)

	f.hsm.tokenErr = errors.New("slot is gone")
	_, err = session.Tokens(ctx, Ref{})
	assert.ErrorContains(t, err, "list the tokens of SoftHSM typed: slot is gone")

	require.NoError(t, session.Close())
	assert.Equal(t, []string{"inconfig", "infile", "typed"}, f.hsm.closed, "the last loaded is closed first")
}

// A wrong PIN is one login, and its error is the error of Open.
func TestWrongPIN(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	plan := f.inspect(Source{
		Config:     f.tokenConfig("first", "pin: "+rightPIN),
		Additional: []string{f.tokenConfig("second"), f.tokenConfig("third", "pin: "+rightPIN)},
	})

	answers := plan.Confirm()
	answers.PINs[1] = wrongPIN
	session, err := f.manager.Open(ctx, plan, answers)
	require.Error(t, err)
	assert.Nil(t, session)
	assert.Nil(t, f.manager.Session())
	assert.ErrorIs(t, err, errPIN)
	assert.ErrorContains(t, err, "unable to load "+plan.Tokens[1].Location+": login into PKCS#11 token")
	assert.NotContains(t, fmt.Sprintf("%v %+v", err, err), wrongPIN)

	assert.Equal(t, []string{rightPIN, wrongPIN}, f.hsm.logins,
		"exactly one login with the wrong PIN, and none on the token after it")
	assert.Equal(t, []string{"first"}, f.hsm.closed, "what was loaded is closed")
	assert.Contains(t, f.redacted, wrongPIN, "a wrong PIN is a secret too")

	// the operator decides again: one more login for each token
	answers.PINs[1] = rightPIN
	session, err = f.manager.Open(ctx, plan, answers)
	require.NoError(t, err)
	assert.Equal(t, []string{rightPIN, wrongPIN, rightPIN, rightPIN, rightPIN}, f.hsm.logins)
	assert.Len(t, session.Providers(), 3)

	// no PIN at all is one login too
	f.hsm.logins = nil
	_, err = f.manager.Open(ctx, plan, plan.Confirm())
	assert.ErrorIs(t, err, errPIN)
	assert.Equal(t, []string{rightPIN, ""}, f.hsm.logins)
}

func TestModuleConfirmation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()

	first, err := f.manager.Open(ctx, f.inspect(Source{}), Answers{})
	require.NoError(t, err)

	plan := f.inspect(Source{Config: f.tokenConfig("hsm", "pin: "+rightPIN)})

	for name, answers := range map[string]Answers{
		"no answer":      {},
		"another digest": {Modules: map[string]string{f.module(): digest("another module")}},
		"another path":   {Modules: map[string]string{moduleName: digest(moduleBody)}},
	} {
		_, err := f.manager.Open(ctx, plan, answers)
		require.ErrorIs(t, err, ErrModuleNotConfirmed, name)
		assert.ErrorContains(t, err, f.module(), name)
	}
	assert.Empty(t, f.hsm.logins, "nothing is loaded without the confirmation")
	assert.Same(t, first, f.manager.Session(), "and the open session stays")
	_, err = first.Crypto()
	require.NoError(t, err)

	// the file is replaced after it was confirmed
	f.write(moduleName, "another module")
	_, err = f.manager.Open(ctx, plan, plan.Confirm())
	require.ErrorIs(t, err, ErrModuleChanged)
	assert.ErrorContains(t, err, f.module())
	assert.Empty(t, f.hsm.logins)

	// and removed
	require.NoError(t, os.Remove(f.module()))
	_, err = f.manager.Open(ctx, plan, plan.Confirm())
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Empty(t, f.hsm.logins)

	// read again, it is confirmed as it is now
	f.write(moduleName, "another module")
	plan = f.inspect(Source{Config: plan.Config})
	session, err := f.manager.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)
	assert.Equal(t, digest("another module"), session.Providers()[0].Module.SHA256)
}

func TestOpenClosesTheSessionBefore(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	plan := f.inspect(Source{Config: f.tokenConfig("hsm", "pin: "+rightPIN)})

	first, err := f.manager.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)

	// a failure to close does not keep another configuration from opening
	f.hsm.closeErr = errors.New("C_Finalize failed")
	second, err := f.manager.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)
	assert.NotSame(t, first, second)
	assert.Same(t, second, f.manager.Session())
	assert.Equal(t, []string{"hsm"}, f.hsm.closed)
	_, err = first.Crypto()
	assert.ErrorIs(t, err, ErrClosed)

	err = f.manager.Close()
	assert.ErrorContains(t, err, "close SoftHSM hsm: C_Finalize failed")
	assert.Nil(t, f.manager.Session())
	require.NoError(t, f.manager.Close(), "with no session Close does nothing")

	// the session before is closed also when the next one fails
	f.hsm.closeErr = nil
	_, err = f.manager.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)
	bad := f.inspect(Source{Config: f.tokenConfig("bad")})
	answers := bad.Confirm()
	answers.PINs[0] = wrongPIN
	_, err = f.manager.Open(ctx, bad, answers)
	require.ErrorIs(t, err, errPIN)
	assert.Nil(t, f.manager.Session())
}

func TestOpenErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()

	_, err := f.manager.Open(ctx, nil, Answers{})
	assert.ErrorContains(t, err, "the plan has no provider")
	_, err = f.manager.Open(ctx, &Plan{}, Answers{})
	assert.ErrorContains(t, err, "the plan has no provider")

	plan := f.inspect(Source{
		Config:     f.tokenConfig("first", "pin: "+rightPIN),
		Additional: []string{f.tokenConfig("second", "pin: "+rightPIN)},
	})

	t.Run("cancelled", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, err := f.manager.Open(cancelled, plan, plan.Confirm())
		assert.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, f.hsm.logins)
	})

	t.Run("a plan that was not read", func(t *testing.T) {
		_, err := f.manager.Open(ctx, &Plan{Tokens: []Token{{Location: "made.yaml", Type: cryptoprov.ProviderTypePKCS11}}}, Answers{})
		assert.ErrorIs(t, err, ErrUnknownManufacturer)
		_, err = f.manager.Open(ctx, &Plan{Tokens: []Token{{Location: "made.yaml", Type: "tpm", config: plan.Tokens[0].config}}}, Answers{})
		assert.ErrorContains(t, err, `made.yaml: no loader for type "tpm"`)
	})

	t.Run("provider that the build left out", func(t *testing.T) {
		f.manager.loaders[cryptoprov.ProviderTypeAWS] = func(cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
			return nil, errors.Wrapf(cryptoprov.ErrProviderExcluded, "%s: %s", "AWSKMS", "build tag xpki_without_aws")
		}
		kms := f.write("kms.yaml", "manufacturer: AWSKMS\nmodel: kms\n")
		plan := f.inspect(Source{Config: plan.Config, Additional: []string{kms}})
		f.hsm.closed = nil
		_, err := f.manager.Open(ctx, plan, plan.Confirm())
		require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
		assert.EqualError(t, err, "unable to load "+kms+": AWSKMS: build tag xpki_without_aws: provider is excluded from this build")
		assert.Equal(t, []string{"first"}, f.hsm.closed)
	})

	t.Run("two providers with one name", func(t *testing.T) {
		f.hsm.same = true
		f.hsm.closed = nil
		_, err := f.manager.Open(ctx, plan, plan.Confirm())
		require.ErrorIs(t, err, cryptoprov.ErrDuplicateProvider)
		assert.ErrorContains(t, err, "provider of "+plan.Tokens[1].Location)
		assert.Equal(t, []string{"second", "first"}, f.hsm.closed)
		assert.Nil(t, f.manager.Session())
	})

	t.Run("loader that returns nothing", func(t *testing.T) {
		f.manager.loaders[cryptoprov.ProviderTypePKCS11] = func(cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
			return nil, nil
		}
		_, err := f.manager.Open(ctx, plan, plan.Confirm())
		assert.ErrorIs(t, err, cryptoprov.ErrNilProvider)
	})
}

// A plan can be logged or shown by mistake: it must not give a PIN away.
func TestPlanShowsNoPIN(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	plan := f.inspect(Source{Config: f.tokenConfig("hsm", "pin: "+rightPIN)})
	require.Equal(t, rightPIN, plan.Tokens[0].config().Pin())

	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		assert.NotContains(t, fmt.Sprintf(format, plan), rightPIN, format)
		assert.NotContains(t, fmt.Sprintf(format, plan.Tokens), rightPIN, format)
	}

	session, err := f.manager.Open(context.Background(), plan, plan.Confirm())
	require.NoError(t, err)
	for _, format := range []string{"%v", "%+v", "%#v"} {
		assert.NotContains(t, fmt.Sprintf(format, session.Providers()), rightPIN, format)
	}
}

func TestNoRedactor(t *testing.T) {
	t.Parallel()
	m := New(Options{})
	dir := t.TempDir()
	module := filepath.Join(dir, moduleName)
	require.NoError(t, os.WriteFile(module, []byte(moduleBody), 0o600))
	config := filepath.Join(dir, "hsm.yaml")
	require.NoError(t, os.WriteFile(config, []byte("manufacturer: SoftHSM\npath: "+module+"\npin: "+rightPIN+"\n"), 0o600))

	plan, err := m.Inspect(context.Background(), Source{Config: config})
	require.NoError(t, err)
	assert.False(t, plan.Tokens[0].AsksPIN)
	assert.True(t, Ref{}.IsDefault())
	assert.False(t, Ref{Manufacturer: softHSM}.IsDefault())
}

// TestGeneration counts the changes of the open session: each Open, and
// each Close that closed one.
func TestGeneration(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	session, gen := f.manager.Current()
	assert.Nil(t, session)
	assert.Zero(t, gen)
	require.NoError(t, f.manager.Close())
	_, gen = f.manager.Current()
	assert.Zero(t, gen, "nothing was closed")

	plan := f.inspect(Source{Config: InMemory})
	opened, err := f.manager.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)
	session, gen = f.manager.Current()
	assert.Same(t, opened, session)
	assert.Equal(t, 1, gen)

	// another Open closes the one before, and opens its own
	_, err = f.manager.Open(ctx, plan, plan.Confirm())
	require.NoError(t, err)
	_, gen = f.manager.Current()
	assert.Equal(t, 3, gen)

	// an Open that fails closed the one before all the same
	_, err = f.manager.Open(ctx, &Plan{}, Answers{})
	require.Error(t, err)
	_, gen = f.manager.Current()
	assert.Equal(t, 3, gen, "an Open refused before it starts changes nothing")

	require.NoError(t, f.manager.Close())
	session, gen = f.manager.Current()
	assert.Nil(t, session)
	assert.Equal(t, 4, gen)
}

func TestDevelopmentModuleConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(softHSMEnv, "")
	require.NoError(t, os.Unsetenv(softHSMEnv))
	dir := filepath.Join(home, ".xpkitui", "softhsm2pqc")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	module := filepath.Join(dir, "lib", "softhsm", "libsofthsm2.so")
	conf := filepath.Join(dir, "softhsm2.conf")
	read := func() (string, error) { return os.Getenv(softHSMEnv), nil }
	check := func(path, want string) {
		t.Helper()
		got, err := withModuleConfig(path, read)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	check(module, "")
	require.NoError(t, os.WriteFile(conf, nil, 0o600))
	check(module, conf)
	_, set := os.LookupEnv(softHSMEnv)
	assert.False(t, set)
	check(filepath.Join(home, "libsofthsm2.so"), "")
	_, err := withModuleConfig(module, func() (string, error) { return "", ErrClosed })
	require.ErrorIs(t, err, ErrClosed)
	_, set = os.LookupEnv(softHSMEnv)
	assert.False(t, set)
	const custom = "/custom/softhsm.conf"
	t.Setenv(softHSMEnv, custom)
	check(module, custom)
	assert.Equal(t, custom, os.Getenv(softHSMEnv))
}

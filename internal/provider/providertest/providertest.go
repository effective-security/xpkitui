package providertest

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
)

const (
	// Manufacturer is the manufacturer of the token configurations
	// WriteConfig writes: the one crypto11 registers itself for.
	Manufacturer = "SoftHSM"

	// ModuleName is the name of the file that stands for the module.
	ModuleName = "libtoken.so"

	// ModuleText is the content of that file.
	ModuleText = "not a PKCS#11 module\n"

	// Serial is the serial number of the token of an HSM that was given no
	// tokens.
	Serial = "0001"

	// Label is the label of that token when the module is asked for its
	// tokens without a token configuration.
	Label = "ceremony"

	configMode = 0o600
)

// ErrPIN is what a token answers to a wrong PIN.
var ErrPIN = errors.New("pkcs11: 0xA0: CKR_PIN_INCORRECT")

// HSM stands for a PKCS#11 module with its tokens. The zero value takes no
// PIN and has one token.
type HSM struct {
	// PIN is the PIN of the token. A token configuration with another
	// one, or none, is not loaded.
	PIN string
	// Tokens are the tokens ListTokens reports. Without any, there is one
	// with the label of the token configuration.
	Tokens []cryptoprov.TokenInfo
	// TokensErr fails ListTokens.
	TokensErr error
	// CloseErr fails Close.
	CloseErr error

	mu     sync.Mutex
	logins int
	closed int
	listed int
}

// Logins returns the number of logins: one for every call of the loader.
func (h *HSM) Logins() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.logins
}

// Closed returns the number of providers that were closed.
func (h *HSM) Closed() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.closed
}

// Listed returns the number of times the tokens of the module were listed
// without a login.
func (h *HSM) Listed() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.listed
}

// ModuleTokens lists the tokens of the module without a login, as
// provider.Options.ListTokens does: Tokens, or one token with the label
// Label; TokensErr fails it. No token is the current one.
func (h *HSM) ModuleTokens(ctx context.Context, _ string) ([]cryptoprov.TokenInfo, error) {
	h.mu.Lock()
	h.listed++
	h.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, errors.WithStack(err)
	}
	if h.TokensErr != nil {
		return nil, h.TokensErr
	}
	if len(h.Tokens) > 0 {
		tokens := slices.Clone(h.Tokens)
		for i := range tokens {
			tokens[i].Current = false
		}
		return tokens, nil
	}
	return []cryptoprov.TokenInfo{
		{
			SlotID:       1,
			Description:  "test slot",
			Label:        Label,
			Manufacturer: "test",
			Model:        "token",
			Serial:       Serial,
		},
	}, nil
}

// Loaders returns the option that makes a provider.Manager load PKCS#11
// tokens from h.
func (h *HSM) Loaders() map[cryptoprov.ProviderType]cryptoprov.ProviderLoader {
	return map[cryptoprov.ProviderType]cryptoprov.ProviderLoader{
		cryptoprov.ProviderTypePKCS11: h.Load,
	}
}

// Load is the loader of the module: it logs in to the token of cfg.
func (h *HSM) Load(cfg cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
	h.mu.Lock()
	h.logins++
	h.mu.Unlock()

	if cfg.Pin() != h.PIN {
		return nil, errors.WithMessage(ErrPIN, "login into PKCS#11 token")
	}
	inner, err := inmemcrypto.Loader(cfg)
	if err != nil {
		return nil, err
	}
	return &Token{
		Provider: inner.(*inmemcrypto.Provider),
		hsm:      h,
		label:    cfg.TokenLabel(),
	}, nil
}

// Token is the provider of one token of an HSM.
type Token struct {
	*inmemcrypto.Provider
	hsm   *HSM
	label string
}

// Type returns cryptoprov.ProviderTypePKCS11.
func (t *Token) Type() cryptoprov.ProviderType {
	return cryptoprov.ProviderTypePKCS11
}

// Close counts the call.
func (t *Token) Close() error {
	t.hsm.mu.Lock()
	defer t.hsm.mu.Unlock()
	t.hsm.closed++
	return t.hsm.CloseErr
}

// ListTokens returns the tokens of the module.
func (t *Token) ListTokens(context.Context) ([]cryptoprov.TokenInfo, error) {
	if t.hsm.TokensErr != nil {
		return nil, t.hsm.TokensErr
	}
	if len(t.hsm.Tokens) > 0 {
		return t.hsm.Tokens, nil
	}
	return []cryptoprov.TokenInfo{
		{
			SlotID:       1,
			Description:  "test slot",
			Label:        t.label,
			Manufacturer: t.Manufacturer(),
			Model:        t.Model(),
			Serial:       Serial,
			Current:      true,
		},
	}, nil
}

// Token returns the keys of the token in a slot: those of this provider,
// since the module has one store.
func (t *Token) Token(uint) (cryptoprov.KeyManager, error) {
	return t, nil
}

// serial returns the serial number of the token the provider is logged in
// to.
func (t *Token) serial() string {
	for _, token := range t.hsm.Tokens {
		if token.Current {
			return token.Serial
		}
	}
	return Serial
}

// ExportKey returns the URI of a key, and never the key. The URI names the
// token as the URI of a PKCS#11 provider does.
func (t *Token) ExportKey(ctx context.Context, keyID string) (string, []byte, error) {
	if _, err := t.KeyInfo(ctx, keyID, 0); err != nil {
		return "", nil, err
	}
	uri := "pkcs11:manufacturer=" + t.Manufacturer() + ";model=" + t.Model() +
		";serial=" + t.serial() + ";token=" + t.label + ";id=" + keyID + ";type=private"
	return uri, []byte(uri), nil
}

// WriteModule writes the file that stands for the module into dir and
// returns its path.
func WriteModule(dir string) (string, error) {
	path := filepath.Join(dir, ModuleName)
	if err := os.WriteFile(path, []byte(ModuleText), configMode); err != nil {
		return "", errors.Wrapf(err, "write %s", path)
	}
	return path, nil
}

// WriteConfig writes the configuration of a token of the module at module
// into dir, as <model>.yaml, and returns its path. lines are added to it:
// "pin: 1234", for example.
func WriteConfig(dir, module, model string, lines ...string) (string, error) {
	text := []string{
		"manufacturer: " + Manufacturer,
		"model: " + model,
		"path: " + module,
		"token_label: " + model,
	}
	path := filepath.Join(dir, model+".yaml")
	content := strings.Join(append(text, lines...), "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), configMode); err != nil {
		return "", errors.Wrapf(err, "write %s", path)
	}
	return path, nil
}

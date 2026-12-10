package provider

import (
	"context"
	"os"
	"slices"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"

	"github.com/effective-security/xpkitui/internal/filekind"
)

const (
	// InMemory is the location that names the in-memory provider, as it
	// does for cryptoprov.LoadTokenConfig. The empty location is the same.
	InMemory = "inmem"

	// softHSM is the manufacturer name crypto11 registers itself for.
	softHSM = "SoftHSM"

	// maxConfig is the largest configuration file that is read.
	maxConfig = filekind.MaxRead
)

var (
	// ErrNotConfiguration is the cause when the file that was picked is
	// neither a crypto configuration nor a token configuration.
	ErrNotConfiguration = errors.New("not a crypto or token configuration")

	// ErrUnknownManufacturer is the cause when the manufacturer of a token
	// configuration selects no provider.
	ErrUnknownManufacturer = errors.New("manufacturer has no provider")

	// ErrModulePath is the cause when the path of a PKCS#11 module is not
	// absolute: the loader of the system would search for the file, and
	// the program could not show which one it takes.
	ErrModulePath = errors.New("path of the PKCS#11 module is not absolute")
)

// notPKCS11 are the manufacturer names of the providers that are not
// PKCS#11 tokens. A crypto configuration can not list them as PKCS#11
// manufacturers (loader.RegisterPKCS11 refuses them too).
var notPKCS11 = []string{
	awskmscrypto.ProviderName,
	gcpkmscrypto.ProviderName,
	inmemcrypto.ProviderName,
}

// Source is what the operator picked to open. It is what --cfg and --crypto
// are to hsm-tool.
type Source struct {
	// Config is the path of a crypto configuration, or of the token
	// configuration of the default provider. InMemory, or nothing, is the
	// in-memory provider.
	Config string
	// Additional are the paths of the token configurations of more
	// providers. A crypto configuration names its own and takes none.
	Additional []string
}

// Token is one provider of a Plan, as its configuration describes it. It
// has no PIN.
type Token struct {
	// Location is the path of the token configuration, or InMemory.
	Location string
	// Manufacturer and Model are the names of the configuration. Together
	// they identify the provider.
	Manufacturer string
	Model        string
	// Type is the kind of provider the configuration is loaded with.
	Type cryptoprov.ProviderType
	// Default marks the default provider: the first of a plan.
	Default bool
	// TokenLabel and TokenSerial select the token of a PKCS#11 module.
	TokenLabel  string
	TokenSerial string
	// Module is the file of the PKCS#11 module; nil for another type.
	Module *Module
	// AsksPIN reports a PKCS#11 token whose configuration has no PIN: the
	// operator types it.
	AsksPIN bool

	// config returns what the loader gets, which can hold a PIN. It is a
	// function so that nothing that prints or compares a Token, with any
	// verb of fmt or by reflection, reaches the PIN.
	config func() cryptoprov.TokenConfig
}

// Plan is what Open will load: the result of reading a Source.
type Plan struct {
	// Config is the Source.Config the plan was read from, or InMemory.
	Config string
	// Crypto reports that Config is a crypto configuration and not a token
	// configuration.
	Crypto bool
	// Tokens are the providers, the default one first.
	Tokens []Token
}

// Modules returns the PKCS#11 modules of the plan, each path once, in the
// order of the tokens.
func (p *Plan) Modules() []Module {
	var list []Module
	for _, t := range p.Tokens {
		if t.Module == nil {
			continue
		}
		if !slices.ContainsFunc(list, func(m Module) bool { return m.Path == t.Module.Path }) {
			list = append(list, *t.Module)
		}
	}
	return list
}

// Inspect reads the configuration of src and describes what Open would
// load. It loads no provider and no module: it reads the configuration
// files, a PIN file one of them names, and the file of each PKCS#11 module.
// A PIN it reads is given to Options.Redact and stays inside the plan.
func (m *Manager) Inspect(ctx context.Context, src Source) (*Plan, error) {
	plan := &Plan{
		Config: src.Config,
	}
	var (
		locations []string
		pkcs11    []string
	)
	if inMemory(src.Config) {
		plan.Config = InMemory
		locations = append([]string{InMemory}, src.Additional...)
	} else {
		switch kind := filekind.Describe(src.Config).Kind; kind {
		case filekind.Crypto:
			if len(src.Additional) > 0 {
				return nil, errors.Errorf("%s is a crypto configuration: it names its own providers and takes no other", src.Config)
			}
			cfg, err := loader.LoadConfig(src.Config)
			if err != nil {
				return nil, err
			}
			if err := validatePKCS11(cfg.PKCS11Manufacturers); err != nil {
				return nil, errors.WithMessagef(err, "crypto configuration %s", src.Config)
			}
			plan.Crypto = true
			pkcs11 = cfg.PKCS11Manufacturers
			locations = append([]string{cfg.Default}, cfg.Providers...)
		case filekind.Token:
			locations = append([]string{src.Config}, src.Additional...)
		default:
			return nil, errors.Wrapf(ErrNotConfiguration, "%s", src.Config)
		}
	}

	seen := make(map[Ref]string, len(locations))
	for i, location := range locations {
		if err := ctx.Err(); err != nil {
			return nil, errors.WithStack(err)
		}
		t, err := m.token(location, pkcs11, plan.Crypto)
		if err != nil {
			return nil, err
		}
		t.Default = i == 0

		ref := Ref{
			Manufacturer: t.Manufacturer,
			Model:        t.Model,
		}
		if other, ok := seen[ref]; ok {
			return nil, errors.Wrapf(cryptoprov.ErrDuplicateProvider,
				"%s and %s are both %q with model %q", other, t.Location, t.Manufacturer, t.Model)
		}
		seen[ref] = t.Location
		plan.Tokens = append(plan.Tokens, t)
	}

	logger.KV(xlog.INFO,
		"status", "inspected",
		"config", plan.Config,
		"providers", len(plan.Tokens),
		"modules", len(plan.Modules()),
	)
	return plan, nil
}

// token reads one token configuration.
func (m *Manager) token(location string, pkcs11 []string, crypto bool) (Token, error) {
	if inMemory(location) {
		location = InMemory
	} else if err := checkConfig(location); err != nil {
		return Token{}, err
	}
	cfg, err := cryptoprov.LoadTokenConfig(location)
	if err != nil {
		return Token{}, errors.WithMessagef(err, "token configuration %s", location)
	}
	// before anything else can fail with the configuration in its text
	pin := cfg.Pin()
	m.redact(pin)

	t := Token{
		Location:     location,
		Manufacturer: cfg.Manufacturer(),
		Model:        cfg.Model(),
		TokenLabel:   cfg.TokenLabel(),
		TokenSerial:  cfg.TokenSerial(),
		config:       func() cryptoprov.TokenConfig { return cfg },
	}
	t.Type, err = typeOf(cfg, pkcs11, crypto)
	if err != nil {
		return Token{}, errors.WithMessagef(err, "token configuration %s", location)
	}
	if t.Type == cryptoprov.ProviderTypePKCS11 {
		t.Module, err = describeModule(cfg.Path())
		if err != nil {
			return Token{}, errors.WithMessagef(err, "token configuration %s", location)
		}
		t.AsksPIN = pin == ""
	}
	return t, nil
}

// typeOf returns the type of provider that loads cfg.
func typeOf(cfg cryptoprov.TokenConfig, pkcs11 []string, crypto bool) (cryptoprov.ProviderType, error) {
	return TypeOf(cfg.Manufacturer(), cfg.Path(), pkcs11, crypto)
}

// TypeOf returns the type of provider that loads a token configuration
// with this manufacturer and this path of a module. The manufacturer
// selects it, as it selects the loader in cryptoprov: the three names of
// the providers that are not PKCS#11, "SoftHSM", and the names a crypto
// configuration lists as PKCS#11 manufacturers (pkcs11). crypto says that
// the token configuration is one of a crypto configuration.
//
// A token configuration that was picked by itself has no such list. With
// the name of another manufacturer it is PKCS#11 when it names a module;
// the confirmation of the module is what the operator decides on. Without
// a provider the cause is ErrUnknownManufacturer.
func TypeOf(manufacturer, module string, pkcs11 []string, crypto bool) (cryptoprov.ProviderType, error) {
	switch {
	case manufacturer == inmemcrypto.ProviderName:
		return cryptoprov.ProviderTypeInMemory, nil
	case manufacturer == awskmscrypto.ProviderName:
		return cryptoprov.ProviderTypeAWS, nil
	case manufacturer == gcpkmscrypto.ProviderName:
		return cryptoprov.ProviderTypeGCP, nil
	case manufacturer == softHSM || slices.Contains(pkcs11, manufacturer):
		return cryptoprov.ProviderTypePKCS11, nil
	case crypto:
		return "", errors.Wrapf(ErrUnknownManufacturer,
			"%q is not listed in pkcs11_manufacturers of the crypto configuration", manufacturer)
	case manufacturer != "" && module != "":
		return cryptoprov.ProviderTypePKCS11, nil
	default:
		return "", errors.Wrapf(ErrUnknownManufacturer, "%q", manufacturer)
	}
}

// NotPKCS11 reports a manufacturer name of a provider that is not a
// PKCS#11 token: a crypto configuration can not list it as a PKCS#11
// manufacturer.
func NotPKCS11(manufacturer string) bool {
	return slices.Contains(notPKCS11, manufacturer)
}

// validatePKCS11 refuses the names that loader.RegisterPKCS11 refuses.
func validatePKCS11(manufacturers []string) error {
	for _, name := range manufacturers {
		if name == "" {
			return errors.New("PKCS#11 manufacturer name is empty")
		}
		if slices.Contains(notPKCS11, name) {
			return errors.Errorf("manufacturer %s is not a PKCS#11 provider", name)
		}
	}
	return nil
}

// checkConfig refuses what is not a regular file of a size a configuration
// has, before a decoder reads it to its end.
func checkConfig(path string) error {
	stat, err := os.Stat(path)
	if err != nil {
		return errors.Wrapf(err, "token configuration %s", path)
	}
	if !stat.Mode().IsRegular() {
		return errors.Wrapf(ErrNotConfiguration, "%s is not a regular file", path)
	}
	if stat.Size() > maxConfig {
		return errors.Wrapf(ErrNotConfiguration, "%s has %d bytes", path, stat.Size())
	}
	return nil
}

// inMemory reports whether location names the in-memory provider.
func inMemory(location string) bool {
	return location == "" || location == InMemory
}

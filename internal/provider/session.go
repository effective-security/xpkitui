package provider

import (
	"context"
	"maps"
	"slices"
	"sync"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/crypto11"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/xpkitui", "provider")

var (
	// ErrModuleNotConfirmed is the cause when Open is asked to load a
	// PKCS#11 module whose digest the operator did not confirm.
	ErrModuleNotConfirmed = errors.New("PKCS#11 module is not confirmed")

	// ErrModuleChanged is the cause when the file of a PKCS#11 module is
	// not the one that was confirmed any more.
	ErrModuleChanged = errors.New("PKCS#11 module changed after it was confirmed")

	// ErrClosed is the cause when a session is used after Close.
	ErrClosed = errors.New("provider session is closed")

	// ErrNoSession is the cause when a provider is asked for and no
	// configuration is open.
	ErrNoSession = errors.New("no provider is open")
)

// Options configure a Manager.
type Options struct {
	// Redact gets every PIN before a provider does, so that the log of the
	// run can not show it (logcapture.Redactor.Add). Nil redacts nothing.
	Redact func(secret string)
	// Loaders replaces the loader of a provider type. It is for a test
	// that needs a token without a PKCS#11 module (package providertest);
	// the program sets none.
	Loaders map[cryptoprov.ProviderType]cryptoprov.ProviderLoader
	// ListTokens replaces the function that lists the tokens of a PKCS#11
	// module without a login (crypto11.ListModuleTokens). It is for a
	// test that has no module to load; the program sets none.
	ListTokens func(ctx context.Context, module string) ([]cryptoprov.TokenInfo, error)
}

// Manager opens and closes the provider session of the program. It is safe
// for concurrent use; Open and Close run one at a time.
type Manager struct {
	redactor func(secret string)
	// loaders has the loader of each provider type. A test replaces one.
	loaders map[cryptoprov.ProviderType]cryptoprov.ProviderLoader
	// listTokens lists the tokens of a PKCS#11 module without a login.
	listTokens func(ctx context.Context, module string) ([]cryptoprov.TokenInfo, error)

	// gate serializes Open and Close.
	gate sync.Mutex
	// mu guards session and generation.
	mu      sync.Mutex
	session *Session
	// generation counts the changes of session.
	generation int
}

// New returns a Manager with no session.
func New(opts Options) *Manager {
	loaders := map[cryptoprov.ProviderType]cryptoprov.ProviderLoader{
		cryptoprov.ProviderTypePKCS11:   crypto11.LoadProvider,
		cryptoprov.ProviderTypeAWS:      awskmscrypto.KmsLoader,
		cryptoprov.ProviderTypeGCP:      gcpkmscrypto.KmsLoader,
		cryptoprov.ProviderTypeInMemory: inmemcrypto.Loader,
	}
	maps.Copy(loaders, opts.Loaders)
	list := opts.ListTokens
	if list == nil {
		list = crypto11.ListModuleTokens
	}
	return &Manager{
		redactor:   opts.Redact,
		loaders:    loaders,
		listTokens: list,
	}
}

// redact registers a PIN with the redactor of the log.
func (m *Manager) redact(pin string) {
	if pin != "" && m.redactor != nil {
		m.redactor(pin)
	}
}

// Answers are what the operator decided about a Plan.
type Answers struct {
	// PINs has the PIN that was typed for a token that asks for one
	// (Token.AsksPIN), by the index of the token in Plan.Tokens. A PIN
	// for another token is not used: its configuration has one.
	PINs map[int]string
	// Modules has the digest the operator confirmed for a PKCS#11 module,
	// by Module.Path. Every module of the plan needs its Module.SHA256
	// here.
	Modules map[string]string
}

// Confirm returns the answers that confirm every module of the plan as it
// was read, with no PIN. It is for a caller that has shown the modules.
func (p *Plan) Confirm() Answers {
	answers := Answers{
		PINs:    make(map[int]string),
		Modules: make(map[string]string),
	}
	for _, module := range p.Modules() {
		answers.Modules[module.Path] = module.SHA256
	}
	return answers
}

// Session returns the open session, or nil.
func (m *Manager) Session() *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session
}

// Current returns the open session, or nil, and its generation: the number
// of the changes of the session so far, each Open and each Close that
// closed one. Two workspaces that open and close the one session of the
// program tell the newer change from an older one by it (kit.ProviderMsg).
func (m *Manager) Current() (*Session, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.session, m.generation
}

// Provider returns the provider ref names in the open session; the zero Ref
// is the default one. Without a session the error is ErrNoSession.
func (m *Manager) Provider(ref Ref) (cryptoprov.Provider, error) {
	session := m.Session()
	if session == nil {
		return nil, errors.WithStack(ErrNoSession)
	}
	return session.Provider(ref)
}

// Close closes the open session; with none it does nothing.
func (m *Manager) Close() error {
	m.gate.Lock()
	defer m.gate.Unlock()
	return m.close()
}

func (m *Manager) close() error {
	m.mu.Lock()
	session := m.session
	m.session = nil
	if session != nil {
		m.generation++
	}
	m.mu.Unlock()

	if session == nil {
		return nil
	}
	return session.Close()
}

// Open loads the providers of plan and makes them the session of the
// program. The session before it is closed first, also when Open then
// fails: two sessions on one token would share its login.
//
// Nothing is loaded unless answers confirms every PKCS#11 module of the
// plan (ErrModuleNotConfirmed), and a module is loaded only while its file
// has the confirmed digest (ErrModuleChanged). Each token is loaded once: a
// wrong PIN is the error of this call, and Open closes what it had loaded
// and tries nothing again. A provider the build left out fails with
// cryptoprov.ErrProviderExcluded.
//
// A loader takes no context: ctx is checked before each provider, and a
// login that has started is not interrupted.
func (m *Manager) Open(ctx context.Context, plan *Plan, answers Answers) (_ *Session, err error) {
	if plan == nil || len(plan.Tokens) == 0 {
		return nil, errors.New("nothing to open: the plan has no provider")
	}
	for _, module := range plan.Modules() {
		if digest, ok := answers.Modules[module.Path]; !ok || digest != module.SHA256 {
			return nil, errors.Wrapf(ErrModuleNotConfirmed, "%s", module.Path)
		}
	}

	m.gate.Lock()
	defer m.gate.Unlock()

	if cerr := m.close(); cerr != nil {
		// the providers of the session before are gone either way
		logger.KV(xlog.WARNING,
			"reason", "close",
			"err", cerr.Error(),
		)
	}

	var loaded []cryptoprov.Provider
	defer func() {
		if err != nil {
			if cerr := closeProviders(loaded); cerr != nil {
				logger.KV(xlog.WARNING,
					"reason", "close_after_failure",
					"err", cerr.Error(),
				)
			}
		}
	}()

	for i, t := range plan.Tokens {
		if err := ctx.Err(); err != nil {
			return nil, errors.WithStack(err)
		}
		p, err := m.load(t, answers.PINs[i])
		if err != nil {
			return nil, err
		}
		loaded = append(loaded, p)
	}

	crypto, err := cryptoprov.New(loaded[0], nil)
	if err != nil {
		return nil, errors.WithMessagef(err, "provider of %s", plan.Tokens[0].Location)
	}
	for i, p := range loaded[1:] {
		if err := crypto.Add(p); err != nil {
			return nil, errors.WithMessagef(err, "provider of %s", plan.Tokens[i+1].Location)
		}
	}

	session := &Session{
		config:    plan.Config,
		crypto:    crypto,
		providers: loaded,
		infos:     describe(plan, loaded),
	}
	m.mu.Lock()
	m.session = session
	m.generation++
	m.mu.Unlock()

	logger.KV(xlog.NOTICE,
		"status", "opened",
		"config", plan.Config,
		"providers", len(loaded),
	)
	return session, nil
}

// load loads the provider of one token, once.
func (m *Manager) load(t Token, pin string) (cryptoprov.Provider, error) {
	load, ok := m.loaders[t.Type]
	if !ok || t.config == nil {
		return nil, errors.Wrapf(ErrUnknownManufacturer, "%s: no loader for type %q", t.Location, t.Type)
	}
	if t.Module != nil {
		// the file is read again: it is what the loader opens next
		current, err := describeModule(t.Module.Path)
		if err != nil {
			return nil, errors.WithMessagef(err, "token configuration %s", t.Location)
		}
		if current.SHA256 != t.Module.SHA256 {
			return nil, errors.Wrapf(ErrModuleChanged, "%s", t.Module.Path)
		}
	}

	cfg := t.config()
	if t.AsksPIN && pin != "" {
		m.redact(pin)
		cfg = pinned{
			TokenConfig: cfg,
			pin:         pin,
		}
	}

	logger.KV(xlog.INFO,
		"status", "loading",
		"config", t.Location,
		"manufacturer", t.Manufacturer,
		"model", t.Model,
		"type", string(t.Type),
	)
	var p cryptoprov.Provider
	var err error
	if t.Module != nil {
		p, err = withModuleConfig(t.Module.Path, func() (cryptoprov.Provider, error) {
			return load(cfg)
		})
	} else {
		p, err = load(cfg)
	}
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to load %s", t.Location)
	}
	return p, nil
}

// pinned is a token configuration with the PIN the operator typed.
type pinned struct {
	cryptoprov.TokenConfig
	pin string
}

// Pin returns the typed PIN.
func (c pinned) Pin() string {
	return c.pin
}

// Ref names a provider of a session by the manufacturer and the model of
// its configuration. The zero value is the default provider.
type Ref struct {
	Manufacturer string
	Model        string
}

// IsDefault reports whether r names the default provider.
func (r Ref) IsDefault() bool {
	return r == Ref{}
}

// Info describes a provider of an open session.
type Info struct {
	// Ref finds the provider in the session.
	Ref Ref
	// Location is the path of the token configuration, or InMemory.
	Location string
	// Type is what the provider reports about itself.
	Type cryptoprov.ProviderType
	// Region is the region of a cloud provider, or cryptoprov.RegionLocal.
	Region string
	// Default marks the default provider.
	Default bool
	// Module is the PKCS#11 module that was loaded; nil for another type.
	Module *Module
	// HasTokens reports a provider with several tokens (a
	// cryptoprov.TokenManager): Session.Tokens lists them.
	HasTokens bool
	// HasKeys reports a provider that lists, describes and destroys keys
	// (a cryptoprov.KeyManager).
	HasKeys bool
}

// describe returns the Info of each loaded provider, in the order of plan.
func describe(plan *Plan, loaded []cryptoprov.Provider) []Info {
	infos := make([]Info, len(loaded))
	for i, p := range loaded {
		_, hasTokens := p.(cryptoprov.TokenManager)
		_, hasKeys := p.(cryptoprov.KeyManager)
		infos[i] = Info{
			Ref: Ref{
				Manufacturer: p.Manufacturer(),
				Model:        p.Model(),
			},
			Location:  plan.Tokens[i].Location,
			Type:      p.Type(),
			Region:    p.Region(),
			Default:   i == 0,
			Module:    plan.Tokens[i].Module,
			HasTokens: hasTokens,
			HasKeys:   hasKeys,
		}
	}
	return infos
}

// Session is the set of providers that are open. It is safe for concurrent
// use.
type Session struct {
	config string
	crypto *cryptoprov.Crypto
	infos  []Info

	mu        sync.RWMutex
	providers []cryptoprov.Provider
	closed    bool
}

// Config returns the path of the configuration the session was opened
// from, or InMemory.
func (s *Session) Config() string {
	return s.config
}

// Providers describes the providers of the session, the default one first.
// The slice is a copy.
func (s *Session) Providers() []Info {
	return slices.Clone(s.infos)
}

// Crypto returns the providers as the xpki packages take them, for a call
// that resolves a key by its URI. It fails after Close.
func (s *Session) Crypto() (*cryptoprov.Crypto, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, errors.WithStack(ErrClosed)
	}
	return s.crypto, nil
}

// Provider returns the provider ref names; the zero Ref is the default one.
// It fails after Close.
func (s *Session) Provider(ref Ref) (cryptoprov.Provider, error) {
	crypto, err := s.Crypto()
	if err != nil {
		return nil, err
	}
	if ref.IsDefault() {
		return crypto.Default(), nil
	}
	p, err := crypto.ByManufacturer(ref.Manufacturer, ref.Model)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return p, nil
}

// Tokens lists the tokens of the provider ref names: the slots of a PKCS#11
// module, with the one the provider is logged in to marked. A provider that
// has no such list fails with a wrapped cryptoprov.ErrNotSupported.
func (s *Session) Tokens(ctx context.Context, ref Ref) ([]cryptoprov.TokenInfo, error) {
	p, err := s.Provider(ref)
	if err != nil {
		return nil, err
	}
	tm, ok := p.(cryptoprov.TokenManager)
	if !ok {
		return nil, errors.Wrapf(cryptoprov.ErrNotSupported, "%s %s has no list of tokens", p.Manufacturer(), p.Model())
	}
	tokens, err := tm.ListTokens(ctx)
	if err != nil {
		return nil, errors.WithMessagef(err, "list the tokens of %s %s", p.Manufacturer(), p.Model())
	}
	return tokens, nil
}

// Close closes every provider that can be closed, the last loaded first,
// and returns what failed. It waits for a call into a provider that is
// still running. Calling it again does nothing.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	providers := s.providers
	s.providers = nil
	s.mu.Unlock()

	err := closeProviders(providers)
	logger.KV(xlog.NOTICE,
		"status", "closed",
		"config", s.config,
		"providers", len(providers),
	)
	return err
}

// closeProviders closes the providers that have Close, in reverse order,
// and joins the errors.
func closeProviders(providers []cryptoprov.Provider) error {
	var errs []error
	for _, p := range slices.Backward(providers) {
		closer, ok := p.(interface{ Close() error })
		if !ok {
			continue
		}
		if err := closer.Close(); err != nil {
			errs = append(errs, errors.Wrapf(err, "close %s %s", p.Manufacturer(), p.Model()))
		}
	}
	return errors.Join(errs...)
}

package pkiconf

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"go.yaml.in/yaml/v3"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/provider"
)

// Format is the format of a configuration file. The library reads a file
// whose name ends with ".json" as JSON and every other one as YAML.
type Format string

// The formats.
const (
	YAML Format = "yaml"
	JSON Format = "json"
)

// The ends of the names of the files of a format.
const (
	yamlExt      = ".yaml"
	yamlShortExt = ".yml"
)

// yamlIndent is the indentation of a YAML file the package writes.
const yamlIndent = 2

// jsonIndent is the indentation of a JSON file the package writes.
const jsonIndent = "  "

var (
	// ErrHasErrors is the cause when a configuration is not written
	// because its check has an error.
	ErrHasErrors = errors.New("the configuration has errors")

	// ErrChanged is the cause when a file is not the one a plan was made
	// with any more.
	ErrChanged = errors.New("the file changed after it was read")

	// ErrNoToken is the cause when the configuration of a PKCS#11 token
	// selects no token.
	ErrNoToken = errors.New("the label of the token, its serial number, or both are required")
)

// FormatOf returns the format the library reads a file with this name in.
func FormatOf(path string) Format {
	if IsJSON(path) {
		return JSON
	}
	return YAML
}

// FileName returns name with the ending the library tells the format by:
// ".json" for JSON, and for YAML ".yaml" unless the name has ".yaml" or
// ".yml" already.
func (f Format) FileName(name string) string {
	switch {
	case name == "":
		return ""
	case f == JSON && !strings.HasSuffix(name, jsonExt):
		return name + jsonExt
	case f == YAML && !strings.HasSuffix(name, yamlExt) && !strings.HasSuffix(name, yamlShortExt):
		return name + yamlExt
	}
	return name
}

// PINMask is what stands for a PIN in the content of a file that is
// shown.
const PINMask = "********"

// TokenSpec describes a token configuration that is to be written: the
// answers of the configuration wizard.
type TokenSpec struct {
	// Type is the kind of provider: PKCS#11, AWS KMS, Google Cloud KMS or
	// the provider in memory.
	Type cryptoprov.ProviderType
	// Manufacturer is the manufacturer name of a PKCS#11 token: "SoftHSM",
	// or the name of a vendor, which a crypto configuration then lists in
	// pkcs11_manufacturers. The other kinds have their own name.
	Manufacturer string
	// Model is the name of the device. With the manufacturer it identifies
	// the provider among those that are loaded.
	Model string

	// Module is the path of the PKCS#11 module.
	Module string
	// TokenLabel and TokenSerial select the token of the module; one of
	// them is needed.
	TokenLabel  string
	TokenSerial string
	// TokenChosenLater says that the token is chosen from the tokens the
	// module reports before the configuration is written: Validate then
	// takes a spec without a label and a serial number. Render and
	// PlanConfig do not.
	TokenChosenLater bool
	// PINFile is the path of the file with the PIN of the token, and PIN
	// a PIN that is written into the configuration, which the check warns
	// about. Without both the PIN is asked for when the configuration is
	// loaded.
	PINFile string
	PIN     string

	// Region is the AWS region. Without it the SDK decides.
	Region string
	// Endpoint is the address of the service, for AWS KMS (a URL) and
	// Cloud KMS (host:port), when it is not the usual one.
	Endpoint string
	// TagSearch, TaggingEndpoint, LabelSearch, DescribeConcurrency and
	// MetadataCacheSize are the attributes of the same names of AWS KMS,
	// as text; an empty one is left out and the provider takes its own.
	TagSearch           string
	TaggingEndpoint     string
	LabelSearch         string
	DescribeConcurrency string
	MetadataCacheSize   string

	// Keyring is the resource name of the key ring of Cloud KMS.
	Keyring string
}

// manufacturer returns the manufacturer name the configuration gets.
func (s *TokenSpec) manufacturer() string {
	switch s.Type {
	case cryptoprov.ProviderTypeAWS:
		return awskmscrypto.ProviderName
	case cryptoprov.ProviderTypeGCP:
		return gcpkmscrypto.ProviderName
	case cryptoprov.ProviderTypeInMemory:
		return provider.InMemory
	}
	return s.Manufacturer
}

// attributes returns the attributes of the configuration: the ones that
// are set, in a fixed order.
func (s *TokenSpec) attributes() string {
	var pairs []attribute
	switch s.Type {
	case cryptoprov.ProviderTypeAWS:
		pairs = []attribute{
			{name: AttrRegion, value: s.Region},
			{name: AttrEndpoint, value: s.Endpoint},
			{name: AttrTagSearch, value: s.TagSearch},
			{name: AttrTaggingEndpoint, value: s.TaggingEndpoint},
			{name: AttrLabelSearch, value: s.LabelSearch},
			{name: AttrDescribeConcurrency, value: s.DescribeConcurrency},
			{name: AttrMetadataCacheSize, value: s.MetadataCacheSize},
		}
	case cryptoprov.ProviderTypeGCP:
		pairs = []attribute{
			{name: AttrKeyring, value: s.Keyring},
			{name: AttrEndpoint, value: s.Endpoint},
		}
	}
	var parts []string
	for _, pair := range pairs {
		if pair.value != "" {
			parts = append(parts, pair.name+"="+pair.value)
		}
	}
	return strings.Join(parts, ",")
}

// file returns the configuration as the library decodes it.
func (s *TokenSpec) file() tokenFile {
	t := tokenFile{
		Manufacturer: s.manufacturer(),
		Model:        s.Model,
		Attributes:   s.attributes(),
	}
	if s.Type == cryptoprov.ProviderTypePKCS11 {
		t.Path = s.Module
		t.TokenLabel = s.TokenLabel
		t.TokenSerial = s.TokenSerial
		switch {
		case s.PINFile != "":
			t.Pin = pinFilePrefix + s.PINFile
		case s.PIN != "":
			t.Pin = s.PIN
		}
	}
	return t
}

// Validate reports a description no configuration can be written from. It
// reads no file: what a path leads to is a matter of the check of the
// configuration (PlanConfig).
func (s *TokenSpec) Validate() error {
	if s == nil {
		return errors.New("invalid token configuration: nil")
	}
	t := s.file()
	// no reason quotes a value: one of them is a PIN
	for name, value := range map[string]string{
		"manufacturer": t.Manufacturer,
		"model":        t.Model,
		"module path":  t.Path,
		"token label":  t.TokenLabel,
		"token serial": t.TokenSerial,
		"PIN file":     s.PINFile,
		"PIN":          s.PIN,
		"attributes":   t.Attributes,
	} {
		if err := checkValue(name, value); err != nil {
			return err
		}
	}

	switch s.Type {
	case cryptoprov.ProviderTypeInMemory:
		return nil
	case cryptoprov.ProviderTypePKCS11:
		switch {
		case s.Manufacturer == "":
			return errors.New("the manufacturer name is required")
		case provider.NotPKCS11(s.Manufacturer):
			return errors.Errorf("%s is the name of a provider that is not a PKCS#11 token", s.Manufacturer)
		case s.Model == "":
			return errors.New("the model name is required")
		case s.Module == "":
			return errors.New("the PKCS#11 module is required")
		case !filepath.IsAbs(s.Module):
			return errors.Wrapf(provider.ErrModulePath, "%q", s.Module)
		case s.TokenLabel == "" && s.TokenSerial == "" && !s.TokenChosenLater:
			return errors.WithStack(ErrNoToken)
		case s.PINFile != "" && !filepath.IsAbs(s.PINFile):
			return errors.Errorf("the path of the PIN file is not absolute: %q", s.PINFile)
		case s.PINFile != "" && s.PIN != "":
			return errors.New("a configuration has a PIN or the file of one, not both")
		case strings.HasPrefix(s.PIN, pinFilePrefix):
			return errors.New("a PIN that starts with " + pinFilePrefix + " is read as the path of a file")
		}
		return nil
	case cryptoprov.ProviderTypeAWS, cryptoprov.ProviderTypeGCP:
		if s.Model == "" {
			return errors.New("the model name is required")
		}
		// an attribute is cut at a comma and at the first equal sign
		for name, value := range map[string]string{
			AttrRegion:              s.Region,
			AttrEndpoint:            s.Endpoint,
			AttrTagSearch:           s.TagSearch,
			AttrTaggingEndpoint:     s.TaggingEndpoint,
			AttrLabelSearch:         s.LabelSearch,
			AttrDescribeConcurrency: s.DescribeConcurrency,
			AttrMetadataCacheSize:   s.MetadataCacheSize,
			AttrKeyring:             s.Keyring,
		} {
			if strings.Contains(value, ",") || value != strings.TrimSpace(value) {
				return errors.Errorf("%s cannot have a comma or a blank at its ends: %q", name, value)
			}
		}
		// the rules of the provider, as the check of a file has them
		doc := &document{}
		rules := awsRules
		if s.Type == cryptoprov.ProviderTypeGCP {
			rules = gcpRules
		}
		for _, f := range rules(doc, t.Attributes) {
			if f.Severity == Error {
				return errors.New(f.Message)
			}
		}
		return nil
	}
	return errors.Errorf("unsupported kind of provider: %q", s.Type)
}

// checkValue refuses a value that cannot be one line of a configuration:
// text that is not UTF-8, or has a control character.
func checkValue(name, value string) error {
	if !utf8.ValidString(value) {
		return errors.Errorf("the %s is not valid text", name)
	}
	if strings.ContainsFunc(value, unicode.IsControl) {
		return errors.Errorf("the %s has a character that cannot be written", name)
	}
	return nil
}

// tokenOut is a token configuration as it is written: the keys of the
// library, and no key for a value that is not set.
type tokenOut struct {
	Manufacturer string `json:"Manufacturer"          yaml:"manufacturer"`
	Model        string `json:"Model,omitempty"       yaml:"model,omitempty"`
	Path         string `json:"Path,omitempty"        yaml:"path,omitempty"`
	TokenSerial  string `json:"TokenSerial,omitempty" yaml:"token_serial,omitempty"`
	TokenLabel   string `json:"TokenLabel,omitempty"  yaml:"token_label,omitempty"`
	Pin          string `json:"Pin,omitempty"         yaml:"pin,omitempty"`
	Attributes   string `json:"Attributes,omitempty"  yaml:"attributes,omitempty"`
}

// complete says what is wrong with a description that is written: what
// Validate says, and a token that was to be chosen and was not.
func (s *TokenSpec) complete() error {
	if err := s.Validate(); err != nil {
		return err
	}
	if s.Type == cryptoprov.ProviderTypePKCS11 && s.TokenLabel == "" && s.TokenSerial == "" {
		return errors.WithStack(ErrNoToken)
	}
	return nil
}

// Render returns the content of the token configuration in a format. It
// has the PIN of the description.
func (s *TokenSpec) Render(format Format) ([]byte, error) {
	if err := s.complete(); err != nil {
		return nil, err
	}
	return encode(format, tokenOut(s.file()))
}

// RenderShown returns the content of the token configuration as it is
// shown: with PINMask where Render has the PIN.
func (s *TokenSpec) RenderShown(format Format) ([]byte, error) {
	if err := s.complete(); err != nil {
		return nil, err
	}
	t := s.file()
	if s.Type == cryptoprov.ProviderTypePKCS11 && s.PINFile == "" && s.PIN != "" {
		t.Pin = PINMask
	}
	return encode(format, tokenOut(t))
}

// encode writes a value as a file of a format.
func encode(format Format, v any) ([]byte, error) {
	var buf bytes.Buffer
	if format == JSON {
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", jsonIndent)
		if err := enc.Encode(v); err != nil {
			return nil, errors.WithMessage(err, "encode the configuration")
		}
		return buf.Bytes(), nil
	}
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(yamlIndent)
	if err := enc.Encode(v); err != nil {
		return nil, errors.WithMessage(err, "encode the configuration")
	}
	if err := enc.Close(); err != nil {
		return nil, errors.WithMessage(err, "encode the configuration")
	}
	return buf.Bytes(), nil
}

// NewConfigRequest asks for a new token configuration, and optionally for
// its place in a crypto configuration.
type NewConfigRequest struct {
	// Token describes the configuration.
	Token TokenSpec
	// Format is the format of the file.
	Format Format
	// Folder and Name give the file. The name gets the ending of the
	// format when it does not have it.
	Folder string
	Name   string
	// Force says that a file that is there is replaced; it is kept with
	// BackupSuffix.
	Force bool
	// Crypto is the path of a crypto configuration that gets the token
	// configuration: one that exists is changed, another one is created.
	// Empty for none.
	Crypto string
	// Default says that the token configuration becomes the default
	// provider of Crypto. The default provider it had is kept as one of
	// its other providers. Without it the configuration is added to the
	// other providers.
	Default bool
}

// Path returns the file the token configuration is written to.
func (r *NewConfigRequest) Path() string {
	if r.Folder == "" || r.Name == "" {
		return ""
	}
	return filepath.Join(r.Folder, r.Format.FileName(r.Name))
}

// Validate reports a request that cannot be planned. It reads no file.
func (r *NewConfigRequest) Validate() error {
	if r == nil {
		return errors.New("invalid configuration request: nil")
	}
	if err := r.Token.Validate(); err != nil {
		return err
	}
	switch {
	case r.Format != YAML && r.Format != JSON:
		return errors.Errorf("unsupported format: %q", r.Format)
	case r.Folder == "":
		return errors.New("the folder of the configuration is required")
	case !filepath.IsAbs(r.Folder):
		return errors.Errorf("the folder of the configuration is not absolute: %q", r.Folder)
	case r.Name == "":
		return errors.New("the name of the configuration is required")
	case filepath.Base(r.Name) != r.Name || r.Name == "." || r.Name == "..":
		return errors.Errorf("the name of the configuration is a name without a folder: %q", r.Name)
	case r.Format == YAML && IsJSON(r.Name):
		return errors.Errorf("the library reads %s as JSON: a YAML file needs another name", r.Name)
	case r.Crypto != "" && !filepath.IsAbs(r.Crypto):
		return errors.Errorf("the path of the crypto configuration is not absolute: %q", r.Crypto)
	}
	for name, value := range map[string]string{
		"folder":               r.Folder,
		"name":                 r.Name,
		"crypto configuration": r.Crypto,
	} {
		if err := checkValue(name, value); err != nil {
			return err
		}
	}
	return nil
}

// PlannedFile is a file a plan writes.
type PlannedFile struct {
	// Path is the file.
	Path string
	// Content is what it gets. The content of a token configuration can
	// have a PIN: Shown is drawn, and Content is not.
	Content []byte
	// Shown is the content for the screen: the same, with PINMask in the
	// place of a PIN.
	Shown []byte
	// Exists says that a file is there, and Before is its content: the
	// file is replaced, and the one before is kept with BackupSuffix. The
	// content before of a token configuration is not drawn either: it can
	// have a PIN as well.
	Exists bool
	Before []byte
	// Secret says that Content or Before can have a PIN: the file is a
	// token configuration.
	Secret bool
	// Rewritten says that a file that existed could not be changed in its
	// text and is written from its values: its comments and its order are
	// lost.
	Rewritten bool
}

// ConfigPlan is what PlanConfig returns: the files a request writes, and
// the check of the configuration they make.
type ConfigPlan struct {
	// Request is the request the plan is of.
	Request NewConfigRequest
	// Files are the files that are written: the token configuration, then
	// the crypto configuration when the request has one.
	Files []PlannedFile
	// Selection is the configuration to open afterwards: the crypto
	// configuration, or the token configuration when there is none.
	Selection string
	// Report is the static check of Selection as it will be.
	Report *ProviderReport
}

// PlanConfig works out what a request writes and checks the result as it
// will be (LintProviderConfig), without writing anything. A token
// configuration that exists is an error unless the request replaces it.
func PlanConfig(req *NewConfigRequest, opts Options) (*ConfigPlan, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if req.Token.PIN != "" && opts.Redact != nil {
		// before anything else has it
		opts.Redact(req.Token.PIN)
	}
	plan := &ConfigPlan{
		Request: *req,
	}
	path := req.Path()
	content, err := req.Token.Render(req.Format)
	if err != nil {
		return nil, err
	}
	shown, err := req.Token.RenderShown(req.Format)
	if err != nil {
		return nil, err
	}
	token := PlannedFile{
		Path:    path,
		Content: content,
		Shown:   shown,
		Secret:  true,
	}
	switch before, err := ReadFile(path); {
	case err == nil:
		if !req.Force {
			return nil, errors.Wrapf(ErrFileExists, "%s", path)
		}
		token.Exists, token.Before = true, before
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	plan.Files = []PlannedFile{token}
	plan.Selection = path

	l := linter{
		opts: opts,
		files: map[string][]byte{
			path: content,
		},
	}
	if req.Crypto == "" {
		plan.Report = l.tokenReport(path, content)
		return plan, nil
	}

	if sameFile(path, req.Crypto) {
		return nil, errors.Errorf("%s cannot be the token configuration and the crypto configuration", path)
	}
	crypto, err := planCrypto(req, path)
	if err != nil {
		return nil, err
	}
	plan.Files = append(plan.Files, *crypto)
	plan.Selection = crypto.Path
	l.files[crypto.Path] = crypto.Content
	plan.Report = l.crypto(crypto.Path, crypto.Content)
	return plan, nil
}

// planCrypto returns the crypto configuration of a request with the token
// configuration at token in it.
func planCrypto(req *NewConfigRequest, token string) (*PlannedFile, error) {
	path := req.Crypto
	file := &PlannedFile{
		Path: path,
	}
	var cfg loader.CryptoConfig
	switch before, err := ReadFile(path); {
	case err == nil:
		file.Exists, file.Before = true, before
		if kind := filekind.DescribeContent(before, true).Kind; kind != filekind.Crypto {
			return nil, errors.Wrapf(provider.ErrNotConfiguration, "%s is not a crypto configuration", path)
		}
		if err := decodeStrict(path, before, &cfg); err != nil {
			return nil, errors.Wrapf(err, "crypto configuration %s cannot be changed", path)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}

	// the location as the file gets it: in its own folder when the token
	// configuration is there or below, so that the two can move together
	dir := filepath.Dir(path)
	location := token
	if rel, err := filepath.Rel(dir, token); err == nil && filepath.IsLocal(rel) {
		location = rel
	}
	named := func(name string) bool {
		return name != "" && name != provider.InMemory && sameFile(resolveLocation(dir, name), token)
	}
	if named(cfg.Default) || slices.ContainsFunc(cfg.Providers, named) {
		return nil, errors.Errorf("crypto configuration %s names %s already", path, token)
	}

	want := loader.CryptoConfig{
		Default:             cfg.Default,
		Providers:           slices.Clone(cfg.Providers),
		PKCS11Manufacturers: slices.Clone(cfg.PKCS11Manufacturers),
	}
	var changes []change
	if req.Default {
		if cfg.Default != "" && cfg.Default != provider.InMemory {
			// the default provider it had stays one of its providers
			want.Providers = append(want.Providers, cfg.Default)
			changes = append(changes, addToList(keyProviders, cfg.Default))
		}
		want.Default = location
		changes = append(changes, setKey(keyDefault, location))
	} else {
		want.Providers = append(want.Providers, location)
		changes = append(changes, addToList(keyProviders, location))
	}
	if m := req.Token.manufacturer(); req.Token.Type == cryptoprov.ProviderTypePKCS11 &&
		m != softHSM && !slices.Contains(want.PKCS11Manufacturers, m) {
		want.PKCS11Manufacturers = append(want.PKCS11Manufacturers, m)
		changes = append(changes, addToList(keyPKCS11, m))
	}

	// A YAML file that exists is changed in its text, so that its comments
	// stay. The result is taken only when the library reads from it what
	// was meant; otherwise the file is written from its values.
	if file.Exists && !IsJSON(path) {
		if text, ok := apply(path, file.Before, changes); ok {
			var got loader.CryptoConfig
			if err := decodeStrict(path, text, &got); err == nil && sameCrypto(&got, &want) {
				file.Content, file.Shown = text, text
				return file, nil
			}
		}
	}
	content, err := encode(FormatOf(path), &want)
	if err != nil {
		return nil, err
	}
	file.Content, file.Shown = content, content
	file.Rewritten = file.Exists && !IsJSON(path)
	return file, nil
}

// decodeStrict decodes a crypto configuration as loader.LoadConfig does:
// a key it does not know is an error.
func decodeStrict(path string, data []byte, cfg *loader.CryptoConfig) error {
	if IsJSON(path) {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		return errors.WithStack(dec.Decode(cfg))
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return errors.WithStack(dec.Decode(cfg))
}

// sameCrypto reports whether two crypto configurations say the same.
func sameCrypto(a, b *loader.CryptoConfig) bool {
	return a.Default == b.Default &&
		slices.Equal(a.Providers, b.Providers) &&
		slices.Equal(a.PKCS11Manufacturers, b.PKCS11Manufacturers)
}

// Save writes the files of the plan as one: the token configuration and
// the crypto configuration are both there afterwards, or none of them is.
// Each is written to a file next to its place first; then they are put in
// place, the token configuration before the crypto configuration that
// names it, and when one can not be, the ones before it are taken back:
// a file that was created is removed, one that was replaced has its
// content and its mode again. Each has FileMode; a file that is replaced
// is kept with BackupSuffix, with no permission the new one does not have.
//
// Nothing is written when the check of the plan has an error
// (ErrHasErrors), when a token configuration appeared that the request
// does not replace (ErrFileExists), or when a file that is replaced is not
// the one the plan was made with (ErrChanged). It returns the files that
// were written: all of them, or none with an error. An error says so when
// a file could not be taken back.
func (p *ConfigPlan) Save() ([]string, error) {
	if p == nil || len(p.Files) == 0 {
		return nil, errors.New("nothing to save: the plan has no file")
	}
	if p.Report == nil || p.Report.Findings.HasErrors() {
		return nil, errors.WithStack(ErrHasErrors)
	}
	for _, file := range p.Files {
		before, err := ReadFile(file.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if file.Exists {
				return nil, errors.Wrapf(ErrChanged, "%s is gone", file.Path)
			}
		case err != nil:
			return nil, err
		case !file.Exists:
			return nil, errors.Wrapf(ErrFileExists, "%s", file.Path)
		case !bytes.Equal(before, file.Before):
			return nil, errors.Wrapf(ErrChanged, "%s", file.Path)
		}
		if stat, err := os.Stat(filepath.Dir(file.Path)); err != nil || !stat.IsDir() {
			return nil, errors.Errorf("the folder of %s is not there", file.Path)
		}
	}

	files := make([]*staged, 0, len(p.Files))
	// giveUp takes back the files that are in place, the last first, and
	// removes the ones that are not
	giveUp := func(cause error) error {
		for _, s := range slices.Backward(files) {
			cause = s.abandon(cause)
		}
		return cause
	}
	for _, file := range p.Files {
		s, err := stage(file.Path, file.Content, file.Exists, FileMode)
		if err != nil {
			return nil, giveUp(err)
		}
		files = append(files, s)
	}
	for _, s := range files {
		if err := s.commit(); err != nil {
			return nil, giveUp(err)
		}
	}

	written := make([]string, 0, len(files))
	for _, s := range files {
		s.finish()
		written = append(written, s.path)
	}
	return written, nil
}

package pkiconf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"go.yaml.in/yaml/v3"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/provider"
)

// The attributes of a token configuration of AWS KMS, as the provider
// names them (awskmscrypto).
const (
	AttrEndpoint            = "Endpoint"
	AttrRegion              = "Region"
	AttrTagSearch           = "TagSearch"
	AttrTaggingEndpoint     = "TaggingEndpoint"
	AttrLabelSearch         = "LabelSearch"
	AttrDescribeConcurrency = "DescribeConcurrency"
	AttrMetadataCacheSize   = "MetadataCacheSize"
)

// AttrKeyring is the attribute of a token configuration of Google Cloud
// KMS that names the key ring; AttrEndpoint is its other one.
const AttrKeyring = "Keyring"

// The values of AttrLabelSearch.
const (
	LabelSearchIndex = "index"
	LabelSearchScan  = "scan"
)

// MaxDescribeConcurrency is the largest AttrDescribeConcurrency the
// provider takes.
const MaxDescribeConcurrency = 64

const (
	// pinFilePrefix starts a PIN that is the path of a file.
	pinFilePrefix = "file:"

	// othersWrite and othersAccess are the permission bits of the group
	// of a file and of everybody: to write it, and to do anything with it.
	othersWrite  fs.FileMode = 0o022
	othersAccess fs.FileMode = 0o077

	// The parts of the resource name of a key ring:
	// projects/P/locations/L/keyRings/R.
	keyringForm      = "projects/P/locations/L/keyRings/R"
	keyringSeparator = "/"
)

// keyringSegments are the fixed parts of the name of a key ring; an empty
// one is a part the name gives.
var keyringSegments = []string{"projects", "", "locations", "", "keyRings", ""}

// awsAttributes and gcpAttributes are the attributes each provider takes.
var (
	awsAttributes = []string{
		AttrEndpoint,
		AttrRegion,
		AttrTagSearch,
		AttrTaggingEndpoint,
		AttrLabelSearch,
		AttrDescribeConcurrency,
		AttrMetadataCacheSize,
	}
	gcpAttributes = []string{
		AttrEndpoint,
		AttrKeyring,
	}
)

// What the library does with a key it does not know.
var (
	ignored = strictness{
		severity: Error,
		effect:   "the library ignores it",
	}
	refused = strictness{
		severity: Error,
		effect:   "the library refuses the file",
	}
)

// Options configure a check.
type Options struct {
	// Redact gets a PIN that is written in a configuration, before
	// anything else is done with the file, so that the log of the run
	// can not show it (logcapture.Redactor.Add). Nil redacts nothing.
	Redact func(secret string)
	// Read reads a file of the configuration in place of ReadFile: a
	// caller that checks several files together, as the plan of a
	// ceremony does, reads each of them once, and knows which files the
	// check has read. Nil is ReadFile.
	Read func(path string) ([]byte, error)
}

// PINSource says where the PIN of a token configuration comes from.
type PINSource string

// The sources of a PIN.
const (
	// PINAsked: the configuration has no PIN, and the operator types it.
	PINAsked PINSource = "asked"
	// PINFile: the configuration names a file with the PIN.
	PINFile PINSource = "file"
	// PINLiteral: the PIN is written in the configuration.
	PINLiteral PINSource = "literal"
)

// TokenInfo is what a token configuration says. It has no PIN.
type TokenInfo struct {
	// Location is the path of the file, or provider.InMemory.
	Location string
	// Default marks the default provider: the configuration that was
	// checked itself, or the default one of a crypto configuration.
	Default bool
	// Manufacturer and Model identify the provider.
	Manufacturer string
	Model        string
	// Type is the kind of provider that loads the configuration; empty
	// when its manufacturer selects none.
	Type cryptoprov.ProviderType
	// Module is the path of the PKCS#11 module.
	Module string
	// TokenLabel and TokenSerial select the token of the module.
	TokenLabel  string
	TokenSerial string
	// PIN says where the PIN comes from.
	PIN PINSource
	// PINFile is the path the configuration gives for the file of the
	// PIN, as it is written.
	PINFile string
	// Attributes are the attributes, by name. A provider gives them a
	// meaning; none of them is a secret.
	Attributes map[string]string
}

// ProviderReport is the result of the static check of a token or crypto
// configuration.
type ProviderReport struct {
	// Path is the file that was checked.
	Path string
	// Kind is what the file is: filekind.Token or filekind.Crypto. It is
	// filekind.Unknown for a file whose syntax is not valid.
	Kind filekind.Kind
	// Tokens are the providers the file describes, the default one first:
	// one for a token configuration, and those of the token configurations
	// a crypto configuration names. A configuration that could not be
	// read is missing.
	Tokens []TokenInfo
	// Findings are the results, in the order they are shown.
	Findings Findings
}

// tokenFile is a token configuration as the library decodes it
// (cryptoprov.LoadTokenConfig). A test compares the two.
type tokenFile struct {
	Manufacturer string `json:"Manufacturer" yaml:"manufacturer"`
	Model        string `json:"Model"        yaml:"model"`
	Path         string `json:"Path"         yaml:"path"`
	TokenSerial  string `json:"TokenSerial"  yaml:"token_serial"`
	TokenLabel   string `json:"TokenLabel"   yaml:"token_label"`
	Pin          string `json:"Pin"          yaml:"pin"`
	Attributes   string `json:"Attributes"   yaml:"attributes"`
}

// The names of the keys of a token configuration the rules look for.
var (
	keyManufacturer = fieldNames{yaml: "manufacturer", json: "Manufacturer"}
	keyPath         = fieldNames{yaml: "path", json: "Path"}
	keyTokenSerial  = fieldNames{yaml: "token_serial", json: "TokenSerial"}
	keyPin          = fieldNames{yaml: "pin", json: "Pin"}
	keyAttributes   = fieldNames{yaml: "attributes", json: "Attributes"}
	keyDefault      = fieldNames{yaml: "default", json: "default"}
	keyProviders    = fieldNames{yaml: "providers", json: "providers"}
	keyPKCS11       = fieldNames{yaml: "pkcs11_manufacturers", json: "pkcs11_manufacturers"}
)

// LintProviderConfig checks a token configuration or a crypto
// configuration without loading a provider: the syntax, the keys, and the
// static rules of each kind of provider (DESIGN.md, section 6.1). A crypto
// configuration is checked with every token configuration it names.
//
// It reads the configuration files and looks at the files they name (the
// module of a PKCS#11 token, the file of a PIN) without reading them. The
// error is for a file that cannot be read or is no configuration; what is
// wrong with a configuration is in the findings.
func LintProviderConfig(path string, opts Options) (*ProviderReport, error) {
	l := linter{opts: opts}
	data, err := l.read(path)
	if err != nil {
		return nil, err
	}
	switch kind := filekind.DescribeContent(data, true).Kind; kind {
	case filekind.Token:
		return l.tokenReport(path, data), nil
	case filekind.Crypto:
		return l.crypto(path, data), nil
	default:
		// a file that does not parse has no kind: its finding says why
		if _, findings := parse(path, data); len(findings) > 0 {
			return &ProviderReport{
				Path:     path,
				Findings: findings,
			}, nil
		}
		return nil, errors.Wrapf(provider.ErrNotConfiguration, "%s", path)
	}
}

// LintToken checks path as a token configuration, whatever it looks like.
func LintToken(path string, opts Options) (*ProviderReport, error) {
	l := linter{opts: opts}
	data, err := l.read(path)
	if err != nil {
		return nil, err
	}
	return l.tokenReport(path, data), nil
}

// LintCrypto checks path as a crypto configuration, whatever it looks
// like.
func LintCrypto(path string, opts Options) (*ProviderReport, error) {
	l := linter{opts: opts}
	data, err := l.read(path)
	if err != nil {
		return nil, err
	}
	return l.crypto(path, data), nil
}

type linter struct {
	opts Options
	// files has the content of files that are not written yet, by path:
	// a configuration is checked as it will be.
	files map[string][]byte
}

// read returns the content of a file: the one that is planned for it, or
// the one it has, which the reader of the caller gives when there is one.
func (l *linter) read(path string) ([]byte, error) {
	if data, ok := l.files[path]; ok {
		return data, nil
	}
	if l.opts.Read != nil {
		return l.opts.Read(path)
	}
	return ReadFile(path)
}

// redact registers a PIN with the redactor of the log.
func (l *linter) redact(pin string) {
	if pin != "" && l.opts.Redact != nil {
		l.opts.Redact(pin)
	}
}

// owner is the crypto configuration a token configuration is a part of.
type owner struct {
	// pkcs11 are its PKCS#11 manufacturers.
	pkcs11 []string
}

func (l *linter) tokenReport(path string, data []byte) *ProviderReport {
	report := &ProviderReport{
		Path: path,
		Kind: filekind.Token,
	}
	info, findings := l.token(path, data, nil)
	if info != nil {
		info.Default = true
		report.Tokens = []TokenInfo{*info}
	}
	if _, bad := syntaxOf(findings); bad {
		report.Kind = filekind.Unknown
	}
	report.Findings = sorted(findings)
	return report
}

// syntaxOf returns the finding that says a file is not YAML or JSON.
func syntaxOf(findings Findings) (Finding, bool) {
	for _, f := range findings {
		if f.Rule == RuleSyntax {
			return f, true
		}
	}
	return Finding{}, false
}

// decode reads data into v as the library reads a file with this name:
// one JSON value, or the first YAML document.
func decode(path string, data []byte, v any) error {
	if IsJSON(path) {
		return json.NewDecoder(bytes.NewReader(data)).Decode(v)
	}
	return yaml.NewDecoder(bytes.NewReader(data)).Decode(v)
}

// token checks one token configuration. in is the crypto configuration it
// is a part of, or nil. Without an info the file could not be decoded.
func (l *linter) token(path string, data []byte, in *owner) (*TokenInfo, Findings) {
	doc, findings := parse(path, data)
	if len(findings) > 0 {
		return nil, findings
	}
	if doc.root == nil {
		return nil, Findings{doc.finding(Error, RuleSyntax, nil, "the file is empty", "")}
	}
	findings = doc.unknownKeys(reflect.TypeFor[tokenFile](), ignored)

	var t tokenFile
	if err := decode(path, data, &t); err != nil {
		// the text of the error can quote a value: a PIN that is not a
		// text, for one. It names the type and not the value.
		return nil, append(findings, doc.rejected(err))
	}
	if t.Pin != "" && !strings.HasPrefix(t.Pin, pinFilePrefix) {
		l.redact(t.Pin)
	}

	info := &TokenInfo{
		Location:     path,
		Manufacturer: t.Manufacturer,
		Model:        t.Model,
		Module:       t.Path,
		TokenLabel:   t.TokenLabel,
		TokenSerial:  t.TokenSerial,
		PIN:          PINAsked,
	}
	switch {
	case strings.HasPrefix(t.Pin, pinFilePrefix):
		info.PIN = PINFile
		info.PINFile = strings.TrimPrefix(t.Pin, pinFilePrefix)
	case t.Pin != "":
		info.PIN = PINLiteral
	}

	var (
		pkcs11 []string
		err    error
	)
	if in != nil {
		pkcs11 = in.pkcs11
	}
	info.Type, err = provider.TypeOf(t.Manufacturer, t.Path, pkcs11, in != nil)
	at := doc.key(keyManufacturer)
	switch {
	case err != nil && t.Manufacturer == "":
		findings = append(findings, doc.finding(Error, RuleManufacturer, at,
			"no manufacturer: nothing selects a provider",
			"set it to SoftHSM, AWSKMS, GCPKMS, inmem, or the name of the vendor of a PKCS#11 token"))
	case err != nil && in != nil:
		findings = append(findings, doc.finding(Error, RuleManufacturer, at,
			fmt.Sprintf("manufacturer %q has no provider", t.Manufacturer),
			"a PKCS#11 token of another vendor needs its name in pkcs11_manufacturers of the crypto configuration"))
	case err != nil:
		findings = append(findings, doc.finding(Error, RuleManufacturer, at,
			fmt.Sprintf("manufacturer %q has no provider, and the configuration names no PKCS#11 module", t.Manufacturer),
			"set path to the module of the token, or the manufacturer to the name of a provider"))
	case in == nil && info.Type == cryptoprov.ProviderTypePKCS11 && t.Manufacturer != softHSM:
		findings = append(findings, doc.finding(Note, RuleManufacturer, at,
			fmt.Sprintf("%q is loaded as a PKCS#11 token because the configuration names a module", t.Manufacturer),
			"an application needs the name in pkcs11_manufacturers of its crypto configuration"))
	}

	switch info.Type {
	case cryptoprov.ProviderTypePKCS11:
		findings = append(findings, l.pkcs11(doc, &t)...)
	case cryptoprov.ProviderTypeAWS:
		findings = append(findings, awsRules(doc, t.Attributes)...)
	case cryptoprov.ProviderTypeGCP:
		findings = append(findings, gcpRules(doc, t.Attributes)...)
	}
	info.Attributes = parseAttributes(t.Attributes)
	return info, findings
}

// softHSM is the manufacturer name the PKCS#11 provider registers itself
// for.
const softHSM = "SoftHSM"

// rejected is the finding of a file the decoder of the library refuses.
func (d *document) rejected(err error) Finding {
	return Finding{
		Severity: Error,
		Rule:     RuleRejected,
		File:     d.path,
		Line:     d.errorLine(err),
		Message:  "the library refuses the file: " + errorText(err),
	}
}

// pkcs11 are the rules of the configuration of a PKCS#11 token.
func (l *linter) pkcs11(doc *document, t *tokenFile) Findings {
	var findings Findings
	at := doc.key(keyPath)
	switch {
	case t.Path == "":
		findings = append(findings, doc.finding(Error, RuleModuleMissing, at,
			"no path: the configuration names no PKCS#11 module", ""))
	case !filepath.IsAbs(t.Path):
		findings = append(findings, doc.finding(Warning, RuleModulePath, at,
			fmt.Sprintf("path %q is not absolute: the loader of the system decides which file is loaded", t.Path),
			"write the whole path of the module; xpkitui opens no other"))
	default:
		findings = append(findings, moduleRules(doc, at, t.Path)...)
	}

	if t.TokenSerial == "" && t.TokenLabel == "" {
		findings = append(findings, doc.finding(Error, RuleTokenSelector, doc.key(keyTokenSerial),
			"neither token_serial nor token_label is set: the library refuses a token without one",
			"set the serial number of the token, its label, or both"))
	}

	at = doc.key(keyPin)
	switch {
	case strings.HasPrefix(t.Pin, pinFilePrefix):
		findings = append(findings, pinFileRules(doc, at, strings.TrimPrefix(t.Pin, pinFilePrefix))...)
	case t.Pin != "":
		findings = append(findings, doc.finding(Warning, RulePINLiteral, at,
			"the PIN is written in the configuration: everybody who reads the file has it",
			"leave pin empty to be asked for it, or name a file with file:<path>"))
	}
	return findings
}

// moduleRules looks at the file of a PKCS#11 module without reading it.
func moduleRules(doc *document, at *yaml.Node, path string) Findings {
	stat, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Findings{doc.finding(Error, RuleModuleMissing, at,
			fmt.Sprintf("the PKCS#11 module %s does not exist", path), "")}
	case err != nil:
		return Findings{doc.finding(Error, RuleModuleMissing, at,
			fmt.Sprintf("the PKCS#11 module %s cannot be looked at: %s", path, pathError(err)), "")}
	case !stat.Mode().IsRegular():
		return Findings{doc.finding(Error, RuleModuleMissing, at,
			fmt.Sprintf("the PKCS#11 module %s is not a regular file", path), "")}
	case stat.Mode().Perm()&othersWrite != 0:
		return Findings{doc.finding(Error, RuleModuleWritable, at,
			fmt.Sprintf("the PKCS#11 module %s has mode %04o: its group or everybody may replace the code that gets the PIN",
				path, stat.Mode().Perm()),
			"chmod go-w the file")}
	}
	return nil
}

// pinFileRules looks at the file of a PIN without reading it. The library
// looks for a path that is not absolute in the working directory and then
// in the directory of the configuration.
func pinFileRules(doc *document, at *yaml.Node, name string) Findings {
	if name == "" {
		return Findings{doc.finding(Error, RulePINFile, at, "file: names no file", "")}
	}
	candidates := []string{name}
	if !filepath.IsAbs(name) {
		candidates = nil
		if cwd, err := os.Getwd(); err == nil {
			candidates = append(candidates, filepath.Join(cwd, name))
		}
		candidates = append(candidates, filepath.Join(filepath.Dir(doc.path), name))
	}
	var (
		stat  fs.FileInfo
		found string
	)
	for _, candidate := range candidates {
		if s, err := os.Stat(candidate); err == nil {
			stat, found = s, candidate
			break
		}
	}
	switch {
	case stat == nil:
		return Findings{doc.finding(Error, RulePINFile, at,
			fmt.Sprintf("the PIN file %s does not exist", name),
			"a path that is not absolute is looked for in the working directory and next to the configuration")}
	case !stat.Mode().IsRegular():
		return Findings{doc.finding(Error, RulePINFile, at,
			fmt.Sprintf("the PIN file %s is not a regular file", found), "")}
	case stat.Mode().Perm()&othersAccess != 0:
		return Findings{doc.finding(Error, RulePINFileMode, at,
			fmt.Sprintf("the PIN file %s has mode %04o: others than its owner have access to the PIN",
				found, stat.Mode().Perm()),
			"chmod 600 the file")}
	}
	return nil
}

// pathError returns the reason of an error of the file system without the
// operation and the path, which the message has.
func pathError(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// attribute is one "name=value" of the attributes of a token
// configuration.
type attribute struct {
	name  string
	value string
	// valued is false for a part without "=", which a provider ignores.
	valued bool
}

// splitAttributes returns the parts of the attributes as the providers
// read them: separated by commas, a name and a value around the first
// "=", both without the blanks around them.
func splitAttributes(attributes string) []attribute {
	var list []attribute
	for part := range strings.SplitSeq(attributes, ",") {
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			if name = strings.TrimSpace(part); name != "" {
				list = append(list, attribute{name: name})
			}
			continue
		}
		list = append(list, attribute{
			name:   strings.TrimSpace(name),
			value:  strings.TrimSpace(value),
			valued: true,
		})
	}
	return list
}

// parseAttributes returns the attributes by name, as a provider has them:
// the last value of a name counts.
func parseAttributes(attributes string) map[string]string {
	var values map[string]string
	for _, a := range splitAttributes(attributes) {
		if !a.valued {
			continue
		}
		if values == nil {
			values = make(map[string]string)
		}
		values[a.name] = a.value
	}
	return values
}

// attributeRules are the findings every provider with attributes shares:
// a part without a value, a name the provider does not know, a name that
// is given twice.
func attributeRules(doc *document, attributes string, known []string) Findings {
	var (
		findings Findings
		at       = doc.key(keyAttributes)
		seen     = make(map[string]bool)
	)
	for _, a := range splitAttributes(attributes) {
		switch {
		case !a.valued:
			findings = append(findings, doc.finding(Warning, RuleAttributes, at,
				fmt.Sprintf("attribute %q has no value: the provider ignores it", a.name),
				"an attribute is written name=value"))
			continue
		case !slices.Contains(known, a.name):
			suggestion := "the attributes are: " + quoteList(known)
			if name := nearest(a.name, known); name != "" {
				suggestion = fmt.Sprintf("write %q", name)
			}
			findings = append(findings, doc.finding(Warning, RuleAttributes, at,
				fmt.Sprintf("the provider does not know the attribute %q and ignores it", a.name), suggestion))
		case seen[a.name]:
			findings = append(findings, doc.finding(Warning, RuleAttributes, at,
				fmt.Sprintf("attribute %q is given more than once: the last one counts", a.name), ""))
		}
		seen[a.name] = true
	}
	return findings
}

// awsRules are the rules of the configuration of AWS KMS: the attributes
// parse as the provider parses them (awskmscrypto.parseOptions), and a
// configuration without a region leaves it to the SDK.
func awsRules(doc *document, attributes string) Findings {
	findings := attributeRules(doc, attributes, awsAttributes)
	at := doc.key(keyAttributes)
	values := parseAttributes(attributes)

	refuse := func(name, expected string) {
		findings = append(findings, doc.finding(Error, RuleAttributes, at,
			fmt.Sprintf("the provider refuses %s=%s: expected %s", name, values[name], expected), ""))
	}
	if v, ok := values[AttrTagSearch]; ok {
		if _, err := strconv.ParseBool(v); err != nil {
			refuse(AttrTagSearch, "true or false")
		}
	}
	switch values[AttrLabelSearch] {
	case "", LabelSearchIndex, LabelSearchScan:
	default:
		refuse(AttrLabelSearch, LabelSearchIndex+" or "+LabelSearchScan)
	}
	if v, ok := values[AttrDescribeConcurrency]; ok {
		if n, err := strconv.Atoi(v); err != nil || n < 1 || n > MaxDescribeConcurrency {
			refuse(AttrDescribeConcurrency, fmt.Sprintf("1 to %d", MaxDescribeConcurrency))
		}
	}
	if v, ok := values[AttrMetadataCacheSize]; ok {
		if n, err := strconv.Atoi(v); err != nil || n < 0 {
			refuse(AttrMetadataCacheSize, "0 or more")
		}
	}
	if values[AttrRegion] == "" {
		findings = append(findings, doc.finding(Note, RuleRegion, at,
			"no Region attribute: the AWS SDK decides the region (AWS_REGION, the shared configuration)",
			"write Region=<region> to make the configuration say where its keys are"))
	}
	return findings
}

// gcpRules are the rules of the configuration of Google Cloud KMS: the
// key ring is there and is the resource name of one.
func gcpRules(doc *document, attributes string) Findings {
	findings := attributeRules(doc, attributes, gcpAttributes)
	at := doc.key(keyAttributes)
	keyring, ok := parseAttributes(attributes)[AttrKeyring]
	switch {
	case !ok || keyring == "":
		findings = append(findings, doc.finding(Error, RuleKeyring, at,
			"no Keyring attribute: the provider refuses a configuration without a key ring",
			"write Keyring="+keyringForm))
	case !IsKeyring(keyring):
		findings = append(findings, doc.finding(Error, RuleKeyring, at,
			fmt.Sprintf("Keyring %q is not the resource name of a key ring", keyring),
			"the form is "+keyringForm))
	}
	return findings
}

// IsKeyring reports whether name is the resource name of a key ring of
// Google Cloud KMS: projects/P/locations/L/keyRings/R.
func IsKeyring(name string) bool {
	parts := strings.Split(name, keyringSeparator)
	if len(parts) != len(keyringSegments) {
		return false
	}
	for i, segment := range keyringSegments {
		if parts[i] == "" || (segment != "" && parts[i] != segment) {
			return false
		}
	}
	return true
}

// location is a token configuration a crypto configuration names.
type location struct {
	// path is the location as the library resolves it.
	path string
	// at is where the crypto configuration names it; nil for a default
	// provider the file does not set.
	at *yaml.Node
}

// crypto checks a crypto configuration and the token configurations it
// names.
func (l *linter) crypto(path string, data []byte) *ProviderReport {
	report := &ProviderReport{
		Path: path,
		Kind: filekind.Crypto,
	}
	doc, findings := parse(path, data)
	if len(findings) > 0 {
		report.Kind = filekind.Unknown
		report.Findings = findings
		return report
	}
	if doc.root == nil {
		report.Kind = filekind.Unknown
		report.Findings = Findings{doc.finding(Error, RuleSyntax, nil, "the file is empty", "")}
		return report
	}
	findings = doc.unknownKeys(reflect.TypeFor[loader.CryptoConfig](), refused)

	// The keys were checked on the tree, with their lines. The values are
	// decoded as the library decodes them, without its refusal of a key
	// it does not know, so that the rest of the file is checked too.
	var cfg loader.CryptoConfig
	if err := decode(path, data, &cfg); err != nil {
		report.Findings = sorted(append(findings, doc.rejected(err)))
		return report
	}

	names := sequence(doc.valueOf(doc.root, keyPKCS11))
	for i, name := range cfg.PKCS11Manufacturers {
		at := doc.key(keyPKCS11)
		if i < len(names) {
			at = names[i]
		}
		switch {
		case name == "":
			findings = append(findings, doc.finding(Error, RulePKCS11Manufacturers, at,
				"a PKCS#11 manufacturer name is empty: the library refuses the configuration", ""))
		case provider.NotPKCS11(name):
			findings = append(findings, doc.finding(Error, RulePKCS11Manufacturers, at,
				fmt.Sprintf("%s is not a PKCS#11 provider: the library refuses the configuration", name),
				"the name keeps the loader of its own provider"))
		}
	}

	in := &owner{pkcs11: cfg.PKCS11Manufacturers}
	dir := filepath.Dir(path)
	locations := []location{{
		path: resolveLocation(dir, cfg.Default),
		at:   doc.key(keyDefault),
	}}
	items := sequence(doc.valueOf(doc.root, keyProviders))
	for i, name := range cfg.Providers {
		at := doc.key(keyProviders)
		if i < len(items) {
			at = items[i]
		}
		locations = append(locations, location{
			path: resolveLocation(dir, name),
			at:   at,
		})
	}

	seen := make(map[provider.Ref]string, len(locations))
	for i, loc := range locations {
		info, more := l.member(doc, loc, in)
		findings = append(findings, more...)
		if info == nil {
			continue
		}
		info.Default = i == 0
		report.Tokens = append(report.Tokens, *info)

		ref := provider.Ref{
			Manufacturer: info.Manufacturer,
			Model:        info.Model,
		}
		if other, ok := seen[ref]; ok {
			findings = append(findings, doc.finding(Error, RuleDuplicateProvider, loc.at,
				fmt.Sprintf("%s and %s are both %q with model %q: the library loads one provider for a manufacturer and a model",
					other, info.Location, info.Manufacturer, info.Model),
				"give the configurations different models"))
			continue
		}
		seen[ref] = info.Location
	}

	report.Findings = sorted(findings)
	return report
}

// member checks one token configuration of a crypto configuration.
func (l *linter) member(doc *document, loc location, in *owner) (*TokenInfo, Findings) {
	if loc.path == "" || loc.path == provider.InMemory {
		return &TokenInfo{
			Location:     provider.InMemory,
			Manufacturer: provider.InMemory,
			Type:         cryptoprov.ProviderTypeInMemory,
			PIN:          PINAsked,
		}, nil
	}
	data, err := l.read(loc.path)
	if err != nil {
		reason := pathError(err)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			reason = "the file does not exist"
		case errors.Is(err, ErrNotRegular):
			reason = "it is not a regular file"
		case errors.Is(err, ErrTooLarge):
			reason = "the file is too large"
		}
		return nil, Findings{doc.finding(Error, RuleTokenConfig, loc.at,
			fmt.Sprintf("token configuration %s: %s", loc.path, reason),
			"a location that is not absolute is in the folder of the crypto configuration")}
	}
	return l.token(loc.path, data, in)
}

// resolveLocation returns a location of a crypto configuration as the
// library resolves it (loader.LoadConfig): in the folder of the file,
// unless it is absolute or names the in-memory provider.
func resolveLocation(dir, location string) string {
	if location == "" || location == provider.InMemory || filepath.IsAbs(location) {
		return location
	}
	return filepath.Join(dir, location)
}

// sequence returns the items of a list of the tree.
func sequence(n *yaml.Node) []*yaml.Node {
	n = resolve(n)
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	return n.Content
}

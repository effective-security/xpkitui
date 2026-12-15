package pkiconf

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"go.yaml.in/yaml/v3"
)

// The rules of a CSR profile and of a CA configuration (DESIGN.md, section
// 7.1). A key the library does not know is RuleUnknownKey, and what the
// library refuses is RuleRejected, as in a provider configuration.
const (
	// RuleKeyRequest: the algorithm, the size and the purpose of the key
	// of a CSR profile are not a combination the library takes.
	RuleKeyRequest Rule = "key-request"
	// RuleSAN: a subject alternative name the library refuses.
	RuleSAN Rule = "san"
	// RuleExtension: an extension whose value does not decode.
	RuleExtension Rule = "extension"
	// RuleMLDSAUsage: a key usage RFC 9881 forbids for an ML-DSA key.
	RuleMLDSAUsage Rule = "mldsa-key-usage"
	// RuleCAProfile: a profile for the certificate of a CA that does not
	// make one: no ca_constraint.is_ca, or no "cert sign".
	RuleCAProfile Rule = "ca-profile"
	// RulePathLength: an issuer that may sign no CA signs one.
	RulePathLength Rule = "path-length"
	// RuleIssuerLabel: an issuer_label that names no issuer.
	RuleIssuerLabel Rule = "issuer-label"
	// RuleExpiry: a validity that ends after the certificate of the
	// issuer.
	RuleExpiry Rule = "expiry"
	// RuleSubject: the subject of a CA without organization or country.
	RuleSubject Rule = "subject"
	// RuleRootKey: a key that is small for a root.
	RuleRootKey Rule = "root-key"
	// RuleAIATemplate: "${NAME}" in a URL template of an issuer, which
	// the loader replaces with an environment variable.
	RuleAIATemplate Rule = "aia-template"
	// RuleKeyAlgorithm: a profile that does not allow the algorithm of
	// the key it is used with.
	RuleKeyAlgorithm Rule = "key-algorithm"
	// RuleNoProfile: a certificate profile that is not in the CA
	// configuration.
	RuleNoProfile Rule = "no-profile"
	// RuleOutsideValue: a value of a CA configuration that the loader of
	// the library takes from another place than the file: a file it
	// names, or a store of secrets.
	RuleOutsideValue Rule = "outside-value"
)

// Use says what the certificate of a profile is, where the caller knows:
// the step of a plan, or what the operator previews. A file does not say
// it.
type Use int

// The uses of a profile.
const (
	// UseUnknown: the rules that depend on the use are not checked.
	UseUnknown Use = iota
	// UseLeaf is a certificate that signs no certificate.
	UseLeaf
	// UseCA is the certificate of a CA that another CA signs.
	UseCA
	// UseRoot is a self-signed certificate of a CA.
	UseRoot
)

// isCA reports the use of a CA, a root included.
func (u Use) isCA() bool {
	return u == UseCA || u == UseRoot
}

// String returns the use in words.
func (u Use) String() string {
	switch u {
	case UseLeaf:
		return "a leaf certificate"
	case UseCA:
		return "a CA"
	case UseRoot:
		return "a root"
	}
	return "unknown"
}

const (
	// minRootRSA is the size of an RSA key below which a root gets a
	// warning.
	minRootRSA = 3072
	// envOpen starts a name the loader of a CA configuration replaces
	// with an environment variable.
	envOpen = "${"
	// issuerIDTemplate is how a URL template names the issuer in a file.
	issuerIDTemplate = ":ISSUER_ID"
	// usageCertSign is the key usage of a CA, as a profile names it.
	usageCertSign = "cert sign"
	// wildcardIssuer is the issuer_label of a profile several issuers
	// share.
	wildcardIssuer = "*"
	// defaultBackdate is the backdate the library takes for a profile
	// without one.
	defaultBackdate = 5 * time.Minute
	// algoMLDSAShort is ML-DSA without its hyphen, which the library
	// takes as well.
	algoMLDSAShort = "MLDSA"
)

// mldsaForbidden are the key usages RFC 9881 forbids for an ML-DSA key: the
// library refuses a certificate with one of them.
const mldsaForbidden = x509.KeyUsageKeyEncipherment |
	x509.KeyUsageDataEncipherment |
	x509.KeyUsageKeyAgreement |
	x509.KeyUsageEncipherOnly |
	x509.KeyUsageDecipherOnly

// The keys of the files.
var (
	keyKey         = fieldNames{yaml: "key", json: "key"}
	keySAN         = fieldNames{yaml: "san", json: "san"}
	keyNames       = fieldNames{yaml: "names", json: "names"}
	keyExtensions  = fieldNames{yaml: "extensions", json: "extensions"}
	keyProfiles    = fieldNames{yaml: "profiles", json: "profiles"}
	keyAuthority   = fieldNames{yaml: "authority", json: "authority"}
	keyIssuers     = fieldNames{yaml: "issuers", json: "issuers"}
	keyAIA         = fieldNames{yaml: "aia", json: "aia"}
	keyUsages      = fieldNames{yaml: "usages", json: "usages"}
	keyIssuerLabel = fieldNames{yaml: "issuer_label", json: "issuer_label"}
	// aiaTemplates are the URL templates of an issuer.
	aiaTemplates = []fieldNames{
		{yaml: "issuer_url", json: "issuer_url"},
		{yaml: "ocsp_url", json: "ocsp_url"},
		{yaml: "crl_url", json: "crl_url"},
	}
)

// CSROptions say how a CSR profile is checked.
type CSROptions struct {
	// Use is what the request is for, when it is known: a CA and a root
	// have rules of their own.
	Use Use
	// Lookup has the values of the variables of the file, ${NAME}; nil is
	// the environment of the process.
	Lookup Lookup
}

// CSRProfileReport is the result of the check of a CSR profile.
type CSRProfileReport struct {
	// Path is the file.
	Path string
	// Request is the profile as the library reads it, but for a key it
	// does not know, which is left out; nil for a file that cannot be
	// read at all.
	Request *csr.CertificateRequest
	// Refused says that the library refuses the file as it is: no
	// request is made with it.
	Refused bool
	// Content is the content that was checked: the one of the file with
	// the value of each variable in its place, on the same lines. It is
	// nil when a variable is not set, or the file is not parsed.
	// Variables are the ones it had.
	Content   []byte
	Variables []Variable
	// Findings are what is wrong with the file.
	Findings Findings
}

// LintCSRProfile checks the CSR profile at path: the keys, what the
// library refuses, the key request, the subject alternative names and the
// extensions (DESIGN.md, section 7.1). The error is for a file that cannot
// be read.
func LintCSRProfile(path string, opts CSROptions) (*CSRProfileReport, error) {
	data, err := ReadFile(path)
	if err != nil {
		return nil, err
	}
	return LintCSRProfileData(path, data, opts), nil
}

// LintCSRProfileData checks data as the CSR profile with the name path:
// the content of a file that is being edited. The name says whether it is
// JSON or YAML.
func LintCSRProfileData(path string, data []byte, opts CSROptions) *CSRProfileReport {
	report := &CSRProfileReport{
		Path: path,
	}
	doc, findings := parse(path, data)
	if len(findings) == 0 && doc.root == nil {
		findings = Findings{doc.finding(Error, RuleSyntax, nil, "the file is empty", "")}
	}
	if len(findings) > 0 {
		report.Refused = true
		report.Findings = findings
		return report
	}
	findings = doc.unknownKeys(reflect.TypeFor[csr.CertificateRequest](), refused)

	data, vars, unset := doc.expand(opts.Lookup, csr.ExpandProfile)
	if len(unset) == 0 && !bytes.Equal(data, doc.data) {
		doc, unset = parse(path, data)
	}
	if len(unset) > 0 {
		report.Refused = true
		report.Findings = sorted(append(findings, unset...))
		return report
	}
	report.Content, report.Variables = data, vars

	// the library, with its refusal of a key it does not know
	var strict csr.CertificateRequest
	if err := csr.DecodeProfile(path, data, &strict); err != nil {
		report.Refused = true
		findings = append(findings, doc.refusals(err, findings)...)
	}

	// The values, without that refusal, so that the rest of a file with
	// such a key is checked as well.
	var req csr.CertificateRequest
	if err := decode(path, data, &req); err != nil {
		if !report.Refused {
			report.Refused = true
			findings = append(findings, doc.rejected(err))
		}
		report.Findings = sorted(findings)
		return report
	}
	report.Request = &req
	report.Findings = sorted(append(findings, csrRules(doc, &req, opts)...))
	return report
}

// yamlItem is one line of the errors the decoder of YAML collects.
var yamlItem = regexp.MustCompile(`^line (\d+): (.*)$`)

// The texts of a decoder about a key it does not know.
const (
	yamlUnknown = "not found in type"
	jsonUnknown = "unknown field"
)

// refusals returns the findings of an error of the strict decoder of the
// library: one for each thing it names. What the findings of the keys say
// already, with the key that was meant, is not said again.
func (d *document) refusals(err error, known Findings) Findings {
	var out Findings
	items := 0
	for line := range strings.SplitSeq(err.Error(), "\n") {
		m := yamlItem.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		items++
		n, _ := strconv.Atoi(m[1])
		if strings.Contains(m[2], yamlUnknown) &&
			slices.ContainsFunc(known, func(f Finding) bool { return f.Rule == RuleUnknownKey && f.Line == n }) {
			continue
		}
		out = append(out, Finding{
			Severity: Error,
			Rule:     RuleRejected,
			File:     d.path,
			Line:     n,
			Message:  "the library refuses the file: " + m[2],
		})
	}
	if items > 0 {
		return out
	}
	if strings.Contains(err.Error(), jsonUnknown) && len(known.Of(RuleUnknownKey)) > 0 {
		return nil
	}
	return Findings{d.rejected(err)}
}

// csrRules are the rules of the values of a CSR profile.
func csrRules(doc *document, req *csr.CertificateRequest, opts CSROptions) Findings {
	var findings Findings

	at := doc.key(keyKey)
	switch {
	case req.KeyRequest == nil && at != nil:
		findings = append(findings, doc.finding(Error, RuleKeyRequest, at,
			"key is empty: a request needs the algorithm and the size of its key",
			"set algo and size, or remove the key to get the default"))
	case req.KeyRequest == nil:
		findings = append(findings, doc.finding(Note, RuleKeyRequest, nil,
			fmt.Sprintf("the profile has no key: the key of a request made with it is %s P-%d, for signing", csr.AlgoECDSA, csr.CurveP256), ""))
	default:
		if err := req.KeyRequest.Validate(); err != nil {
			findings = append(findings, doc.finding(Error, RuleKeyRequest, at,
				"the library refuses the key: "+errorText(err),
				"RSA takes 2048 to 4096 bits, ECDSA 256, 384 or 521, ML-DSA 44, 65 or 87; only an RSA key encrypts"))
		}
	}

	items := sequence(doc.valueOf(doc.root, keySAN))
	for i, name := range req.SAN {
		if _, err := csr.ParseSAN([]string{name}); err != nil {
			var item *yaml.Node
			if i < len(items) {
				item = items[i]
			}
			findings = append(findings, doc.finding(Error, RuleSAN, item, errorText(err),
				"a DNS name, an IP address, an email address or a URI"))
		}
	}

	items = sequence(doc.valueOf(doc.root, keyExtensions))
	for i, ext := range req.Extensions {
		if _, err := ext.GetValue(); err != nil {
			var item *yaml.Node
			if i < len(items) {
				item = items[i]
			}
			findings = append(findings, doc.finding(Error, RuleExtension, item,
				fmt.Sprintf("extension %s: %s", ext.ID.String(), errorText(err)), ""))
		}
	}

	if opts.Use.isCA() {
		findings = append(findings, subjectRules(doc, req)...)
	}
	if opts.Use == UseRoot && req.KeyRequest != nil {
		findings = append(findings, rootKeyRules(doc, req.KeyRequest)...)
	}
	return findings
}

// subjectRules warn about the subject of a CA without an organization or
// a country: a convention, which the tools that show a chain rely on.
func subjectRules(doc *document, req *csr.CertificateRequest) Findings {
	var missing []string
	if !slices.ContainsFunc(req.Names, func(n csr.X509Name) bool { return n.Organization != "" }) {
		missing = append(missing, "organization (o)")
	}
	if !slices.ContainsFunc(req.Names, func(n csr.X509Name) bool { return n.Country != "" }) {
		missing = append(missing, "country (c)")
	}
	if len(missing) == 0 {
		return nil
	}
	return Findings{doc.finding(Warning, RuleSubject, doc.key(keyNames),
		"the subject of a CA has no "+strings.Join(missing, " and no "),
		"add it to an entry of names")}
}

// rootKeyRules warn about a key that is small for a root, which is in use
// longer than any other key.
func rootKeyRules(doc *document, key *csr.KeyRequest) Findings {
	at := doc.key(keyKey)
	switch algo := normalizeAlgo(key.Algo()); {
	case algo == csr.AlgoRSA && key.Size() < minRootRSA:
		return Findings{doc.finding(Warning, RuleRootKey, at,
			fmt.Sprintf("an RSA key of %d bits is small for a root", key.Size()),
			fmt.Sprintf("%d bits or more, or ECDSA P-384", minRootRSA))}
	case algo == csr.AlgoECDSA && key.Size() == csr.CurveP256:
		return Findings{doc.finding(Warning, RuleRootKey, at,
			"an ECDSA P-256 key is small for a root",
			"P-384 or P-521")}
	}
	return nil
}

// normalizeAlgo returns the name of a key algorithm as the library
// compares it: in capitals, "MLDSA" as "ML-DSA".
func normalizeAlgo(algo string) string {
	upper := strings.ToUpper(strings.TrimSpace(algo))
	if upper == algoMLDSAShort {
		return csr.AlgoMLDSA
	}
	return upper
}

// CAOptions say how a CA configuration is checked.
type CAOptions struct {
	// Issuers are the labels of the issuers of a plan. With them, the
	// issuer_label of a profile that names none is a warning. A file
	// with issuers of its own is checked by the library.
	Issuers []string
	// Lookup has the values of the variables of the file, ${NAME}; nil is
	// the environment of the process.
	Lookup Lookup
	// Plan says that the file is of a plan, whose digest is of its
	// content: a value that is taken from the environment when the file
	// is used, env://NAME, is an error.
	Plan bool
}

// ProfileInfo is one certificate profile of a CA configuration.
type ProfileInfo struct {
	// Name is the name of the profile, and Line the line of its key.
	Name string
	Line int
	// Profile is the profile as the library reads it.
	Profile *authority.CertProfile
}

// CAConfigReport is the result of the check of a CA configuration.
type CAConfigReport struct {
	// Path is the file.
	Path string
	// Config is the configuration as the library reads it
	// (ParseCAConfig); nil when the library refuses the file.
	Config *authority.Config
	// Profiles are the certificate profiles of the file, by name, also
	// of a file the library refuses for another reason than its syntax.
	Profiles []ProfileInfo
	// Content and Variables are as in CSRProfileReport.
	Content   []byte
	Variables []Variable
	// Findings are what is wrong with the file.
	Findings Findings
}

// Profile returns the profile with the name.
func (r *CAConfigReport) Profile(name string) (ProfileInfo, bool) {
	for _, p := range r.Profiles {
		if p.Name == name {
			return p, true
		}
	}
	return ProfileInfo{}, false
}

// LintCAConfig checks the CA configuration at path: the keys, which
// the library ignores when it does not know them, what the
// library refuses, and the rules of DESIGN.md, section 7.1, that a file
// can be checked for alone. The error is for a file that cannot be read.
func LintCAConfig(path string, opts CAOptions) (*CAConfigReport, error) {
	data, err := ReadFile(path)
	if err != nil {
		return nil, err
	}
	return LintCAConfigData(path, data, opts), nil
}

// LintCAConfigData checks data as the CA configuration with the name
// path: the content of a file that is being edited.
func LintCAConfigData(path string, data []byte, opts CAOptions) *CAConfigReport {
	report := &CAConfigReport{
		Path: path,
	}
	doc, findings := parse(path, data)
	if len(findings) == 0 && doc.root == nil {
		findings = Findings{doc.finding(Error, RuleSyntax, nil, "the file is empty", "")}
	}
	if len(findings) > 0 {
		report.Findings = findings
		return report
	}
	findings = doc.unknownKeys(reflect.TypeFor[authority.Config](), ignored)
	// A value the loader would fetch from another file or from a store of
	// secrets: the loader is not run, so that the check of a file reads
	// no other, and nothing of another place gets into a finding.
	if outside := doc.outsideValues(); len(outside) > 0 {
		report.Findings = sorted(append(findings, outside...))
		return report
	}
	// what is said of a variable in a URL is said of the file as it is
	aia := aiaRules(doc)

	data, vars, unset := doc.expand(opts.Lookup, authority.ExpandConfig)
	if len(unset) == 0 && !bytes.Equal(data, doc.data) {
		doc, unset = parse(path, data)
	}
	if len(unset) > 0 {
		report.Findings = sorted(slices.Concat(findings, aia, unset))
		return report
	}
	report.Content, report.Variables = data, vars
	// the same for what a variable has
	if outside := doc.outsideValues(); len(outside) > 0 {
		report.Findings = sorted(slices.Concat(findings, aia, outside))
		return report
	}
	if opts.Plan {
		findings = append(findings, doc.fromEnvironment()...)
	}

	var cfg authority.Config
	if err := decode(path, data, &cfg); err != nil {
		report.Findings = sorted(append(findings, doc.rejected(err)))
		return report
	}
	// what is left of the environment, env://NAME, as the loader of the
	// library replaces it; what it cannot replace is its error below
	_ = configloader.ExpandAll(&cfg)

	// Each profile is validated by itself: the library stops at the
	// first it refuses, in an order that changes from run to run.
	profiles := doc.valueOf(doc.root, keyProfiles)
	refusedProfiles, empty := 0, false
	for _, name := range slices.Sorted(maps.Keys(cfg.Profiles)) {
		at := mapKey(profiles, name)
		profile := cfg.Profiles[name]
		if profile == nil {
			empty = true
			findings = append(findings, doc.finding(Error, RuleRejected, at,
				fmt.Sprintf("profile %q is empty", name), "set expiry and usages, or remove the profile"))
			continue
		}
		info := ProfileInfo{
			Name:    name,
			Profile: profile,
		}
		if at != nil {
			info.Line = at.Line
		}
		report.Profiles = append(report.Profiles, info)
		if err := profile.Validate(); err != nil {
			refusedProfiles++
			findings = append(findings, doc.finding(Error, RuleRejected, at,
				fmt.Sprintf("the library refuses profile %q: %s", name, errorText(err)), ""))
			continue
		}
		findings = append(findings, profileRules(doc, &cfg, name, profile, at, opts)...)
	}
	findings = append(findings, aia...)

	// the library itself; it does not survive a profile without content
	if !empty {
		loaded, err := ParseCAConfig(path, data)
		switch {
		case err == nil:
			report.Config = loaded
		case refusedProfiles > 0 && strings.Contains(err.Error(), invalidProfile):
			// said above, for every profile
		default:
			findings = append(findings, doc.finding(Error, RuleRejected, nil,
				"the library refuses the file: "+errorText(err), ""))
		}
	}
	report.Findings = sorted(findings)
	return report
}

// outsideSources start a value the loader of the library takes from
// another place than the file.
var outsideSources = []string{configloader.FileSource, configloader.SecretSource}

// outsideValues returns a finding for every key and value of the file that
// the loader of the library would take from another place: a file the
// value names, or a store of secrets. The loader replaces the variables
// of the environment first, so a file is looked at before and after that.
func (d *document) outsideValues() Findings {
	var findings Findings
	d.scalars(d.root, 0, func(n *yaml.Node) {
		for _, source := range outsideSources {
			if !strings.Contains(n.Value, source) {
				continue
			}
			findings = append(findings, d.finding(Error, RuleOutsideValue, n,
				fmt.Sprintf("the value %q is taken from another place than this file (%s): the file is not checked further, and no certificate is signed with it",
					n.Value, source),
				"write the value into the file"))
			return
		}
	})
	return findings
}

// scalars calls visit for every scalar of a tree: the keys and the values.
func (d *document) scalars(n *yaml.Node, depth int, visit func(*yaml.Node)) {
	n = resolve(n)
	if n == nil || depth > maxDepth {
		return
	}
	if n.Kind == yaml.ScalarNode {
		visit(n)
		return
	}
	for _, child := range n.Content {
		d.scalars(child, depth+1, visit)
	}
}

// invalidProfile is in the error of authority.ParseConfig about a profile
// its validation refuses.
const invalidProfile = "invalid configuration: invalid "

// mapKey returns the node of a key of a mapping, by its exact name.
func mapKey(n *yaml.Node, name string) *yaml.Node {
	n = resolve(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for _, e := range entries(n) {
		if e.key.Value == name {
			return e.key
		}
	}
	return nil
}

// mapValue returns the value of a key of a mapping, by its exact name.
func mapValue(n *yaml.Node, name string) *yaml.Node {
	n = resolve(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for _, e := range entries(n) {
		if e.key.Value == name {
			return e.value
		}
	}
	return nil
}

// OutsideValueError is the error of a value of a CA configuration that the
// library would take from another place than the content: a file the value
// names (file://) or a store of secrets (secret://). Nothing is read from
// there.
type OutsideValueError struct {
	// Value is the value the library would resolve: the source and its
	// name, after the variables of the environment are replaced.
	Value string
}

// Error says which value it is.
func (e *OutsideValueError) Error() string {
	return fmt.Sprintf("the value %q is taken from another place than this file", e.Value)
}

// noSecrets is the store of secrets of ParseCAConfig: it has none.
type noSecrets struct{}

// GetSecret refuses the secret.
func (noSecrets) GetSecret(name string) (string, error) {
	return "", &OutsideValueError{
		Value: configloader.SecretSource + name,
	}
}

// contentOnly returns the expander of ParseCAConfig: the variables of the
// environment are replaced, as authority.LoadConfig replaces them, and a
// value from a file or from a store of secrets is an OutsideValueError.
func contentOnly() *configloader.Expander {
	return &configloader.Expander{
		ReadFile: func(name string) ([]byte, error) {
			return nil, &OutsideValueError{
				Value: configloader.FileSource + name,
			}
		},
		SecretProvider: noSecrets{},
	}
}

// ParseCAConfig returns the CA configuration with the content data, as the
// library reads it (authority.ParseConfig): name is the name of its file,
// whose extension says the format, and which is not read. The variables of
// the environment are replaced, and one that is not set is an error
// (authority.ExpandConfig), where authority.LoadConfig has an empty text; a
// value the library would take from a file or from a store of secrets is
// an *OutsideValueError, and no other file is read. So the configuration
// is the content and the environment of the process, and a digest of the
// content stands for it. A panic of the library is an error.
func ParseCAConfig(name string, data []byte) (cfg *authority.Config, err error) {
	defer func() {
		if r := recover(); r != nil {
			cfg, err = nil, errors.Errorf("the library fails on the file: %v", r)
		}
	}()
	if data, err = expandCAConfig(name, data); err != nil {
		return nil, err
	}
	cfg, err = authority.ParseConfig(name, data, contentOnly())
	var outside *OutsideValueError
	if errors.As(err, &outside) {
		// what the library says around it is about its expander
		return nil, outside
	}
	return cfg, err
}

// keyUsageOf returns the key usages of the certificates of a profile: its
// usages, or the key usage extension it sets, which the library takes in
// their place.
func keyUsageOf(profile *authority.CertProfile) x509.KeyUsage {
	ku, _, _ := profile.Usages()
	ext := profile.FindExtension(oid.ExtensionKeyUsage)
	if ext == nil {
		return ku
	}
	der, err := ext.GetValue()
	if err != nil {
		return ku
	}
	var bits asn1.BitString
	if rest, err := asn1.Unmarshal(der, &bits); err != nil || len(rest) > 0 {
		return ku
	}
	ku = 0
	for i := range keyUsageBits {
		if bits.At(i) != 0 {
			ku |= 1 << i
		}
	}
	return ku
}

// keyUsageBits is the number of key usages RFC 5280 has.
const keyUsageBits = 9

// The names of allowed_key_algorithms, as the library compares them.
const (
	allowedMLDSA      = "ml-dsa"
	allowedMLDSAShort = "mldsa"
)

// allowedName returns a name of allowed_key_algorithms, or the algorithm
// of a key request, as the library compares the names of that list.
func allowedName(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == allowedMLDSAShort {
		return allowedMLDSA
	}
	return lower
}

// allowsKey reports whether a profile allows the key algorithm of a
// request: every algorithm when it lists none.
func allowsKey(profile *authority.CertProfile, algo string) bool {
	if len(profile.AllowedKeyAlgorithms) == 0 {
		return true
	}
	want := allowedName(algo)
	return slices.ContainsFunc(profile.AllowedKeyAlgorithms, func(name string) bool {
		return allowedName(name) == want
	})
}

// profileRules are the rules of one certificate profile that the library
// loads.
func profileRules(doc *document, cfg *authority.Config, name string, profile *authority.CertProfile, at *yaml.Node, opts CAOptions) Findings {
	var findings Findings
	node := mapValue(doc.valueOf(doc.root, keyProfiles), name)
	line := func(names fieldNames) *yaml.Node {
		if key := doc.keyOf(node, names); key != nil {
			return key
		}
		return at
	}

	// where the key usages of the profile are written: an extension with
	// them counts in place of usages
	usagesAt := line(keyUsages)
	if profile.FindExtension(oid.ExtensionKeyUsage) != nil {
		usagesAt = line(keyExtensions)
	}

	// an ML-DSA key, when the profile takes no other or takes it too
	if forbidden := keyUsageOf(profile) & mldsaForbidden; forbidden != 0 && len(profile.AllowedKeyAlgorithms) > 0 && allowsKey(profile, csr.AlgoMLDSA) {
		usages := strings.Join(oid.KeyUsages(forbidden), ", ")
		only := !slices.ContainsFunc(profile.AllowedKeyAlgorithms, func(n string) bool { return allowedName(n) != allowedMLDSA })
		if only {
			findings = append(findings, doc.finding(Error, RuleMLDSAUsage, usagesAt,
				fmt.Sprintf("profile %q allows only ML-DSA keys and has a key usage such a key cannot have: %s", name, usages),
				"remove the usage: an ML-DSA key signs, and the library refuses the request (RFC 9881)"))
		} else {
			findings = append(findings, doc.finding(Warning, RuleMLDSAUsage, usagesAt,
				fmt.Sprintf("profile %q allows ML-DSA keys, and a request with one is refused for its key usage: %s", name, usages),
				"remove the usage, or take ml-dsa out of allowed_key_algorithms"))
		}
	}

	// the certificate of a CA that cannot sign one
	if profile.CAConstraint.IsCA && keyUsageOf(profile)&x509.KeyUsageCertSign == 0 {
		findings = append(findings, doc.finding(Warning, RuleCAProfile, usagesAt,
			fmt.Sprintf("profile %q makes the certificate of a CA without the usage %q: it signs no certificate", name, usageCertSign),
			fmt.Sprintf("add %q to usages", usageCertSign)))
	}

	// the issuers of a plan, for a file that has none of its own
	hasIssuers := cfg.Authority != nil && len(cfg.Authority.Issuers) > 0
	if label := profile.IssuerLabel; !hasIssuers && len(opts.Issuers) > 0 && label != "" && label != wildcardIssuer &&
		!slices.Contains(opts.Issuers, label) {
		suggestion := "the issuers are: " + quoteList(opts.Issuers)
		if meant := nearest(label, opts.Issuers); meant != "" {
			suggestion = fmt.Sprintf("write %q", meant)
		}
		findings = append(findings, doc.finding(Warning, RuleIssuerLabel, line(keyIssuerLabel),
			fmt.Sprintf("profile %q: issuer_label %q names no issuer", name, label), suggestion))
	}
	return findings
}

// aiaRules warn about "${NAME}" in a URL template of an issuer. The loader
// replaces it with an environment variable before the issuer puts its own
// identifier there, so the URL of the certificates is not the one that
// was written.
func aiaRules(doc *document) Findings {
	var findings Findings
	issuers := doc.valueOf(doc.valueOf(doc.root, keyAuthority), keyIssuers)
	for _, issuer := range sequence(issuers) {
		aia := doc.valueOf(issuer, keyAIA)
		for _, names := range aiaTemplates {
			value := resolve(doc.valueOf(aia, names))
			if value == nil || value.Kind != yaml.ScalarNode || !strings.Contains(value.Value, envOpen) {
				continue
			}
			findings = append(findings, doc.finding(Warning, RuleAIATemplate, value,
				fmt.Sprintf("%s has %s...}: the loader replaces it with an environment variable, not with the issuer", names.yaml, envOpen),
				fmt.Sprintf("write %s where the identifier of the issuer belongs", issuerIDTemplate)))
		}
	}
	return findings
}

// IssuerInfo is what a pairing knows about the issuer that signs: its
// certificate, or the profile a plan makes it with.
type IssuerInfo struct {
	// Name is how the issuer is called in a finding: its label or its
	// subject.
	Name string
	// PathLen is the number of CAs that may follow the issuer in a chain:
	// 0 for an issuer that signs no CA, negative for no limit.
	PathLen int
	// NotAfter is the end of the validity of its certificate; zero when
	// it is not known.
	NotAfter time.Time
}

// noPathLen is the path length of an issuer without a limit.
const noPathLen = -1

// IssuerOf returns what a pairing needs of the certificate of an issuer.
func IssuerOf(cert *x509.Certificate) *IssuerInfo {
	info := &IssuerInfo{
		Name:     cert.Subject.String(),
		PathLen:  noPathLen,
		NotAfter: cert.NotAfter,
	}
	if cert.BasicConstraintsValid && (cert.MaxPathLen > 0 || cert.MaxPathLenZero) {
		info.PathLen = cert.MaxPathLen
	}
	return info
}

// IssuerOfProfile returns what a pairing needs of an issuer whose
// certificate is not made yet: the profile it will be made with, and the
// time it is made at.
func IssuerOfProfile(name string, profile *authority.CertProfile, now time.Time) *IssuerInfo {
	info := &IssuerInfo{
		Name:    name,
		PathLen: noPathLen,
	}
	if profile == nil {
		return info
	}
	if profile.CAConstraint.IsCA && profile.CAConstraint.MaxPathLen >= 0 {
		// the library gives a CA without max_path_len the length 0
		info.PathLen = profile.CAConstraint.MaxPathLen
	}
	if expiry := profile.Expiry.TimeDuration(); expiry > 0 {
		info.NotAfter = notBefore(profile, now).Add(expiry)
	}
	return info
}

// notBefore is the start of the validity the library gives a certificate
// of a profile that is signed now.
func notBefore(profile *authority.CertProfile, now time.Time) time.Time {
	backdate := profile.Backdate.TimeDuration()
	if backdate == 0 {
		backdate = defaultBackdate
	}
	return now.Round(time.Minute).Add(-backdate)
}

// Pairing is a certificate profile with what it is used for: a step of a
// plan, a preview, or the signing of a request.
type Pairing struct {
	// Profile is the name of the certificate profile.
	Profile string
	// Use is what the certificate is.
	Use Use
	// KeyAlgo is the algorithm of the key of the request ("RSA", "ECDSA",
	// "ML-DSA", in any case); empty when it is not known.
	KeyAlgo string
	// Issuer is the issuer that signs; nil for a root, and when it is not
	// known.
	Issuer *IssuerInfo
}

// Pair checks a profile of the configuration together with its use: the
// rules of DESIGN.md, section 7.1, that a file alone does not decide. now
// is the time of the signature, for the validity.
func (r *CAConfigReport) Pair(p Pairing, now time.Time) Findings {
	info, ok := r.Profile(p.Profile)
	if !ok {
		names := make([]string, len(r.Profiles))
		for i, profile := range r.Profiles {
			names[i] = profile.Name
		}
		suggestion := "the profiles are: " + quoteList(names)
		if meant := nearest(p.Profile, names); meant != "" {
			suggestion = fmt.Sprintf("write %q", meant)
		}
		return Findings{{
			Severity:   Error,
			Rule:       RuleNoProfile,
			File:       r.Path,
			Message:    fmt.Sprintf("the CA configuration has no profile %q", p.Profile),
			Suggestion: suggestion,
		}}
	}
	profile := info.Profile
	finding := func(s Severity, rule Rule, message, suggestion string) Finding {
		return Finding{
			Severity:   s,
			Rule:       rule,
			File:       r.Path,
			Line:       info.Line,
			Message:    message,
			Suggestion: suggestion,
		}
	}
	var findings Findings

	if p.Use.isCA() {
		switch {
		case !profile.CAConstraint.IsCA:
			findings = append(findings, finding(Error, RuleCAProfile,
				fmt.Sprintf("profile %q is used for %s and has no ca_constraint.is_ca: its certificate is not of a CA", p.Profile, p.Use),
				"set ca_constraint.is_ca to true, or use the profile of a CA"))
		case keyUsageOf(profile)&x509.KeyUsageCertSign == 0:
			findings = append(findings, finding(Error, RuleCAProfile,
				fmt.Sprintf("profile %q is used for %s and lacks the usage %q: its certificate signs no certificate", p.Profile, p.Use, usageCertSign),
				fmt.Sprintf("add %q to usages", usageCertSign)))
		}
	}

	if p.KeyAlgo != "" {
		if !allowsKey(profile, p.KeyAlgo) {
			findings = append(findings, finding(Error, RuleKeyAlgorithm,
				fmt.Sprintf("profile %q does not allow a key of %s: allowed_key_algorithms is %s",
					p.Profile, normalizeAlgo(p.KeyAlgo), quoteList(profile.AllowedKeyAlgorithms)),
				"use a key the profile allows, or another profile"))
		}
		if forbidden := keyUsageOf(profile) & mldsaForbidden; forbidden != 0 && normalizeAlgo(p.KeyAlgo) == csr.AlgoMLDSA {
			findings = append(findings, finding(Error, RuleMLDSAUsage,
				fmt.Sprintf("profile %q gives an ML-DSA key a key usage it cannot have: %s", p.Profile,
					strings.Join(oid.KeyUsages(forbidden), ", ")),
				"the library refuses the request (RFC 9881): use a profile without the usage, or another key"))
		}
	}

	if issuer := p.Issuer; issuer != nil && p.Use != UseRoot {
		if p.Use == UseCA && issuer.PathLen == 0 {
			findings = append(findings, finding(Error, RulePathLength,
				fmt.Sprintf("profile %q makes a CA, and its issuer %s has the path length 0: it may sign no CA, and a chain with this certificate does not verify",
					p.Profile, issuer.Name),
				"give the issuer a max_path_len above 0, or sign with another issuer"))
		}
		if expiry := profile.Expiry.TimeDuration(); expiry > 0 && !issuer.NotAfter.IsZero() {
			if end := notBefore(profile, now).Add(expiry); end.After(issuer.NotAfter) {
				findings = append(findings, finding(Warning, RuleExpiry,
					fmt.Sprintf("profile %q: an expiry of %s ends on %s, after the certificate of its issuer %s (%s): the library cuts the validity to that day",
						p.Profile, expiry, end.UTC().Format(time.DateOnly), issuer.Name, issuer.NotAfter.UTC().Format(time.DateOnly)),
					"a shorter expiry, or an issuer that is valid for longer"))
			}
		}
	}
	return findings
}

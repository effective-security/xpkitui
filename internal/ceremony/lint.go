package ceremony

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
)

// The rules of a plan (ceremony.md, section 4, "Plan lint"). The rules of
// the files a plan names are the ones of pkiconf, and so are the rules of
// a certificate profile with its use: pkiconf.RuleCAProfile,
// RulePathLength, RuleExpiry, RuleKeyAlgorithm, RuleMLDSAUsage,
// RuleNoProfile and RuleSAN.
const (
	// RuleVersion: the plan has no version, or one this program does not
	// read.
	RuleVersion pkiconf.Rule = "plan-version"
	// RuleName: the name of the plan or the prefix of its files cannot be
	// a part of a file name, or the file of the plan is not PlanFile.
	RuleName pkiconf.Rule = "plan-name"
	// RuleEmpty: the plan has no root, no request, no signing and no CRL.
	RuleEmpty pkiconf.Rule = "plan-empty"
	// RuleID: an entry without an ID, with an ID that cannot be a part of
	// a file name, or with the ID of another entry that writes the same
	// file.
	RuleID pkiconf.Rule = "plan-id"
	// RuleOutput: two entries with different IDs write the same file.
	RuleOutput pkiconf.Rule = "plan-output"
	// RuleFile: a file the plan names is not there, is not in the folder
	// of the plan, or is not what the plan uses it as.
	RuleFile pkiconf.Rule = "plan-file"
	// RuleProvider: a provider that is not in the crypto configuration.
	RuleProvider pkiconf.Rule = "plan-provider"
	// RuleRequest: a signing that names no request, or two.
	RuleRequest pkiconf.Rule = "plan-request"
	// RuleIssuer: an issuer that is no root and no signing of the plan,
	// that leads back to what it signs, or whose certificate or key
	// cannot sign.
	RuleIssuer pkiconf.Rule = "plan-issuer"
	// RuleKeyLabel: a key without a label, a label two keys get, or one
	// the CSR profile replaces.
	RuleKeyLabel pkiconf.Rule = "plan-key-label"
	// RulePlainKey: the key of a CA that would be written to a file in
	// plain. As an error it stops a session and not a rehearsal, which
	// writes no key.
	RulePlainKey pkiconf.Rule = "plain-key"
	// RuleKeySupport: a key its provider does not make, as far as that is
	// known without asking the provider.
	RuleKeySupport pkiconf.Rule = "key-support"
	// RuleBundle: a bundle without certificates, or with one that is no
	// signing of the plan.
	RuleBundle pkiconf.Rule = "plan-bundle"
	// RuleAddress: an address of a signing that no certificate can have,
	// or that its certificate profile has already.
	RuleAddress pkiconf.Rule = "plan-address"
	// RuleCRL: a CRL that is not the next one of its CA, or that revokes
	// what the CA did not sign.
	RuleCRL pkiconf.Rule = "plan-crl"
)

// maxName is the longest ID, name and prefix.
const maxName = 64

var (
	// idPattern is what an ID and the name of a plan are made of: both
	// are parts of file names.
	idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	// prefixPattern is what the prefix of the files is made of.
	prefixPattern = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)
)

const (
	idForm     = "letters, digits, _ and -"
	prefixForm = "letters, digits, _, - and ., not a . first"
	// unknownKeyEffect is what a key the schema does not have means.
	unknownKeyEffect = "a plan with it is not run"
)

// LintOptions say how a plan is checked.
type LintOptions struct {
	// Now is the time the certificates of the plan are taken to be signed
	// at, for the rules of their validity; the time of the call when it
	// is zero.
	Now time.Time
	// Redact gets a PIN that is written in a token configuration of the
	// plan, before anything else is done with the file
	// (logcapture.Redactor.Add). Nil redacts nothing.
	Redact func(secret string)
	// Lookup has the values of the variables of the CSR profiles and the
	// CA configuration, ${NAME}; nil is the environment of the process.
	Lookup pkiconf.Lookup
}

// File is one file of a plan, as a session copies it into its evidence.
type File = evidence.File

// Report is the result of the check of a plan.
type Report struct {
	// Path is the file of the plan.
	Path string
	// Plan is the plan as it was read; nil for a file that is not read as
	// a plan.
	Plan *Plan
	// Findings are what is wrong with the plan and with the files it
	// names: the ones of the plan first, then each file in the order it
	// was read.
	Findings pkiconf.Findings
	// Files are the files of the plan as a session copies them: the plan
	// and every file it names, a crypto configuration with its token
	// configurations. A PKCS#11 module and the file of a PIN are named
	// and are no part of a plan. Files is empty when one of them is not
	// read, is not in the folder of the plan, or has a PIN that is not
	// taken out of it: no file of a report has a PIN.
	Files []File
	// Digest is the plan digest (evidence.Digest): of Files, which are the contents that
	// were checked. It is empty when Files is.
	Digest string
	// Providers are the providers of the plan, as its crypto configuration
	// names them, the one "default" names first. None is loaded: a
	// rehearsal takes their place with its own (Rehearse).
	Providers []PlanProvider

	// Variables are the variables of the CSR profiles and the CA
	// configuration, each once for a file, in the order the files were
	// read. Files have their values in their place.
	Variables []Variable

	// uses are what the certificates of the signings are, by ID, as the
	// rules worked them out.
	uses map[string]pkiconf.Use
	// profiles are the lines of the certificate profiles in the CA
	// configuration, by name.
	profiles map[string]int
}

// Variable is a ${NAME} in a file of a plan.
type Variable struct {
	pkiconf.Variable
	// File is the file, by its path in the folder of the plan.
	File string
}

// ProfileLine returns the line of a certificate profile in the CA
// configuration of the plan; 0 when it has none with the name.
func (r *Report) ProfileLine(name string) int {
	if r == nil {
		return 0
	}
	return r.profiles[name]
}

// RequestUse returns what the certificate of the request of a root or of
// a request of the plan is for, by the ID of the entry: a root's is
// pkiconf.UseRoot, a request's the use of the certificate its signing
// makes, which is pkiconf.UseUnknown without a signing or a known
// profile. A screen checks the CSR profile of the entry with it, as the
// plan lint does.
func (r *Report) RequestUse(id string) pkiconf.Use {
	if r == nil || r.Plan == nil {
		return pkiconf.UseUnknown
	}
	if slices.ContainsFunc(r.Plan.Roots, func(root Root) bool { return root.ID == id }) {
		return pkiconf.UseRoot
	}
	return r.uses[id]
}

// PlanProvider is a provider of a plan, as its crypto configuration has it.
type PlanProvider struct {
	// Ref is what the provider is found by: its manufacturer and model.
	Ref provider.Ref
	// Type is the type of the provider, as its configuration says.
	Type cryptoprov.ProviderType
	// Default marks the provider "default" names.
	Default bool
}

// siteRules are the rules about the machine a check runs on and not about
// the plan: the file of a PKCS#11 module and the file of a PIN. A plan is
// written and rehearsed on any machine, and run where the token is.
var siteRules = []pkiconf.Rule{
	pkiconf.RuleModuleMissing,
	pkiconf.RuleModuleWritable,
	pkiconf.RulePINFile,
	pkiconf.RulePINFileMode,
}

// SiteRule reports a rule about the machine a plan is checked on, which
// may not be the one a session runs on.
func SiteRule(rule pkiconf.Rule) bool {
	return slices.Contains(siteRules, rule)
}

// BlocksSession reports a plan no session is started with: it has an
// error.
func (r *Report) BlocksSession() bool {
	return r.Plan == nil || r.Findings.HasErrors()
}

// BlocksRehearsal reports a plan that is not rehearsed: it has an error
// that a rehearsal meets too. A rehearsal loads no provider of the plan,
// so an error about this machine (SiteRule) does not stop it, and it
// writes no key, so the key of a CA in plain (RulePlainKey) does not
// either: that is refused where a key is made.
func (r *Report) BlocksRehearsal() bool {
	if r.Plan == nil {
		return true
	}
	return slices.ContainsFunc(r.Findings, func(f pkiconf.Finding) bool {
		return f.Severity == pkiconf.Error && !SiteRule(f.Rule) && f.Rule != RulePlainKey
	})
}

// ErrPlanChanged is a plan whose files are not what they were when it was
// checked: what was decided on the check holds only for those files.
var ErrPlanChanged = errors.New("a file of the plan changed since it was checked")

// Recheck checks the plan of r again, and returns the new report. It is
// ErrPlanChanged, with the new report, when the plan digest is not the one
// of r, or when either has none: then a file was not read, or changed
// since r was made. What is read between r and a Recheck that passes was
// read from the files of r, unless a file was changed and changed back in
// that time.
func Recheck(r *Report, opts LintOptions) (*Report, error) {
	if r == nil {
		return nil, errors.Wrap(ErrPlanBlocked, "the plan was not read")
	}
	again, err := Lint(r.Path, opts)
	if err != nil {
		return nil, err
	}
	if r.Digest == "" || again.Digest != r.Digest {
		return again, errors.Wrapf(ErrPlanChanged, "%s", r.Path)
	}
	return again, nil
}

// Lint checks the plan at path, which is the file of a plan or its
// folder: the keys, the rules of ceremony.md, section 4, and every file
// the plan names with the rules of pkiconf, each alone and together with
// what the plan uses it for. It loads no provider and no PKCS#11 module,
// and reads no PIN file.
//
// Every file is read once, and the digest of the report is of what was
// read. The error is for a plan file that cannot be read; what is wrong
// with a plan is in the findings.
func Lint(path string, opts LintOptions) (*Report, error) {
	if stat, err := os.Stat(path); err == nil && stat.IsDir() {
		path = filepath.Join(path, PlanFile)
	}
	l := newLinter(path, opts)
	root, err := os.OpenRoot(l.dir)
	if err != nil {
		return nil, errors.Wrapf(err, "open the folder of %s", path)
	}
	defer func() { _ = root.Close() }()
	l.root = root
	return l.run()
}

// lintFiles checks a plan that is not written yet: path is the file it
// will have, and files are the contents of its folder, by their paths in
// it with "/". Nothing of the folder is read from the disk, so the check
// is of the plan as it will be (NewDraft).
func lintFiles(path string, files map[string][]byte, opts LintOptions) (*Report, error) {
	l := newLinter(path, opts)
	l.planned = files
	return l.run()
}

// newLinter returns the check of the plan at path, which reads nothing
// yet.
func newLinter(path string, opts LintOptions) *linter {
	l := &linter{
		opts:  opts,
		now:   opts.Now,
		path:  path,
		dir:   filepath.Dir(path),
		cache: make(map[string]content),
		seen:  make(map[pkiconf.Finding]bool),
	}
	if l.now.IsZero() {
		l.now = time.Now()
	}
	return l
}

// run reads the plan and checks it.
func (l *linter) run() (*Report, error) {
	path := l.path
	data, err := l.read(path)
	if err != nil {
		return nil, err
	}
	report := &Report{
		Path: path,
	}

	tree, findings := pkiconf.ParseTree(path, data)
	l.tree = tree
	if len(findings) > 0 {
		report.Findings = findings
		return report, nil
	}
	l.addAll(tree.UnknownKeys(Plan{}, unknownKeyEffect))
	var plan Plan
	if err := tree.Decode(&plan); err != nil {
		l.addFinding(tree.Refused(err, "the plan is not read: "))
		report.Findings = l.sorted()
		return report, nil
	}
	l.plan = &plan
	report.Plan = &plan

	l.header()
	l.crypto()
	l.caConfig()
	l.ids()
	l.uses()
	l.roots()
	l.requests()
	l.signings()
	l.bundles()
	l.crls()
	l.labels()
	for _, p := range l.providers {
		report.Providers = append(report.Providers, PlanProvider{
			Ref:     p.ref,
			Type:    p.kind,
			Default: p.isDefault,
		})
	}
	report.uses = l.used
	if l.ca != nil {
		report.profiles = make(map[string]int, len(l.ca.Profiles))
		for _, p := range l.ca.Profiles {
			report.profiles[p.Name] = p.Line
		}
	}
	report.Variables = l.variables
	report.Files = l.files()
	if report.Files != nil {
		report.Digest = evidence.Digest(report.Files)
	}
	report.Findings = l.sorted()
	return report, nil
}

// content is a file that was read, or the error of reading it.
type content struct {
	data []byte
	err  error
}

// providerInfo is a provider of the crypto configuration of a plan.
type providerInfo struct {
	ref       provider.Ref
	kind      cryptoprov.ProviderType
	isDefault bool
}

// name returns the provider as a plan names it.
func (p providerInfo) name() string {
	if p.ref.Model == "" {
		return p.ref.Manufacturer
	}
	return p.ref.Manufacturer + providerSeparator + p.ref.Model
}

// providerSeparator is between the manufacturer and the model in the name
// of a provider.
const providerSeparator = "/"

// linter is one check of a plan.
type linter struct {
	opts LintOptions
	now  time.Time
	// path is the file of the plan and dir its folder. root is the folder
	// as the files of the plan are read from it: no symbolic link leads
	// out of it.
	path string
	dir  string
	root *os.Root
	// planned are the files of a plan that is not written yet, by their
	// paths in its folder; with them the folder is not read from the disk.
	planned map[string][]byte
	tree    *pkiconf.Tree
	plan    *Plan

	// cache has every file that was read, by its cleaned path, and order
	// the paths in the order they were read.
	cache map[string]content
	order []string

	findings pkiconf.Findings
	seen     map[pkiconf.Finding]bool

	// providers are the providers of the crypto configuration, the
	// default one first; nil when the configuration is not read.
	providers []providerInfo
	// tokens are the paths of its token configurations: the files a PIN
	// may be written in.
	tokens []string
	// ca is the check of the CA configuration; nil when it is not read.
	ca *pkiconf.CAConfigReport

	// used are the uses of the certificates of the signings, by ID, and
	// keys what is known of the keys of the roots and the requests.
	used map[string]pkiconf.Use
	keys []*newKey

	// the issuers of the signings, as they are worked out
	signers []signer

	// variables are the ones the files had.
	variables []Variable

	// withheld says that a file of the plan has a PIN that is not taken
	// out of it: the report has no files and no digest.
	withheld bool
}

// read returns the content of a file. A file is read once: what a rule
// sees is what the digest is made of.
//
// A file in the folder of the plan is read from the folder
// (pkiconf.ReadFileIn): a symbolic link that leads out of it is not
// followed, so nothing from another place gets into a report, its digest
// or the copy of a session. A file whose path is outside the folder is
// read to be checked and is no file of the plan: its finding says so.
// The files of a plan that is not written yet are the planned ones, and
// one that is not among them does not exist.
func (l *linter) read(path string) ([]byte, error) {
	key := filepath.Clean(path)
	if c, ok := l.cache[key]; ok {
		return c.data, c.err
	}
	var data []byte
	var err error
	switch rel, ok := l.inPlan(key); {
	case !ok:
		data, err = pkiconf.ReadFile(key)
	case l.planned != nil:
		if data, ok = l.planned[rel]; !ok {
			err = errors.Wrapf(fs.ErrNotExist, "read %s", key)
		}
	default:
		data, err = pkiconf.ReadFileIn(l.root, filepath.FromSlash(rel))
	}
	l.cache[key] = content{
		data: data,
		err:  err,
	}
	l.order = append(l.order, key)
	return data, err
}

// expanded puts the content of a file with the values of its variables in
// the place of the one that was read: the plan is what they make of it, in
// its digest, in a rehearsal and in the copy of a session, whatever the
// environment is later. A file that could not be expanded has a finding and
// stays as it is.
func (l *linter) expanded(path string, data []byte, vars []pkiconf.Variable) {
	if data == nil {
		return
	}
	key := filepath.Clean(path)
	c := l.cache[key]
	c.data = data
	l.cache[key] = c
	rel, _ := l.inPlan(key)
	for _, v := range vars {
		l.variables = append(l.variables, Variable{
			Variable: v,
			File:     rel,
		})
	}
}

// add adds a finding about the plan file, at a line.
func (l *linter) add(severity pkiconf.Severity, rule pkiconf.Rule, line int, message, suggestion string) {
	l.addFinding(pkiconf.Finding{
		Severity:   severity,
		Rule:       rule,
		File:       l.path,
		Line:       line,
		Message:    message,
		Suggestion: suggestion,
	})
}

// addFinding adds a finding once: a file that two entries name is checked
// for each, and says the same.
func (l *linter) addFinding(f pkiconf.Finding) {
	if l.seen[f] {
		return
	}
	l.seen[f] = true
	l.findings = append(l.findings, f)
}

func (l *linter) addAll(findings pkiconf.Findings) {
	for _, f := range findings {
		l.addFinding(f)
	}
}

// sorted returns the findings as they are shown: the ones of the plan
// first, then the files in the order they were named.
func (l *linter) sorted() pkiconf.Findings {
	list := make(pkiconf.Findings, 0, len(l.findings))
	for _, f := range l.findings {
		if f.File == l.path {
			list = append(list, f)
		}
	}
	for _, f := range l.findings {
		if f.File != l.path {
			list = append(list, f)
		}
	}
	return list.Sorted()
}

// line returns the line of a key of the plan. The elements of the path
// are keys and the numbers of list items.
func (l *linter) line(path ...any) int {
	elements := make([]string, len(path))
	for i, element := range path {
		switch v := element.(type) {
		case int:
			elements[i] = strconv.Itoa(v)
		default:
			elements[i] = fmt.Sprint(v)
		}
	}
	return l.tree.Line(elements...)
}

// at returns the line of a key of an entry.
func (l *linter) at(e entry, key ...any) int {
	return l.line(append([]any{e.list, e.index}, key...)...)
}

// file reads a file the plan names. what says what it is, for a message,
// and line where the plan names it. Without the file there is a finding.
func (l *linter) file(name, what string, line int) (path string, data []byte, ok bool) {
	switch {
	case name == "":
		l.add(pkiconf.Error, RuleFile, line, what+" names no file", "")
		return "", nil, false
	case strings.ContainsFunc(name, unicode.IsControl):
		l.add(pkiconf.Error, RuleFile, line, what+": the path has a control character", "")
		return "", nil, false
	case !filepath.IsLocal(name):
		l.add(pkiconf.Error, RuleFile, line,
			fmt.Sprintf("%s %q is not in the folder of the plan: a session copies that folder, and the plan digest is of its files", what, name),
			"copy the file into the folder of the plan and write its path from there")
		return "", nil, false
	}
	path = filepath.Join(l.dir, name)
	data, err := l.read(path)
	if err != nil {
		suggestion := "a path is relative to the folder of the plan"
		if errors.Is(err, pkiconf.ErrOutside) {
			suggestion = "copy the file itself into the folder of the plan"
		}
		l.add(pkiconf.Error, RuleFile, line, fmt.Sprintf("%s %q: %s", what, name, readError(err)), suggestion)
		return "", nil, false
	}
	return path, data, true
}

// readError says in words why a file was not read.
func readError(err error) string {
	switch {
	case errors.Is(err, pkiconf.ErrOutside):
		return "a symbolic link leads out of the folder of the plan, and a session copies the files of that folder"
	case errors.Is(err, fs.ErrNotExist):
		return "the file does not exist"
	case errors.Is(err, pkiconf.ErrNotRegular):
		return "it is not a regular file"
	case errors.Is(err, pkiconf.ErrTooLarge):
		return "the file is too large"
	case errors.Is(err, fs.ErrPermission):
		return "the file may not be read"
	}
	return "the file cannot be read"
}

// header are the rules of the plan as a whole.
func (l *linter) header() {
	p := l.plan
	if name := filepath.Base(l.path); name != PlanFile {
		l.add(pkiconf.Error, RuleName, 0,
			fmt.Sprintf("the file of the plan is called %q: a plan is a folder with the file %s", name, PlanFile),
			"give the plan a folder of its own and this name")
	}

	switch {
	case !l.tree.Has(keyVersion):
		l.add(pkiconf.Error, RuleVersion, 0, "the plan has no version",
			fmt.Sprintf("write %s: %d", keyVersion, Version))
	case p.Version != Version:
		l.add(pkiconf.Error, RuleVersion, l.line(keyVersion),
			fmt.Sprintf("version %d is not a version this program reads: it reads version %d", p.Version, Version), "")
	}

	switch {
	case p.Name == "":
		l.add(pkiconf.Error, RuleName, l.line(keyName),
			"the plan has no name: the folder of a session is called after it", "")
	case !idPattern.MatchString(p.Name) || len(p.Name) > maxName:
		l.add(pkiconf.Error, RuleName, l.line(keyName),
			fmt.Sprintf("the name %q cannot be a part of the name of a folder", p.Name),
			fmt.Sprintf("%s, at most %d", idForm, maxName))
	}
	if prefix := p.Output.Prefix; prefix != "" && (!prefixPattern.MatchString(prefix) || len(prefix) > maxName) {
		l.add(pkiconf.Error, RuleName, l.line(keyOutput, keyPrefix),
			fmt.Sprintf("the prefix %q cannot start the name of a file", prefix),
			fmt.Sprintf("%s, at most %d", prefixForm, maxName))
	}

	if len(p.Roots)+len(p.Requests)+len(p.Signings)+len(p.CRLs) == 0 {
		l.add(pkiconf.Error, RuleEmpty, 0, "the plan has no root, no request, no signing and no CRL: no session has a step",
			fmt.Sprintf("add an entry to %s, %s, %s or %s", listRoots, listRequests, listSignings, listCRLs))
	}
}

// The keys of a plan the rules name.
const (
	keyVersion     = "version"
	keyName        = "name"
	keyDescription = "description"
	keyCrypto      = "crypto"
	keyCAConfig    = "ca_config"
	keyOutput      = "output"
	keyPrefix      = "prefix"
	keyID          = "id"
	keyProvider    = "provider"
	keyCSRProfile  = "csr_profile"
	keyKeyLabel    = "key_label"
	keySAN         = "san"
	keyPlainKey    = "plain_key"
	keyProfile     = "profile"
	keyCSR         = "csr"
	keyChain       = "chain"
	keyIssuer      = "issuer"
	keyCerts       = "certs"
	keyAddresses   = "addresses"
	keyLast        = "last"
	keyValid       = "valid"
	keyRevoke      = "revoke"
	keyCert        = "cert"
	keySerial      = "serial"
	keyReason      = "reason"
	keyDate        = "date"
)

// crypto reads the providers of the plan.
func (l *linter) crypto() {
	p := l.plan
	line := l.line(keyCrypto)
	switch p.Crypto {
	case "":
		l.add(pkiconf.Error, RuleFile, line, "the plan has no crypto: nothing says where the keys are",
			fmt.Sprintf("the path of a crypto configuration or of a token configuration, or %s", provider.InMemory))
		return
	case provider.InMemory:
		l.providers = []providerInfo{{
			ref: provider.Ref{
				Manufacturer: provider.InMemory,
			},
			kind:      cryptoprov.ProviderTypeInMemory,
			isDefault: true,
		}}
		return
	}
	path, _, ok := l.file(p.Crypto, keyCrypto, line)
	if !ok {
		return
	}
	// Every file the check of the configuration reads is a token
	// configuration, whether it is read as one or not, but for a crypto
	// configuration itself: a PIN may be written in it.
	read := len(l.order)
	report, err := pkiconf.LintProviderConfig(path, pkiconf.Options{
		Redact: l.opts.Redact,
		Read:   l.read,
	})
	l.tokens = slices.Clone(l.order[read:])
	if err != nil || report.Kind != filekind.Crypto {
		l.tokens = append(l.tokens, filepath.Clean(path))
	}
	if err != nil {
		l.add(pkiconf.Error, RuleFile, line,
			fmt.Sprintf("%s %q is neither a crypto configuration nor a token configuration", keyCrypto, p.Crypto),
			fmt.Sprintf("a file with default and providers, the configuration of one token, or %s", provider.InMemory))
		return
	}
	l.addAll(report.Findings)
	for _, token := range report.Tokens {
		l.providers = append(l.providers, providerInfo{
			ref: provider.Ref{
				Manufacturer: token.Manufacturer,
				Model:        token.Model,
			},
			kind:      token.Type,
			isDefault: token.Default,
		})
	}
	for _, token := range l.tokens {
		if errors.Is(l.cache[token].err, pkiconf.ErrOutside) {
			l.add(pkiconf.Error, RuleFile, line,
				fmt.Sprintf("the token configuration %s, which %s names: %s", token, p.Crypto, readError(l.cache[token].err)),
				"copy the file itself into the folder of the plan")
		}
		if _, ok := l.inPlan(token); !ok {
			l.add(pkiconf.Error, RuleFile, line,
				fmt.Sprintf("the token configuration %s, which %s names, is not in the folder of the plan: a session copies that folder, and the plan digest is of its files",
					token, p.Crypto),
				"copy the file into the folder of the plan and name it from there")
		}
	}
}

// inPlan returns the path of a file in the folder of the plan, with "/"
// between its parts; false for a file that is not in the folder.
func (l *linter) inPlan(path string) (string, bool) {
	rel, err := filepath.Rel(l.dir, path)
	if err != nil || !filepath.IsLocal(rel) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// caConfig reads the certificate profiles of the plan.
func (l *linter) caConfig() {
	p := l.plan
	line := l.line(keyCAConfig)
	if p.CAConfig == "" {
		if len(p.Roots)+len(p.Signings) > 0 {
			l.add(pkiconf.Error, RuleFile, line,
				"the plan has no ca_config: the roots and the signings take their certificate profiles from it", "")
		}
		return
	}
	path, data, ok := l.file(p.CAConfig, keyCAConfig, line)
	if !ok {
		return
	}
	l.ca = pkiconf.LintCAConfigData(path, data, pkiconf.CAOptions{
		Lookup: l.opts.Lookup,
		Plan:   true,
	})
	l.expanded(path, l.ca.Content, l.ca.Variables)
	l.addAll(l.ca.Findings)
}

// provider finds a provider of the crypto configuration by the name a
// plan gives it. Without it there is a finding, unless the configuration
// was not read: then its own findings say why.
func (l *linter) provider(name string, line int) *providerInfo {
	if len(l.providers) == 0 {
		return nil
	}
	if name == ProviderDefault {
		return &l.providers[0]
	}
	manufacturer, model, exact := strings.Cut(name, providerSeparator)
	var found []*providerInfo
	for i := range l.providers {
		p := &l.providers[i]
		if p.ref.Manufacturer == manufacturer && (!exact || p.ref.Model == model) {
			found = append(found, p)
		}
	}
	names := make([]string, len(l.providers))
	for i, p := range l.providers {
		names[i] = p.name()
	}
	switch len(found) {
	case 1:
		return found[0]
	case 0:
		l.add(pkiconf.Error, RuleProvider, line,
			fmt.Sprintf("provider %q is not in the crypto configuration", name),
			fmt.Sprintf("%s, or one of: %s", ProviderDefault, strings.Join(names, ", ")))
	default:
		l.add(pkiconf.Error, RuleProvider, line,
			fmt.Sprintf("provider %q names %d providers of the crypto configuration", name, len(found)),
			"write the manufacturer and the model: "+strings.Join(names, ", "))
	}
	return nil
}

// ids are the rules of the IDs: every entry has one that can be a part of
// a file name, and no two entries write the same file.
func (l *linter) ids() {
	p := l.plan
	for _, e := range p.entries() {
		switch {
		case e.id == "":
			l.add(pkiconf.Error, RuleID, l.at(e, keyID), e.String()+" has no id: its files are called after it", "")
		case !idPattern.MatchString(e.id) || len(e.id) > maxName:
			l.add(pkiconf.Error, RuleID, l.at(e, keyID),
				fmt.Sprintf("the id %q cannot be a part of the name of a file", e.id),
				fmt.Sprintf("%s, at most %d", idForm, maxName))
		}
	}

	// the entries that write a file with the same ending share their IDs
	reported := make(map[[2]entry]bool)
	shared := func(ending string, kinds ...string) {
		first := make(map[string]entry)
		folded := make(map[string]entry)
		for _, e := range p.entries() {
			if e.id == "" || !slices.Contains(kinds, e.kind) {
				continue
			}
			file := p.Output.Prefix + e.id + ending
			if other, ok := first[e.id]; ok {
				if pair := [2]entry{other, e}; !reported[pair] {
					reported[pair] = true
					l.add(pkiconf.Error, RuleID, l.at(e, keyID),
						fmt.Sprintf("%s has the id of %s: both write %s", e, other, file),
						"give each entry an id of its own")
				}
				continue
			}
			first[e.id] = e
			// a file system that does not tell capitals from small letters
			lower := strings.ToLower(e.id)
			if other, ok := folded[lower]; ok {
				if pair := [2]entry{other, e}; !reported[pair] {
					reported[pair] = true
					l.add(pkiconf.Error, RuleOutput, l.at(e, keyID),
						fmt.Sprintf("%s and %s write the same file where capitals are not told from small letters: %s",
							e, other, file),
						"ids that differ in more than their case")
				}
				continue
			}
			folded[lower] = e
		}
	}
	shared(ops.ExtRequest, kindRoot, kindRequest)
	shared(ops.ExtCertificate, kindRoot, kindSigning, kindBundle)
	shared(ops.ExtCRL, kindCRL)
	// a step of a session is found by its ID, and so is the file a CRL
	// names
	named := make(map[string]entry)
	for _, e := range p.entries() {
		other, ok := named[e.id]
		switch {
		case e.id == "" || e.kind == kindRequest:
		case !ok:
			named[e.id] = e
		case e.kind == kindCRL && other.kind != kindCRL:
			l.add(pkiconf.Error, RuleID, l.at(e, keyID),
				fmt.Sprintf("%s has the id of %s: a CRL has an id of its own", e, other),
				fmt.Sprintf("%s_crl", e.id))
		}
	}
}

// files returns the files of the plan as a session copies them, or nil
// when one of them was not read or is outside the folder of the plan.
func (l *linter) files() []File {
	if l.withheld {
		// said where the file is named
		return nil
	}
	files := make([]File, 0, len(l.order))
	for _, path := range l.order {
		c := l.cache[path]
		rel, ok := l.inPlan(path)
		if c.err != nil || !ok {
			// said where the file is named
			return nil
		}
		f := File{
			Path: rel,
			Data: c.data,
		}
		if slices.Contains(l.tokens, path) {
			data, redacted, err := pkiconf.RedactPIN(path, c.data)
			if err != nil {
				// a file that is not read as a token configuration has
				// its finding already
				refused := slices.ContainsFunc(l.findings, func(f pkiconf.Finding) bool {
					return f.File == path && f.Severity == pkiconf.Error && f.Rule.Level() == pkiconf.LevelSyntax
				})
				if !refused {
					l.addFinding(pkiconf.Finding{
						Severity:   pkiconf.Error,
						Rule:       RuleFile,
						File:       path,
						Message:    "the PIN that is written in the token configuration cannot be taken out of the copy a session keeps",
						Suggestion: "leave pin empty to be asked for it, or name a file with file:<path>",
					})
				}
				return nil
			}
			f.Data, f.Redacted = data, redacted
		}
		files = append(files, f)
	}
	slices.SortFunc(files, func(a, b File) int {
		return strings.Compare(a.Path, b.Path)
	})
	return files
}

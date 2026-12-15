package ceremony

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
)

// Template names a plan the program knows how to start: the kind of
// hierarchy a new plan is of (ceremony.md, section 4).
type Template string

// The templates.
const (
	// TemplateHierarchy is a root and two issuing levels below it: the
	// hierarchy of trustyca.
	TemplateHierarchy Template = "hierarchy"
	// TemplateIssuingCA is an issuing CA that a root signs which exists
	// and is not made by the plan.
	TemplateIssuingCA Template = "issuing-ca"
	// TemplateRoot is a root and nothing else, with the CA configuration
	// the root signs with later.
	TemplateRoot Template = "root"
	// TemplateRequest is the key and the certificate request of a CA that
	// is signed on another machine: a plan with a request and no signing,
	// and the CA configuration the CA signs with later.
	TemplateRequest Template = "request"
	// TemplateSign is the signature of a request from another machine
	// with a CA that exists: a plan with a signing and no key to make.
	TemplateSign Template = "sign"
	// TemplateExample is the example of etc/dev/ceremony as it is, with a
	// comment on each field: a root and two issuing CAs. Only its names,
	// where the keys are and the provider of each key are asked.
	TemplateExample Template = "example"
)

// The key algorithms and the validities of the templates.
const (
	algoMLDSA = "ML-DSA"
	// The parameter sets of ML-DSA the hierarchy of trustyca has: of its
	// root, and of the CAs below it.
	sizeRootKey = 65
	sizeCAKey   = 44

	// hoursOfYear is the length of a year in a validity: 43800h is five
	// years.
	hoursOfYear = 8760 * time.Hour
	// A CA is valid for a shorter time than the one that signs it. The
	// library ends a validity with the one of the issuer, and the
	// certificates of a ceremony are signed in sessions on different
	// days: with one validity for all of them, each certificate would be
	// shorter than it was rehearsed.
	expiryRoot = 20 * hoursOfYear
	expiryL1   = 10 * hoursOfYear
	expiryL2   = 5 * hoursOfYear

	// noPathLimit is the path length of a CA with any number of CAs below
	// it.
	noPathLimit = -1
)

// The names of the files a template writes, in the folder of the plan.
const (
	// CAConfigFile has the certificate profiles of a plan with several
	// CAs. RootConfigFile and L1ConfigFile have those of one CA: what it
	// signs, and nothing else.
	CAConfigFile   = "ca-config.yaml"
	RootConfigFile = "ca-config.root.yaml"
	L1ConfigFile   = "ca-config.l1.yaml"
	// CSRProfileFolder has a CSR profile for each key, called after its
	// entry.
	CSRProfileFolder = "csr_profile"
	// TokenFolder has the copies of the token configurations.
	TokenFolder = "tokens"
	// IssuerFolder has the certificate and the key reference of a CA that
	// is not made by the plan, and the CA configuration it signs with.
	IssuerFolder = "issuer"
	// RequestFolder has the request of a CA whose key is made elsewhere.
	RequestFolder = "request"

	cryptoName = "crypto"
	yamlExt    = ".yaml"
	jsonExt    = ".json"
	bundleID   = "cabundle"
	// signID is the ID of the signing of TemplateSign.
	signID = "ca"
)

// slot is a CA of a template: an entry of the plan it makes.
type slot struct {
	// id is the ID of the entry, and title what the CA is called.
	id    string
	title string
	// root says that the CA signs itself; otherwise it is a request.
	root bool
	// profile is the certificate profile of the CA, and pathLen its path
	// length. A CA whose certificate the plan does not make has none.
	profile string
	pathLen int
	// issuer is the ID of the entry that signs the request, and external
	// says that a CA signs it that is not in the plan.
	issuer   string
	external bool
	// algo, size and expiry are what the CA gets when nothing else is
	// asked for.
	algo   string
	size   int
	expiry time.Duration
}

// signed reports whether the plan makes the certificate of the CA.
func (s slot) signed() bool {
	return s.profile != ""
}

// templateSpec is a template: what it is called and the CAs it makes.
type templateSpec struct {
	name        Template
	title       string
	description string
	// made is what the plan makes of an organization, for its description.
	made  string
	slots []slot
	// config is the file of the CA configuration the template writes;
	// empty for a plan that has none, or that has the one of a CA that
	// exists (sign).
	config string
	// later are the profiles of the CA configuration that the plan does
	// not use: of the CAs its CA signs in a ceremony of their own.
	later []slot
	// sign says that the plan signs a request from another machine with a
	// CA that exists. It has no slot: it makes no key.
	sign bool
	// bundle are the IDs of the certificates of the CA bundle, in its
	// order; none for a plan without one.
	bundle []string
	// example says that the plan is the example (exampleFiles), and not
	// written from the slots: a slot is an entry of the example, of which
	// only the provider is asked.
	example bool
}

// The certificate profiles of the templates.
const (
	profileRoot      = "ROOT"
	profileL1        = "L1_CA"
	profileL2        = "L2_CA"
	profileIssuingCA = "ISSUING_CA"
)

// specs are the templates, in the order they are offered in.
var specs = []templateSpec{
	{
		name:        TemplateHierarchy,
		title:       "Root and two issuing levels",
		description: "A root, a Level 1 CA the root signs, and a Level 2 CA the Level 1 CA signs",
		made:        "Root, Level 1 and Level 2 CAs",
		slots: []slot{
			{
				id:      "root",
				title:   "Root CA",
				root:    true,
				profile: profileRoot,
				pathLen: noPathLimit,
				algo:    algoMLDSA,
				size:    sizeRootKey,
				expiry:  expiryRoot,
			},
			{
				id:      "l1_ca",
				title:   "Level 1 CA",
				profile: profileL1,
				pathLen: 1,
				issuer:  "root",
				algo:    algoMLDSA,
				size:    sizeCAKey,
				expiry:  expiryL1,
			},
			{
				id:      "l2_ca",
				title:   "Level 2 CA",
				profile: profileL2,
				pathLen: 0,
				issuer:  "l1_ca",
				algo:    algoMLDSA,
				size:    sizeCAKey,
				expiry:  expiryL2,
			},
		},
		bundle: []string{"l2_ca", "l1_ca"},
		config: CAConfigFile,
	},
	{
		name:        TemplateIssuingCA,
		title:       "Issuing CA under an existing root",
		description: "An issuing CA that a root signs which exists already and whose key is in a provider",
		made:        "Issuing CA",
		slots: []slot{
			{
				id:       "issuing_ca",
				title:    "Issuing CA",
				profile:  profileIssuingCA,
				pathLen:  0,
				external: true,
				algo:     algoMLDSA,
				size:     sizeCAKey,
				expiry:   expiryL2,
			},
		},
		bundle: []string{"issuing_ca"},
		config: CAConfigFile,
	},
	{
		name:        TemplateRoot,
		title:       "Root only",
		description: "A root: its key and its self-signed certificate, in one request session. Its CA configuration has the profile of a Level 1 CA too, which the root signs in a ceremony of its own",
		made:        "Root CA",
		slots: []slot{
			{
				id:      "root",
				title:   "Root CA",
				root:    true,
				profile: profileRoot,
				pathLen: noPathLimit,
				algo:    algoMLDSA,
				size:    sizeRootKey,
				expiry:  expiryRoot,
			},
		},
		config: RootConfigFile,
		later: []slot{
			{
				title:   "Level 1 CA",
				profile: profileL1,
				pathLen: 1,
				expiry:  expiryL1,
			},
		},
	},
	{
		name:        TemplateRequest,
		title:       "Request for an external CA",
		description: "The key of a CA and its certificate request, for a CA on another machine to sign: requests and no signing. Its CA configuration has the profile of a Level 2 CA, which this CA signs in a ceremony of its own",
		made:        "Key and certificate request of the CA",
		slots: []slot{
			{
				id:    "ca",
				title: "CA",
				algo:  algoMLDSA,
				size:  sizeCAKey,
			},
		},
		config: L1ConfigFile,
		later: []slot{
			{
				title:   "Level 2 CA",
				profile: profileL2,
				pathLen: 0,
				expiry:  expiryL2,
			},
		},
	},
	{
		name:        TemplateSign,
		title:       "Sign the request of another machine",
		description: "The certificate of a CA whose key and request were made on another machine, signed by a CA that exists with a profile of its own CA configuration. It makes no key",
		sign:        true,
	},
	{
		name:        TemplateExample,
		title:       "The example, with a comment on each field",
		description: "The example plan of xpkitui as it is: a root and two issuing CAs, and a comment on each field that says what it is. Its subjects, keys and labels are those of the example: change them in its files once it is written",
		example:     true,
		// the entries of the example, with the keys of its CSR profiles
		slots: []slot{
			{
				id:      "root",
				title:   "Root CA",
				root:    true,
				profile: profileRoot,
				algo:    algoMLDSA,
				size:    sizeRootKey,
			},
			{
				id:      "l1",
				title:   "Level 1 CA",
				profile: profileL1,
				issuer:  "root",
				algo:    algoMLDSA,
				size:    sizeCAKey,
			},
			{
				id:      "l2",
				title:   "Level 2 CA",
				profile: profileL2,
				issuer:  "l1",
				algo:    algoMLDSA,
				size:    sizeCAKey,
			},
		},
	},
}

// specOf returns a template by its name.
func specOf(name Template) (*templateSpec, bool) {
	for i := range specs {
		if specs[i].name == name {
			return &specs[i], true
		}
	}
	return nil, false
}

// TemplateCA is a CA a template makes, as a wizard asks about it.
type TemplateCA struct {
	// ID is the ID of its entry in the plan, and Title what it is called.
	ID    string
	Title string
	// Root says that it signs itself.
	Root bool
	// Signed says that the plan makes its certificate, so that it has a
	// validity. The certificate of a CA that is only requested is made by
	// somebody else.
	Signed bool
}

// TemplateInfo describes a template.
type TemplateInfo struct {
	// Template is its name, Title what it is called and Description what
	// its plan makes.
	Template    Template
	Title       string
	Description string
	// CAs are the CAs of its plan, in the order of NewPlanRequest.CAs.
	CAs []TemplateCA
	// ExistingIssuer says that it needs the certificate and the key
	// reference of a CA that exists (NewPlanRequest.IssuerCert and
	// IssuerKey).
	ExistingIssuer bool
	// Sign says that it signs a request from another machine: it needs
	// the request, the CA configuration of the CA that signs and a
	// profile of it too (NewPlanRequest.CSR, IssuerConfig and Profile),
	// has no CA in CAs, and asks for no subject (TemplateSign).
	Sign bool
	// Example says that the plan is the example as it is: a request
	// takes its folder, name, description and providers, and the provider
	// of each CA, and nothing else (TemplateExample).
	Example bool
}

// info returns the description of a template.
func (s *templateSpec) info() TemplateInfo {
	info := TemplateInfo{
		Template:    s.name,
		Title:       s.title,
		Description: s.description,
		Example:     s.example,
		Sign:        s.sign,

		ExistingIssuer: s.sign,
	}
	for _, sl := range s.slots {
		info.CAs = append(info.CAs, TemplateCA{
			ID:     sl.id,
			Title:  sl.title,
			Root:   sl.root,
			Signed: sl.signed(),
		})
		info.ExistingIssuer = info.ExistingIssuer || sl.external
	}
	return info
}

// Templates returns the templates, in the order they are offered in.
func Templates() []TemplateInfo {
	list := make([]TemplateInfo, len(specs))
	for i := range specs {
		list[i] = specs[i].info()
	}
	return list
}

// ErrNoTemplate is the cause when a request names a template the program
// does not have.
var ErrNoTemplate = errors.New("no such template")

// NewCA are the answers about one CA of a new plan.
type NewCA struct {
	// CommonName is the common name of its subject. Empty, it is the
	// organization and the title of the CA: "TrustyCA Root CA".
	CommonName string
	// KeyAlgo and KeySize are the key the CSR profile asks for, as a CSR
	// profile names them: "ML-DSA" and 65, "ECDSA" and 384, "RSA" and
	// 4096.
	KeyAlgo string
	KeySize int
	// Provider is where the key is created, as a plan names a provider:
	// ProviderDefault, a manufacturer, or a manufacturer and a model.
	Provider string
	// KeyLabel is the label of the key. Empty, it is the name of the plan
	// and the ID of the CA, with ops.LabelSuffix at its end.
	KeyLabel string
	// Expiry is the validity of the certificate, in whole hours. A CA
	// whose certificate the plan does not make has none.
	Expiry time.Duration
}

// NewPlanRequest asks for a new plan from a template: the answers of the
// wizard. NewPlan returns one with the values of a template.
type NewPlanRequest struct {
	// Template is the template.
	Template Template
	// Folder is the folder the folder of the plan is created in, and Name
	// the name of the plan, which its folder gets too.
	Folder string
	Name   string
	// Description says in a line what the ceremony makes. Empty, it is
	// what the template makes and the organization.
	Description string
	// Prefix starts the names of the files a session writes. Empty, it is
	// the name of the plan and "_".
	Prefix string
	// Organization and Country are in the subject of every CA. The
	// country is its two capital letters (ISO 3166-1: "US"), which is all
	// the country of a certificate holds, and may be empty.
	Organization string
	Country      string
	// Crypto says where the keys are: provider.InMemory, or the path of a
	// crypto configuration or of a token configuration that exists. The
	// file is copied into the plan, a crypto configuration with the token
	// configurations it names, because a plan has its files in its folder.
	Crypto string
	// CAs are the answers about each CA of the template, in its order
	// (TemplateInfo.CAs).
	CAs []NewCA
	// IssuerCert and IssuerKey are the files of the CA that signs, for a
	// template with TemplateInfo.ExistingIssuer: its certificate in PEM,
	// and a file with the pkcs11: URI of its key. They are copied into
	// the plan.
	IssuerCert string
	IssuerKey  string
	// CSR is the file of the request a plan of TemplateSign signs,
	// IssuerConfig the CA configuration of the CA that signs, and Profile
	// the certificate profile of it the certificate gets. Both files are
	// copied into the plan. No other template takes them.
	CSR          string
	IssuerConfig string
	Profile      string
}

// NewPlan returns a request for a plan of a template with what the
// template gives every CA: the key, the validity and the default provider.
// The caller fills in the folder, the names and where the keys are.
func NewPlan(name Template) (*NewPlanRequest, error) {
	spec, ok := specOf(name)
	if !ok {
		return nil, errors.Wrapf(ErrNoTemplate, "%q", string(name))
	}
	req := &NewPlanRequest{
		Template: name,
	}
	for _, sl := range spec.slots {
		ca := NewCA{
			KeyAlgo:  sl.algo,
			KeySize:  sl.size,
			Provider: ProviderDefault,
		}
		if sl.signed() && !spec.example {
			ca.Expiry = sl.expiry
		}
		req.CAs = append(req.CAs, ca)
	}
	return req, nil
}

// Dir returns the folder of the plan: the folder of the request with the
// name of the plan.
func (r *NewPlanRequest) Dir() string {
	if r.Folder == "" || r.Name == "" {
		return ""
	}
	return filepath.Join(r.Folder, r.Name)
}

// maxText is the longest text of an answer.
const maxText = 256

// countryPattern is the country of a subject: the two letters of ISO
// 3166-1, in capitals. The country of a certificate has room for two
// characters (RFC 5280, ub-country-name-alpha-length), and a name is
// compared as it is written.
var countryPattern = regexp.MustCompile(`^[A-Z]{2}$`)

// checkText reports a text that is not written into a file: one with a
// control character, with bytes that are no text, or one that is too long.
// required refuses an empty one.
func checkText(what, value string, required bool) error {
	switch {
	case value == "" && required:
		return errors.Errorf("%s is required", what)
	case !utf8.ValidString(value):
		return errors.Errorf("%s is not text", what)
	case strings.ContainsFunc(value, unicode.IsControl):
		return errors.Errorf("%s has a control character", what)
	case len(value) > maxText:
		return errors.Errorf("%s is longer than %d bytes", what, maxText)
	case strings.TrimSpace(value) != value:
		return errors.Errorf("%s starts or ends with a space", what)
	}
	return nil
}

// checkSource reports the path of a file to copy that cannot be one.
func checkSource(what, path string) error {
	if err := checkText(what, path, true); err != nil {
		return err
	}
	if !filepath.IsAbs(path) {
		return errors.Errorf("%s is not an absolute path: %q", what, path)
	}
	return nil
}

// Validate reports a request no plan is drafted from. It reads no file.
func (r *NewPlanRequest) Validate() error {
	if r == nil {
		return errors.New("invalid plan request: nil")
	}
	spec, ok := specOf(r.Template)
	if !ok {
		return errors.Wrapf(ErrNoTemplate, "%q", string(r.Template))
	}
	if err := checkSource("the folder of the plan", r.Folder); err != nil {
		return err
	}
	switch {
	case r.Name == "":
		return errors.New("the name of the plan is required")
	case !idPattern.MatchString(r.Name) || len(r.Name) > maxName:
		return errors.Errorf("the name of the plan is a part of the names of folders: %s, at most %d", idForm, maxName)
	case r.Prefix != "" && (!prefixPattern.MatchString(r.Prefix) || len(r.Prefix) > maxName):
		return errors.Errorf("the prefix starts the names of files: %s, at most %d", prefixForm, maxName)
	}
	if spec.example {
		return r.validateExample(spec)
	}
	if spec.sign {
		return r.validateSign(spec)
	}
	for _, text := range []struct {
		what     string
		value    string
		required bool
	}{
		{"the description", r.Description, false},
		{"the organization", r.Organization, true},
	} {
		if err := checkText(text.what, text.value, text.required); err != nil {
			return err
		}
	}
	if r.Country != "" && !countryPattern.MatchString(r.Country) {
		// the value is not quoted: it can be anything
		return errors.New("the country is its two capital letters, as US, or empty")
	}

	if err := r.checkCrypto(); err != nil {
		return err
	}

	if len(r.CAs) != len(spec.slots) {
		return errors.Errorf("the template %q has %d CAs, and the request %d", string(r.Template), len(spec.slots), len(r.CAs))
	}
	for i, ca := range r.CAs {
		if err := ca.validate(spec.slots[i]); err != nil {
			return err
		}
	}

	if err := r.refuseSign(); err != nil {
		return err
	}
	external := slices.ContainsFunc(spec.slots, func(sl slot) bool { return sl.external })
	switch {
	case external:
		return r.checkIssuer()
	case r.IssuerCert != "" || r.IssuerKey != "":
		return errors.Errorf("the template %q has no CA that is not in the plan: it takes no certificate and no key reference of one",
			string(r.Template))
	}
	return nil
}

// checkIssuer reports the files of the CA that signs that cannot be ones.
func (r *NewPlanRequest) checkIssuer() error {
	if err := checkSource("the certificate of the CA that signs", r.IssuerCert); err != nil {
		return err
	}
	if err := checkSource("the file with the key reference of the CA that signs", r.IssuerKey); err != nil {
		return err
	}
	if filepath.Base(r.IssuerCert) == filepath.Base(r.IssuerKey) {
		return errors.Errorf("the certificate and the key reference of the CA that signs are both called %q: the plan keeps them in one folder",
			filepath.Base(r.IssuerCert))
	}
	return nil
}

// refuseSign reports an answer that only the template of a signature
// takes.
func (r *NewPlanRequest) refuseSign() error {
	if r.CSR != "" || r.IssuerConfig != "" || r.Profile != "" {
		return errors.Errorf("the template %q signs no request of another machine: it takes no request, and no CA configuration or profile to sign it with",
			string(r.Template))
	}
	return nil
}

// validateSign reports a request of the template of a signature that
// lacks one of its files, or has answers about a key it does not make.
func (r *NewPlanRequest) validateSign(spec *templateSpec) error {
	if r.Organization != "" || r.Country != "" || len(r.CAs) != 0 {
		return errors.Errorf("the template %q makes no key and no subject: they are those of the request it signs", string(spec.name))
	}
	if err := checkText("the description", r.Description, false); err != nil {
		return err
	}
	if err := r.checkCrypto(); err != nil {
		return err
	}
	if err := checkSource("the request to sign", r.CSR); err != nil {
		return err
	}
	if err := r.checkIssuer(); err != nil {
		return err
	}
	if err := checkSource("the CA configuration of the CA that signs", r.IssuerConfig); err != nil {
		return err
	}
	return checkText("the certificate profile", r.Profile, true)
}

// checkCrypto reports where the keys are when it is no place a plan can
// name: neither provider.InMemory nor the absolute path of a file.
func (r *NewPlanRequest) checkCrypto() error {
	if r.Crypto == provider.InMemory {
		return nil
	}
	if r.Crypto == "" {
		return errors.Errorf("where the keys are is required: the path of a crypto configuration or of a token configuration, or %s",
			provider.InMemory)
	}
	return checkSource("the configuration of the providers", r.Crypto)
}

// exampleAnswerText is the error for an answer the template of the example
// does not take.
const exampleAnswerText = "the example has its own %s: they are changed in its files once it is written"

// validateExample reports a request of the template of the example that
// takes more than its names, where the keys are and the provider of each
// CA.
func (r *NewPlanRequest) validateExample(spec *templateSpec) error {
	switch {
	case r.Prefix != "":
		return errors.Errorf(exampleAnswerText, "prefix")
	case r.Organization != "" || r.Country != "":
		return errors.Errorf(exampleAnswerText, "subjects")
	case r.IssuerCert != "" || r.IssuerKey != "":
		return errors.Errorf("the template %q has no CA that is not in the plan: it takes no certificate and no key reference of one",
			string(r.Template))
	}
	if err := r.refuseSign(); err != nil {
		return err
	}
	if err := checkText("the description", r.Description, false); err != nil {
		return err
	}
	if err := r.checkCrypto(); err != nil {
		return err
	}
	if len(r.CAs) != len(spec.slots) {
		return errors.Errorf("the template %q has %d CAs, and the request %d", string(r.Template), len(spec.slots), len(r.CAs))
	}
	for i, ca := range r.CAs {
		sl := spec.slots[i]
		if err := checkText("the provider of the "+sl.title, ca.Provider, true); err != nil {
			return err
		}
		if ca.CommonName != "" || ca.KeyLabel != "" || ca.KeyAlgo != sl.algo || ca.KeySize != sl.size || ca.Expiry != 0 {
			return errors.Errorf(exampleAnswerText, "subjects, keys, labels and validities")
		}
	}
	return nil
}

// validate reports answers about a CA that cannot be written.
func (c NewCA) validate(sl slot) error {
	for _, text := range []struct {
		what     string
		value    string
		required bool
	}{
		{"the common name of the " + sl.title, c.CommonName, false},
		{"the key algorithm of the " + sl.title, c.KeyAlgo, true},
		{"the provider of the " + sl.title, c.Provider, true},
		{"the key label of the " + sl.title, c.KeyLabel, false},
	} {
		if err := checkText(text.what, text.value, text.required); err != nil {
			return err
		}
	}
	switch {
	case c.KeySize <= 0:
		return errors.Errorf("the key size of the %s is required", sl.title)
	case !sl.signed() && c.Expiry != 0:
		return errors.Errorf("the %s has no validity: the plan does not make its certificate", sl.title)
	case !sl.signed():
	case c.Expiry <= 0:
		return errors.Errorf("the validity of the %s is required", sl.title)
	case c.Expiry%time.Hour != 0:
		return errors.Errorf("the validity of the %s is in whole hours: %s", sl.title, c.Expiry)
	}
	return nil
}

// complete returns the request with every value a plan needs: what was
// left empty is worked out from the name of the plan, the organization and
// the template. The request is not changed.
func (r *NewPlanRequest) complete(spec *templateSpec) *NewPlanRequest {
	out := *r
	out.CAs = slices.Clone(r.CAs)
	if spec.example {
		// the example has its own description, prefix, subjects and labels
		return &out
	}
	if out.Description == "" && spec.sign {
		out.Description = fmt.Sprintf("Sign %s with the CA of %s", filepath.Base(out.CSR), filepath.Base(out.IssuerCert))
	}
	if out.Description == "" {
		out.Description = fmt.Sprintf("%s of %s", spec.made, out.Organization)
	}
	if out.Prefix == "" {
		out.Prefix = out.Name + "_"
	}
	for i := range out.CAs {
		ca, sl := &out.CAs[i], spec.slots[i]
		if ca.CommonName == "" {
			ca.CommonName = out.Organization + " " + sl.title
		}
		if ca.KeyLabel == "" {
			ca.KeyLabel = out.Name + "_" + sl.id + ops.LabelSuffix
		}
	}
	return &out
}

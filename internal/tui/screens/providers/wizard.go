package providers

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/findings"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// wizardID is the ID of the form of the configuration wizard.
const wizardID = "providers/new"

// The keys of the values of the wizard.
const (
	fieldModule       = "module"
	fieldManufacturer = "manufacturer"
	fieldModel        = "model"
	fieldLabel        = "label"
	fieldSerial       = "serial"
	fieldPINSource    = "pinsource"
	fieldPINFile      = "pinfile"
	fieldPIN          = "pin-literal"
	fieldRegion       = "region"
	fieldEndpoint     = "endpoint"
	fieldTagSearch    = "tagsearch"
	fieldTagEndpoint  = "tagendpoint"
	fieldLabelSearch  = "labelsearch"
	fieldConcurrency  = "concurrency"
	fieldCacheSize    = "cachesize"
	fieldKeyring      = "keyring"
	fieldFormat       = "format"
	fieldFolder       = "folder"
	fieldName         = "name"
	fieldForce        = "force"
	fieldCrypto       = "crypto"
	fieldCryptoFile   = "cryptofile"
	fieldCryptoName   = "cryptoname"
)

// The values of the choices of the wizard.
const (
	pinAsk     = ""
	pinFile    = "file"
	pinLiteral = "literal"

	forceYes = "yes"

	cryptoNone    = ""
	cryptoAdd     = "add"
	cryptoDefault = "default"

	boolTrue  = "true"
	boolFalse = "false"
)

// The texts of the wizard.
const (
	wizardTitle  = "New configuration"
	defaultModel = "KMS"
	softHSM      = "SoftHSM"
	wizardAction = "check the configuration"
)

// kind is a kind of provider the wizard writes a configuration for.
type kind struct {
	kind cryptoprov.ProviderType
	name string
	text string
	// file is the name the wizard proposes for the configuration.
	file string
}

// kinds are the kinds of provider, in the order of the list.
var kinds = []kind{
	{
		kind: cryptoprov.ProviderTypePKCS11,
		name: "PKCS#11 token",
		text: "a hardware security module, or SoftHSM",
		file: "pkcs11-token",
	},
	{
		kind: cryptoprov.ProviderTypeAWS,
		name: "AWS KMS",
		text: "keys in the Key Management Service of AWS",
		file: "aws-kms",
	},
	{
		kind: cryptoprov.ProviderTypeGCP,
		name: "Google Cloud KMS",
		text: "keys in a key ring of Cloud KMS",
		file: "gcp-kms",
	},
	{
		kind: cryptoprov.ProviderTypeInMemory,
		name: "In memory",
		text: "keys that are lost when the program ends",
		file: "inmem",
	},
}

var (
	newKey    = key.NewBinding(key.WithKeys("n"), key.WithHelp("n", "new configuration"))
	chooseKey = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "choose"))
	writeKey  = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "save"))
	backKey   = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back to the form"))
	quitKey   = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "leave"))
	scrollKey = key.NewBinding(key.WithKeys("up", "down", "pgup", "pgdown"), key.WithHelp("up/down", "scroll"))
	listKey   = key.NewBinding(key.WithKeys("y"), key.WithHelp("y", "load the module and list its tokens"))
	typeKey   = key.NewBinding(key.WithKeys("esc", "n"), key.WithHelp("esc", "back to the form"))
)

// opModuleTokens is the title of the listing of the tokens of a module,
// for the header and the log.
const opModuleTokens = "List the tokens of the module"

// The hints of the label of the token: how the token is chosen, and why
// it is typed when it cannot be chosen.
const (
	hintToken    = "The label, the serial number or both select the token of the module. Leave both empty to choose from the tokens the module reports."
	hintTyped    = " Type the label, the serial number or both."
	whyNoPKCS11  = "This build has no PKCS#11 provider (%s), so the tokens of a module cannot be listed."
	whyNoTokens  = "The module reports no token with a label or a serial number."
	whyNotListed = "The tokens of the module could not be listed."
)

// wizard is the state of the configuration wizard.
type wizard struct {
	// cursor is the kind under the cursor of the list, and the kind the
	// form is of.
	cursor int
	// modules is the folder the browser of a PKCS#11 module starts in.
	modules string
	// answers are the values of the form that was confirmed, without a
	// PIN: the form is made of them again when the operator goes back.
	answers form.Values
	// plan is what the answers write, with its check; nil while it is
	// worked out. It can hold a PIN: it goes when the wizard ends.
	plan *pkiconf.ConfigPlan
	// diff has the changes of the crypto configuration of the plan.
	diff []pkiconf.DiffLine
	// saving is set while the files are written.
	saving bool
	// scroll is the first line of the review that is shown.
	scroll int

	// pending are the values of the form while the token is chosen from
	// the module. They can hold a PIN: they go when the token is chosen
	// or the form is shown again.
	pending form.Values
	// module is the file of the module that is asked about, nil while it
	// is read; tokens are the tokens it reported, and token the one under
	// the cursor.
	module *provider.Module
	tokens []cryptoprov.TokenInfo
	token  int
	// why says why the token was not chosen from the module, for the
	// form.
	why string
}

// moduleMsg is the file of the module of the form.
type moduleMsg struct {
	seq    int
	module *provider.Module
	err    error
}

// tokensMsg are the tokens a module reported.
type tokensMsg struct {
	seq    int
	tokens []cryptoprov.TokenInfo
	err    error
}

// moduleFolderMsg has the folder PKCS#11 modules are looked for in.
type moduleFolderMsg struct {
	dir string
}

// plannedMsg is the result of working out what the wizard writes.
type plannedMsg struct {
	seq  int
	plan *pkiconf.ConfigPlan
	diff []pkiconf.DiffLine
	err  error
}

// writtenMsg is the result of writing the files of the wizard.
type writtenMsg struct {
	seq       int
	written   []string
	selection string
	err       error
}

// startWizard shows the kinds of provider. The folder of the modules is
// looked for meanwhile.
func (m Model) startWizard() (kit.Workspace, tea.Cmd) {
	m.stage = stageKind
	m.wizard = wizard{
		modules: m.wizard.modules,
	}
	library := m.library
	if library == nil {
		library = pkiconf.ModuleFolder
	}
	return m, func() tea.Msg {
		return moduleFolderMsg{dir: library()}
	}
}

// endWizard leaves the wizard: what it had goes, a PIN included.
func (m Model) endWizard() Model {
	m.stage, m.form = stageList, form.Model{}
	m.wizard = wizard{
		modules: m.wizard.modules,
	}
	return m
}

// kindKey handles a key of the list of kinds.
func (m Model) kindKey(press tea.KeyPressMsg) (kit.Workspace, tea.Cmd) {
	switch {
	case key.Matches(press, upKey):
		m.wizard.cursor = max(m.wizard.cursor-1, 0)
	case key.Matches(press, downKey):
		m.wizard.cursor = min(m.wizard.cursor+1, len(kinds)-1)
	case key.Matches(press, chooseKey):
		return m.editWizard(nil)
	case key.Matches(press, quitKey):
		return m.endWizard(), nil
	}
	return m, nil
}

// editWizard shows the form of the kind that was chosen, with the answers
// of the form before when the operator came back to it.
func (m Model) editWizard(answers form.Values) (kit.Workspace, tea.Cmd) {
	m.wizard.answers, m.wizard.plan, m.wizard.diff = nil, nil, nil
	m.wizard.saving, m.wizard.scroll = false, 0
	// what waited for a token goes, a PIN included
	m.wizard.pending, m.wizard.module, m.wizard.tokens, m.wizard.token = nil, nil, nil, 0
	m.form = m.wizardForm(kinds[m.wizard.cursor], answers)
	m.stage = stageWizard
	return m, m.form.Init()
}

// fixed returns the options of a choice that does not depend on a value.
func fixed(options ...form.Option) func(form.Values) []form.Option {
	return func(form.Values) []form.Option { return options }
}

// required returns the check of a field that cannot be empty.
func required(what string) func(string) error {
	return func(value string) error {
		if strings.TrimSpace(value) == "" {
			return errors.Newf("%s is needed", what)
		}
		return nil
	}
}

var libraryName = regexp.MustCompile(`(?i)\.(so(\.[0-9]+)*|dylib|dll)$`)

// moduleCandidate lists shared libraries without loading a module. The
// wizard confirms the file separately before asking it for tokens.
func moduleCandidate(path string) kit.FileInfo {
	if !libraryName.MatchString(filepath.Base(path)) {
		return kit.FileInfo{}
	}
	stat, err := os.Stat(path)
	return kit.FileInfo{Wanted: err == nil && stat.Mode().IsRegular()}
}

// wizardForm returns the form of a kind of provider. answers has the
// values to start with.
func (m Model) wizardForm(k kind, answers form.Values) form.Model {
	base, store, modules := m.base, m.store, m.wizard.modules
	var folder string
	if current := store.Selected(state.KindCrypto); current != "" {
		folder = filepath.Dir(current)
	}
	start := cmp.Or(m.visited, base, store.Folder(state.KindCrypto), folder)
	value := func(name, initial string) string {
		if v, ok := answers[name]; ok {
			return v
		}
		return initial
	}

	var pages []form.Page
	switch k.kind {
	case cryptoprov.ProviderTypePKCS11:
		pages = []form.Page{
			{
				Title: "The module and the token",
				Fields: []form.Field{
					{
						Key:   fieldModule,
						Title: "PKCS#11 module",
						Hint:  m.moduleHint(),
						Kind:  form.File,
						Value: value(fieldModule, ""),
						Browse: func(form.Values) kit.BrowserOptions {
							return kit.BrowserOptions{
								Title:    "Pick the PKCS#11 module",
								Describe: moduleCandidate,
								Dir:      cmp.Or(modules, start),
							}
						},
						Validate: required("the module"),
					},
					{
						Key:      fieldManufacturer,
						Title:    "Manufacturer",
						Hint:     "A name other than " + softHSM + " is added to pkcs11_manufacturers of a crypto configuration.",
						Value:    value(fieldManufacturer, softHSM),
						Validate: required("the manufacturer name"),
					},
					{
						Key:      fieldModel,
						Title:    "Model",
						Hint:     "With the manufacturer it names the provider among those that are open.",
						Value:    value(fieldModel, ""),
						Validate: required("the model name"),
					},
					{
						Key:   fieldLabel,
						Title: "Label of the token",
						Hint:  m.tokenHint(),
						Value: value(fieldLabel, ""),
					},
					{
						Key:   fieldSerial,
						Title: "Serial of the token",
						Value: value(fieldSerial, ""),
					},
				},
			},
			{
				Title: "The PIN",
				Fields: []form.Field{
					{
						Key:   fieldPINSource,
						Title: "PIN",
						Hint:  "A PIN in the configuration is read by everyone who reads the file.",
						Kind:  form.Choice,
						Value: value(fieldPINSource, pinAsk),
						Options: fixed(
							form.Option{Value: pinAsk, Label: "is asked for when the configuration is opened"},
							form.Option{Value: pinFile, Label: "is read from a file"},
							form.Option{Value: pinLiteral, Label: "is written into the configuration"},
						),
					},
					{
						Key:   fieldPINFile,
						Title: "File of the PIN",
						Hint:  "Only for a PIN that is read from a file. The file is not read by the wizard.",
						Kind:  form.File,
						Value: value(fieldPINFile, ""),
						Browse: func(form.Values) kit.BrowserOptions {
							return kit.BrowserOptions{
								Title: "Pick the file with the PIN",
								Dir:   start,
							}
						},
					},
					{
						Key:   fieldPIN,
						Title: "PIN to write",
						Hint:  "Only for a PIN that is written into the configuration. It is not shown.",
						Kind:  form.Secret,
					},
				},
			},
		}

	case cryptoprov.ProviderTypeAWS:
		pages = []form.Page{
			{
				Title: "The service. The credentials come from the environment, as for the AWS SDK",
				Fields: []form.Field{
					{
						Key:      fieldModel,
						Title:    "Model",
						Hint:     "With the manufacturer AWSKMS it names the provider among those that are open.",
						Value:    value(fieldModel, defaultModel),
						Validate: required("the model name"),
					},
					{
						Key:   fieldRegion,
						Title: "Region",
						Hint:  "Empty: the SDK decides, from the environment and the profile.",
						Value: value(fieldRegion, ""),
					},
					{
						Key:   fieldEndpoint,
						Title: "Endpoint",
						Hint:  "The URL of the service, when it is not the one of AWS. Empty for AWS.",
						Value: value(fieldEndpoint, ""),
					},
				},
			},
			{
				Title: "Advanced: how keys are found by their label",
				Fields: []form.Field{
					{
						Key:   fieldLabelSearch,
						Title: "Label search",
						Kind:  form.Choice,
						Value: value(fieldLabelSearch, ""),
						Options: fixed(
							form.Option{Value: "", Label: "as the provider decides"},
							form.Option{Value: pkiconf.LabelSearchIndex, Label: pkiconf.LabelSearchIndex + ": by the tags of the keys"},
							form.Option{Value: pkiconf.LabelSearchScan, Label: pkiconf.LabelSearchScan + ": every key is described"},
						),
					},
					{
						Key:   fieldTagSearch,
						Title: "Tag search",
						Kind:  form.Choice,
						Value: value(fieldTagSearch, ""),
						Options: fixed(
							form.Option{Value: "", Label: "as the provider decides"},
							form.Option{Value: boolTrue, Label: "on"},
							form.Option{Value: boolFalse, Label: "off"},
						),
					},
					{
						Key:   fieldTagEndpoint,
						Title: "Tagging endpoint",
						Hint:  "The URL of the tagging service, when it is not the one of AWS.",
						Value: value(fieldTagEndpoint, ""),
					},
					{
						Key:   fieldConcurrency,
						Title: "Describe concurrency",
						Hint:  fmt.Sprintf("1 to %d keys described at once. Empty: the provider decides.", pkiconf.MaxDescribeConcurrency),
						Value: value(fieldConcurrency, ""),
					},
					{
						Key:   fieldCacheSize,
						Title: "Metadata cache size",
						Hint:  "The number of keys whose description is kept; 0 keeps none. Empty: the provider decides.",
						Value: value(fieldCacheSize, ""),
					},
				},
			},
		}

	case cryptoprov.ProviderTypeGCP:
		pages = []form.Page{
			{
				Title: "The key ring. The credentials come from the environment, as for the Google SDK",
				Fields: []form.Field{
					{
						Key:      fieldModel,
						Title:    "Model",
						Hint:     "With the manufacturer GCPKMS it names the provider among those that are open.",
						Value:    value(fieldModel, defaultModel),
						Validate: required("the model name"),
					},
					{
						Key:   fieldKeyring,
						Title: "Key ring",
						Hint:  "projects/PROJECT/locations/LOCATION/keyRings/RING",
						Value: value(fieldKeyring, ""),
						Validate: func(value string) error {
							if !pkiconf.IsKeyring(value) {
								return errors.New("not the resource name of a key ring")
							}
							return nil
						},
					},
					{
						Key:   fieldEndpoint,
						Title: "Endpoint",
						Hint:  "host:port of the service, when it is not the one of Google. Empty for Google.",
						Value: value(fieldEndpoint, ""),
					},
				},
			},
		}
	}

	pages = append(pages, form.Page{
		Title: "The file",
		Fields: []form.Field{
			{
				Key:   fieldFormat,
				Title: "Format",
				Kind:  form.Choice,
				Value: value(fieldFormat, string(pkiconf.YAML)),
				Options: fixed(
					form.Option{Value: string(pkiconf.YAML), Label: "YAML"},
					form.Option{Value: string(pkiconf.JSON), Label: "JSON"},
				),
			},
			{
				Key:   fieldFolder,
				Title: "Folder",
				Kind:  form.Folder,
				Value: value(fieldFolder, start),
				Browse: func(form.Values) kit.BrowserOptions {
					return kit.BrowserOptions{
						Title: "Pick the folder for the configuration",
						Dir:   start,
					}
				},
				Validate: required("the folder"),
			},
			{
				Key:   fieldName,
				Title: "Name",
				Hint:  "The name of the file. It gets the ending of its format.",
				Value: value(fieldName, k.file),
				Validate: func(value string) error {
					if value == "" || filepath.Base(value) != value {
						return errors.New("a name, without a folder")
					}
					return nil
				},
			},
			{
				Key:   fieldForce,
				Title: "A file that exists",
				Kind:  form.Choice,
				Value: value(fieldForce, ""),
				Options: fixed(
					form.Option{Value: "", Label: "is kept: nothing is written"},
					form.Option{Value: forceYes, Label: "is replaced, and kept as a " + pkiconf.BackupSuffix + " file"},
				),
			},
			{
				Key:   fieldCrypto,
				Title: "Crypto configuration",
				Hint:  "A crypto configuration names the token configurations of a service.",
				Kind:  form.Choice,
				Value: value(fieldCrypto, cryptoNone),
				Options: fixed(
					form.Option{Value: cryptoNone, Label: "none: only the file of the token"},
					form.Option{Value: cryptoAdd, Label: "add as another provider"},
					form.Option{Value: cryptoDefault, Label: "add as the default provider"},
				),
			},
			{
				Key:   fieldCryptoFile,
				Title: "Existing crypto file",
				Hint:  "The crypto configuration to add to. Leave it empty for none, or for a new one.",
				Kind:  form.File,
				Value: value(fieldCryptoFile, ""),
				Browse: func(values form.Values) kit.BrowserOptions {
					return kit.BrowserOptions{
						Title:    "Pick the crypto configuration",
						Dir:      cmp.Or(values[fieldFolder], start),
						Describe: describer(filekind.Crypto),
					}
				},
			},
			{
				Key:   fieldCryptoName,
				Title: "New crypto file",
				Hint:  "The name of a new crypto configuration, in the folder and the format of the token configuration.",
				Value: value(fieldCryptoName, ""),
				Validate: func(value string) error {
					if value != "" && filepath.Base(value) != value {
						return errors.New("a name, without a folder")
					}
					return nil
				},
			},
		},
	})

	kindOf, listable := k.kind, m.listable()
	return form.New(m.theme, form.Spec{
		ID:    wizardID,
		Title: wizardTitle + ": " + k.name,
		Pages: pages,
		Validate: func(values form.Values) error {
			req, err := wizardRequest(kindOf, values)
			if err != nil {
				return err
			}
			// a token that is not typed is chosen after the form
			req.Token.TokenChosenLater = listable
			return req.Validate()
		},
		Writes: func(values form.Values) []string {
			req, err := wizardRequest(kindOf, values)
			if err != nil || req.Path() == "" {
				return nil
			}
			out := []string{req.Path()}
			if req.Crypto != "" {
				out = append(out, req.Crypto)
			}
			return out
		},
		Action: wizardAction,
		Redact: m.redact,
	}, m.width, m.height)
}

// wizardRequest turns the values of the form into the request for a
// configuration of a kind of provider.
func wizardRequest(provider cryptoprov.ProviderType, values form.Values) (pkiconf.NewConfigRequest, error) {
	req := pkiconf.NewConfigRequest{
		Token: pkiconf.TokenSpec{
			Type:  provider,
			Model: strings.TrimSpace(values[fieldModel]),
		},
		Format:  pkiconf.Format(values[fieldFormat]),
		Folder:  values[fieldFolder],
		Name:    strings.TrimSpace(values[fieldName]),
		Force:   values[fieldForce] == forceYes,
		Default: values[fieldCrypto] == cryptoDefault,
	}
	token := &req.Token
	switch provider {
	case cryptoprov.ProviderTypePKCS11:
		token.Manufacturer = strings.TrimSpace(values[fieldManufacturer])
		token.Module = values[fieldModule]
		token.TokenLabel = values[fieldLabel]
		token.TokenSerial = strings.TrimSpace(values[fieldSerial])
		switch values[fieldPINSource] {
		case pinFile:
			if values[fieldPINFile] == "" {
				return req, errors.New("the file of the PIN is not picked")
			}
			token.PINFile = values[fieldPINFile]
		case pinLiteral:
			if values[fieldPIN] == "" {
				return req, errors.New("the PIN to write is empty")
			}
			token.PIN = values[fieldPIN]
		}
	case cryptoprov.ProviderTypeAWS:
		token.Region = strings.TrimSpace(values[fieldRegion])
		token.Endpoint = strings.TrimSpace(values[fieldEndpoint])
		token.TagSearch = values[fieldTagSearch]
		token.TaggingEndpoint = strings.TrimSpace(values[fieldTagEndpoint])
		token.LabelSearch = values[fieldLabelSearch]
		token.DescribeConcurrency = strings.TrimSpace(values[fieldConcurrency])
		token.MetadataCacheSize = strings.TrimSpace(values[fieldCacheSize])
	case cryptoprov.ProviderTypeGCP:
		token.Keyring = strings.TrimSpace(values[fieldKeyring])
		token.Endpoint = strings.TrimSpace(values[fieldEndpoint])
	}

	if values[fieldCrypto] == cryptoNone {
		return req, nil
	}
	file, name := values[fieldCryptoFile], strings.TrimSpace(values[fieldCryptoName])
	switch {
	case file != "" && name != "":
		return req, errors.New("pick a crypto configuration or name a new one, not both")
	case file != "":
		req.Crypto = file
	case name == "":
		return req, errors.New("the crypto configuration is not named: pick one, or name a new one")
	case req.Folder == "":
		return req, errors.New("the folder of the configuration is required")
	default:
		req.Crypto = filepath.Join(req.Folder, req.Format.FileName(name))
	}
	return req, nil
}

// moduleHint is the hint of the module: whether the wizard loads it.
func (m Model) moduleHint() string {
	if m.noPKCS11 != "" {
		return "The library of the token. It is not loaded by the wizard."
	}
	return "The library of the token. The wizard loads it only to list its tokens, and asks first."
}

// tokenHint is the hint of the label of the token: how the token is
// chosen, or why it is typed.
func (m Model) tokenHint() string {
	switch {
	case m.noPKCS11 != "":
		return fmt.Sprintf(whyNoPKCS11, m.noPKCS11) + hintTyped
	case m.wizard.why != "":
		return m.wizard.why + hintTyped
	}
	return hintToken
}

// withoutPIN returns the values of the form that are kept: all but a PIN.
func withoutPIN(values form.Values) form.Values {
	answers := make(form.Values, len(values))
	for name, value := range values {
		if name != fieldPIN {
			answers[name] = value
		}
	}
	return answers
}

// asksToken reports whether the form left the token to be chosen from
// the module: a PKCS#11 configuration with a module and neither a label
// nor a serial number, in a build that can list the tokens.
func (m Model) asksToken(values form.Values) bool {
	return kinds[m.wizard.cursor].kind == cryptoprov.ProviderTypePKCS11 &&
		m.listable() &&
		values[fieldModule] != "" &&
		values[fieldLabel] == "" && strings.TrimSpace(values[fieldSerial]) == ""
}

// listable reports whether the wizard can ask the module for its tokens:
// the build has the provider, and the module of this form was not asked
// in vain.
func (m Model) listable() bool {
	return m.noPKCS11 == "" && m.wizard.why == ""
}

// chooseToken starts the choice of the token from the module of the
// form: the file of the module is read first, to be shown.
func (m Model) chooseToken(values form.Values) (kit.Workspace, tea.Cmd) {
	// the log knows a PIN of the form before a library is called
	if secret := values[fieldPIN]; secret != "" && m.redact != nil {
		m.redact(secret)
	}
	m.form = form.Model{}
	m.stage = stageModule
	m.wizard.pending, m.wizard.module, m.wizard.tokens, m.wizard.token = values, nil, nil, 0
	m.seq++
	seq, path := m.seq, values[fieldModule]
	return m, func() tea.Msg {
		module, err := provider.DescribeModule(path)
		return moduleMsg{seq: seq, module: module, err: err}
	}
}

// typeToken shows the form again, with what it had but a PIN: the token
// is typed. why says why it was not chosen, when there is a reason.
func (m Model) typeToken(why string) (kit.Workspace, tea.Cmd) {
	m.busy, m.wizard.why = "", why
	return m.editWizard(withoutPIN(m.wizard.pending))
}

// described takes the file of the module. A module the operator said yes
// to in this run, with the same content, is not asked about again.
func (m Model) described(msg moduleMsg) (kit.Workspace, tea.Cmd) {
	if msg.seq != m.seq || m.stage != stageModule {
		return m, nil
	}
	if msg.err != nil {
		w, cmd := m.typeToken(whyNotListed)
		return w, tea.Batch(cmd, kit.NotifyError(msg.err))
	}
	m.wizard.module = msg.module
	if m.confirmed[msg.module.Path] == msg.module.SHA256 {
		return m.listTokens()
	}
	return m, nil
}

// moduleKey handles a key of the page that asks whether the module may
// be loaded to list its tokens.
func (m Model) moduleKey(press tea.KeyPressMsg) (kit.Workspace, tea.Cmd) {
	if m.wizard.module == nil {
		// the file is still read
		return m, nil
	}
	switch {
	case key.Matches(press, listKey):
		module := m.wizard.module
		// the map is shared with the copies of the model
		confirmed := maps.Clone(m.confirmed)
		if confirmed == nil {
			confirmed = make(map[string]string)
		}
		confirmed[module.Path] = module.SHA256
		m.confirmed = confirmed
		return m.listTokens()
	case key.Matches(press, typeKey):
		return m.typeToken("")
	}
	return m, nil
}

// listTokens asks the module for its tokens. The module is loaded for
// that, and it may wait for a device: it is an operation.
func (m Model) listTokens() (kit.Workspace, tea.Cmd) {
	manager, module := m.manager, *m.wizard.module
	m.seq++
	seq := m.seq
	m.busy = opModuleTokens
	return m, kit.StartOperation(kit.Operation{
		Title: opModuleTokens,
		Run: func(ctx context.Context) tea.Msg {
			tokens, err := manager.ModuleTokens(ctx, module)
			return tokensMsg{seq: seq, tokens: tokens, err: err}
		},
		Failed: func(err error) tea.Msg {
			return tokensMsg{seq: seq, err: err}
		},
	})
}

// listed takes the tokens of the module. Without any, the form is shown
// again and says why the token is typed.
func (m Model) listed(msg tokensMsg) (kit.Workspace, tea.Cmd) {
	if msg.seq != m.seq || m.stage != stageModule {
		return m, nil
	}
	m.busy = ""
	switch {
	case errors.Is(msg.err, cryptoprov.ErrProviderExcluded):
		return m.typeToken(fmt.Sprintf(whyNoPKCS11, "it was left out"))
	case msg.err != nil:
		w, cmd := m.typeToken(whyNotListed)
		return w, tea.Batch(cmd, kit.NotifyError(msg.err))
	case len(msg.tokens) == 0:
		return m.typeToken(whyNoTokens)
	}
	m.wizard.tokens, m.wizard.token = msg.tokens, 0
	m.stage = stageTokens
	return m, nil
}

// tokenKey handles a key of the list of tokens: the token that is chosen
// gives the form its label and its serial number.
func (m Model) tokenKey(press tea.KeyPressMsg) (kit.Workspace, tea.Cmd) {
	switch {
	case key.Matches(press, upKey):
		m.wizard.token = max(m.wizard.token-1, 0)
	case key.Matches(press, downKey):
		m.wizard.token = min(m.wizard.token+1, len(m.wizard.tokens)-1)
	case key.Matches(press, chooseKey):
		token := m.wizard.tokens[m.wizard.token]
		// the values are shared with the copies of the model
		values := maps.Clone(m.wizard.pending)
		values[fieldLabel], values[fieldSerial] = token.Label, token.Serial
		m.wizard.pending, m.wizard.tokens, m.wizard.module = nil, nil, nil
		return m.submitWizard(values)
	case key.Matches(press, typeKey):
		return m.typeToken("")
	}
	return m, nil
}

// submitWizard takes the values of the form: what they write is worked
// out and checked, which reads files and is a command. A PKCS#11
// configuration without a token goes to the choice of the token first.
func (m Model) submitWizard(values form.Values) (kit.Workspace, tea.Cmd) {
	req, err := wizardRequest(kinds[m.wizard.cursor].kind, values)
	if err == nil && m.asksToken(values) {
		return m.chooseToken(values)
	}
	// the form goes, and the PIN stays out of what is kept of it
	answers := withoutPIN(values)
	if err != nil {
		// the form refuses such values: this is not reached by its keys
		m, cmd := m.editWizard(answers)
		return m, tea.Batch(cmd, kit.NotifyError(err))
	}
	m.form = form.Model{}
	m.stage = stagePlan
	m.wizard.answers, m.wizard.plan, m.wizard.diff = answers, nil, nil
	m.wizard.saving, m.wizard.scroll = false, 0
	m.seq++
	seq, opts := m.seq, pkiconf.Options{Redact: m.redact}
	return m, func() tea.Msg {
		plan, err := pkiconf.PlanConfig(&req, opts)
		msg := plannedMsg{seq: seq, plan: plan, err: err}
		if err == nil && len(plan.Files) > 1 && plan.Files[1].Exists {
			msg.diff = pkiconf.Diff(plan.Files[1].Before, plan.Files[1].Content)
		}
		return msg
	}
}

// planned takes what the wizard writes. A request that cannot be planned
// leads back to the form.
func (m Model) planned(msg plannedMsg) (kit.Workspace, tea.Cmd) {
	if msg.seq != m.seq || m.stage != stagePlan {
		return m, nil
	}
	if msg.err != nil {
		w, cmd := m.editWizard(m.wizard.answers)
		return w, tea.Batch(cmd, kit.NotifyError(msg.err))
	}
	m.wizard.plan, m.wizard.diff = msg.plan, msg.diff
	return m, nil
}

// planKey handles a key of the review of the wizard.
func (m Model) planKey(press tea.KeyPressMsg) (kit.Workspace, tea.Cmd) {
	if m.wizard.plan == nil || m.wizard.saving {
		// the command still returns
		return m, nil
	}
	switch {
	case key.Matches(press, backKey):
		return m.editWizard(m.wizard.answers)
	case key.Matches(press, writeKey):
		plan := m.wizard.plan
		if plan.Report.Findings.HasErrors() {
			return m, nil
		}
		m.wizard.saving = true
		m.seq++
		seq := m.seq
		return m, func() tea.Msg {
			written, err := plan.Save()
			return writtenMsg{seq: seq, written: written, selection: plan.Selection, err: err}
		}
	}
	m.wizard.scroll = scrolled(m.wizard.scroll, press, len(m.planLines(m.width)), m.height)
	return m, nil
}

// written takes the result of writing the files: the configuration that
// was written becomes the selection. After an error the form is shown
// again: what is on the disk may not be what the plan was made with.
func (m Model) written(msg writtenMsg) (kit.Workspace, tea.Cmd) {
	if msg.seq != m.seq || m.stage != stagePlan {
		return m, nil
	}
	if msg.err != nil {
		w, cmd := m.editWizard(m.wizard.answers)
		return w, tea.Batch(cmd, kit.NotifyError(msg.err))
	}
	m = m.endWizard()
	m.store.Select(state.KindCrypto, msg.selection)
	m.store.SetFolder(state.KindCrypto, filepath.Dir(msg.selection))
	text := "Saved " + strings.Join(msg.written, " and ") + "."
	return m, tea.Batch(m.save, kit.Notify(text))
}

// kindView is the list of the kinds of provider.
func (m Model) kindView(width int) string {
	lines := []string{
		"",
		" " + m.theme.Title.Render(wizardTitle),
		"",
		" What kind of provider is the configuration for?",
		"",
	}
	table := kit.Table{
		Theme: m.theme,
		Columns: []kit.Column{
			{Title: "Provider", Width: 18},
			{Title: "", Max: 60},
		},
		Cursor: m.wizard.cursor,
	}
	for _, k := range kinds {
		table.Rows = append(table.Rows, []string{k.name, k.text})
	}
	lines = append(lines, strings.Split(table.View(width, len(kinds)+1), "\n")...)
	lines = append(lines, "")
	lines = append(lines, m.theme.HintLines(m.theme.Key.Render("enter")+" chooses. The wizard asks what the configuration needs, shows the file and its check, and writes nothing before you say so. No token is logged in to.", width)...)
	return strings.Join(lines, "\n")
}

// moduleView asks whether the module of the form may be loaded to list
// its tokens: its file, as the operator has to see it to decide.
func (m Model) moduleView(width int) string {
	lines := []string{
		"",
		" " + m.theme.Title.Render("Load this PKCS#11 module to list its tokens?"),
		"",
	}
	module := m.wizard.module
	if module == nil {
		return strings.Join(append(lines, " "+m.theme.Muted.Render("Reading the file of the module.")), "\n")
	}
	lines = append(lines, m.theme.HintLines("A module is code that runs in this program. Load it only when the file is the one you expect. It is asked for its tokens and nothing else: no token is logged in to and no PIN is asked for.", width)...)
	lines = append(lines, "")
	lines = append(lines, m.moduleLines(*module, width)...)
	lines = append(lines, m.moduleWarning(*module)...)
	if m.busy != "" {
		return strings.Join(append(lines, "", " "+m.theme.Progress(m.busy)), "\n")
	}
	lines = append(lines, "",
		m.theme.Shortcut("y", "Load the module and list its tokens"),
		m.theme.Shortcut("esc", "Return to the form to type a label or serial number"),
	)
	return strings.Join(lines, "\n")
}

// tokensView is the list of the tokens of the module.
func (m Model) tokensView(width, height int) string {
	lines := []string{
		"",
		" " + m.theme.Title.Render("Which token is the configuration for?"),
		"",
	}
	if module := m.wizard.module; module != nil {
		lines = append(lines, m.theme.ValueLine("Module", module.Path, nameWidth, width), "")
	}
	table := kit.Table{
		Theme: m.theme,
		Columns: []kit.Column{
			{Title: "Slot", Width: 10},
			{Title: "Label", Width: 24},
			{Title: "Serial", Width: 20},
			{Title: "Manufacturer", Width: 20},
			{Title: "Model", Max: 20},
		},
		Cursor: m.wizard.token,
	}
	for _, token := range m.wizard.tokens {
		table.Rows = append(table.Rows, []string{
			strconv.FormatUint(uint64(token.SlotID), 10),
			token.Label,
			token.Serial,
			token.Manufacturer,
			token.Model,
		})
	}
	hint := m.theme.HintLines(m.theme.Key.Render("enter")+" takes the label and the serial number of the token for the configuration. "+m.theme.Key.Render("esc")+" goes back to the form.", width)
	room := max(height-len(lines)-len(hint)-1, 2)
	lines = append(lines, strings.Split(table.View(width, room), "\n")...)
	lines = append(lines, "")
	return strings.Join(append(lines, hint...), "\n")
}

// planLines are the lines of the review of the wizard: the files with
// their content, and the check of the configuration they make.
func (m Model) planLines(width int) []string {
	lines := []string{
		"",
		" " + m.theme.Title.Render(wizardTitle+": review"),
		"",
	}
	plan := m.wizard.plan
	if plan == nil {
		return append(lines, " "+m.theme.Muted.Render("Checking the configuration..."))
	}

	for i, file := range plan.Files {
		name := "Token configuration"
		if i > 0 {
			name = "Crypto configuration"
		}
		lines = append(lines, m.theme.ValueLine(name, file.Path, labelWidth, width))
		switch {
		case file.Rewritten:
			lines = append(lines, m.note(m.theme.Warn,
				"The file is written anew: its comments and the order of its keys are lost. The file as it is now is kept as "+
					filepath.Base(file.Path)+pkiconf.BackupSuffix+".", width)...)
		case i > 0 && file.Exists:
			lines = append(lines, m.note(m.theme.Warn,
				"The file is changed. The file as it is now is kept as "+filepath.Base(file.Path)+pkiconf.BackupSuffix+".", width)...)
		case file.Exists:
			lines = append(lines, m.note(m.theme.Warn,
				"The file exists. It is replaced, and kept as "+filepath.Base(file.Path)+pkiconf.BackupSuffix+".", width)...)
		default:
			lines = append(lines, m.note(m.theme.OK, "A new file, with mode 0600.", width)...)
		}
		lines = append(lines, "")
		if i > 0 && file.Exists && !file.Rewritten {
			lines = append(lines, m.diffLines(width)...)
		} else {
			// what is shown of a token configuration has no PIN
			lines = append(lines, content(string(file.Shown), "", width)...)
		}
		lines = append(lines, "")
	}

	list := plan.Report.Findings
	lines = append(lines, " "+m.theme.Title.Render("Check")+"  "+findings.Summary(m.theme, list))
	lines = append(lines, findings.Lines(m.theme, list, width, place)...)
	lines = append(lines, "")
	switch {
	case m.wizard.saving:
		lines = append(lines, " "+m.theme.Muted.Render("Writing..."))
	case list.HasErrors():
		lines = append(lines, m.theme.HintLines("A configuration with an error is not written. "+m.theme.Key.Render("esc")+" goes back to the form.", width)...)
	default:
		lines = append(lines, m.theme.HintLines("Nothing was written yet. "+m.theme.Key.Render("enter")+" writes the files; "+m.theme.Key.Render("esc")+" goes back to the form. "+
			"The providers are loaded when you open the configuration: the module is shown and the PIN asked for then, and "+m.theme.Key.Render("v")+" checks what they answer.", width)...)
	}
	return lines
}

// note draws a remark about a file of the plan. It names the file: the
// text is sanitized.
func (m Model) note(look lipgloss.Style, text string, width int) []string {
	indent := strings.Repeat(" ", findings.Indent)
	var lines []string
	for line := range strings.SplitSeq(ansi.Wrap(kit.SanitizeLine(text), max(width-len(indent)-1, 1), ""), "\n") {
		lines = append(lines, indent+look.Render(line))
	}
	return lines
}

// content draws the lines of a file, each after a mark. The text is of a
// file: it is sanitized, and a line that is too long goes on in the next,
// so that the review hides nothing of what is written.
func content(text, mark string, width int) []string {
	var lines []string
	room := max(width-len(contentIndent)-len(mark)-1, 1)
	for line := range strings.SplitSeq(strings.TrimRight(text, "\n"), "\n") {
		head := contentIndent + mark
		for part := range strings.SplitSeq(ansi.Hardwrap(kit.SanitizeLine(line), room, true), "\n") {
			lines = append(lines, head+part)
			head = contentIndent + strings.Repeat(" ", len(mark))
		}
	}
	return lines
}

// diffLines draws the changes of the crypto configuration.
func (m Model) diffLines(width int) []string {
	var lines []string
	for _, line := range m.wizard.diff {
		look := lipgloss.NewStyle()
		switch line.Op {
		case pkiconf.DiffAdded:
			look = m.theme.OK
		case pkiconf.DiffRemoved:
			look = m.theme.Error
		}
		for _, text := range content(line.Text, string(rune(line.Op))+" ", width) {
			lines = append(lines, look.Render(text))
		}
	}
	return lines
}

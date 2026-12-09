package keys

import (
	"cmp"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The keys of the fields of the filter.
const (
	fieldPrefix = "prefix"
	fieldLabel  = "label"
	fieldTypes  = "types"
	fieldUsage  = "usage"
	fieldStates = "states"
	fieldTags   = "tags"
	fieldLimit  = "limit"
	fieldToken  = "token"
)

// The keys of the fields of a new key.
const (
	fieldName    = "name"
	fieldAlgo    = "algo"
	fieldSize    = "size"
	fieldPurpose = "purpose"
	fieldWhere   = "where"
	fieldFolder  = "folder"
	fieldFile    = "file"
	fieldForce   = "force"
)

// The values of choices.
const (
	typesAll      = "all"
	usageSign     = "sign"
	usageEncrypt  = "encrypt"
	purposeSign   = "signing"
	purposeCrypt  = "encryption"
	wherePlain    = "plain"
	forceYes      = "yes"
	tagSeparator  = ","
	tagAssignment = "="
)

// optionRows is the number of options of a list that are shown at once.
const optionRows = 4

// fixed returns the function of a field with the same options whatever
// the other values are.
func fixed(options ...form.Option) func(form.Values) []form.Option {
	return func(form.Values) []form.Option { return options }
}

// filterForm returns the form with every filter of the list, filled with
// the filter in use.
func (m Model) filterForm() form.Model {
	tokens := m.tokens
	fields := []form.Field{
		{
			Key:   fieldPrefix,
			Title: "Label starts with",
			Value: m.values[fieldPrefix],
		},
		{
			Key:   fieldLabel,
			Title: "Label is exactly",
			Value: m.values[fieldLabel],
		},
		{
			Key:   fieldTypes,
			Title: "Key type",
			Kind:  form.Choice,
			Value: m.values[fieldTypes],
			Rows:  optionRows,
			Options: fixed(
				form.Option{Value: "", Label: strings.Join(ops.KeyTypes, ", ")},
				form.Option{Value: certutil.KeyTypeRSA},
				form.Option{Value: certutil.KeyTypeECDSA},
				form.Option{Value: certutil.KeyTypeMLDSA},
				form.Option{Value: typesAll, Label: "every type, symmetric keys included"},
			),
		},
		{
			Key:   fieldUsage,
			Title: "Usage",
			Kind:  form.Choice,
			Value: m.values[fieldUsage],
			Options: fixed(
				form.Option{Value: "", Label: "any"},
				form.Option{Value: usageSign},
				form.Option{Value: usageEncrypt},
			),
		},
		{
			Key:   fieldStates,
			Title: "State",
			Kind:  form.Choice,
			Value: m.values[fieldStates],
			Rows:  optionRows,
			Options: fixed(
				form.Option{Value: "", Label: "enabled, disabled"},
				form.Option{Value: string(cryptoprov.KeyStateEnabled)},
				form.Option{Value: string(cryptoprov.KeyStateDisabled)},
				form.Option{Value: string(cryptoprov.KeyStatePendingDeletion), Label: "pending deletion"},
				form.Option{Value: string(cryptoprov.KeyStateDestroyed)},
				form.Option{Value: string(cryptoprov.KeyStateUnavailable)},
				form.Option{Value: ops.StateAll, Label: "every state"},
			),
		},
		{
			Key:   fieldTags,
			Title: "Tags",
			Hint:  "name=value, separated by commas. A PKCS#11 token has no tags.",
			Value: m.values[fieldTags],
		},
		{
			Key:   fieldLimit,
			Title: "Keys on a page",
			Hint:  "Empty for " + strconv.Itoa(ops.DefaultPageSize) + ".",
			Value: m.values[fieldLimit],
		},
	}
	if len(tokens) > 1 {
		options := []form.Option{{Value: "", Label: "the token of the configuration"}}
		for i, token := range tokens {
			options = append(options, form.Option{
				Value: strconv.Itoa(i),
				Label: tokenName(token),
			})
		}
		fields = append(fields, form.Field{
			Key:     fieldToken,
			Title:   "Token",
			Kind:    form.Choice,
			Value:   m.values[fieldToken],
			Rows:    optionRows,
			Options: fixed(options...),
		})
	}
	return form.New(m.theme, form.Spec{
		ID:    filterID,
		Title: "Filter of the keys",
		Pages: []form.Page{
			{
				Title:  "A key is listed when it passes every filter.",
				Fields: fields,
			},
		},
		Validate: func(values form.Values) error {
			req, err := filterRequest(values, tokens)
			if err != nil {
				return err
			}
			return req.Validate()
		},
		Action: "list the keys",
	}, m.width, m.height)
}

// tokenName is the name of a token on the screen: its label and serial.
func tokenName(token cryptoprov.TokenInfo) string {
	name := cmp.Or(token.Label, "slot "+strconv.FormatUint(uint64(token.SlotID), 10))
	if token.Serial != "" {
		name += " (serial " + token.Serial + ")"
	}
	return name
}

// filterRequest turns the values of the filter form into the listing
// they ask for. tokens are the tokens the form offered.
func filterRequest(values form.Values, tokens []cryptoprov.TokenInfo) (ops.ListKeysRequest, error) {
	req := ops.ListKeysRequest{
		Prefix: values[fieldPrefix],
		Label:  values[fieldLabel],
		Usage:  values[fieldUsage],
	}
	switch types := values[fieldTypes]; types {
	case "":
	case typesAll:
		req.AllTypes = true
	default:
		req.Types = []string{types}
	}
	if states := values[fieldStates]; states != "" {
		req.States = []string{states}
	}
	for tag := range strings.SplitSeq(values[fieldTags], tagSeparator) {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		name, value, ok := strings.Cut(tag, tagAssignment)
		if name = strings.TrimSpace(name); !ok || name == "" {
			return req, errors.Errorf("a tag is written name=value: %q", tag)
		}
		if req.Tags == nil {
			req.Tags = make(map[string]string)
		}
		req.Tags[name] = strings.TrimSpace(value)
	}
	if limit := strings.TrimSpace(values[fieldLimit]); limit != "" {
		size, err := strconv.Atoi(limit)
		if err != nil || size <= 0 {
			return req, errors.Errorf("the number of keys on a page is not a number above zero: %q", limit)
		}
		req.PageSize = size
	}
	if token := values[fieldToken]; token != "" {
		i, err := strconv.Atoi(token)
		if err != nil || i < 0 || i >= len(tokens) {
			return req, errors.Errorf("the token is not one of the list: %q", token)
		}
		req.Token = ops.TokenRef{
			Label:  tokens[i].Label,
			Serial: tokens[i].Serial,
		}
	}
	return req, nil
}

// sizeName is the name of a key size on the screen.
func sizeName(algo string, size int) string {
	n := strconv.Itoa(size)
	switch algo {
	case certutil.KeyTypeRSA:
		return n + " bits"
	case certutil.KeyTypeECDSA:
		return "P-" + n
	case certutil.KeyTypeMLDSA:
		return certutil.KeyTypeMLDSA + "-" + n
	}
	return n
}

// generateForm returns the form of a new key in a provider, with the
// choices that were made last.
func (m Model) generateForm(info provider.Info) form.Model {
	name := kit.SanitizeLine(providerName(info.Ref))
	algos := make([]form.Option, len(ops.KeyTypes))
	for i, algo := range ops.KeyTypes {
		algos[i] = form.Option{Value: algo}
	}
	base, store := m.base, m.store
	ref, kind := info.Ref, info.Type
	return form.New(m.theme, form.Spec{
		ID:    generateID,
		Title: "Generate a key",
		Pages: []form.Page{
			{
				Title: "The key",
				Fields: []form.Field{
					{
						Key:   fieldName,
						Title: "Label",
						Hint:  "A " + ops.LabelSuffix + " at the end becomes the time and a random number.",
						Validate: func(value string) error {
							if value == "" {
								return errors.New("a key needs a label")
							}
							return nil
						},
					},
					{
						Key:     fieldAlgo,
						Title:   "Algorithm",
						Kind:    form.Choice,
						Value:   store.Choice(state.ChoiceKeyAlgo),
						Options: fixed(algos...),
					},
					{
						Key:   fieldSize,
						Title: "Size",
						Kind:  form.Choice,
						Value: store.Choice(state.ChoiceKeySize),
						Options: func(values form.Values) []form.Option {
							var out []form.Option
							for _, size := range ops.KeySizes(values[fieldAlgo]) {
								out = append(out, form.Option{
									Value: strconv.Itoa(size),
									Label: sizeName(values[fieldAlgo], size),
								})
							}
							return out
						},
					},
					{
						Key:   fieldPurpose,
						Title: "Purpose",
						Kind:  form.Choice,
						Value: store.Choice(state.ChoiceKeyUsage),
						Options: fixed(
							form.Option{Value: purposeSign},
							form.Option{Value: purposeCrypt},
						),
					},
				},
			},
			{
				Title: "Where the key is kept",
				Fields: []form.Field{
					{
						Key:   fieldWhere,
						Title: "Key store",
						Hint:  "A key in a file is not protected by a token.",
						Kind:  form.Choice,
						Options: fixed(
							form.Option{Value: "", Label: "in " + name},
							form.Option{Value: wherePlain, Label: "in a file, in plain"},
						),
					},
					{
						Key:   fieldFolder,
						Title: "Folder of the output file",
						Hint:  "The file gets the key in plain, or the URI of a key in the token. It is needed for a key no token keeps.",
						Kind:  form.Folder,
						Value: store.Selected(state.KindOutput),
						Browse: func(form.Values) kit.BrowserOptions {
							return kit.BrowserOptions{
								Title: "Pick the folder for the file of the key",
								Dir:   cmp.Or(base, store.Selected(state.KindOutput), store.Folder(state.KindOutput)),
							}
						},
					},
					{
						Key:   fieldFile,
						Title: "Name of the output file",
						Hint:  "Empty for no file.",
						Validate: func(value string) error {
							if value != "" && filepath.Base(value) != value {
								return errors.New("a name, without a folder")
							}
							return nil
						},
					},
					{
						Key:   fieldForce,
						Title: "A file that exists",
						Kind:  form.Choice,
						Options: fixed(
							form.Option{Value: "", Label: "is kept: the key is not generated"},
							form.Option{Value: forceYes, Label: "is replaced"},
						),
					},
				},
			},
		},
		Validate: func(values form.Values) error {
			req, err := generateRequest(values, ref)
			if err != nil {
				return err
			}
			if err := req.Validate(); err != nil {
				return err
			}
			if ops.NeedsOutput(req.Plain, kind) && req.Output == "" {
				return errors.WithStack(ops.ErrOutputRequired)
			}
			return nil
		},
		Writes: func(values form.Values) []string {
			if req, err := generateRequest(values, ref); err == nil && req.Output != "" {
				return []string{req.Output}
			}
			return nil
		},
		Action: "generate the key",
	}, m.width, m.height)
}

// generateRequest turns the values of the form of a new key into the
// request for it.
func generateRequest(values form.Values, ref provider.Ref) (ops.GenerateKeyRequest, error) {
	req := ops.GenerateKeyRequest{
		Provider: ref,
		Plain:    values[fieldWhere] == wherePlain,
		Label:    values[fieldName],
		Algo:     values[fieldAlgo],
		Force:    values[fieldForce] == forceYes,
	}
	var err error
	if req.Size, err = strconv.Atoi(values[fieldSize]); err != nil {
		return req, errors.Errorf("the size of the key is not a number: %q", values[fieldSize])
	}
	if req.Purpose, err = ops.ParsePurpose(values[fieldPurpose]); err != nil {
		return req, err
	}
	switch folder, file := values[fieldFolder], values[fieldFile]; {
	case file == "":
		// a folder alone names no file
	case folder == "":
		return req, errors.New("the output file needs a folder")
	default:
		req.Output = filepath.Join(folder, file)
	}
	return req, nil
}

// providerName is the name of a provider on the screen: its manufacturer
// and, when it has one, its model.
func providerName(ref provider.Ref) string {
	if ref.Model == "" {
		return ref.Manufacturer
	}
	return ref.Manufacturer + "/" + ref.Model
}

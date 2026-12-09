package certs

import (
	"cmp"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The keys of the fields of the forms.
const (
	fieldSigner     = "signer"
	fieldCSRProfile = "csr_profile"
	fieldKeyLabel   = "key_label"
	fieldWhere      = "where"
	fieldSAN        = "san"
	fieldRequest    = "request"
	fieldCACert     = "ca_cert"
	fieldCAKey      = "ca_key"
	fieldCAConfig   = "ca_config"
	fieldProfile    = "profile"
	fieldAIA        = "aia_url"
	fieldOCSP       = "ocsp_url"
	fieldCRL        = "crl_url"
	fieldPemInfo    = "pem_info"
	fieldFolder     = "folder"
	fieldName       = "name"
	fieldForce      = "force"
)

// The values of choices.
const (
	signerSelf    = "self"
	wherePlain    = "plain"
	choiceYes     = "yes"
	nameSeparator = ","
)

// The texts of fields that several forms have.
const (
	labelHint  = "A " + ops.LabelSuffix + " at the end becomes the time and a random number. A label in the profile is used in its place."
	sanHint    = "DNS names, addresses, URIs and emails, separated by commas. Empty keeps the names of "
	plainStore = "in a file, in plain"
	noConfig   = "(pick a CA configuration first)"
	// notRead comes before the reason why a CA configuration is not used,
	// and configError is how an error of ops names the configuration.
	notRead     = "not used: "
	configError = "CA configuration "
	// the library replaces the mark in each of the three URLs
	issuerIDHint = ":ISSUER_ID in a URL, here and in the two below, becomes the key identifier of the CA."
)

// profileRows is the number of profiles the choice shows at once.
const profileRows = 5

// fixed returns the function of a field with the same options whatever
// the other values are.
func fixed(options ...form.Option) func(form.Values) []form.Option {
	return func(form.Values) []form.Option { return options }
}

// describer returns the function the browser looks at a file with: what
// the file is, and whether it is of a kind that is asked for.
func describer(wanted ...filekind.Kind) func(path string) kit.FileInfo {
	return func(path string) kit.FileInfo {
		info := filekind.Describe(path)
		return kit.FileInfo{
			ID:      string(info.Kind),
			Kind:    info.Kind.String(),
			Summary: info.Summary,
			Wanted:  slices.Contains(wanted, info.Kind),
		}
	}
}

// providerName is the name of a provider on the screen: its manufacturer
// and, when it has one, its model.
func providerName(ref provider.Ref) string {
	if ref.Model == "" {
		return ref.Manufacturer
	}
	return ref.Manufacturer + "/" + ref.Model
}

// storeName is the name of a provider with its type, when the name does
// not say it already.
func storeName(info provider.Info) string {
	name := providerName(info.Ref)
	if kind := string(info.Type); kind != "" && kind != info.Ref.Manufacturer {
		name += " (" + kind + ")"
	}
	return name
}

// recent returns the file of a kind that was used last, or "".
func recent(store *state.Store, kind state.Kind) string {
	if files := store.Recent(kind); len(files) > 0 {
		return files[0]
	}
	return ""
}

// initial returns the value a field starts with: the one the form is
// opened with again, or else the first of the others that is set.
func (m Model) initial(key string, others ...string) string {
	if value, ok := m.kept[key]; ok {
		return value
	}
	return cmp.Or(others...)
}

// file returns a field for a file that is read. It is picked in the
// browser, which starts in the folder of the run and marks the files of
// the kinds that are wanted.
func (m Model) file(key, title, hint, ask string, kind state.Kind, value string, wanted ...filekind.Kind) form.Field {
	base, store := m.base, m.store
	return form.Field{
		Key:   key,
		Title: title,
		Hint:  hint,
		Kind:  form.File,
		Value: m.initial(key, value),
		Browse: func(values form.Values) kit.BrowserOptions {
			opts := kit.BrowserOptions{
				Title:    ask,
				Dir:      cmp.Or(base, store.Folder(kind)),
				Describe: describer(wanted...),
			}
			if current := values[key]; current != "" {
				opts.Dir, opts.Focus = filepath.Dir(current), filepath.Base(current)
			}
			return opts
		},
	}
}

// keyFields are the fields that say which key is created: the profile of
// its request, its label and where it is kept.
func (m Model) keyFields() []form.Field {
	var stores []form.Option
	for i, info := range m.offered {
		stores = append(stores, form.Option{
			Value: strconv.Itoa(i),
			Label: "in " + kit.SanitizeLine(storeName(info)),
		})
	}
	stores = append(stores, form.Option{Value: wherePlain, Label: plainStore})
	return []form.Field{
		m.file(fieldCSRProfile, "CSR profile",
			"The subject, the names and the key of the request.",
			"Pick a CSR profile", state.KindCSRProfile,
			recent(m.store, state.KindCSRProfile), filekind.CSRProfile),
		{
			Key:   fieldKeyLabel,
			Title: "Key label",
			Hint:  labelHint,
			Value: m.initial(fieldKeyLabel),
			Validate: func(value string) error {
				if value == "" {
					return errors.New("a key needs a label")
				}
				return nil
			},
		},
		{
			Key:     fieldWhere,
			Title:   "Key store",
			Hint:    "A key in a file is not protected by a token.",
			Kind:    form.Choice,
			Value:   m.initial(fieldWhere),
			Options: fixed(stores...),
		},
	}
}

// outputFields are the fields that say where the files are written. what
// says which extensions the name of the files gets.
func (m Model) outputFields(what string) []form.Field {
	base, store := m.base, m.store
	return []form.Field{
		{
			Key:   fieldFolder,
			Title: "Output folder",
			Kind:  form.Folder,
			Value: m.initial(fieldFolder, store.Selected(state.KindOutput), store.Folder(state.KindOutput)),
			Browse: func(form.Values) kit.BrowserOptions {
				return kit.BrowserOptions{
					Title: "Pick the folder for the files that are written",
					Dir:   cmp.Or(base, store.Selected(state.KindOutput), store.Folder(state.KindOutput)),
				}
			},
		},
		{
			Key:   fieldName,
			Title: "Name of the files",
			Hint:  "Without an extension: " + what + ".",
			Value: m.initial(fieldName),
			Validate: func(value string) error {
				switch {
				case value == "":
					return errors.New("the files need a name")
				case filepath.Base(value) != value || value == "." || value == "..":
					return errors.New("a name, without a folder")
				}
				return nil
			},
		},
		{
			Key:   fieldForce,
			Title: "A file that exists",
			Kind:  form.Choice,
			Value: m.initial(fieldForce),
			Options: fixed(
				form.Option{Value: "", Label: "is kept: nothing is created"},
				form.Option{Value: choiceYes, Label: "is replaced"},
			),
		},
	}
}

// caFields are the fields that name the CA that signs: its certificate
// and its key. unused says when they are not needed, for the hint.
func (m Model) caFields(unused string) []form.Field {
	cert := m.file(fieldCACert, "CA certificate",
		"The certificate of the CA that signs."+unused,
		"Pick the certificate of the CA that signs", state.KindCertificate,
		recent(m.store, state.KindCertificate), filekind.Certificate)
	key := m.file(fieldCAKey, "CA key",
		"A file with the pkcs11: URI of a key in a token, or with a key in plain."+unused,
		"Pick the file with the key of the CA, or with its URI", state.KindCertificate,
		"", filekind.KeyRef, filekind.PlainKey)
	browse := key.Browse
	key.Browse = func(values form.Values) kit.BrowserOptions {
		opts := browse(values)
		if cert := values[fieldCACert]; values[fieldCAKey] == "" && cert != "" {
			// the key of a certificate is next to it, as hsm-tool writes them
			opts.Dir = filepath.Dir(cert)
			opts.Focus = strings.TrimSuffix(filepath.Base(cert), filepath.Ext(cert)) + ops.ExtKey
		}
		return opts
	}
	return []form.Field{cert, key}
}

// profileOptions are the profiles of a CA configuration, for the choice
// of a form. It reads the file: the form calls it in a command.
func profileOptions(config string) []form.Option {
	if config == "" {
		return []form.Option{{Value: "", Label: noConfig}}
	}
	profiles, err := ops.Profiles(config)
	if err == nil && len(profiles) == 0 {
		err = errors.New("it has no profile")
	}
	if err != nil {
		// the field needs a profile, so the form does not get to the
		// review that would say what is wrong with the file: the reason
		// is said here, without the path the field above shows
		reason := strings.ReplaceAll(err.Error(), configError+config+": ", "")
		reason = strings.ReplaceAll(reason, config, "the file")
		return []form.Option{{Value: "", Label: notRead + reason}}
	}
	out := make([]form.Option, len(profiles))
	for i, p := range profiles {
		label := p.Name
		if p.CA {
			label += " (CA)"
		}
		if p.Description != "" {
			label += ": " + p.Description
		}
		out[i] = form.Option{Value: p.Name, Label: label}
	}
	return out
}

// profileFields are the fields that name the profile of the certificate:
// the CA configuration, and one of its profiles.
func (m Model) profileFields() []form.Field {
	return []form.Field{
		m.file(fieldCAConfig, "CA configuration",
			"The file with the certificate profiles.",
			"Pick a CA configuration", state.KindCAConfig,
			cmp.Or(m.store.Selected(state.KindCAConfig), recent(m.store, state.KindCAConfig)), filekind.CAConfig),
		{
			Key:   fieldProfile,
			Title: "Certificate profile",
			Hint:  "The profiles of the CA configuration.",
			Kind:  form.Choice,
			Rows:  profileRows,
			Value: m.initial(fieldProfile, m.store.Choice(state.ChoiceProfile)),
			Options: func(values form.Values) []form.Option {
				return profileOptions(values[fieldCAConfig])
			},
			Validate: func(value string) error {
				if value == "" {
					return errors.New("a certificate needs a profile of a CA configuration")
				}
				return nil
			},
		},
	}
}

// pemInfoField asks whether the certificate file gets comments.
func (m Model) pemInfoField() form.Field {
	return form.Field{
		Key:   fieldPemInfo,
		Title: "Certificate file",
		Kind:  form.Choice,
		Value: m.initial(fieldPemInfo),
		Options: fixed(
			form.Option{Value: "", Label: "the certificate only"},
			form.Option{Value: choiceYes, Label: "with the issuer, the subject and the validity as comments"},
		),
	}
}

// requestForm returns the form of a new key and its certificate request.
func (m Model) requestForm() form.Model {
	infos := m.offered
	return form.New(m.theme, form.Spec{
		ID:    requestID,
		Title: "New request",
		Pages: []form.Page{
			{
				Title:  "The request and its key",
				Fields: m.keyFields(),
			},
			{
				Title:  "Where the files are written",
				Fields: m.outputFields(ops.ExtRequest + " and " + ops.ExtKey + " are added"),
			},
		},
		Validate: func(values form.Values) error {
			req, err := csrRequest(values, infos)
			if err != nil {
				return err
			}
			return req.Validate()
		},
		Writes: func(values form.Values) []string {
			return written(values, ops.ExtKey, ops.ExtRequest)
		},
		Action: "read the files and see what is signed",
	}, m.width, m.height)
}

// signForm returns the form of a signature for a request.
func (m Model) signForm() form.Model {
	request := m.file(fieldRequest, "Certificate request",
		"The request that gets a certificate.",
		"Pick the certificate request to sign", state.KindRequest,
		recent(m.store, state.KindRequest), filekind.Request)
	return form.New(m.theme, form.Spec{
		ID:    signID,
		Title: "Sign a request",
		Pages: []form.Page{
			{
				Title:  "The request and the CA that signs it",
				Fields: append([]form.Field{request}, m.caFields("")...),
			},
			{
				Title: "The certificate",
				Fields: append(m.profileFields(), form.Field{
					Key:   fieldSAN,
					Title: "Alternative names",
					Hint:  sanHint + "the request. A CA certificate gets none.",
					Value: m.initial(fieldSAN),
				}),
			},
			{
				Title: "Issuer URLs, each of them optional",
				Fields: []form.Field{
					{
						Key:   fieldAIA,
						Title: "CA certificate URL",
						Hint:  issuerIDHint,
						Value: m.initial(fieldAIA),
					},
					{
						Key:   fieldOCSP,
						Title: "OCSP URL",
						Value: m.initial(fieldOCSP),
					},
					{
						Key:   fieldCRL,
						Title: "CRL URL",
						Value: m.initial(fieldCRL),
					},
				},
			},
			{
				Title: "Where the certificate is written",
				Fields: append([]form.Field{m.pemInfoField()},
					m.outputFields(ops.ExtCertificate+" is added")...),
			},
		},
		Validate: func(values form.Values) error {
			req, err := signRequest(values)
			if err != nil {
				return err
			}
			return req.Validate()
		},
		Writes: func(values form.Values) []string {
			return written(values, ops.ExtCertificate)
		},
		Action: "read the files and see what is signed",
	}, m.width, m.height)
}

// issueForm returns the form of a new key with its certificate: signed by
// a CA, which is a request and then a signature, or by the key itself.
func (m Model) issueForm() form.Model {
	infos := m.offered
	const unused = " Not used for a certificate that signs itself."
	return form.New(m.theme, form.Spec{
		ID:    issueID,
		Title: "Issue a certificate",
		Pages: []form.Page{
			{
				Title: "The key and its request",
				Fields: append([]form.Field{
					{
						Key:   fieldSigner,
						Title: "Signed by",
						Hint:  "A CA signs with two approvals: one for the request, one for the certificate. A root is one step.",
						Kind:  form.Choice,
						Value: m.initial(fieldSigner),
						Options: fixed(
							form.Option{Value: "", Label: "a CA"},
							form.Option{Value: signerSelf, Label: "itself: the root of a hierarchy"},
						),
					},
				}, m.keyFields()...),
			},
			{
				Title: "The certificate",
				Fields: append(m.profileFields(), form.Field{
					Key:   fieldSAN,
					Title: "Alternative names",
					Hint:  sanHint + "the profile. A CA certificate gets none.",
					Value: m.initial(fieldSAN),
				}),
			},
			{
				Title:  "The CA that signs",
				Fields: m.caFields(unused),
			},
			{
				Title: "Where the files are written",
				Fields: append([]form.Field{m.pemInfoField()},
					m.outputFields(ops.ExtCertificate+", "+ops.ExtRequest+" and "+ops.ExtKey+" are added")...),
			},
		},
		Validate: func(values form.Values) error {
			if values[fieldSigner] == signerSelf {
				req, err := rootRequest(values, infos)
				if err != nil {
					return err
				}
				if values[fieldCACert] != "" || values[fieldCAKey] != "" {
					return errors.New("a certificate that signs itself has no CA: clear its certificate and its key")
				}
				return req.Validate()
			}
			req, err := csrRequest(values, infos)
			if err != nil {
				return err
			}
			if err := req.Validate(); err != nil {
				return err
			}
			sign, err := followRequest(values)
			if err != nil {
				return err
			}
			return sign.Validate()
		},
		Writes: func(values form.Values) []string {
			return written(values, ops.ExtKey, ops.ExtRequest, ops.ExtCertificate)
		},
		Action: "read the files and see what is signed",
	}, m.width, m.height)
}

// prefix returns the prefix of the output files of a form: its folder and
// its name.
func prefix(values form.Values) (string, error) {
	folder, name := values[fieldFolder], values[fieldName]
	switch {
	case name == "":
		return "", errors.Wrap(ops.ErrOutputRequired, "the name of the files")
	case folder == "":
		return "", errors.Wrap(ops.ErrOutputRequired, "the folder of the files")
	}
	return filepath.Join(folder, name), nil
}

// written returns the files a form writes, for its review page.
func written(values form.Values, extensions ...string) []string {
	out, err := prefix(values)
	if err != nil {
		return nil
	}
	files := make([]string, len(extensions))
	for i, ext := range extensions {
		files[i] = out + ext
	}
	return files
}

// splitNames returns the names of a line, which commas separate.
func splitNames(line string) []string {
	var out []string
	for name := range strings.SplitSeq(line, nameSeparator) {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// keyStore returns where the form says the key is kept: a provider of
// infos, or a file.
func keyStore(values form.Values, infos []provider.Info) (ref provider.Ref, plain bool, err error) {
	where := values[fieldWhere]
	if where == wherePlain {
		return provider.Ref{}, true, nil
	}
	i, err := strconv.Atoi(where)
	if err != nil || i < 0 || i >= len(infos) {
		return provider.Ref{}, false, errors.Errorf("the key store is not one of the list: %q", where)
	}
	return infos[i].Ref, false, nil
}

// csrRequest turns the values of a form into the request for a key and
// its certificate request.
func csrRequest(values form.Values, infos []provider.Info) (ops.CreateCSRRequest, error) {
	req := ops.CreateCSRRequest{
		CSRProfile: values[fieldCSRProfile],
		KeyLabel:   values[fieldKeyLabel],
		SAN:        splitNames(values[fieldSAN]),
		Force:      values[fieldForce] == choiceYes,
	}
	var err error
	if req.Provider, req.Plain, err = keyStore(values, infos); err != nil {
		return req, err
	}
	req.Output, err = prefix(values)
	return req, err
}

// rootRequest turns the values of the Issue form into the request for a
// key and its self-signed certificate.
func rootRequest(values form.Values, infos []provider.Info) (ops.CreateRootRequest, error) {
	req := ops.CreateRootRequest{
		CSRProfile: values[fieldCSRProfile],
		KeyLabel:   values[fieldKeyLabel],
		SAN:        splitNames(values[fieldSAN]),
		CAConfig:   values[fieldCAConfig],
		Profile:    values[fieldProfile],
		PemInfo:    values[fieldPemInfo] == choiceYes,
		Force:      values[fieldForce] == choiceYes,
	}
	var err error
	if req.Provider, req.Plain, err = keyStore(values, infos); err != nil {
		return req, err
	}
	req.Output, err = prefix(values)
	return req, err
}

// signRequest turns the values of the Sign form into the request for a
// signature.
func signRequest(values form.Values) (ops.SignCSRRequest, error) {
	req := ops.SignCSRRequest{
		CSR:      values[fieldRequest],
		CACert:   values[fieldCACert],
		CAKey:    values[fieldCAKey],
		CAConfig: values[fieldCAConfig],
		Profile:  values[fieldProfile],
		SAN:      splitNames(values[fieldSAN]),
		AiaURL:   strings.TrimSpace(values[fieldAIA]),
		OcspURL:  strings.TrimSpace(values[fieldOCSP]),
		CrlURL:   strings.TrimSpace(values[fieldCRL]),
		PemInfo:  values[fieldPemInfo] == choiceYes,
		Force:    values[fieldForce] == choiceYes,
	}
	var err error
	req.Output, err = prefix(values)
	return req, err
}

// followRequest turns the values of the Issue form into the signature
// that follows its request: the request file is the one that was written,
// and the names are those of the request already, as in hsm-tool.
func followRequest(values form.Values) (ops.SignCSRRequest, error) {
	req := ops.SignCSRRequest{
		CACert:   values[fieldCACert],
		CAKey:    values[fieldCAKey],
		CAConfig: values[fieldCAConfig],
		Profile:  values[fieldProfile],
		PemInfo:  values[fieldPemInfo] == choiceYes,
		Force:    values[fieldForce] == choiceYes,
	}
	out, err := prefix(values)
	if err != nil {
		return req, err
	}
	req.CSR, req.Output = out+ops.ExtRequest, out
	return req, nil
}

package inspect

import (
	"cmp"
	"crypto/x509"
	"path/filepath"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The keys of the fields of the forms.
const (
	fieldWithin     = "within"
	fieldExpired    = "expired"
	fieldCA         = "ca"
	fieldRoot       = "root"
	fieldRevocation = "revocation"
	fieldAIA        = "aia"
	fieldIssuer     = "issuer"
	fieldFolder     = "folder"
	fieldName       = "name"
	fieldForce      = "force"
)

// choiceYes is the value of a choice that is taken.
const choiceYes = "yes"

// networkHint says where the settings of a request are.
const networkHint = "A request uses the proxy and the timeout of About."

// fixed returns the function of a field with the same options whatever
// the other values are.
func fixed(options ...form.Option) func(form.Values) []form.Option {
	return func(form.Values) []form.Option { return options }
}

// certificates returns a field for a file with certificates. It is picked
// in the browser, which starts in the folder of the run, or in the one of
// the file the view shows.
func (m Model) certificates(key, title, hint, ask, value string) form.Field {
	dir := cmp.Or(m.base, m.store.Folder(state.KindCertificate))
	if m.input.Path != "" {
		dir = filepath.Dir(m.input.Path)
	}
	return form.Field{
		Key:   key,
		Title: title,
		Hint:  hint,
		Kind:  form.File,
		Value: value,
		Browse: func(values form.Values) kit.BrowserOptions {
			opts := kit.BrowserOptions{
				Title:    ask,
				Dir:      dir,
				Describe: describer(filekind.Certificate),
			}
			if current := values[key]; current != "" {
				opts.Dir, opts.Focus = filepath.Dir(current), filepath.Base(current)
			}
			return opts
		},
	}
}

// filterForm returns the form of the filter of a list of certificates,
// filled with the filter in use.
func (m Model) filterForm() form.Model {
	input := m.input
	expired := ""
	if m.options.current {
		expired = choiceYes
	}
	return form.New(m.theme, form.Spec{
		ID:    filterID,
		Title: "Filter of the certificates",
		Pages: []form.Page{
			{
				Title: "A certificate is shown when it passes every filter.",
				Fields: []form.Field{
					{
						Key:   fieldWithin,
						Title: "Not valid after",
						Hint:  "A time from now, such as 720h: the certificates that expire within 30 days. Empty for every certificate.",
						Value: m.options.within,
					},
					{
						Key:   fieldExpired,
						Title: "Certificates that have expired",
						Kind:  form.Choice,
						Value: expired,
						Options: fixed(
							form.Option{Value: "", Label: "are shown"},
							form.Option{Value: choiceYes, Label: "are left out"},
						),
					},
				},
			},
		},
		Validate: func(values form.Values) error {
			req := ops.InspectRequest{
				In:       input,
				NotAfter: values[fieldWithin],
			}
			return req.Validate()
		},
		Action: "show the certificates",
	}, m.width, m.height)
}

// validateRequest turns the values of the form of a validation into its
// request, for the certificates of a view with the one to validate first.
func validateRequest(values form.Values, certs []*x509.Certificate) ops.ValidateCertRequest {
	return ops.ValidateCertRequest{
		Certs:      certs,
		CA:         values[fieldCA],
		Root:       values[fieldRoot],
		Revocation: values[fieldRevocation] == choiceYes,
		WithAIA:    values[fieldAIA] == choiceYes,
	}
}

// validateForm returns the form of the validation of a certificate, with
// the values it had last.
func (m Model) validateForm(c ops.Certificate) form.Model {
	certs := m.chain(c.Cert)
	return form.New(m.theme, form.Spec{
		ID:    validateID,
		Title: "Validate " + kit.SanitizeLine(cmp.Or(c.Subject, noSubject)),
		Pages: []form.Page{
			{
				Title: "The certificates the chain is built with",
				Fields: []form.Field{
					m.certificates(fieldCA, "Certificates of the CAs",
						"The CAs between the certificate and a root. Empty when the file of the certificate has them.",
						"Pick the file with the certificates of the CAs", m.kept[fieldCA]),
					m.certificates(fieldRoot, "Trusted roots",
						"Empty for the roots of the system.",
						"Pick the file with the roots that are trusted", m.kept[fieldRoot]),
				},
			},
			{
				Title: "What is asked from the network",
				Fields: []form.Field{
					{
						Key:   fieldRevocation,
						Title: "Revocation",
						Hint:  networkHint,
						Kind:  form.Choice,
						Value: m.kept[fieldRevocation],
						Options: fixed(
							form.Option{Value: "", Label: "is not checked: no request is made"},
							form.Option{Value: choiceYes, Label: "is checked: the OCSP responders and the CRLs of the chain are asked"},
						),
					},
					{
						Key:   fieldAIA,
						Title: "A certificate of a CA that is missing",
						Hint:  "The address is the one the certificate below it names.",
						Kind:  form.Choice,
						Value: m.kept[fieldAIA],
						Options: fixed(
							form.Option{Value: "", Label: "is not fetched"},
							form.Option{Value: choiceYes, Label: "is fetched from the address of its issuer"},
						),
					},
				},
			},
		},
		Validate: func(values form.Values) error {
			req := validateRequest(values, certs)
			return req.Validate()
		},
		Action: "validate the certificate",
	}, m.width, m.height)
}

// required returns the check of a field that cannot be empty.
func required(what string) func(string) error {
	return func(value string) error {
		if value == "" {
			return errors.Newf("%s is required", what)
		}
		return nil
	}
}

// issuerForm returns the form that asks for the certificate an OCSP
// response is verified with.
func (m Model) issuerForm() form.Model {
	field := m.certificates(fieldIssuer, "Certificate of the issuer",
		"The CA the response answers for. The signature of the response is checked with it.",
		"Pick the certificate of the issuer", m.options.issuer)
	field.Validate = required("the certificate of the issuer")
	return form.New(m.theme, form.Spec{
		ID:    issuerID,
		Title: "Verify the OCSP response",
		Pages: []form.Page{
			{
				Title:  "The issuer",
				Fields: []form.Field{field},
			},
		},
		Action: "verify the response",
	}, m.width, m.height)
}

// caForm returns the form that asks for the certificate of the issuer of
// a certificate, when its view does not have it: the answer of an OCSP
// responder is checked with it.
func (m Model) caForm(c ops.Certificate) form.Model {
	field := m.certificates(fieldIssuer, "Certificate of the issuer",
		"The view does not have the certificate that issued this one. The request names it, and the answer is checked with it.",
		"Pick the certificate of the issuer", "")
	field.Validate = required("the certificate of the issuer")
	return form.New(m.theme, form.Spec{
		ID:    caID,
		Title: "Ask the OCSP responder about " + kit.SanitizeLine(cmp.Or(c.Subject, noSubject)),
		Pages: []form.Page{
			{
				Title:  "The issuer",
				Fields: []form.Field{field},
			},
		},
		Action: "see the addresses that are asked",
	}, m.width, m.height)
}

// saveRequest turns the values of the save form into its request. named
// says that the form asked for the name of the one document.
func saveRequest(values form.Values, docs []ops.Document, named bool) ops.SaveRequest {
	if named && len(docs) == 1 {
		docs = []ops.Document{{
			Name: values[fieldName],
			Data: docs[0].Data,
		}}
	}
	return ops.SaveRequest{
		Folder: values[fieldFolder],
		Files:  docs,
		Force:  values[fieldForce] == choiceYes,
	}
}

// saveForm returns the form that asks where the documents of the view or
// of a result are written.
func (m Model) saveForm() form.Model {
	docs, named := m.saving, m.named && len(m.saving) == 1
	base, store := m.base, m.store
	fields := []form.Field{
		{
			Key:   fieldFolder,
			Title: "Folder",
			Kind:  form.Folder,
			Value: cmp.Or(m.folder, store.Selected(state.KindOutput)),
			Validate: func(value string) error {
				if value == "" {
					return errors.New("a folder is required")
				}
				return nil
			},
			Browse: func(form.Values) kit.BrowserOptions {
				return kit.BrowserOptions{
					Title: "Pick the folder for the files",
					Dir:   cmp.Or(base, store.Selected(state.KindOutput), store.Folder(state.KindOutput)),
				}
			},
		},
	}
	title := "Save " + count(len(docs), "file", "files")
	if named {
		fields = append(fields, form.Field{
			Key:      fieldName,
			Title:    "Name of the file",
			Value:    docs[0].Name,
			Validate: ops.CheckFileName,
		})
	}
	fields = append(fields, form.Field{
		Key:   fieldForce,
		Title: "A file that exists",
		Kind:  form.Choice,
		Options: fixed(
			form.Option{Value: "", Label: "is kept: nothing is written"},
			form.Option{Value: choiceYes, Label: "is replaced"},
		),
	})
	return form.New(m.theme, form.Spec{
		ID:    saveID,
		Title: title,
		Pages: []form.Page{
			{
				Title:  "Where the files are written. They have no secret in them.",
				Fields: fields,
			},
		},
		Validate: func(values form.Values) error {
			req := saveRequest(values, docs, named)
			return req.Validate()
		},
		Writes: func(values form.Values) []string {
			req := saveRequest(values, docs, named)
			if req.Validate() != nil {
				return nil
			}
			return req.Paths()
		},
		Action: "write the files",
	}, m.width, m.height)
}

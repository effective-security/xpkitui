package profiles

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The keys of the fields of the forms. The fields of a profile have the
// names of their keys in the file.
const (
	fieldCN      = "common_name"
	fieldCountry = "c"
	fieldState   = "st"
	fieldLocal   = "l"
	fieldOrg     = "o"
	fieldUnit    = "ou"
	fieldSAN     = "san"
	fieldAlgo    = "algo"
	fieldSize    = "size"
	fieldLabel   = "label"

	fieldIssuer      = "issuer_label"
	fieldDescription = "description"
	fieldExpiry      = "expiry"
	fieldBackdate    = "backdate"
	fieldUsages      = "usages"
	fieldIsCA        = "is_ca"
	fieldPathLen     = "max_path_len"
	fieldKeyAlgos    = "allowed_key_algorithms"

	fieldOther         = "other"
	fieldProfile       = "profile"
	fieldSigned        = "signed"
	fieldIssuerCSR     = "issuer_csr"
	fieldIssuerProfile = "issuer_profile"
	fieldNames         = "names"
)

// The keys of the files above the fields.
const (
	keyNames      = "names"
	keyKey        = "key"
	keyProfiles   = "profiles"
	keyConstraint = "ca_constraint"
	firstName     = "0"
)

// The values of the choices.
const (
	yes        = "yes"
	no         = "no"
	signedSelf = "self"
	signedCA   = "ca"
)

// listSeparator is between the items of a list in a field.
const listSeparator = ", "

// The texts of notices.
const (
	noRequestText  = "The file cannot be read as a CSR profile. Change its text (t) until it can."
	noProfilesText = "The file has no certificate profile the fields could change. Change its text (t)."
)

// what is how the value of a field is written to the file.
type what int

const (
	// asText is a text; an empty one takes the key away.
	asText what = iota
	// asList is a list of texts.
	asList
	// asNumber is a whole number.
	asNumber
	// asFlag is true or false.
	asFlag
)

// place is a field of a form with its place in the file.
type place struct {
	field string
	as    what
	path  []string
}

// csrPlaces are the fields of a CSR profile.
var csrPlaces = []place{
	{field: fieldCN, path: []string{fieldCN}},
	{field: fieldCountry, path: []string{keyNames, firstName, fieldCountry}},
	{field: fieldState, path: []string{keyNames, firstName, fieldState}},
	{field: fieldLocal, path: []string{keyNames, firstName, fieldLocal}},
	{field: fieldOrg, path: []string{keyNames, firstName, fieldOrg}},
	{field: fieldUnit, path: []string{keyNames, firstName, fieldUnit}},
	{field: fieldSAN, as: asList, path: []string{fieldSAN}},
	{field: fieldAlgo, path: []string{keyKey, fieldAlgo}},
	{field: fieldSize, as: asNumber, path: []string{keyKey, fieldSize}},
	{field: fieldLabel, path: []string{keyKey, fieldLabel}},
}

// caPlaces are the fields of a certificate profile of a CA configuration.
func caPlaces(profile string) []place {
	at := func(keys ...string) []string {
		return append([]string{keyProfiles, profile}, keys...)
	}
	return []place{
		{field: fieldIssuer, path: at(fieldIssuer)},
		{field: fieldDescription, path: at(fieldDescription)},
		{field: fieldExpiry, path: at(fieldExpiry)},
		{field: fieldBackdate, path: at(fieldBackdate)},
		{field: fieldUsages, as: asList, path: at(fieldUsages)},
		{field: fieldIsCA, as: asFlag, path: at(keyConstraint, fieldIsCA)},
		{field: fieldPathLen, as: asNumber, path: at(keyConstraint, fieldPathLen)},
		{field: fieldKeyAlgos, as: asList, path: at(fieldKeyAlgos)},
	}
}

// items returns the items of a list that is typed in a field: commas and
// spaces are between them.
func items(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool {
		return r == ',' || r == ' '
	})
}

// usageItems returns the usages that are typed in a field. A usage has
// spaces in it ("cert sign"), so only a comma is between two.
func usageItems(text string) []string {
	var list []string
	for item := range strings.SplitSeq(text, ",") {
		if item = strings.TrimSpace(item); item != "" {
			list = append(list, item)
		}
	}
	return list
}

// listOf returns the items of the list a field has.
func listOf(field, text string) []string {
	if field == fieldUsages {
		return usageItems(text)
	}
	return items(text)
}

// changes returns the edits that make the file say what the form has:
// one for every field whose value is another than at the start.
func changes(before, after form.Values, places []place) ([]pkiconf.Edit, error) {
	var edits []pkiconf.Edit
	for _, p := range places {
		was, is := strings.TrimSpace(before[p.field]), strings.TrimSpace(after[p.field])
		switch {
		case p.as == asList:
			list := listOf(p.field, is)
			if !slices.Equal(listOf(p.field, was), list) {
				edits = append(edits, pkiconf.SetList(list, p.path...))
			}
		case was == is:
		case is == "" && p.as != asFlag:
			edits = append(edits, pkiconf.Remove(p.path...))
		case p.as == asNumber:
			n, err := strconv.Atoi(is)
			if err != nil {
				return nil, errors.Errorf("%s: %q is not a whole number", p.field, is)
			}
			edits = append(edits, pkiconf.Set(n, p.path...))
		case p.as == asFlag:
			edits = append(edits, pkiconf.Set(is == yes, p.path...))
		case p.as == asText:
			edits = append(edits, pkiconf.Set(is, p.path...))
		}
	}
	return edits, nil
}

// number says what is wrong with a field that takes a whole number or
// nothing.
func number(value string) error {
	if value = strings.TrimSpace(value); value == "" {
		return nil
	}
	if n, err := strconv.Atoi(value); err != nil || n < 0 {
		return errors.New("a whole number, or nothing")
	}
	return nil
}

// noLimit is the path length of a CA that says no limit.
const noLimit = -1

// pathLength says what is wrong with the path length of a CA.
func pathLength(value string) error {
	if value = strings.TrimSpace(value); value == "" {
		return nil
	}
	if n, err := strconv.Atoi(value); err != nil || n < noLimit {
		return errors.New("a whole number, -1 for no limit, or nothing")
	}
	return nil
}

// previewProblem says what the form of a preview misses. other is the
// name of the file the form asks for.
func previewProblem(v form.Values, other string) error {
	switch {
	case v[fieldOther] == "":
		return errors.Errorf("the %s is needed", other)
	case v[fieldProfile] == "":
		return errors.New("the CA configuration has no certificate profile to choose")
	case v[fieldSigned] == signedCA && v[fieldIssuerCSR] == "":
		return errors.New("a CA signs: the CSR profile of that CA is needed")
	}
	return nil
}

// duration writes a time as a profile has it: 720h, not 720h0m0s.
func duration(d time.Duration) string {
	if d == 0 {
		return ""
	}
	text := d.String()
	if strings.HasSuffix(text, "m0s") {
		text = strings.TrimSuffix(text, "0s")
	}
	if strings.HasSuffix(text, "h0m") {
		text = strings.TrimSuffix(text, "0m")
	}
	return text
}

// editFields opens the form of the fields of the file.
func (m Model) editFields() (Model, tea.Cmd) {
	if m.kind == filekind.CAConfig {
		report := m.checked.ca
		if report == nil || len(report.Profiles) == 0 {
			return m, kit.Notify(noProfilesText)
		}
		if len(report.Profiles) == 1 {
			return m.caForm(report.Profiles[0].Name)
		}
		m.names = nil
		for _, profile := range report.Profiles {
			m.names = append(m.names, profile.Name)
		}
		m.choice = min(m.choice, len(m.names)-1)
		m.stage = stageProfile
		return m, nil
	}

	report := m.checked.csr
	if report == nil || report.Request == nil {
		return m, kit.Notify(noRequestText)
	}
	req := report.Request
	values := form.Values{
		fieldCN:  req.CommonName,
		fieldSAN: strings.Join(req.SAN, listSeparator),
	}
	if len(req.Names) > 0 {
		name := req.Names[0]
		values[fieldCountry] = name.Country
		values[fieldState] = name.Province
		values[fieldLocal] = name.Locality
		values[fieldOrg] = name.Organization
		values[fieldUnit] = name.OrganizationalUnit
	}
	if key := req.KeyRequest; key != nil {
		values[fieldAlgo] = key.Algo()
		values[fieldLabel] = key.Label()
		if key.Size() != 0 {
			values[fieldSize] = strconv.Itoa(key.Size())
		}
	}
	text := func(key, title, hint string) form.Field {
		return form.Field{
			Key:   key,
			Title: title,
			Hint:  hint,
			Value: values[key],
		}
	}
	size := text(fieldSize, "Key size", "RSA: bits. ECDSA: 256, 384 or 521. ML-DSA: 44, 65 or 87")
	size.Validate = number
	spec := form.Spec{
		ID:     csrFormID,
		Title:  "CSR profile",
		Action: "change the profile; nothing is written before it is saved",
		Pages: []form.Page{
			{
				Title: "Subject",
				Fields: []form.Field{
					text(fieldCN, "Common name", ""),
					text(fieldCountry, "Country (c)", "of the first entry of names"),
					text(fieldState, "State or province (st)", ""),
					text(fieldLocal, "Locality (l)", ""),
					text(fieldOrg, "Organization (o)", ""),
					text(fieldUnit, "Organizational unit (ou)", ""),
				},
			},
			{
				Title: "Names and key",
				Fields: []form.Field{
					text(fieldSAN, "Subject alternative names", "DNS names, IP addresses, email addresses, URIs, with commas between them"),
					text(fieldAlgo, "Key algorithm", "RSA, ECDSA or ML-DSA; nothing for ECDSA P-256"),
					size,
					text(fieldLabel, "Key label", "a * at its end is replaced by a time stamp"),
				},
			},
		},
	}
	return m.ask(spec, values)
}

// caForm opens the form of a certificate profile of the CA configuration.
func (m Model) caForm(name string) (Model, tea.Cmd) {
	info, ok := m.checked.ca.Profile(name)
	if !ok {
		return m, nil
	}
	p := info.Profile
	values := form.Values{
		fieldIssuer:      p.IssuerLabel,
		fieldDescription: p.Description,
		fieldExpiry:      duration(p.Expiry.TimeDuration()),
		fieldBackdate:    duration(p.Backdate.TimeDuration()),
		fieldUsages:      strings.Join(p.Usage, listSeparator),
		fieldIsCA:        no,
		fieldKeyAlgos:    strings.Join(p.AllowedKeyAlgorithms, listSeparator),
	}
	if p.CAConstraint.IsCA {
		values[fieldIsCA] = yes
		values[fieldPathLen] = strconv.Itoa(p.CAConstraint.MaxPathLen)
	}
	text := func(key, title, hint string) form.Field {
		return form.Field{
			Key:   key,
			Title: title,
			Hint:  hint,
			Value: values[key],
		}
	}
	pathLen := text(fieldPathLen, "Path length", "how many CAs may follow this one: 0 for none, -1 for no limit")
	pathLen.Validate = pathLength
	spec := form.Spec{
		ID:     caFormID,
		Title:  "Certificate profile " + name,
		Action: "change the profile; nothing is written before it is saved",
		Pages: []form.Page{
			{
				Title: "The certificate",
				Fields: []form.Field{
					text(fieldDescription, "Description", ""),
					text(fieldExpiry, "Expiry", "how long the certificate is valid: 8760h"),
					text(fieldBackdate, "Backdate", "how far before now its validity starts: 30m"),
					text(fieldUsages, "Usages", "with commas between them: cert sign, crl sign, signing, server auth"),
				},
			},
			{
				Title: "The CA",
				Fields: []form.Field{
					{
						Key:   fieldIsCA,
						Title: "The certificate of a CA",
						Kind:  form.Choice,
						Value: values[fieldIsCA],
						Options: func(form.Values) []form.Option {
							return []form.Option{{Value: no}, {Value: yes}}
						},
					},
					pathLen,
					text(fieldIssuer, "Issuer label", "the issuer that signs with this profile"),
					text(fieldKeyAlgos, "Allowed key algorithms", "rsa, ecdsa, ml-dsa; nothing allows every one"),
				},
			},
		},
	}
	m.profile = name
	return m.ask(spec, values)
}

// ask shows a form.
func (m Model) ask(spec form.Spec, values form.Values) (Model, tea.Cmd) {
	m.form = form.New(m.theme, spec, m.width, m.height)
	m.formID, m.fields = spec.ID, values
	m.stage = stageForm
	return m, m.form.Init()
}

// recent returns the file of a kind that was chosen or used last.
func (m Model) recent(kind state.Kind) string {
	if path := m.store.Selected(kind); path != "" {
		return path
	}
	if list := m.store.Recent(kind); len(list) > 0 {
		return list[0]
	}
	return ""
}

// askPreview opens the form of a preview: the other file, the certificate
// profile, and who signs.
func (m Model) askPreview() (Model, tea.Cmd) {
	other, otherTitle, otherKind := filekind.CAConfig, "CA configuration", state.KindCAConfig
	var known []string
	if m.kind == filekind.CAConfig {
		other, otherTitle, otherKind = filekind.CSRProfile, "CSR profile", state.KindCSRProfile
		if m.checked.ca != nil {
			for _, profile := range m.checked.ca.Profiles {
				known = append(known, profile.Name)
			}
		}
	}
	isCA := m.kind == filekind.CAConfig
	dir := m.browser.Dir()
	browse := func(title string, kind filekind.Kind) func(form.Values) kit.BrowserOptions {
		return func(form.Values) kit.BrowserOptions {
			return kit.BrowserOptions{
				Title:    title,
				Dir:      dir,
				Describe: only(kind),
			}
		}
	}
	// the certificate profiles of the CA configuration: the open file as
	// it is in memory, or the file the form names
	profiles := func(values form.Values) []form.Option {
		names := known
		if !isCA {
			names = nil
			if report, err := pkiconf.LintCAConfig(values[fieldOther], pkiconf.CAOptions{}); err == nil {
				for _, profile := range report.Profiles {
					names = append(names, profile.Name)
				}
			}
		}
		options := make([]form.Option, len(names))
		for i, name := range names {
			options[i] = form.Option{Value: name}
		}
		return options
	}
	values := form.Values{
		fieldOther:  m.recent(otherKind),
		fieldSigned: signedSelf,
	}
	spec := form.Spec{
		ID:     previewID,
		Title:  "Preview the certificate",
		Action: "issue the certificate in memory: no key of a provider signs, and nothing is written",
		Validate: func(v form.Values) error {
			return previewProblem(v, otherTitle)
		},
		Pages: []form.Page{
			{
				Title: "The certificate",
				Fields: []form.Field{
					{
						Key:    fieldOther,
						Title:  otherTitle,
						Kind:   form.File,
						Value:  values[fieldOther],
						Browse: browse("Pick the "+otherTitle, other),
					},
					{
						Key:     fieldProfile,
						Title:   "Certificate profile",
						Kind:    form.Choice,
						Options: profiles,
						Rows:    6,
					},
					{
						Key:   fieldNames,
						Title: "Names of the signature",
						Hint:  "in place of the names of the CSR profile; nothing takes those",
					},
				},
			},
			{
				Title: "Who signs",
				Fields: []form.Field{
					{
						Key:   fieldSigned,
						Title: "Signed",
						Kind:  form.Choice,
						Value: signedSelf,
						Options: func(form.Values) []form.Option {
							return []form.Option{
								{Value: signedSelf, Label: "by its own key: a root"},
								{Value: signedCA, Label: "by a CA the preview makes"},
							}
						},
					},
					{
						Key:    fieldIssuerCSR,
						Title:  "CSR profile of the CA",
						Hint:   "only when a CA signs",
						Kind:   form.File,
						Browse: browse("Pick the CSR profile of the CA", filekind.CSRProfile),
					},
					{
						Key:     fieldIssuerProfile,
						Title:   "Certificate profile of the CA",
						Hint:    "only when a CA signs",
						Kind:    form.Choice,
						Options: profiles,
						Rows:    6,
					},
				},
			},
		},
	}
	return m.ask(spec, values)
}

// submitted takes the values of a form that was confirmed.
func (m Model) submitted(values form.Values) (Model, tea.Cmd) {
	id, before := m.formID, m.fields
	m.form, m.fields, m.stage = form.Model{}, nil, stageFile
	if id == previewID {
		return m.startPreview(values)
	}

	places := csrPlaces
	if id == caFormID {
		places = caPlaces(m.profile)
	}
	edits, err := changes(before, values, places)
	if err != nil {
		return m, kit.NotifyError(err)
	}
	if len(edits) == 0 {
		return m, kit.Notify(notChangedText)
	}
	m.seq++
	m.reading = true
	seq, path, kind, content, use := m.seq, m.path, m.kind, m.content, m.use
	return m, func() tea.Msg {
		edited, err := pkiconf.EditFile(path, content, edits...)
		if err != nil {
			return editedMsg{seq: seq, err: err}
		}
		return editedMsg{
			seq:     seq,
			edited:  edited,
			checked: check(path, kind, edited.Content, use),
		}
	}
}

// startPreview starts the preview of the open file, as it is in memory,
// with the other file of the form.
func (m Model) startPreview(values form.Values) (Model, tea.Cmd) {
	open := pkiconf.ProfileSource{
		Path: m.path,
		Data: m.content,
	}
	other := pkiconf.ProfileSource{Path: values[fieldOther]}
	plan := pkiconf.PreviewPlan{
		CSRProfile: open,
		CAConfig:   other,
		Profile:    values[fieldProfile],
		SAN:        items(values[fieldNames]),
	}
	if m.kind == filekind.CAConfig {
		plan.CSRProfile, plan.CAConfig = other, open
	}
	if values[fieldSigned] == signedCA {
		plan.IssuerCSRProfile = pkiconf.ProfileSource{Path: values[fieldIssuerCSR]}
		plan.IssuerProfile = values[fieldIssuerProfile]
	}
	// the files of the form are remembered, the open one is already
	m.store.Use(state.KindCSRProfile, plan.CSRProfile.Path)
	m.store.Use(state.KindCAConfig, plan.CAConfig.Path)

	m.seq++
	m.busy = opPreview
	seq, runner := m.seq, m.runner
	return m, tea.Batch(m.save, kit.StartOperation(kit.Operation{
		Title: opPreview,
		Run: func(ctx context.Context) tea.Msg {
			res, err := pkiconf.PreviewProfiles(ctx, plan, time.Now())
			msg := previewedMsg{seq: seq, err: err}
			if res != nil {
				msg.findings = res.Findings
			}
			if err != nil {
				return msg
			}
			// the text of the certificate, as Inspect shows one
			shown, err := runner.Inspect(ctx, &ops.InspectRequest{
				In:         ops.Input{Text: string(res.Certificate.PEM)},
				Extensions: true,
			})
			if err != nil {
				msg.err = err
				return msg
			}
			msg.text = shown.Text()
			return msg
		},
		Failed: func(err error) tea.Msg {
			return previewedMsg{seq: seq, err: err}
		},
	}))
}

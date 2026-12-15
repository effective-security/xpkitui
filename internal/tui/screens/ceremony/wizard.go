package ceremony

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/findings"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// wizardTitle is the name of the wizard.
const wizardTitle = "New plan"

// The keys of the values of the form of the wizard.
// descriptionText starts the hint of the description, before what an empty
// one is.
const descriptionText = "One line about the ceremony. Empty: "

const (
	fieldFolder       = "folder"
	fieldName         = "name"
	fieldDescription  = "description"
	fieldPrefix       = "prefix"
	fieldOrganization = "organization"
	fieldCountry      = "country"
	fieldWhere        = "where"
	fieldCrypto       = "crypto"
	fieldIssuerCert   = "issuer_cert"
	fieldIssuerKey    = "issuer_key"
	fieldIssuerConfig = "issuer_config"
	fieldProfile      = "profile"
	fieldCSR          = "csr"

	// the values of a CA, after its number: ca0_algo
	partCommonName = "cn"
	partAlgo       = "algo"
	partSize       = "size"
	partProvider   = "provider"
	partLabel      = "label"
	partValidity   = "validity"
)

// The options of where the keys of a plan are.
const (
	whereFile   = "file"
	whereMemory = provider.InMemory
)

// The units of a validity, besides those of time.ParseDuration: a year is
// 8760 hours, as in the profiles of a template, and a day 24.
const (
	unitYear = "y"
	unitDay  = "d"
	year     = 8760 * time.Hour
	day      = 24 * time.Hour
)

// The parts of a page of the draft.
const (
	// fileIndent is put before each line of a file of the draft.
	fileIndent = "     "
	// draftPage is how far pgup and pgdn move the review of a draft.
	draftPage = 10
)

// wizard is the state of the new plan.
type wizard struct {
	// cursor is the template under the cursor of the list, and info the
	// template that was chosen.
	cursor int
	info   plan.TemplateInfo
	// answers are the values of the form, kept to show it again.
	answers form.Values
	// draft is the new plan before it is written, and scroll the first
	// line of its review that is shown.
	draft  *plan.Draft
	scroll int
}

// draftMsg is the draft of a new plan.
type draftMsg struct {
	seq   int
	draft *plan.Draft
	err   error
}

// writtenMsg is the result of writing a new plan.
type writtenMsg struct {
	seq  int
	path string
	err  error
}

// caField is the key of a value of the CA at index i of the template.
func caField(i int, part string) string {
	return fmt.Sprintf("ca%d_%s", i, part)
}

// startWizard shows the templates.
func (m Model) startWizard() (Model, tea.Cmd) {
	m.stage = stageTemplate
	m.wizard = wizard{cursor: m.wizard.cursor}
	return m, nil
}

// templateKey handles a key of the list of templates.
func (m Model) templateKey(press tea.KeyPressMsg) (Model, tea.Cmd) {
	templates := plan.Templates()
	switch {
	case key.Matches(press, backKey):
		m.stage = stageStart
	case press.String() == "up":
		m.wizard.cursor = max(m.wizard.cursor-1, 0)
	case press.String() == "down":
		m.wizard.cursor = min(m.wizard.cursor+1, len(templates)-1)
	case key.Matches(press, chooseKey):
		m.wizard.info = templates[m.wizard.cursor]
		return m.editWizard(nil)
	}
	return m, nil
}

// editWizard shows the form of the template that was chosen, with the
// answers of the form before when the operator came back to it.
func (m Model) editWizard(answers form.Values) (Model, tea.Cmd) {
	m.wizard.answers, m.wizard.draft, m.wizard.scroll = nil, nil, 0
	m.form = m.wizardForm(answers)
	m.stage = stageForm
	return m, m.form.Init()
}

// fixed returns the options of a choice that does not depend on a value.
func fixed(options ...form.Option) func(form.Values) []form.Option {
	return func(form.Values) []form.Option { return options }
}

// sizeName is a size of a key as the list of sizes shows it.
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

// formatValidity writes a validity as the form takes it: in years or
// days when it is a whole number of them.
func formatValidity(d time.Duration) string {
	switch {
	case d <= 0:
		return ""
	case d%year == 0:
		return strconv.FormatInt(int64(d/year), 10) + unitYear
	case d%day == 0:
		return strconv.FormatInt(int64(d/day), 10) + unitDay
	}
	return strconv.FormatInt(int64(d/time.Hour), 10) + "h"
}

// parseValidity reads a validity: "20y", "90d", or a duration of Go in
// hours, "43800h".
func parseValidity(text string) (time.Duration, error) {
	text = strings.TrimSpace(text)
	for _, unit := range []struct {
		suffix string
		length time.Duration
	}{
		{unitYear, year},
		{unitDay, day},
	} {
		if number, ok := strings.CutSuffix(text, unit.suffix); ok {
			n, err := strconv.Atoi(number)
			if err != nil || n <= 0 || n > 100*int(year/unit.length) {
				return 0, errors.Newf("a validity is a number of years (20y), days (90d) or hours (43800h): %q", text)
			}
			return time.Duration(n) * unit.length, nil
		}
	}
	d, err := time.ParseDuration(text)
	if err != nil || d <= 0 {
		return 0, errors.Newf("a validity is a number of years (20y), days (90d) or hours (43800h): %q", text)
	}
	return d, nil
}

// only returns the function a browser of a field looks at a file with:
// the file is picked when it is of one of the kinds.
func only(kinds ...filekind.Kind) func(path string) kit.FileInfo {
	return func(path string) kit.FileInfo {
		info := filekind.Describe(path)
		wanted := false
		for _, k := range kinds {
			wanted = wanted || info.Kind == k
		}
		return kit.FileInfo{
			ID:      string(info.Kind),
			Kind:    info.Kind.String(),
			Summary: info.Summary,
			Wanted:  wanted,
		}
	}
}

// wizardForm returns the form of the template that was chosen. answers
// has the values to start with.
func (m Model) wizardForm(answers form.Values) form.Model {
	info := m.wizard.info
	defaults, _ := plan.NewPlan(info.Template)
	var inUse string
	if current := m.store.Selected(state.KindCrypto); current != "" {
		inUse = filepath.Dir(current)
	}
	planFolder := cmp.Or(m.base, m.store.Folder(state.KindPlan), m.store.Folder(state.KindFolder))
	filesFolder := cmp.Or(m.base, inUse, m.store.Folder(state.KindCrypto), planFolder)
	value := func(name, initial string) string {
		if v, ok := answers[name]; ok {
			return v
		}
		return initial
	}
	browse := func(title, dir string, kinds ...filekind.Kind) func(form.Values) kit.BrowserOptions {
		return func(form.Values) kit.BrowserOptions {
			return kit.BrowserOptions{
				Title:    title,
				Dir:      dir,
				Describe: only(kinds...),
			}
		}
	}
	whereDefault := whereFile
	if m.store.Selected(state.KindCrypto) == "" {
		whereDefault = whereMemory
	}
	descriptionHint := descriptionText + "what the template makes, of the organization."
	switch {
	case info.Example:
		descriptionHint = descriptionText + "the one of the example."
	case info.Sign:
		descriptionHint = descriptionText + "the request, and the CA that signs it."
	}

	pages := []form.Page{
		{
			Title: info.Title + ": the plan",
			Fields: []form.Field{
				{
					Key:   fieldFolder,
					Title: "Folder",
					Hint:  "The plan gets a new folder in it, with the name of the plan.",
					Kind:  form.Folder,
					Value: value(fieldFolder, planFolder),
					Browse: func(form.Values) kit.BrowserOptions {
						return kit.BrowserOptions{
							Title: "Pick the folder the plan is made in",
							Dir:   planFolder,
						}
					},
				},
				{
					Key:   fieldName,
					Title: "Name",
					Hint:  "A part of the names of the folders of its sessions: letters, digits, _ and -.",
					Value: value(fieldName, ""),
				},
				{
					Key:   fieldDescription,
					Title: "Description",
					Hint:  descriptionHint,
					Value: value(fieldDescription, ""),
				},
				{
					Key:   fieldPrefix,
					Title: "Prefix of the files",
					Hint:  "Starts the names of the files a session writes. Empty: the name and _.",
					Value: value(fieldPrefix, ""),
				},
			},
		},
		{
			Title: info.Title + ": the subject of every CA",
			Fields: []form.Field{
				{
					Key:   fieldOrganization,
					Title: "Organization",
					Value: value(fieldOrganization, ""),
				},
				{
					Key:   fieldCountry,
					Title: "Country",
					Hint:  "Two capital letters, as US. May be empty.",
					Value: value(fieldCountry, ""),
				},
			},
		},
		{
			Title: info.Title + ": where the keys are",
			Fields: []form.Field{
				{
					Key:   fieldWhere,
					Title: "Keys",
					Kind:  form.Choice,
					Value: value(fieldWhere, whereDefault),
					Options: fixed(
						form.Option{Value: whereFile, Label: "In the providers of a configuration"},
						form.Option{Value: whereMemory, Label: "In the memory of this program: to try a plan"},
					),
				},
				{
					Key:   fieldCrypto,
					Title: "Configuration",
					Hint:  "A crypto or a token configuration made in Providers. It is copied into the plan, with the token configurations it names. Not used for keys in memory.",
					Kind:  form.File,
					Value: value(fieldCrypto, m.store.Selected(state.KindCrypto)),
					Browse: browse("Pick the configuration of the providers", filesFolder,
						filekind.Crypto, filekind.Token),
				},
			},
		},
	}

	without := func(keys ...string) {
		for i := range pages {
			pages[i].Fields = slices.DeleteFunc(pages[i].Fields, func(f form.Field) bool {
				return slices.Contains(keys, f.Key)
			})
		}
		pages = slices.DeleteFunc(pages, func(p form.Page) bool { return len(p.Fields) == 0 })
	}
	if info.Sign {
		// the subject and the key are those of the request
		without(fieldOrganization, fieldCountry)
		pages = append(pages, form.Page{
			Title: info.Title + ": the request",
			Fields: []form.Field{
				{
					Key:    fieldCSR,
					Title:  "Request",
					Hint:   "The certificate request of the other machine, in PEM. It is copied into the plan.",
					Kind:   form.File,
					Value:  value(fieldCSR, ""),
					Browse: browse("Pick the certificate request to sign", filesFolder, filekind.Request),
				},
			},
		})
	}
	if info.Example {
		// the example has its own prefix, subjects and keys: the plan,
		// where the keys are, and the provider of each key
		without(fieldPrefix, fieldOrganization, fieldCountry)
		pages = append(pages, m.exampleProviders(info, defaults, value))
		return m.wizardSpec(info, pages)
	}

	for i, ca := range info.CAs {
		var start plan.NewCA
		if defaults != nil && i < len(defaults.CAs) {
			start = defaults.CAs[i]
		}
		algos := make([]form.Option, len(ops.KeyTypes))
		for j, algo := range ops.KeyTypes {
			algos[j] = form.Option{Value: algo}
		}
		algoKey := caField(i, partAlgo)
		// the review lists the values of every CA: each says whose it is
		named := func(what string) string { return ca.Title + ": " + what }
		fields := []form.Field{
			{
				Key:   caField(i, partCommonName),
				Title: named("common name"),
				Hint:  "Empty: the organization and \"" + ca.Title + "\".",
				Value: value(caField(i, partCommonName), ""),
			},
			{
				Key:     algoKey,
				Title:   named("key algorithm"),
				Kind:    form.Choice,
				Value:   value(algoKey, start.KeyAlgo),
				Options: fixed(algos...),
			},
			{
				Key:   caField(i, partSize),
				Title: named("key size"),
				Kind:  form.Choice,
				Value: value(caField(i, partSize), strconv.Itoa(start.KeySize)),
				Options: func(values form.Values) []form.Option {
					var out []form.Option
					for _, size := range ops.KeySizes(values[algoKey]) {
						out = append(out, form.Option{
							Value: strconv.Itoa(size),
							Label: sizeName(values[algoKey], size),
						})
					}
					return out
				},
			},
			{
				Key:   caField(i, partProvider),
				Title: named("provider"),
				Hint:  "default, or a provider of the configuration: its manufacturer, or manufacturer/model.",
				Value: value(caField(i, partProvider), start.Provider),
			},
			{
				Key:   caField(i, partLabel),
				Title: named("key label"),
				Hint:  "Empty: the name of the plan, _" + ca.ID + " and *, which a session replaces by a time stamp and a random part.",
				Value: value(caField(i, partLabel), ""),
			},
		}
		if ca.Signed {
			fields = append(fields, form.Field{
				Key:   caField(i, partValidity),
				Title: named("validity"),
				Hint:  "Of its certificate: years (20y), days (90d) or hours (43800h). Shorter than the CA that signs it.",
				Value: value(caField(i, partValidity), formatValidity(start.Expiry)),
				Validate: func(text string) error {
					_, err := parseValidity(text)
					return err
				},
			})
		}
		what := ca.Title
		if !ca.Signed {
			what += ", signed outside the plan"
		}
		pages = append(pages, form.Page{
			Title:  info.Title + ": the " + what,
			Fields: fields,
		})
	}

	if info.ExistingIssuer {
		signs := form.Page{
			Title: info.Title + ": the CA that signs",
			Fields: []form.Field{
				{
					Key:    fieldIssuerCert,
					Title:  "Its certificate",
					Hint:   "In PEM. It is copied into the plan.",
					Kind:   form.File,
					Value:  value(fieldIssuerCert, ""),
					Browse: browse("Pick the certificate of the CA that signs", filesFolder, filekind.Certificate),
				},
				{
					Key:    fieldIssuerKey,
					Title:  "Its key reference",
					Hint:   "The file with the pkcs11: URI of its key. It is copied into the plan; one with a PIN is refused.",
					Kind:   form.File,
					Value:  value(fieldIssuerKey, ""),
					Browse: browse("Pick the key reference of the CA that signs", filesFolder, filekind.KeyRef),
				},
			},
		}
		if info.Sign {
			signs.Fields = append(signs.Fields,
				form.Field{
					Key:    fieldIssuerConfig,
					Title:  "Its CA configuration",
					Hint:   "The certificate profiles it signs with, as ca-config.root.yaml of the plan of a root. It is copied into the plan.",
					Kind:   form.File,
					Value:  value(fieldIssuerConfig, ""),
					Browse: browse("Pick the CA configuration of the CA that signs", filesFolder, filekind.CAConfig),
				},
				form.Field{
					Key:   fieldProfile,
					Title: "Certificate profile",
					Hint:  "The profile of that configuration the certificate gets: L1_CA for a Level 1 CA, L2_CA for a Level 2 CA.",
					Value: value(fieldProfile, ""),
				},
			)
		}
		pages = append(pages, signs)
	}

	return m.wizardSpec(info, pages)
}

// exampleProviders is the page of the form of the example: the provider
// of the key of each CA. value returns the answer to start with.
func (m Model) exampleProviders(info plan.TemplateInfo, defaults *plan.NewPlanRequest, value func(name, initial string) string) form.Page {
	var fields []form.Field
	for i, ca := range info.CAs {
		start := plan.ProviderDefault
		if defaults != nil && i < len(defaults.CAs) {
			start = defaults.CAs[i].Provider
		}
		field := form.Field{
			Key:   caField(i, partProvider),
			Title: ca.Title + ": provider",
			Value: value(caField(i, partProvider), start),
		}
		if i == 0 {
			field.Hint = "default, or a provider of the configuration: its manufacturer, or manufacturer/model. " +
				"Use default for in-memory keys. The development plan uses AWSKMS/kms1 for Root and L1, AWSKMS/kms2 for L2."
		}
		fields = append(fields, field)
	}
	return form.Page{
		Title:  info.Title + ": the provider of each key",
		Fields: fields,
	}
}

// wizardSpec returns the form of the wizard with its pages.
func (m Model) wizardSpec(info plan.TemplateInfo, pages []form.Page) form.Model {
	return form.New(m.theme, form.Spec{
		ID:    wizardID,
		Title: wizardTitle + ": " + info.Title,
		Pages: pages,
		Validate: func(values form.Values) error {
			req, err := planRequest(info, values)
			if err != nil {
				return err
			}
			return req.Validate()
		},
		Writes: func(values form.Values) []string {
			if values[fieldFolder] == "" || values[fieldName] == "" {
				return nil
			}
			return []string{filepath.Join(values[fieldFolder], values[fieldName])}
		},
		Action: "check the plan",
	}, m.width, m.height)
}

// planRequest turns the values of the form into the request of a new plan
// of the template.
func planRequest(info plan.TemplateInfo, values form.Values) (*plan.NewPlanRequest, error) {
	req, err := plan.NewPlan(info.Template)
	if err != nil {
		return nil, err
	}
	req.Folder = values[fieldFolder]
	req.Name = values[fieldName]
	req.Description = values[fieldDescription]
	req.Prefix = values[fieldPrefix]
	req.Organization = values[fieldOrganization]
	req.Country = values[fieldCountry]
	req.Crypto = provider.InMemory
	if values[fieldWhere] != whereMemory {
		req.Crypto = values[fieldCrypto]
	}
	if info.Example {
		// the example takes no prefix, subject or key: they are its own,
		// and the request refuses them
		for i := range req.CAs {
			req.CAs[i].Provider = values[caField(i, partProvider)]
		}
		return req, nil
	}
	for i, ca := range info.CAs {
		if i >= len(req.CAs) {
			break
		}
		c := &req.CAs[i]
		c.CommonName = values[caField(i, partCommonName)]
		c.KeyAlgo = values[caField(i, partAlgo)]
		size, err := strconv.Atoi(values[caField(i, partSize)])
		if err != nil {
			return nil, errors.Newf("the key size of the %s is a number", ca.Title)
		}
		c.KeySize = size
		c.Provider = values[caField(i, partProvider)]
		c.KeyLabel = values[caField(i, partLabel)]
		c.Expiry = 0
		if ca.Signed {
			if c.Expiry, err = parseValidity(values[caField(i, partValidity)]); err != nil {
				return nil, errors.Wrapf(err, "the validity of the %s", ca.Title)
			}
		}
	}
	if info.ExistingIssuer {
		req.IssuerCert = values[fieldIssuerCert]
		req.IssuerKey = values[fieldIssuerKey]
	}
	if info.Sign {
		req.CSR = values[fieldCSR]
		req.IssuerConfig = values[fieldIssuerConfig]
		req.Profile = values[fieldProfile]
	}
	return req, nil
}

// submitted takes the values of the form: the plan is made and checked,
// which reads the files it copies, in a command. Nothing is written.
func (m Model) submitted(values form.Values) (Model, tea.Cmd) {
	req, err := planRequest(m.wizard.info, values)
	if err != nil {
		// the form refuses such values: this is not reached by its keys
		m, cmd := m.editWizard(values)
		return m, tea.Batch(cmd, kit.NotifyError(err))
	}
	m.form = form.Model{}
	m.stage = stageDraft
	m.wizard.answers, m.wizard.draft, m.wizard.scroll = values, nil, 0
	m.seq++
	m.reading = true
	seq, opts := m.seq, m.lintOptions()
	return m, func() tea.Msg {
		draft, err := plan.NewDraft(req, opts)
		return draftMsg{seq: seq, draft: draft, err: err}
	}
}

// drafted takes the draft of the plan. A request no plan is made of
// leads back to the form.
func (m Model) drafted(msg draftMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq || m.stage != stageDraft {
		return m, nil
	}
	m.reading = false
	if msg.err != nil {
		m, cmd := m.editWizard(m.wizard.answers)
		return m, tea.Batch(cmd, kit.NotifyError(msg.err))
	}
	m.wizard.draft = msg.draft
	return m, nil
}

// draftKey handles a key of the review of a new plan.
func (m Model) draftKey(press tea.KeyPressMsg) (Model, tea.Cmd) {
	draft := m.wizard.draft
	if draft == nil {
		return m, nil
	}
	switch {
	case key.Matches(press, backKey):
		return m.editWizard(m.wizard.answers)
	case key.Matches(press, writeKey):
		if draft.Report.BlocksRehearsal() {
			return m, nil
		}
		m.seq++
		m.reading = true
		seq := m.seq
		return m, func() tea.Msg {
			path, err := draft.Save()
			return writtenMsg{seq: seq, path: path, err: err}
		}
	}
	bottom := max(len(m.draftLines(m.width))-m.height, 0)
	switch press.String() {
	case "up":
		m.wizard.scroll = max(m.wizard.scroll-1, 0)
	case "down":
		m.wizard.scroll = min(m.wizard.scroll+1, bottom)
	case "pgup":
		m.wizard.scroll = max(m.wizard.scroll-draftPage, 0)
	case "pgdown":
		m.wizard.scroll = min(m.wizard.scroll+draftPage, bottom)
	}
	return m, nil
}

// written takes the result of writing a plan: the plan is opened and is
// the plan in use. After an error the form is shown again: what is on the
// disk may not be what the draft was made of.
func (m Model) written(msg writtenMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq || m.stage != stageDraft {
		return m, nil
	}
	m.reading = false
	if msg.err != nil {
		m, cmd := m.editWizard(m.wizard.answers)
		return m, tea.Batch(cmd, kit.NotifyError(msg.err))
	}
	dir := filepath.Dir(msg.path)
	m.wizard = wizard{cursor: m.wizard.cursor}
	// the plan is read as one that was opened: from the start page
	m.stage = stageStart
	m, cmd := m.lint(msg.path)
	return m, tea.Batch(cmd, kit.Notify("Saved the plan "+kit.SanitizeLine(filepath.Base(dir))+": it is the plan in use."))
}

// templateLines is the list of the templates.
func (m Model) templateLines(width int) []string {
	lines := []string{
		"",
		" " + m.theme.Title.Render(wizardTitle),
		"",
		" Which hierarchy is the plan for?",
		"",
	}
	table := kit.Table{
		Theme: m.theme,
		Columns: []kit.Column{
			{Title: "Template"},
		},
		Cursor: m.wizard.cursor,
	}
	templates := plan.Templates()
	for _, t := range templates {
		table.Rows = append(table.Rows, []string{t.Title})
	}
	lines = append(lines, strings.Split(table.View(width, len(templates)+1), "\n")...)
	lines = append(lines, "")
	// what the template under the cursor makes, whole
	chosen := templates[m.wizard.cursor]
	for line := range strings.SplitSeq(ansi.Wrap(chosen.Description, max(width-findings.Indent-1, 1), ""), "\n") {
		lines = append(lines, strings.Repeat(" ", findings.Indent)+line)
	}
	lines = append(lines, "")
	return append(lines, m.theme.HintLines(
		m.theme.Key.Render("enter")+" chooses. The wizard asks for the names, the keys and where they are, shows the files of the plan and their check, "+
			"and writes nothing before you say so. It writes no configuration of a provider: that is made in Providers. "+
			m.theme.Key.Render("i")+" says what each field of a plan is.", width)...)
}

// fileText draws the lines of a file of a draft. The text is of the
// answers and of copied files: it is sanitized, and a line that is too
// long goes on in the next, so that the review hides nothing of what is
// written.
func fileText(text string, width int) []string {
	var lines []string
	room := max(width-len(fileIndent)-1, 1)
	for line := range strings.SplitSeq(strings.TrimRight(text, "\n"), "\n") {
		// at a space where there is one, and in a word that is longer
		// than the line
		for part := range strings.SplitSeq(ansi.Wrap(kit.SanitizeLine(line), room, ""), "\n") {
			lines = append(lines, fileIndent+part)
		}
	}
	return lines
}

// draftLines are the lines of the review of a new plan: its folder, its
// files and their check.
func (m Model) draftLines(width int) []string {
	lines := []string{
		"",
		" " + m.theme.Title.Render(wizardTitle+": review"),
		"",
	}
	draft := m.wizard.draft
	if draft == nil {
		return append(lines, " "+m.theme.Muted.Render("Making the plan and checking it..."))
	}
	lines = append(lines, m.theme.ValueLine("Folder", draft.Dir, labelWidth, width))
	lines = append(lines, m.labeled("", m.theme.OK.Render("a new folder, with mode 0700; its files get mode 0600")), "")
	for _, f := range draft.Files {
		lines = append(lines, m.theme.ValueLine("File", f.Path, labelWidth, width))
		if f.Source != "" {
			lines = append(lines, m.theme.ValueLine("Copy of", f.Source, labelWidth, width))
		}
		// what is shown of a token configuration and a key reference has
		// no PIN
		lines = append(lines, fileText(string(f.Shown), width)...)
		lines = append(lines, "")
	}
	list := draft.Report.Findings
	lines = append(lines, " "+m.theme.Title.Render("Check")+"  "+findings.Summary(m.theme, list))
	lines = append(lines, findings.Lines(m.theme, list, width, placeIn(draft.Dir))...)
	lines = append(lines, "")
	switch {
	case draft.Report.BlocksRehearsal():
		return append(lines, m.theme.HintLines("A plan with an error that a rehearsal meets too is not written. "+m.theme.Key.Render("esc")+" goes back to the form.", width)...)
	case draft.Report.BlocksSession():
		return append(lines, m.theme.HintLines("Nothing was written yet. "+m.theme.Key.Render("enter")+" writes the plan; "+m.theme.Key.Render("esc")+" goes back to the form. "+
			"Its errors are about this machine: the plan is rehearsed here and run where its providers are.", width)...)
	}
	return append(lines, m.theme.HintLines("Nothing was written yet. "+m.theme.Key.Render("enter")+" writes the plan; "+m.theme.Key.Render("esc")+" goes back to the form.", width)...)
}

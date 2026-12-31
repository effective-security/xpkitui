package ceremony

import (
	"cmp"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/tui/findings"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

const (
	// labelWidth is the width of the names of the values of a head.
	labelWidth = 11
	// noDigestText is drawn in place of the digest of a plan that has
	// none.
	noDigestText = "none: a file of the plan is not read, is outside its folder, or has a PIN that is not taken out"
)

// row is an entry of a plan, as the list of the entries has it.
type row struct {
	// kind is the kind of the entry, id its ID.
	kind string
	id   string
	// where is the provider of a root or a request, the issuer of a
	// signing, the certificates of a bundle, the CA of a CRL.
	where string
	// request is the request a signing signs, and issuer the CA that
	// signs it.
	request string
	issuer  string
	// csrProfile is the CSR profile of a root or a request as the plan
	// names it, file its path, which Profiles opens, and use what its
	// certificate is for.
	csrProfile string
	file       string
	use        pkiconf.Use
	// profile is the certificate profile of a root or a signing, and line
	// its line in the CA configuration; 0 when it is not there.
	profile string
	line    int
	// last is the CRL a CRL follows, valid the time to its next update, and
	// revokes how many certificates it adds.
	last    string
	valid   string
	revokes int
}

// kindName is the kind of an entry as it is shown. The one of an earlier
// rehearsal is a text of a file.
func kindName(kind string) string {
	if kind == evidence.KindCRL {
		return "CRL"
	}
	return kit.SanitizeLine(kind)
}

// part is the table an entry is in, by the kind of its entries: the roots
// and the requests are in one.
func (r row) part() string {
	if r.kind == evidence.KindRoot {
		return evidence.KindRequest
	}
	return r.kind
}

// rowsOf returns the entries of a plan in the order of the plan file:
// the roots, the requests, the signings, the bundles, the CRLs.
func rowsOf(report *plan.Report) []row {
	if report == nil || report.Plan == nil {
		return nil
	}
	p, dir := report.Plan, filepath.Dir(report.Path)
	in := func(name string) string {
		switch {
		case name == "":
			return ""
		case filepath.IsAbs(name):
			return filepath.Clean(name)
		}
		return filepath.Join(dir, name)
	}
	var rows []row
	for _, r := range p.Roots {
		rows = append(rows, row{
			kind:       evidence.KindRoot,
			id:         r.ID,
			where:      r.Provider,
			csrProfile: r.CSRProfile,
			file:       in(r.CSRProfile),
			use:        report.RequestUse(r.ID),
			profile:    r.Profile,
			line:       report.ProfileLine(r.Profile),
		})
	}
	for _, r := range p.Requests {
		where := r.Provider
		if r.PlainKey {
			where = "key in plain"
		}
		rows = append(rows, row{
			kind:       evidence.KindRequest,
			id:         r.ID,
			where:      where,
			csrProfile: r.CSRProfile,
			file:       in(r.CSRProfile),
			use:        report.RequestUse(r.ID),
		})
	}
	for _, s := range p.Signings {
		where := "by " + s.Issuer.String()
		if s.CSR != "" {
			where += ", request " + s.CSR
		}
		rows = append(rows, row{
			kind:    evidence.KindSigning,
			id:      s.ID,
			where:   where,
			request: cmp.Or(s.CSR, "of "+s.ID),
			issuer:  s.Issuer.String(),
			profile: s.Profile,
			line:    report.ProfileLine(s.Profile),
		})
	}
	for _, b := range p.Bundles {
		rows = append(rows, row{
			kind:  evidence.KindBundle,
			id:    b.ID,
			where: strings.Join(b.Certs, ", "),
		})
	}
	for _, c := range p.CRLs {
		rows = append(rows, row{
			kind:    evidence.KindCRL,
			id:      c.ID,
			where:   "of " + c.Issuer.String(),
			issuer:  c.Issuer.String(),
			last:    cmp.Or(c.Last, "(none: the first)"),
			valid:   c.Valid,
			revokes: len(c.Revoke),
		})
	}
	return rows
}

// labeled draws the name of a value and, after it, a text of the program
// that is drawn already.
func (m Model) labeled(name, text string) string {
	return strings.Repeat(" ", findings.Indent) + m.theme.Label.Render(name) +
		strings.Repeat(" ", max(labelWidth-len(name), 1)) + text
}

// View draws the workspace.
func (m Model) View(width, height int) string {
	var lines []string
	switch m.stage {
	case stageForm:
		return m.form.View()
	case stageBrowse:
		wait := 0
		if m.reading {
			wait = 2
		}
		lines = strings.Split(m.browser.View(width, height-wait), "\n")
		if m.reading {
			lines = append(lines, "", " "+m.theme.Warn.Render("Reading the plan."))
		}
	case stageTemplate:
		lines = m.templateLines(width)
	case stageDraft:
		all := m.draftLines(width)
		top := max(min(m.wizard.scroll, len(all)-height), 0)
		lines = all[top:]
	case stagePlan:
		all, at := m.planLines(width)
		lines = window(all, at, height)
	case stageRehearsal:
		all, at, end := m.rehearsalLines(width)
		lines = previewWindow(all, at, end, height)
	case stagePlace:
		lines = m.placeLines(width)
	case stageSetup:
		all, at := m.setupLines(width)
		lines = window(all, at, height)
	case stageStep:
		lines = m.stepView(width, height)
	case stageResult:
		lines = m.resultView(width, height)
	case stageAbort, stageDestroy:
		all := m.promptLines(width)
		room := height
		if m.busy != "" {
			// the line of the operation that runs, under the page
			room -= 2
		}
		// the prompt is the last element: it stays on the screen
		lines = all[max(len(all)-max(room, 1), 0):]
	case stageSealed:
		lines, _ = kit.Scroll(m.sealedLines(width), m.start.scroll, height)
	case stageClose:
		lines, _ = kit.Scroll(m.closeLines(width), m.start.scroll, m.closeRoom(height))
	case stageVerified:
		lines, _ = kit.Scroll(m.verifiedLines(width), m.verification.scroll, height)
	case stageHelp:
		lines, _ = kit.Scroll(m.helpLines(width), m.planHelp.scroll, height)
	case stageSessions:
		all, at := m.sessionLines(width)
		lines = window(all, at, height)
	case stageChecks:
		all := m.checkLines(width)
		top := max(min(m.start.scroll, len(all)-height), 0)
		lines = all[top:min(len(all), top+height)]
	default:
		lines = m.startLines(width)
	}
	if m.reading && m.stage != stageBrowse {
		lines = append(lines, "", " "+m.theme.Muted.Render("Reading..."))
	}
	if m.busy != "" {
		before, after, cancel := strings.Cut(m.busy, " esc ")
		status := m.theme.Warn.Render(before)
		if cancel {
			status += " " + m.theme.Key.Render("esc") + " " + m.theme.Warn.Render(after)
		}
		lines = append(lines, "", " "+status)
	}
	return strings.Join(lines, "\n")
}

// maxFileColumn is the widest the column of the files of the entries is.
const maxFileColumn = 40

// below is the number of lines a window shows under the line of the
// cursor, so that a finding under it is seen whole.
const below = 4

// window returns the lines a body of the given height shows of a text:
// from its start, and further down only as far as the line at and the
// lines below it need.
func window(lines []string, at, height int) []string {
	if len(lines) <= height {
		return lines
	}
	top := max(min(at+below-height, len(lines)-height), 0)
	return lines[top : top+height]
}

// startLines is the start page: the plan in use and what can be done.
func (m Model) startLines(width int) []string {
	lines := []string{
		"",
		" " + m.theme.Title.Render(title),
		"",
		m.theme.ValueLine("Plan", m.inUse, labelWidth, width),
		"",
	}
	if m.inUse != "" {
		lines = append(lines, m.theme.Shortcut("enter", "Check selected plan and review its entries"))
	}
	return append(lines,
		m.theme.Shortcut("o", "Browse for a plan file"),
		m.theme.Shortcut("n", "Create a plan from a template"),
		m.theme.Shortcut("i", "Explore the fields of an example plan"),
		"",
		" Rehearse in memory before starting a request or signing session.",
		" A live session loads the providers named in the plan.",
	)
}

// providersText names the providers of a plan, as its crypto
// configuration has them.
func providersText(report *plan.Report) string {
	var names []string
	for _, p := range report.Providers {
		name := p.Ref.Manufacturer
		if p.Ref.Model != "" {
			name += "/" + p.Ref.Model
		}
		name += " (" + string(p.Type)
		if p.Default {
			name += ", default"
		}
		names = append(names, name+")")
	}
	return strings.Join(names, ", ")
}

// planHead is the head of an open plan: what it is, its files, its
// digest and the summary of its check.
func (m Model) planHead(width int) []string {
	report := m.report
	lines := []string{
		"",
		m.theme.ValueLine("Plan", report.Path, labelWidth, width),
	}
	if p := report.Plan; p != nil {
		lines = append(lines,
			m.theme.ValueLine("Name", p.Name, labelWidth, width),
			m.theme.ValueLine("About", p.Description, labelWidth, width),
			m.theme.ValueLine("Providers", p.Crypto, labelWidth, width),
		)
		if names := providersText(report); names != "" && p.Crypto != provider.InMemory {
			lines = append(lines, m.theme.ValueLine("", names, labelWidth, width))
		}
		lines = append(lines, m.theme.ValueLine("CA config", p.CAConfig, labelWidth, width))
	}
	if report.Digest == "" {
		lines = append(lines, m.labeled("Digest", m.theme.Muted.Render(noDigestText)))
	} else {
		lines = append(lines, m.theme.ValueLines("Digest", report.Digest, labelWidth, width)...)
	}
	check := findings.Summary(m.theme, report.Findings)
	switch {
	case report.BlocksRehearsal():
		check += "  " + m.theme.Error.Render("not rehearsed or run until the errors are put right")
	case report.BlocksSession():
		check += "  " + m.theme.Warn.Render("rehearsed, and not run on this machine")
	default:
		check += "  " + m.theme.OK.Render("ready to be rehearsed and run")
	}
	lines = append(lines, m.labeled("Check", check))
	if report.Plan != nil {
		lines = append(lines, m.labeled("Rehearsal", m.rehearsalState(m.found, m.findErr)))
	}
	return lines
}

// placeIn returns the place of a finding: its file relative to the
// folder of the plan, and its line.
func placeIn(dir string) func(f pkiconf.Finding) string {
	return func(f pkiconf.Finding) string {
		name := f.File
		if rel, err := filepath.Rel(dir, f.File); err == nil && filepath.IsLocal(rel) {
			name = filepath.ToSlash(rel)
		}
		if f.Line > 0 {
			name += ":" + strconv.Itoa(f.Line)
		}
		return name
	}
}

// group is the entries of a plan that are made in one place.
type group struct {
	title string
	// first is the row of its first entry.
	first int
	table kit.Table
}

// groups are the entries of the open plan by the session that runs them, and
// the bundles. A CSR profile says who a certificate is for and what its key
// is, and is of the request session; a certificate profile says what the
// issuer lets it be, and is of the signature: a root, which signs itself,
// has both.
func (m Model) groups() []group {
	var out []group
	// the rows are in the order of the plan: the entries of a table are next
	// to each other
	for first := 0; first < len(m.rows); {
		last, part := first, m.rows[first].part()
		for last < len(m.rows) && m.rows[last].part() == part {
			last++
		}
		rows := m.rows[first:last]
		table := kit.Table{
			Theme:  m.theme,
			Cursor: -1,
		}
		var title string
		switch part {
		case evidence.KindRequest:
			title = "Request session: creates the keys"
			// the file is what enter opens: it gets its room
			fileWidth := len("CSR profile")
			for _, r := range rows {
				fileWidth = max(fileWidth, min(len(r.csrProfile), maxFileColumn))
			}
			table.Columns = []kit.Column{
				{Title: "Kind", Width: 8},
				{Title: "ID", Width: 10},
				{Title: "Key in", Max: 30},
				{Title: "CSR profile", Width: fileWidth},
				{Title: "Cert profile", Width: 12},
			}
			for _, r := range rows {
				table.Rows = append(table.Rows, []string{r.kind, r.id, r.where, r.csrProfile, r.profile})
			}
		case evidence.KindCRL:
			title = "CRLs: the signing session signs them"
			table.Columns = []kit.Column{
				{Title: "ID", Width: 10},
				{Title: "CA", Max: 30},
				{Title: "Last CRL", Max: 30},
				{Title: "Valid", Width: 8},
				{Title: "Revokes", Width: 8},
			}
			for _, r := range rows {
				table.Rows = append(table.Rows, []string{r.id, r.issuer, r.last, r.valid, strconv.Itoa(r.revokes)})
			}
		case evidence.KindSigning:
			title = "Signing session: signs the requests"
			table.Columns = []kit.Column{
				{Title: "ID", Width: 10},
				{Title: "Request", Max: 30},
				{Title: "Signed by", Max: 30},
				{Title: "Cert profile", Width: 12},
			}
			for _, r := range rows {
				table.Rows = append(table.Rows, []string{r.id, r.request, r.issuer, r.profile})
			}
		default:
			title = "Bundles: files of certificates"
			table.Columns = []kit.Column{
				{Title: "ID", Width: 10},
				{Title: "Certificates"},
			}
			for _, r := range rows {
				table.Rows = append(table.Rows, []string{r.id, r.where})
			}
		}
		out = append(out, group{
			title: title,
			first: first,
			table: table,
		})
		first = last
	}
	return out
}

// planLines are the lines of an open plan, and the line the item under
// the cursor starts at.
func (m Model) planLines(width int) (lines []string, at int) {
	lines = m.planHead(width)
	for _, g := range m.groups() {
		lines = append(lines, "", " "+m.theme.Title.Render(g.title))
		if m.cursor >= g.first && m.cursor < g.first+len(g.table.Rows) {
			g.table.Cursor = m.cursor - g.first
			// the head of the table is a line before the rows
			at = len(lines) + 1 + g.table.Cursor
		}
		lines = append(lines, strings.Split(g.table.View(width, len(g.table.Rows)+1), "\n")...)
	}

	if list := m.variableLines(width); len(list) > 0 {
		if _, ok := m.variable(); ok {
			// after the empty line, the title and the head of the table
			at = len(lines) + 3 + m.cursor - len(m.rows)
		}
		lines = append(lines, list...)
	}
	lines = append(lines, "", " "+m.theme.Title.Render("Findings")+"  "+findings.Summary(m.theme, m.report.Findings))
	if len(m.report.Findings) == 0 {
		lines = append(lines, m.theme.HintLines("Nothing is wrong with the plan and the files it names.", width)...)
	}
	place := placeIn(filepath.Dir(m.report.Path))
	for i, f := range m.report.Findings {
		block := findings.Finding(m.theme, f, width, place)
		if m.firstFinding()+i == m.cursor {
			at = len(lines)
			if len(block) > 0 && strings.HasPrefix(block[0], "  ") {
				block[0] = " >" + block[0][2:]
			}
		}
		lines = append(lines, block...)
	}
	lines = append(lines, "")
	hint := m.planHint()
	if m.start.session != nil {
		hint += " " + m.theme.Key.Render("s") + " goes back to the session that is open."
	} else if m.report.Plan != nil && !m.report.BlocksSession() {
		hint += " " + m.theme.Key.Render("s") + " starts a request or a signing session."
	}
	return append(lines, m.theme.HintLines(hint, width)...), at
}

// variableLines are the variables of the files of the plan with the values
// the plan has; none for a plan without one.
func (m Model) variableLines(width int) []string {
	if len(m.report.Variables) == 0 {
		return nil
	}
	table := kit.Table{
		Theme: m.theme,
		Columns: []kit.Column{
			{Title: "Name", Max: 24},
			{Title: "Value", Max: 40},
			{Title: "File", Max: maxFileColumn},
		},
		Cursor: -1,
	}
	if _, ok := m.variable(); ok {
		table.Cursor = m.cursor - len(m.rows)
	}
	for _, v := range m.report.Variables {
		place := v.File
		if v.Line > 0 {
			place += ":" + strconv.Itoa(v.Line)
		}
		table.Rows = append(table.Rows, []string{v.Name, v.Value, place})
	}
	lines := []string{"", " " + m.theme.Title.Render("Variables: their values are in the plan and its digest")}
	return append(lines, strings.Split(table.View(width, len(table.Rows)+1), "\n")...)
}

// planHint says what the keys of an open plan do with the item under the
// cursor.
func (m Model) planHint() string {
	reread := " The plan is checked again when you come back to this workspace, and with " + m.theme.Key.Render("r") + "."
	enter, ca := m.theme.Key.Render("enter"), m.theme.Key.Render("c")
	if m.cursor < len(m.rows) {
		r := m.rows[m.cursor]
		profile := "the certificate profile " + kit.SanitizeLine(r.profile)
		switch r.kind {
		case evidence.KindRoot:
			return enter + " opens the CSR profile of " + kit.SanitizeLine(r.id) + " in Profiles, " + ca + " " + profile + "." + reread
		case evidence.KindRequest:
			return fmt.Sprintf("%s opens the CSR profile of %s in Profiles, checked as the profile of %s; %s opens the CA configuration.",
				enter, kit.SanitizeLine(r.id), r.use, ca) + reread
		case evidence.KindSigning:
			return enter + " opens " + profile + " in the CA configuration." + reread
		case evidence.KindCRL:
			return "A CRL has every entry of the last one, and the certificates the plan revokes." + reread
		}
		return "A bundle has no file of its own." + reread
	}
	if v, ok := m.variable(); ok {
		return enter + " opens " + kit.SanitizeLine(v.File) + " in Profiles, at " + kit.SanitizeLine(v.Name) + "." + reread
	}
	return m.theme.Key.Render("enter") + " opens the file of the finding in Profiles when it is a CSR profile or the CA configuration." + reread
}

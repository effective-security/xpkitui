package ceremony

import (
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
	// signing, the certificates of a bundle.
	where string
	// profile is the certificate profile of a root or a signing.
	profile string
	// name is the file the plan names for it: the CSR profile of a root
	// or a request, the CA configuration of a signing. file is its path,
	// which CSR Profiles opens; empty for a bundle.
	name string
	file string
	// csrProfile says that the file is a CSR profile, and use what its
	// certificate is for.
	csrProfile bool
	use        pkiconf.Use
}

// rowsOf returns the entries of a plan in the order of the plan file:
// the roots, the requests, the signings, the bundles.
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
			profile:    r.Profile,
			name:       r.CSRProfile,
			file:       in(r.CSRProfile),
			csrProfile: true,
			use:        report.RequestUse(r.ID),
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
			name:       r.CSRProfile,
			file:       in(r.CSRProfile),
			csrProfile: true,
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
			profile: s.Profile,
			name:    p.CAConfig,
			file:    in(p.CAConfig),
		})
	}
	for _, b := range p.Bundles {
		rows = append(rows, row{
			kind:  evidence.KindBundle,
			id:    b.ID,
			where: strings.Join(b.Certs, ", "),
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

// planLines are the lines of an open plan, and the line the item under
// the cursor starts at.
func (m Model) planLines(width int) (lines []string, at int) {
	lines = m.planHead(width)
	if len(m.rows) > 0 {
		lines = append(lines, "", " "+m.theme.Title.Render("Entries"))
		// the file is what enter opens: it gets its room, and where an
		// entry is made what is left
		fileWidth := len("File")
		for _, r := range m.rows {
			fileWidth = max(fileWidth, min(len(r.name), maxFileColumn))
		}
		table := kit.Table{
			Theme: m.theme,
			Columns: []kit.Column{
				{Title: "Kind", Width: 8},
				{Title: "ID", Width: 10},
				{Title: "Where", Max: 30},
				{Title: "Profile", Width: 10},
				{Title: "File", Width: fileWidth},
			},
			Cursor: -1,
		}
		if m.cursor < len(m.rows) {
			table.Cursor = m.cursor
			// the head of the table is a line before the rows
			at = len(lines) + 1 + m.cursor
		}
		for _, r := range m.rows {
			table.Rows = append(table.Rows, []string{r.kind, r.id, r.where, r.profile, r.name})
		}
		lines = append(lines, strings.Split(table.View(width, len(m.rows)+1), "\n")...)
	}

	lines = append(lines, "", " "+m.theme.Title.Render("Findings")+"  "+findings.Summary(m.theme, m.report.Findings))
	if len(m.report.Findings) == 0 {
		lines = append(lines, m.theme.HintLines("Nothing is wrong with the plan and the files it names.", width)...)
	}
	place := placeIn(filepath.Dir(m.report.Path))
	for i, f := range m.report.Findings {
		block := findings.Finding(m.theme, f, width, place)
		if len(m.rows)+i == m.cursor {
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

// planHint says what the keys of an open plan do with the item under the
// cursor.
func (m Model) planHint() string {
	reread := " The plan is checked again when you come back to this workspace, and with " + m.theme.Key.Render("r") + "."
	if m.cursor < len(m.rows) {
		r := m.rows[m.cursor]
		switch {
		case r.file == "":
			return "A bundle has no file of its own." + reread
		case r.csrProfile:
			return fmt.Sprintf(m.theme.Key.Render("enter")+" opens the CSR profile of %s in CSR Profiles, checked as the profile of %s; "+m.theme.Key.Render("c")+" opens the CA configuration.",
				kit.SanitizeLine(r.id), r.use) + reread
		}
		return m.theme.Key.Render("enter") + " opens the CA configuration of the plan in CSR Profiles." + reread
	}
	return m.theme.Key.Render("enter") + " opens the file of the finding in CSR Profiles when it is a CSR profile or the CA configuration." + reread
}

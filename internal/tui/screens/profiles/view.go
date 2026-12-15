package profiles

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/tui/findings"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

const (
	// labelWidth is the width of the names of the values of the head.
	labelWidth = 10
	// headLines are the lines of the head of the file view, with the
	// empty lines around it.
	headLines = 6
	// minSource is the least number of lines of the text that are shown.
	minSource = 6
	// sourceHead are the lines of the source view over its text area, and
	// sourceFoot the lines under it.
	sourceHead = 3
	sourceFoot = 4
	// maxNoted is the number of lines of findings a preview shows over
	// its certificate.
	maxNoted = 8
	// gutter is the width of the numbers of the lines of the text.
	gutter = 5
)

// labeled draws the name of a value and, after it, a text of the program
// that is drawn already.
func (m Model) labeled(name, text string) string {
	return strings.Repeat(" ", findings.Indent) + m.theme.Label.Render(name) +
		strings.Repeat(" ", max(labelWidth-len(name), 1)) + text
}

// kindName is what a file is, for the head.
func kindName(kind filekind.Kind) string {
	if kind == filekind.CAConfig {
		return "CA configuration"
	}
	return "CSR profile"
}

// useName is what a CSR profile is checked for, for the head.
func useName(use pkiconf.Use) string {
	if use == pkiconf.UseUnknown {
		return "any certificate"
	}
	return use.String()
}

// lineOf is the place of a finding of the open file: its line.
func lineOf(f pkiconf.Finding) string {
	if f.Line < 1 {
		return ""
	}
	return "line " + strconv.Itoa(f.Line)
}

// lineCount is the number of lines of the content.
func (m Model) lineCount() int {
	if len(m.content) == 0 {
		return 0
	}
	return strings.Count(strings.TrimSuffix(string(m.content), "\n"), "\n") + 1
}

// findingLines draws the findings, the chosen one with a mark, and
// returns the line the chosen one starts at.
func (m Model) findingLines(width int) (lines []string, chosen int) {
	for i, f := range m.checked.findings {
		block := findings.Finding(m.theme, f, width, lineOf)
		if i == m.cursor {
			chosen = len(lines)
			if len(block) > 0 && strings.HasPrefix(block[0], "  ") {
				block[0] = " >" + block[0][2:]
			}
		}
		lines = append(lines, block...)
	}
	return lines, chosen
}

// findingsHeight is the number of lines the findings get: what they need,
// and at most what leaves the text its lines.
func (m Model) findingsHeight() int {
	lines, _ := m.findingLines(m.width)
	room := max(m.height-headLines-minSource-1, 1)
	return min(max(len(lines), 1), max(room, m.height/3))
}

// sourceHeight is the number of lines of the text that are shown.
func (m Model) sourceHeight() int {
	return max(m.height-headLines-m.findingsHeight()-1, 1)
}

// areaHeight is the height of the text area.
func (m Model) areaHeight() int {
	return max(m.height-sourceHead-sourceFoot, 3)
}

// notedLines are the findings of a preview, cut to what fits over the
// certificate.
func (m Model) notedLines(width int) []string {
	lines := findings.Lines(m.theme, m.noted, width, findings.Place)
	if len(lines) > maxNoted {
		lines = append(lines[:maxNoted-1], strings.Repeat(" ", findings.Indent)+m.theme.Muted.Render(
			fmt.Sprintf("and more: %s in all", m.noted.Summary())))
	}
	return lines
}

// previewTop is what a preview has over its certificate: that it is a
// preview, and what the check says.
func (m Model) previewTop(width int) []string {
	lines := []string{
		"",
		" " + m.theme.Warn.Render("PREVIEW") + "  " + m.theme.Title.Render("the certificate this profile makes"),
	}
	lines = append(lines, m.theme.HintLines("Not a certificate of a ceremony: its key was made in the memory of this program and is gone; the serial number and the dates are of this preview.", width)...)
	lines = append(lines, m.notedLines(width)...)
	return append(lines, "")
}

// previewHeight is the height of the text of a preview.
func (m Model) previewHeight() int {
	return max(m.height-len(m.previewTop(m.width)), 3)
}

// View draws the workspace.
func (m Model) View(width, height int) string {
	var lines []string
	switch m.stage {
	case stageForm:
		return m.form.View()
	case stageBrowse:
		if !m.started {
			lines = append([]string{"", " " + m.theme.Title.Render(title)},
				m.theme.HintLines("The folder is read when the workspace is shown.", width)...)
			break
		}
		wait := 0
		if m.reading {
			wait = 2
		}
		lines = strings.Split(m.browser.View(width, height-wait), "\n")
	case stageProfile:
		lines = m.profileLines()
	case stageSource:
		lines = m.sourceLines(width)
	case stageSave:
		lines = m.saveLines(width, height)
	case stagePreview:
		lines = m.previewLines(width)
	default:
		lines = m.fileLines(width)
	}
	switch {
	case m.busy != "":
		lines = append(lines, "", " "+m.theme.Progress(m.busy))
	case m.reading && m.stage == stageBrowse:
		lines = append(lines, "", " "+m.theme.Warn.Render("Reading.")+" "+m.theme.Key.Render("esc")+" goes back.")
	}
	return strings.Join(lines, "\n")
}

// headOf is the head of the views of a file: what it is, where it is,
// and whether it has changes.
func (m Model) headOf(width int) []string {
	kind := kindName(m.kind)
	if m.kind == filekind.CSRProfile {
		kind += m.theme.Muted.Render("   checked as the profile of " + useName(m.use))
	}
	lines := []string{
		"",
		m.theme.ValueLine("File", m.path, labelWidth, width),
		m.labeled("Kind", kind),
	}
	state := "as it was read"
	switch {
	case m.locked != "":
		state = m.theme.Warn.Render("read-only: " + kit.SanitizeLine(m.locked))
	case m.changed() && m.rewritten:
		state = m.theme.Warn.Render("changed, not saved; written from its structure")
	case m.changed():
		state = m.theme.Warn.Render("changed, not saved")
	}
	return append(lines, m.labeled("State", state))
}

// fileLines is the view of the open file: its findings over its text.
func (m Model) fileLines(width int) []string {
	lines := m.headOf(width)
	lines = append(lines, m.labeled("Check", findings.Summary(m.theme, m.checked.findings)+m.variables()), "")

	list, chosen := m.findingLines(width)
	height := m.findingsHeight()
	top := 0
	if len(list) > height {
		top = max(min(chosen, len(list)-height), 0)
	}
	shown, _ := kit.Scroll(list, top, height)
	if len(list) == 0 {
		shown = []string{strings.Repeat(" ", findings.Indent) + m.theme.Muted.Render("Nothing is wrong with the file.")}
	}
	lines = append(lines, shown...)
	lines = append(lines, "")
	return append(lines, m.textLines(m.sourceHeight())...)
}

// variables are the values the variables of the file have in this run; what
// the check says is of the file with them.
func (m Model) variables() string {
	var vars []pkiconf.Variable
	switch {
	case m.checked.ca != nil:
		vars = m.checked.ca.Variables
	case m.checked.csr != nil:
		vars = m.checked.csr.Variables
	}
	if len(vars) == 0 {
		return ""
	}
	list := make([]string, len(vars))
	for i, v := range vars {
		list[i] = v.Name + "=" + v.Value
	}
	return m.theme.Muted.Render("   with " + kit.SanitizeLine(strings.Join(list, ", ")))
}

// textLines are the lines of the content from the first that is shown,
// each with its number, the line of the chosen finding, or the one another
// workspace asked for, with a mark. A
// line is sanitized: what a terminal would act on is shown escaped.
func (m Model) textLines(height int) []string {
	all := strings.Split(strings.TrimSuffix(string(m.content), "\n"), "\n")
	if len(m.content) == 0 {
		return []string{strings.Repeat(" ", findings.Indent) + m.theme.Muted.Render("The file is empty.")}
	}
	marked := 0
	switch {
	case m.asked > 0:
		marked = m.asked
	case m.cursor < len(m.checked.findings):
		marked = m.checked.findings[m.cursor].Line
	}
	top := max(min(m.top, len(all)-height), 0)
	var lines []string
	for i := top; i < len(all) && len(lines) < height; i++ {
		mark := " "
		if i+1 == marked {
			mark = ">"
		}
		number := fmt.Sprintf("%s%*d ", mark, gutter-1, i+1)
		lines = append(lines, m.theme.Muted.Render(number)+kit.SanitizeLine(strings.TrimSuffix(all[i], "\r")))
	}
	return lines
}

// profileLines is the list of the certificate profiles of the file.
func (m Model) profileLines() []string {
	lines := []string{
		"",
		" " + m.theme.Title.Render("Which certificate profile?"),
		"",
	}
	for i, name := range m.names {
		mark := "   "
		if i == m.choice {
			mark = " > "
		}
		lines = append(lines, mark+kit.SanitizeLine(name))
	}
	return lines
}

// sourceLines is the text area with the result of the check under it.
func (m Model) sourceLines(width int) []string {
	lines := []string{
		"",
		m.theme.ValueLine("Text of", m.path, labelWidth, width),
		"",
	}
	lines = append(lines, strings.Split(m.area.View(), "\n")...)
	lines = append(lines, "", m.labeled("Check", findings.Summary(m.theme, m.checked.findings)))
	// the finding that is nearest to the line that is typed in
	if f, ok := m.nearest(m.area.Line() + 1); ok {
		block := findings.Finding(m.theme, f, width, lineOf)
		lines = append(lines, block[:min(len(block), sourceFoot-2)]...)
	}
	return lines
}

// nearest returns the finding whose line is the closest to a line.
func (m Model) nearest(line int) (pkiconf.Finding, bool) {
	var best pkiconf.Finding
	found := false
	for _, f := range m.checked.findings {
		if !found || abs(f.Line-line) < abs(best.Line-line) {
			best, found = f, true
		}
	}
	return best, found
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// diffContext is the number of lines that are shown around a change.
const diffContext = 2

// saveLines is the difference to the file, and what the check says about
// the content that is written.
func (m Model) saveLines(width, height int) []string {
	lines := []string{
		"",
		m.theme.ValueLine("Save", m.path, labelWidth, width),
	}
	if m.edited == nil {
		return lines
	}
	removed, added := pkiconf.Changed(m.edited.Diff)
	lines = append(lines, m.theme.ValueLine("Lines", fmt.Sprintf("%d removed, %d added", removed, added), labelWidth, width))
	lines = append(lines, m.labeled("Check", findings.Summary(m.theme, m.checked.findings)))
	if m.checked.findings.HasErrors() {
		lines = append(lines, m.theme.HintLines("The file has errors: the library refuses it or reads something else than what is written. It is saved as it is.", width)...)
	}
	if m.edited.Rewritten {
		lines = append(lines, m.theme.HintLines("A change was written from the structure of the file: the comments and the order of the keys are kept, the layout is not.", width)...)
	}
	lines = append(lines, m.theme.HintLines("The file that is there is kept with the ending "+pkiconf.BackupSuffix+".", width)...)
	lines = append(lines, "")

	diff := m.diffLines()
	room := max(height-len(lines), 1)
	shown, _ := kit.Scroll(diff, min(m.scroll, max(len(diff)-room, 0)), room)
	return append(lines, shown...)
}

// diffLines are the lines of the difference that are near a change, with
// a line of dots where lines are left out.
func (m Model) diffLines() []string {
	diff := m.edited.Diff
	near := make([]bool, len(diff))
	for i, line := range diff {
		if line.Op == pkiconf.DiffSame {
			continue
		}
		for j := max(i-diffContext, 0); j <= min(i+diffContext, len(diff)-1); j++ {
			near[j] = true
		}
	}
	var lines []string
	skipped := false
	for i, line := range diff {
		if !near[i] {
			if !skipped {
				lines = append(lines, m.theme.Muted.Render("      ..."))
			}
			skipped = true
			continue
		}
		skipped = false
		number := line.After
		if line.Op == pkiconf.DiffRemoved {
			number = line.Before
		}
		text := fmt.Sprintf("%*d %c %s", gutter-1, number, rune(line.Op), kit.SanitizeLine(line.Text))
		switch line.Op {
		case pkiconf.DiffRemoved:
			text = m.theme.Error.Render(text)
		case pkiconf.DiffAdded:
			text = m.theme.OK.Render(text)
		}
		lines = append(lines, " "+text)
	}
	return lines
}

// previewLines is the certificate of a preview, marked as one.
func (m Model) previewLines(width int) []string {
	return append(m.previewTop(width), strings.Split(m.preview.View(), "\n")...)
}

package ceremony

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The parts of the page of the fields of a plan.
const (
	// helpTitle heads the page.
	helpTitle = "A ceremony plan, field by field"
	// helpIndent is put before what a field is.
	helpIndent = "     "
	// helpGap is between the path of a field and its value.
	helpGap = "  "
	// unusedText stands for the value of a field the example does not use.
	unusedText = "not in the example"
	// helpEndText ends the page, with the title of the template of the
	// example.
	helpEndText = "Each field is said as the comment above it in the example of xpkitui (etc/dev/ceremony/ceremony.yaml), " +
		"whose plan the template %q of New plan writes, comments and all. %s goes back."
)

// helpEnd is the end of the page: what the fields are said from.
func helpEnd(back string) string {
	for _, t := range plan.Templates() {
		if t.Example {
			return fmt.Sprintf(helpEndText, t.Title, back)
		}
	}
	return back + " goes back."
}

// fieldsKey shows what each field of a plan is.
var fieldsKey = key.NewBinding(key.WithKeys("i"), key.WithHelp("i", "the fields of a plan"))

// planHelp is the page of the fields of a plan.
type planHelp struct {
	// help is what the example says, read the first time the page is
	// shown; back is the stage the page was shown from, and scroll its
	// first line that is shown.
	help   *plan.PlanHelp
	back   stage
	scroll int
}

// showHelp shows the fields of a plan. The example is in the program: it
// is read here, once, and no file is.
func (m Model) showHelp() (Model, tea.Cmd) {
	if m.planHelp.help == nil {
		h, err := plan.Help()
		if err != nil {
			return m, kit.NotifyError(err)
		}
		m.planHelp.help = h
	}
	m.planHelp.back, m.planHelp.scroll = m.stage, 0
	m.stage = stageHelp
	return m, nil
}

// helpKeyPressed handles a key of the page of the fields of a plan.
func (m Model) helpKeyPressed(press tea.KeyPressMsg) (Model, tea.Cmd) {
	if key.Matches(press, backKey) {
		m.stage = m.planHelp.back
		return m, nil
	}
	m.planHelp.scroll = scrolled(m.planHelp.scroll, press.String(), len(m.helpLines(m.width))-m.height)
	return m, nil
}

// itemMark starts an item of a list in what the example says.
const itemMark = "- "

// wrapped returns a text as lines of a width, each after an indent; a
// line feed of the text starts a new line, and an empty one is kept. The
// lines of an item of a list after its first are under its text.
func wrapped(text, indent string, width int) []string {
	var lines []string
	for paragraph := range strings.SplitSeq(text, "\n") {
		hang := ""
		if strings.HasPrefix(paragraph, itemMark) {
			hang = strings.Repeat(" ", len(itemMark))
		}
		room := max(width-len(indent)-len(hang)-1, 1)
		parts := strings.Split(ansi.Wrap(kit.SanitizeLine(strings.TrimPrefix(paragraph, itemMark)), room, ""), "\n")
		for i, line := range parts {
			lead := indent + hang
			if i == 0 && hang != "" {
				lead = indent + itemMark
			}
			lines = append(lines, strings.TrimRight(lead+line, " "))
		}
	}
	return lines
}

// helpLines are the lines of the page of the fields of a plan: what a plan
// is, then each field, with its value in the example and what it is.
func (m Model) helpLines(width int) []string {
	lines := []string{"", " " + m.theme.Title.Render(helpTitle), ""}
	h := m.planHelp.help
	if h == nil {
		return lines
	}
	lines = append(lines, wrapped(h.About, " ", width)...)
	lines = append(lines, "")
	for _, f := range h.Fields {
		head := " " + m.theme.Label.Render(kit.SanitizeLine(f.Path))
		switch {
		case f.Unused:
			head += helpGap + m.theme.Muted.Render(unusedText)
		case f.Example != "":
			head += helpGap + kit.SanitizeLine(f.Example)
		}
		lines = append(lines, ansi.Truncate(head, max(width, 0), kit.CutMark))
		lines = append(lines, wrapped(f.About, helpIndent, width)...)
	}
	lines = append(lines, "")
	return append(lines, m.theme.HintLines(helpEnd(m.theme.Key.Render("esc")), width)...)
}

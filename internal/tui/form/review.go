package form

import (
	"os"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// review is the state of the review page.
type review struct {
	// seq tells the check of this visit of the page from an older one.
	seq int
	// problem is what the values have wrong together.
	problem string
	// checked is set when the files were looked at; missing has the keys
	// of the fields whose file or folder is not there, and exists the
	// files to be written that are there already.
	checked bool
	missing map[string]bool
	writes  []string
	exists  map[string]bool
	// labels has, by the key of a choice, the text of the option that
	// was chosen.
	labels map[string]string
	// done is set when the form reported its values.
	done bool
}

// reviewMsg is the result of looking at the files of a form.
type reviewMsg struct {
	form    string
	seq     int
	missing map[string]bool
	writes  []string
	exists  map[string]bool
	labels  map[string]string
}

// The words of the review page.
const (
	secretSet   = "(set, not shown)"
	secretEmpty = "(empty)"
	fileMissing = "is missing"
	fileRead    = "is read"
	folderThere = "is there"
	fileExists  = "exists already"
	fileNew     = "new"
	reviewLabel = 22
)

// check returns the command that looks at the files of the form: whether
// what is read is there, and whether what is written exists.
func (m Model) check(values Values) tea.Cmd {
	id, seq, spec := m.spec.ID, m.review.seq, m.spec
	return func() tea.Msg {
		msg := reviewMsg{
			form:    id,
			seq:     seq,
			missing: map[string]bool{},
			exists:  map[string]bool{},
			labels:  map[string]string{},
		}
		for _, page := range spec.Pages {
			for _, field := range page.Fields {
				if field.Kind == Choice && field.Options != nil {
					// the options may take time: they are asked for here
					for _, option := range field.Options(values) {
						if option.Value == values[field.Key] && option.Label != "" {
							msg.labels[field.Key] = option.Label
						}
					}
				}
				path := values[field.Key]
				if path == "" || (field.Kind != File && field.Kind != Folder) {
					continue
				}
				stat, err := os.Stat(path)
				if err != nil || stat.IsDir() != (field.Kind == Folder) {
					msg.missing[field.Key] = true
				}
			}
		}
		if spec.Writes != nil {
			msg.writes = spec.Writes(values)
		}
		for _, path := range msg.writes {
			if _, err := os.Lstat(path); err == nil {
				msg.exists[path] = true
			}
		}
		return msg
	}
}

// ready reports whether the values can be confirmed.
func (m Model) ready() bool {
	return m.review.checked && m.review.problem == "" && len(m.review.missing) == 0 && !m.review.done
}

// reviewView draws the review page: every value, what is read and what is
// written. A secret is not drawn.
func (m Model) reviewView() string {
	values := m.store.snapshot()
	width := max(m.width-reviewLabel-len(reviewIndent)-1, 1)

	var b strings.Builder
	b.WriteString("\n " + m.theme.Title.Render(m.spec.Title+": review") + "\n\n")
	for _, page := range m.spec.Pages {
		for _, field := range page.Fields {
			b.WriteString(m.reviewRow(field.Title, m.reviewValue(field, values[field.Key], width)))
		}
	}
	if len(m.review.writes) > 0 {
		b.WriteString("\n " + m.theme.Title.Render("Files that are written") + "\n\n")
		for _, path := range m.review.writes {
			state := m.theme.OK.Render(fileNew)
			if m.review.exists[path] {
				state = m.theme.Warn.Render(fileExists)
			}
			b.WriteString(reviewIndent + kit.FitPath(path, max(m.width-len(reviewIndent)-len(fileExists)-3, 1)) + "  " + state + "\n")
		}
	}

	b.WriteString("\n")
	switch {
	case m.review.done:
		b.WriteString(" " + m.theme.Muted.Render("Confirmed.") + "\n")
	case m.review.problem != "":
		b.WriteString(" " + m.theme.Error.Render(m.review.problem) + "\n")
		b.WriteString(" Press esc to go back to the form.\n")
	case !m.review.checked:
		b.WriteString(" " + m.theme.Muted.Render("Looking at the files...") + "\n")
	case len(m.review.missing) > 0:
		b.WriteString(" " + m.theme.Error.Render("A file or folder is missing.") + " Press esc to go back to the form.\n")
	default:
		b.WriteString(" Nothing was done yet.\n")
		hint := "Press enter to " + m.action() + ", or esc to go back to the form."
		for line := range strings.SplitSeq(ansi.Wrap(hint, max(m.width-2, 1), ""), "\n") {
			b.WriteString(" " + line + "\n")
		}
	}
	return b.String()
}

const reviewIndent = "   "

func (m Model) reviewRow(name, value string) string {
	return reviewIndent + m.theme.Label.Render(name) + strings.Repeat(" ", max(reviewLabel-len(name), 1)) + value + "\n"
}

// reviewValue is the value of a field as the review page shows it.
func (m Model) reviewValue(field Field, value string, width int) string {
	switch field.Kind {
	case Secret:
		if value == "" {
			return m.theme.Muted.Render(secretEmpty)
		}
		return secretSet

	case File, Folder:
		if value == "" {
			return m.theme.Muted.Render(pathNone)
		}
		state := m.theme.Muted.Render(fileRead)
		switch {
		case m.review.missing[field.Key]:
			state = m.theme.Error.Render(fileMissing)
		case !m.review.checked:
			state = ""
		case field.Kind == Folder:
			state = m.theme.Muted.Render(folderThere)
		}
		return kit.FitPath(value, max(width-len(fileMissing)-2, 1)) + "  " + state
	}
	if label := m.review.labels[field.Key]; label != "" {
		// a choice, as the list showed it
		return kit.SanitizeLine(label)
	}
	if value == "" {
		return m.theme.Muted.Render(pathNone)
	}
	return kit.SanitizeLine(value)
}

// action is what the enter key of the review page does, in words.
func (m Model) action() string {
	if m.spec.Action != "" {
		return m.spec.Action
	}
	return "confirm"
}

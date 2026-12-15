package form

import (
	"fmt"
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
	// scroll is the first line of the values that is shown, when they do
	// not fit the body.
	scroll int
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
// written. A secret is not drawn. When the page is longer than the body,
// the values scroll between the title and the lines that say what enter
// does, which stay.
func (m Model) reviewView() string {
	head, body, tail := m.reviewParts()
	room := m.reviewRoom(len(head), len(tail))
	if len(body) > room {
		top := m.reviewTop(len(body), room)
		shown := append([]string(nil), body[top:top+room-1]...)
		shown = append(shown, " "+fmt.Sprintf("lines %d-%d of %d: %s and %s scroll", top+1, top+room-1, len(body), m.theme.Key.Render("up"), m.theme.Key.Render("down")))
		body = shown
	}
	var b strings.Builder
	for _, part := range [][]string{head, body, tail} {
		for _, line := range part {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

// reviewRoom is the number of lines the values get on the review page:
// what the body leaves between its head and its tail, at least two.
func (m Model) reviewRoom(head, tail int) int {
	return max(m.height-head-tail, 2)
}

// reviewTop is the first line of the values that is shown, for values of
// n lines in a room of the given lines: the scroll, kept so that the last
// window is full. One line of the room says that the values scroll.
func (m Model) reviewTop(n, room int) int {
	return max(min(m.review.scroll, n-(room-1)), 0)
}

// reviewParts returns the lines of the review page: the title, the values
// with the files that are written, and what enter and esc do.
func (m Model) reviewParts() (head, body, tail []string) {
	values := m.store.snapshot()
	width := max(m.width-m.labelWidth()-len(reviewIndent)-1, 1)

	head = []string{"", " " + m.theme.Title.Render(m.spec.Title+": review"), ""}
	for _, page := range m.spec.Pages {
		for _, field := range page.Fields {
			body = append(body, m.reviewRow(field.Title, m.reviewValue(field, values[field.Key], width)))
		}
	}
	if len(m.review.writes) > 0 {
		body = append(body, "", " "+m.theme.Title.Render("Files that are written"), "")
		for _, path := range m.review.writes {
			state := m.theme.OK.Render(fileNew)
			if m.review.exists[path] {
				state = m.theme.Warn.Render(fileExists)
			}
			body = append(body, reviewIndent+kit.FitPath(path, max(m.width-len(reviewIndent)-len(fileExists)-3, 1))+"  "+state)
		}
	}

	tail = []string{""}
	switch {
	case m.review.done:
		tail = append(tail, " "+m.theme.Muted.Render("Confirmed."))
	case m.review.problem != "":
		tail = append(tail, " "+m.theme.Error.Render(m.review.problem), " Press "+m.theme.Key.Render("esc")+" to go back to the form.")
	case !m.review.checked:
		tail = append(tail, " "+m.theme.Muted.Render("Looking at the files..."))
	case len(m.review.missing) > 0:
		tail = append(tail, " "+m.theme.Error.Render("A file or folder is missing.")+" Press "+m.theme.Key.Render("esc")+" to go back to the form.")
	default:
		tail = append(tail, " Nothing was done yet.")
		hint := "Press " + m.theme.Key.Render("enter") + " to " + m.action() + ", or " + m.theme.Key.Render("esc") + " to go back to the form."
		for line := range strings.SplitSeq(ansi.Wrap(hint, max(m.width-2, 1), ""), "\n") {
			tail = append(tail, " "+line)
		}
	}
	return head, body, tail
}

// scrolls reports whether the values of the review page do not fit the
// body.
func (m Model) scrolls() bool {
	head, body, tail := m.reviewParts()
	return len(body) > m.reviewRoom(len(head), len(tail))
}

// scrollReview moves the values of the review page for a key: up, down,
// pgup, pgdown.
func (m Model) scrollReview(press tea.KeyPressMsg) Model {
	head, body, tail := m.reviewParts()
	room := m.reviewRoom(len(head), len(tail))
	if len(body) <= room {
		return m
	}
	top := m.reviewTop(len(body), room)
	page := max(room-2, 1)
	switch press.String() {
	case "up":
		top--
	case "down":
		top++
	case "pgup":
		top -= page
	case "pgdown":
		top += page
	}
	m.review.scroll = max(min(top, len(body)-(room-1)), 0)
	return m
}

const reviewIndent = "   "

// labelWidth is the width of the names of the values of the review page:
// reviewLabel, or the longest title and a space, up to half the body, so
// that the values start in one column.
func (m Model) labelWidth() int {
	width := reviewLabel
	for _, page := range m.spec.Pages {
		for _, field := range page.Fields {
			width = max(width, len(field.Title)+1)
		}
	}
	return min(width, max(m.width/2, reviewLabel))
}

func (m Model) reviewRow(name, value string) string {
	return reviewIndent + m.theme.Label.Render(name) + strings.Repeat(" ", max(m.labelWidth()-len(name), 1)) + value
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

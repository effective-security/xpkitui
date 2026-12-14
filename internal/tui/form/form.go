package form

import (
	"cmp"
	"fmt"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// Kind says what a field takes.
type Kind int

// The kinds of a field.
const (
	// Text is a line of text.
	Text Kind = iota
	// Secret is a line that is never drawn: a PIN.
	Secret
	// Choice is one of a list of options.
	Choice
	// File is a file that is read. It is picked in the browser.
	File
	// Folder is a folder. It is picked in the browser.
	Folder
)

// Option is one of the options of a Choice.
type Option struct {
	// Value is what the field has when the option is chosen.
	Value string
	// Label is what the operator reads; without it, the value.
	Label string
}

// Field is the declaration of one value of a form.
type Field struct {
	// Key is the name of the value in Values.
	Key string
	// Title is the name of the field, and Hint one line about it.
	Title string
	Hint  string
	// Kind says what the field takes.
	Kind Kind
	// Value is the value at the start.
	Value string
	// Options returns the options of a Choice for the values of the form.
	// It is called in a command when another value changed, and may take
	// time. The first option is taken when the value is not one of them.
	Options func(values Values) []Option
	// Rows is the number of options of a Choice that are shown at once;
	// three without it. A longer list scrolls.
	Rows int
	// Validate says what is wrong with a value, or nil. It is called
	// when the field is left.
	Validate func(value string) error
	// Browse returns the browser of a File or a Folder for the values of
	// the form: its title, the folder to start in, how an entry is
	// described. The form sets its ID and, for a Folder, Folders.
	Browse func(values Values) kit.BrowserOptions
}

// Page is a part of a form that is shown at once.
type Page struct {
	// Title says what the page is about.
	Title string
	// Fields are the fields of the page, in their order.
	Fields []Field
}

// Spec is the declaration of a form.
type Spec struct {
	// ID names the form. Its messages carry the ID.
	ID string
	// Title is the name of the form.
	Title string
	// Pages are the pages of the form, in their order.
	Pages []Page
	// Validate says what is wrong with the values together, when the
	// last page is left: the Validate of the request the form fills, so
	// that the form and the operation cannot disagree.
	Validate func(values Values) error
	// Writes returns the files that are written when the form is
	// confirmed. The review page lists them and says which exist.
	Writes func(values Values) []string
	// Action is what the enter key of the review page does, in words:
	// "generate the key".
	Action string
	// Redact is given the value of every Secret before the form reports
	// its values, so that the log never has it.
	Redact func(secret string)
}

// SubmittedMsg is sent when the review page of a form was confirmed.
type SubmittedMsg struct {
	// ID is the ID of the form.
	ID string
	// Values are the values of the form. They have its secrets: the
	// receiver uses them and does not keep them. It does not keep the
	// form either, when the form has a secret: the fields of a Model
	// have what was typed into them for as long as the Model is there.
	Values Values
}

// CancelledMsg is sent when a form was left without confirming it. A form
// with a secret is dropped by its receiver then, as after SubmittedMsg.
type CancelledMsg struct {
	// ID is the ID of the form.
	ID string
}

// redrawMsg is given to huh when a value was changed from outside its
// fields.
type redrawMsg struct{}

// stage is what a form shows.
type stage int

const (
	stageEdit stage = iota
	stageBrowse
	stageReview
)

// The lines above the fields: an empty one, the title, and the line of
// a problem: why the field cannot be left, or an empty one. The form of
// huh draws that reason below its fields, where a page that fills the
// body has no room left, so it is drawn here (WithShowErrors).
const headLines = 3

// problemCut ends a reason that is cut to the width: an ASCII character,
// as the other cuts of the screen.
const problemCut = kit.CutMark

// defaultRows is the number of options of a list that are shown at once.
const defaultRows = 3

// Model is a form: its pages, then its review page.
type Model struct {
	spec   Spec
	theme  kit.Theme
	store  *store
	form   *huh.Form
	stage  stage
	width  int
	height int

	// browser is open for the field browsing while the stage is
	// stageBrowse.
	browser  kit.Browser
	browsing string

	review review
}

// New returns the form of a declaration, for a body of the given size.
func New(theme kit.Theme, spec Spec, width, height int) Model {
	// a value from a file is not put into a field as it is
	spec.Pages = append([]Page(nil), spec.Pages...)
	for i, page := range spec.Pages {
		page.Fields = append([]Field(nil), page.Fields...)
		for j := range page.Fields {
			page.Fields[j].Value = kit.Typed(page.Fields[j].Value)
		}
		spec.Pages[i] = page
	}
	m := Model{
		spec:   spec,
		theme:  theme,
		width:  width,
		height: height,
	}
	m.store = newStore(spec)
	m.form = m.build()
	return m
}

// build makes the form of huh from the declaration and the values.
func (m Model) build() *huh.Form {
	look := styles(m.theme)
	groups := make([]*huh.Group, 0, len(m.spec.Pages))
	for i, page := range m.spec.Pages {
		fields := make([]huh.Field, 0, len(page.Fields))
		for _, field := range page.Fields {
			fields = append(fields, m.field(field, look))
		}
		title := page.Title
		if len(m.spec.Pages) > 1 {
			title = fmt.Sprintf("%s (page %d of %d)", page.Title, i+1, len(m.spec.Pages))
		}
		groups = append(groups, huh.NewGroup(fields...).Title(title))
	}
	return huh.NewForm(groups...).
		WithKeyMap(keyMap()).
		WithTheme(huhTheme(m.theme)).
		WithShowHelp(false).
		WithShowErrors(false).
		WithWidth(m.formWidth()).
		WithHeight(m.formHeight())
}

// problemLine is the reason the focused page of the form cannot be left,
// cut to the width, or "". The reason was sanitized when the field
// validated its value.
func (m Model) problemLine() string {
	var reasons []string
	for _, err := range m.form.Errors() {
		reasons = append(reasons, err.Error())
	}
	if len(reasons) == 0 {
		return ""
	}
	line := ansi.Truncate(strings.Join(reasons, "; "), max(m.width-2, 1), problemCut)
	return " " + m.theme.Error.Render(line)
}

func (m Model) formWidth() int {
	return max(m.width-2, 1)
}

func (m Model) formHeight() int {
	return max(m.height-headLines, 1)
}

// field makes the field of huh for a declaration.
func (m Model) field(field Field, look *huh.Styles) huh.Field {
	value := accessor{store: m.store, key: field.Key}
	validate := func(text string) error {
		if field.Validate == nil {
			return nil
		}
		if err := field.Validate(text); err != nil {
			// the reason may quote what was typed or picked
			return errors.New(kit.SanitizeLine(err.Error()))
		}
		return nil
	}
	switch field.Kind {
	case Choice:
		list := huh.NewSelect[string]().
			Key(field.Key).
			Title(field.Title).
			Description(field.Hint).
			Height(cmp.Or(field.Rows, defaultRows) + 1).
			Accessor(value).
			Validate(validate)
		if field.Options != nil {
			values, options := m.store, field.Options
			list.OptionsFunc(func() []huh.Option[string] {
				all := options(values.snapshot())
				out := make([]huh.Option[string], 0, len(all))
				for _, option := range all {
					label := kit.SanitizeLine(cmp.Or(option.Label, option.Value))
					out = append(out, huh.NewOption(label, option.Value))
				}
				return out
			}, m.store.changes[field.Key])
		}
		return list

	case File, Folder:
		return &pathField{
			form:     m.spec.ID,
			field:    field,
			value:    value,
			validate: validate,
			styles:   look,
			theme:    m.theme,
		}
	}
	input := huh.NewInput().
		Key(field.Key).
		Title(field.Title).
		Description(field.Hint).
		Accessor(value).
		Validate(validate)
	if field.Kind == Secret {
		input.EchoMode(huh.EchoModePassword)
	}
	return input
}

// Init starts the form.
func (m Model) Init() tea.Cmd {
	return m.form.Init()
}

// Update handles a message.
func (m Model) Update(msg tea.Msg) (Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.form.WithWidth(m.formWidth()).WithHeight(m.formHeight())
		// huh draws a page when it is given a message: without one the
		// page keeps the size it had until the next key
		_, cmd := m.form.Update(redrawMsg{})
		return m, cmd

	case browseMsg:
		if msg.form != m.spec.ID || m.stage != stageEdit {
			return m, nil
		}
		return m.browse(msg.key)

	case kit.PickedMsg:
		if m.stage != stageBrowse || msg.ID != m.browserID() {
			return m, nil
		}
		m.store.set(m.browsing, msg.Path)
		m.stage = stageEdit
		// huh draws a page when it is given a message
		_, cmd := m.form.Update(redrawMsg{})
		return m, cmd

	case kit.BrowserClosedMsg:
		if m.stage == stageBrowse && msg.ID == m.browserID() {
			m.stage = stageEdit
		}
		return m, nil

	case reviewMsg:
		if msg.form == m.spec.ID && msg.seq == m.review.seq && m.stage == stageReview {
			m.review.checked = true
			m.review.missing, m.review.writes, m.review.exists = msg.missing, msg.writes, msg.exists
			m.review.labels = msg.labels
		}
		return m, nil
	}

	switch m.stage {
	case stageBrowse:
		var cmd tea.Cmd
		m.browser, cmd = m.browser.Update(msg)
		switch msg.(type) {
		case tea.KeyPressMsg, tea.PasteMsg:
			return m, cmd
		}
		// what a command of the form returned belongs to the form
		_, formCmd := m.form.Update(msg)
		return m, tea.Batch(cmd, formCmd)

	case stageReview:
		return m.updateReview(msg)
	}
	return m.updateForm(msg)
}

// updateForm gives a message to the fields. What is typed or pasted
// passes kit.Typed first, and the key that reads the clipboard is not
// given at all.
func (m Model) updateForm(msg tea.Msg) (Model, tea.Cmd) {
	switch typed := msg.(type) {
	case tea.KeyPressMsg:
		switch {
		case key.Matches(typed, leaveKey):
			id := m.spec.ID
			return m, func() tea.Msg { return CancelledMsg{ID: id} }
		case key.Matches(typed, pasteKey), typed.Text != kit.Typed(typed.Text):
			return m, nil
		}
	case tea.PasteMsg:
		typed.Content = kit.Typed(typed.Content)
		msg = typed
	}
	_, cmd := m.form.Update(msg)
	if m.form.State != huh.StateCompleted {
		return m, cmd
	}

	// the last page was left: the review page
	values := m.store.snapshot()
	m.stage = stageReview
	m.review = review{seq: m.review.seq + 1}
	if m.spec.Validate != nil {
		if err := m.spec.Validate(values); err != nil {
			m.review.problem = kit.SanitizeLine(err.Error())
		}
	}
	return m, tea.Batch(cmd, m.check(values))
}

// updateReview handles a key of the review page.
func (m Model) updateReview(msg tea.Msg) (Model, tea.Cmd) {
	press, ok := msg.(tea.KeyPressMsg)
	if !ok || m.review.done {
		return m, nil
	}
	switch {
	case key.Matches(press, confirmKey) && m.ready():
		m.review.done = true
		values := m.store.snapshot()
		if m.spec.Redact != nil {
			for _, page := range m.spec.Pages {
				for _, field := range page.Fields {
					if field.Kind == Secret && values[field.Key] != "" {
						m.spec.Redact(values[field.Key])
					}
				}
			}
		}
		id := m.spec.ID
		return m, func() tea.Msg { return SubmittedMsg{ID: id, Values: values} }

	case key.Matches(press, backKey):
		// the form of huh is finished: a new one, with the values
		m.form = m.build()
		m.stage = stageEdit
		return m, m.form.Init()

	case key.Matches(press, scrollKey):
		return m.scrollReview(press), nil
	}
	return m, nil
}

// browserID is the ID of the browser of the form.
func (m Model) browserID() string {
	return m.spec.ID + "/" + m.browsing
}

// browse opens the browser for a field.
func (m Model) browse(name string) (Model, tea.Cmd) {
	for _, page := range m.spec.Pages {
		for _, field := range page.Fields {
			if field.Key != name {
				continue
			}
			var opts kit.BrowserOptions
			if field.Browse != nil {
				opts = field.Browse(m.store.snapshot())
			}
			m.browsing = name
			opts.ID = m.browserID()
			opts.Folders = field.Kind == Folder
			opts.Title = cmp.Or(opts.Title, field.Title)
			m.browser = kit.NewBrowser(m.theme, opts)
			m.stage = stageBrowse
			return m, m.browser.Init()
		}
	}
	return m, nil
}

// ID returns the ID of the form: a workspace with more than one tells by
// it which one a message is for.
func (m Model) ID() string {
	return m.spec.ID
}

// Typing reports whether keys are text now: a field that takes a line has
// the focus, or a location is typed in the browser.
func (m Model) Typing() bool {
	switch m.stage {
	case stageBrowse:
		return m.browser.Typing()
	case stageReview:
		return false
	}
	_, ok := m.form.GetFocusedField().(*huh.Input)
	return ok
}

// Keys are the keys of the form in its state, for the footer.
func (m Model) Keys() []key.Binding {
	switch m.stage {
	case stageBrowse:
		return m.browser.Keys()
	case stageReview:
		if m.review.done {
			return nil
		}
		var keys []key.Binding
		if m.ready() {
			confirm := confirmKey
			confirm.SetHelp("enter", m.action())
			keys = append(keys, confirm)
		}
		keys = append(keys, backKey)
		if m.scrolls() {
			keys = append(keys, scrollKey)
		}
		return keys
	}
	// the most important first: the key that goes back is the last
	var keys, back []key.Binding
	for _, binding := range m.form.KeyBinds() {
		switch {
		case !binding.Enabled() || binding.Help().Key == "":
		case binding.Help().Key == prevKey.Help().Key:
			back = append(back, binding)
		default:
			keys = append(keys, binding)
		}
	}
	return append(append(keys, leaveKey), back...)
}

// View draws the form into the size it was given.
func (m Model) View() string {
	switch m.stage {
	case stageBrowse:
		return m.browser.View(m.width, m.height)
	case stageReview:
		return m.reviewView()
	}
	var b strings.Builder
	b.WriteString("\n " + m.theme.Title.Render(m.spec.Title) + "\n")
	b.WriteString(m.problemLine() + "\n")
	for line := range strings.SplitSeq(m.form.View(), "\n") {
		b.WriteString(" " + line + "\n")
	}
	return b.String()
}

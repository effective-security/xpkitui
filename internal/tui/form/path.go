package form

import (
	"io"
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// browseMsg asks the form to open the browser for one of its fields.
type browseMsg struct {
	form string
	key  string
}

// The texts of a field without a value.
const (
	pathNone   = "(none)"
	pathPrompt = "> "
)

// pathField is the field of huh for a file or a folder. Its value is
// picked in the browser of the program, which the form opens; a location
// can be typed there.
type pathField struct {
	form     string
	field    Field
	value    accessor
	validate func(string) error
	styles   *huh.Styles
	theme    kit.Theme

	err     error
	focused bool
	width   int
	first   bool
}

// Init has nothing to start.
func (p *pathField) Init() tea.Cmd {
	return nil
}

// Update handles a key when the field has the focus. huh gives a field
// every other message as well, some of them twice: they are ignored.
func (p *pathField) Update(msg tea.Msg) (huh.Model, tea.Cmd) {
	press, ok := msg.(tea.KeyPressMsg)
	if !ok || !p.focused {
		return p, nil
	}
	p.err = nil
	switch {
	case key.Matches(press, browseKey):
		form, name := p.form, p.field.Key
		return p, func() tea.Msg { return browseMsg{form: form, key: name} }

	case key.Matches(press, pathNextKey):
		if p.err = p.validate(p.value.Get()); p.err != nil {
			return p, nil
		}
		return p, huh.NextField

	case key.Matches(press, prevKey) && !p.first:
		return p, huh.PrevField

	case key.Matches(press, clearKey):
		p.value.Set("")
	}
	return p, nil
}

// View draws the title, the hint and the path, which keeps its end when
// it is too long.
func (p *pathField) View() string {
	look := p.styles.Blurred
	if p.focused {
		look = p.styles.Focused
	}
	room := max(p.width-look.Base.GetHorizontalFrameSize()-len(pathPrompt), 1)

	var b strings.Builder
	b.WriteString(look.Title.Render(p.field.Title))
	if p.err != nil {
		b.WriteString(look.ErrorIndicator.String())
	}
	b.WriteString("\n")
	if p.field.Hint != "" {
		b.WriteString(look.Description.Render(p.field.Hint) + "\n")
	}
	b.WriteString(look.TextInput.Prompt.Render(pathPrompt))
	if value := p.value.Get(); value != "" {
		b.WriteString(kit.FitPath(value, room))
	} else {
		b.WriteString(p.theme.Muted.Render(pathNone))
	}
	return look.Base.Width(p.width).Render(b.String())
}

// Blur takes the focus away and checks the value.
func (p *pathField) Blur() tea.Cmd {
	p.focused = false
	p.err = p.validate(p.value.Get())
	return nil
}

// Focus gives the focus.
func (p *pathField) Focus() tea.Cmd {
	p.focused = true
	return nil
}

// Error returns what is wrong with the value.
func (p *pathField) Error() error {
	return p.err
}

// Run is for a field that runs as a program of its own, which this one
// never does.
func (p *pathField) Run() error {
	return nil
}

// RunAccessible is Run for a screen reader.
func (p *pathField) RunAccessible(io.Writer, io.Reader) error {
	return nil
}

// Skip reports that the field takes the focus.
func (p *pathField) Skip() bool {
	return false
}

// Zoom reports that the field does not take the place of its page.
func (p *pathField) Zoom() bool {
	return false
}

// KeyBinds are the keys of the field, for the footer.
func (p *pathField) KeyBinds() []key.Binding {
	keys := []key.Binding{browseKey, pathNextKey}
	if !p.first {
		keys = append(keys, prevKey)
	}
	return append(keys, clearKey)
}

// WithTheme keeps the look the field was made with.
func (p *pathField) WithTheme(huh.Theme) huh.Field {
	return p
}

// WithKeyMap keeps the keys of the field.
func (p *pathField) WithKeyMap(*huh.KeyMap) huh.Field {
	return p
}

// WithWidth sets the width the field is drawn in.
func (p *pathField) WithWidth(width int) huh.Field {
	p.width = width
	return p
}

// WithHeight is ignored: the field has the height of its lines.
func (p *pathField) WithHeight(int) huh.Field {
	return p
}

// WithPosition tells the field whether it is the first of the form.
func (p *pathField) WithPosition(pos huh.FieldPosition) huh.Field {
	p.first = pos.IsFirst()
	return p
}

// GetKey returns the key of the field.
func (p *pathField) GetKey() string {
	return p.field.Key
}

// GetValue returns the path.
func (p *pathField) GetValue() any {
	return p.value.Get()
}

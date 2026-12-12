package form

import (
	"charm.land/bubbles/v2/key"
	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// styles returns the look of huh for the theme of the program: the 16
// colors, and no character outside ASCII when the theme has none.
func styles(theme kit.Theme) *huh.Styles {
	t := huh.ThemeBase(false)
	base := lipgloss.NewStyle().PaddingLeft(1).BorderLeft(true)

	// the field with the focus has a line on its left
	t.Focused.Base = base.BorderStyle(lipgloss.Border{Left: theme.Border.Left})
	t.Focused.Title = theme.Title
	t.Focused.Description = theme.Muted
	t.Focused.ErrorIndicator = theme.Error.SetString(" *")
	t.Focused.ErrorMessage = theme.Error
	t.Focused.SelectSelector = theme.Key.SetString("> ")
	t.Focused.NextIndicator = lipgloss.NewStyle().MarginLeft(1).SetString(">")
	t.Focused.PrevIndicator = lipgloss.NewStyle().MarginRight(1).SetString("<")
	t.Focused.TextInput.Placeholder = theme.Muted
	t.Focused.TextInput.Prompt = theme.Key

	t.Blurred = t.Focused
	t.Blurred.Base = base.BorderStyle(lipgloss.HiddenBorder())
	t.Blurred.Title = theme.Label
	// the option that is chosen keeps its mark when the focus is elsewhere
	t.Blurred.SelectSelector = lipgloss.NewStyle().SetString("> ")
	t.Blurred.NextIndicator = lipgloss.NewStyle()
	t.Blurred.PrevIndicator = lipgloss.NewStyle()

	t.Group.Title = theme.Muted
	return t
}

// huhTheme is styles as huh asks for them.
func huhTheme(theme kit.Theme) huh.Theme {
	return huh.ThemeFunc(func(bool) *huh.Styles { return styles(theme) })
}

// The keys of a form. The help texts are what the footer shows.
var (
	nextKey   = key.NewBinding(key.WithKeys("enter", "tab"), key.WithHelp("enter", "next"))
	prevKey   = key.NewBinding(key.WithKeys("shift+tab"), key.WithHelp("shift+tab", "back"))
	submitKey = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "review"))
	upKey     = key.NewBinding(key.WithKeys("up"), key.WithHelp("up/down", "choose"))
	downKey   = key.NewBinding(key.WithKeys("down"))
	topKey    = key.NewBinding(key.WithKeys("home"))
	bottomKey = key.NewBinding(key.WithKeys("end"))
	noKey     = key.NewBinding(key.WithDisabled())

	// the keys of a field that takes a file or a folder
	browseKey   = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "browse"))
	pathNextKey = key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "next"))
	clearKey    = key.NewBinding(key.WithKeys("backspace", "delete"), key.WithHelp("backspace", "clear"))

	// the keys of the form itself
	leaveKey   = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "leave"))
	backKey    = key.NewBinding(key.WithKeys("esc", "shift+tab"), key.WithHelp("esc", "back to the form"))
	confirmKey = key.NewBinding(key.WithKeys("enter"))
	scrollKey  = key.NewBinding(key.WithKeys("up", "down", "pgup", "pgdown"), key.WithHelp("up/down", "scroll"))
	// pasteKey makes a text input read the clipboard of the system, by
	// running a program. A form never does that: text is pasted by the
	// terminal.
	pasteKey = key.NewBinding(key.WithKeys("ctrl+v"))
)

// keyMap returns the keys of huh for the program: the keys of the footer,
// no letters that move in a list, no filter in a list, and no key that
// quits, which the root model has.
func keyMap() *huh.KeyMap {
	km := huh.NewDefaultKeyMap()
	km.Quit = noKey

	km.Input.AcceptSuggestion = noKey
	km.Input.Next = nextKey
	km.Input.Prev = prevKey
	km.Input.Submit = submitKey

	km.Select.Next = nextKey
	km.Select.Prev = prevKey
	km.Select.Submit = submitKey
	km.Select.Up = upKey
	km.Select.Down = downKey
	km.Select.GotoTop = topKey
	km.Select.GotoBottom = bottomKey
	km.Select.Filter = noKey
	km.Select.SetFilter = noKey
	km.Select.ClearFilter = noKey
	km.Select.HalfPageUp = noKey
	km.Select.HalfPageDown = noKey
	return km
}

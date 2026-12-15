package kit

import "charm.land/lipgloss/v2"

// Theme is the look of the program. It uses the 16 colors every terminal
// has, and no meaning depends on a color alone: a state is always written
// out as well.
type Theme struct {
	// ASCII draws borders with +, - and | for terminals without box
	// drawing characters.
	ASCII bool

	// Border is the border of a box.
	Border lipgloss.Border

	// Title is a heading.
	Title lipgloss.Style
	// Label is the name of a value.
	Label lipgloss.Style
	// Muted is text of less weight: hints, empty values.
	Muted lipgloss.Style
	// OK, Warn and Error mark a state.
	OK    lipgloss.Style
	Warn  lipgloss.Style
	Error lipgloss.Style
	// Header is the first line of the screen.
	Header lipgloss.Style
	// Tab and TabActive are the names of the workspaces.
	Tab       lipgloss.Style
	TabActive lipgloss.Style
	// Key is the name of a key in shortcuts and help.
	Key lipgloss.Style
	// Marker is the mark of a ceremony in the header: drawn reversed, so
	// that it is seen without color as well.
	Marker lipgloss.Style
}

// NewTheme returns the theme. With ascii, borders are drawn with ASCII
// characters.
func NewTheme(ascii bool) Theme {
	border := lipgloss.NormalBorder()
	if ascii {
		border = lipgloss.ASCIIBorder()
	}
	label := lipgloss.NewStyle().Foreground(lipgloss.Color("6"))
	heading := label.Bold(true)
	accent := lipgloss.NewStyle().Foreground(lipgloss.Color("3")).Bold(true)
	return Theme{
		ASCII:     ascii,
		Border:    border,
		Title:     heading,
		Label:     label,
		Muted:     lipgloss.NewStyle().Faint(true),
		OK:        lipgloss.NewStyle().Foreground(lipgloss.Color("2")),
		Warn:      accent,
		Error:     lipgloss.NewStyle().Foreground(lipgloss.Color("1")).Bold(true),
		Header:    heading,
		Tab:       lipgloss.NewStyle(),
		TabActive: heading.Reverse(true),
		Key:       accent.Underline(true),
		Marker:    lipgloss.NewStyle().Bold(true).Reverse(true),
	}
}

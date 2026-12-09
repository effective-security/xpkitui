package kit

import (
	"fmt"

	"charm.land/bubbles/v2/key"
)

// MaxWorkspaces is the number of workspaces that have a function key: F2 to
// F10.
const MaxWorkspaces = 9

// KeyMap has the keys that mean the same on every screen.
type KeyMap struct {
	// Quit ends the program.
	Quit key.Binding
	// Help lists the keys of the screen. Its key that is a character is
	// text while a field is typed in; f1 always works.
	Help key.Binding
	// Workspaces open a workspace by its place on the bar.
	Workspaces []key.Binding
}

// DefaultKeyMap returns the key map of the program. Workspaces are on
// function keys, because letters and digits type into fields.
func DefaultKeyMap() KeyMap {
	km := KeyMap{
		Quit: key.NewBinding(key.WithKeys("ctrl+c"), key.WithHelp("ctrl+c", "quit")),
		Help: key.NewBinding(key.WithKeys("?", "f1"), key.WithHelp("?", "help")),
	}
	for i := range MaxWorkspaces {
		name := fmt.Sprintf("f%d", i+2)
		km.Workspaces = append(km.Workspaces, key.NewBinding(key.WithKeys(name), key.WithHelp(name, "workspace")))
	}
	return km
}

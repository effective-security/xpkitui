package kit

import (
	"fmt"
	"strconv"

	"charm.land/bubbles/v2/key"
)

// MaxWorkspaces is the number of workspaces that have keys of their own:
// the digits 1 to 9, alt with them, and the function keys F2 to F10.
const MaxWorkspaces = 9

// firstFunction is the number of the function key of the first workspace.
const firstFunction = 2

// KeyMap has the keys that mean the same on every screen.
type KeyMap struct {
	// Quit ends the program.
	Quit key.Binding
	// Help lists the keys of the screen. Its key that is a character is
	// text while a field is typed in; f1 always works.
	Help key.Binding
	// Next and Prev open the workspace after and the one before the open
	// one; after the last comes the first. A workspace keeps them while
	// it shows a form or a line that is typed (Typist, Modal).
	Next key.Binding
	Prev key.Binding
	// Places open a workspace with the digit of its place on the bar. A
	// workspace keeps them as it keeps Next and Prev.
	Places []key.Binding
	// AltPlaces and Functions open a workspace by its place on the bar in
	// every state of a screen: alt with the digit, and the function keys
	// from F2, F1 being the list of the keys. No form uses these keys and
	// none of them is text.
	AltPlaces []key.Binding
	Functions []key.Binding
}

// DefaultKeyMap returns the key map of the program.
//
// A workspace has several keys, because the terminal, or a program the
// terminal runs in, may take some of them for itself: function keys and
// alt with a digit are often taken, tab and a digit never are. Those two
// are keys of a form and text in a field, so there the others are needed.
func DefaultKeyMap() KeyMap {
	km := KeyMap{
		Quit: key.NewBinding(key.WithKeys("ctrl+c"), key.WithHelp("ctrl+c", "quit")),
		Help: key.NewBinding(key.WithKeys("?", "f1"), key.WithHelp("?", "help")),
		Next: key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "next workspace")),
		Prev: key.NewBinding(key.WithKeys("shift+tab"), key.WithHelp("shift+tab", "workspace before")),
	}
	for i := range MaxWorkspaces {
		place := strconv.Itoa(i + 1)
		alt := "alt+" + place
		function := fmt.Sprintf("f%d", i+firstFunction)
		km.Places = append(km.Places, key.NewBinding(key.WithKeys(place), key.WithHelp(place, "workspace")))
		km.AltPlaces = append(km.AltPlaces, key.NewBinding(key.WithKeys(alt), key.WithHelp(alt, "workspace")))
		km.Functions = append(km.Functions, key.NewBinding(key.WithKeys(function), key.WithHelp(function, "workspace")))
	}
	return km
}

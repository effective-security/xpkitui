package kit

import (
	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
)

// Workspace is one entry of the workspace bar: a screen with its own state.
// The root model owns the frame around it and gives it the messages it does
// not handle itself.
type Workspace interface {
	// Title is the name on the workspace bar.
	Title() string
	// Init returns the command that loads what the workspace shows first.
	Init() tea.Cmd
	// Update handles a message and returns the workspace in its new state.
	Update(msg tea.Msg) (Workspace, tea.Cmd)
	// View draws the workspace into a body of the given size. Lines longer
	// than width and lines beyond height are cut by the frame.
	View(width, height int) string
	// Keys are the keys of the workspace in its current state, for the
	// footer.
	Keys() []key.Binding
}

// Typist is a workspace that has a state in which keys are text, because
// a field is typed in. In that state a key that is a character is given
// to the workspace, also when it is one of the keys that work everywhere.
type Typist interface {
	// Typing reports whether keys are text now.
	Typing() bool
}

// Modal is a workspace that has a state in which the keys that move along
// the bar of workspaces are its own: it shows a form, where tab and
// shift+tab move between the fields, or asks a question that any key
// answers. In that state tab, shift+tab and the digits are given to the
// workspace. So they are while a Typist is typing, which needs no Modal
// for it. KeyMap.AltPlaces and KeyMap.Functions open a workspace in every
// state.
type Modal interface {
	// Modal reports whether the keys that move along the bar are keys of
	// the workspace now.
	Modal() bool
}

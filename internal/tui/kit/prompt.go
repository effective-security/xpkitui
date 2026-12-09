package kit

import (
	"strings"
	"unicode/utf8"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// maxPromptText is the number of characters a prompt takes: more than any
// word it asks for.
const maxPromptText = 64

// promptCursor is drawn after what was typed.
const promptCursor = "_"

var (
	promptSendKey   = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "confirm"))
	promptCancelKey = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "cancel"))
	promptEraseKey  = key.NewBinding(key.WithKeys("backspace"))
)

// PromptMsg is sent when enter ends the line of a prompt. A command sends
// it, so it may arrive late: its owner takes it only when ID is the ID of
// the prompt that is shown.
type PromptMsg struct {
	// ID is the ID of the prompt.
	ID string
	// Text is what was typed.
	Text string
}

// PromptCancelledMsg is sent when esc leaves a prompt.
type PromptCancelledMsg struct {
	// ID is the ID of the prompt.
	ID string
}

// Prompt is the line in which the operator types a word before something
// happens that the word stands for: the approval of a signature. It is the
// last element of a page that shows what the word is for.
//
// A prompt decides nothing. It gives what was typed to its owner
// (PromptMsg), who has the text compared where the rule is: the word of an
// approval is checked in package ops, not here and not in a screen. Only
// keys make the text: a paste is not taken, so that the word is typed.
//
// An owner that asks more than once gives each prompt an ID of its own, so
// that the word typed for one question does not answer the next one.
type Prompt struct {
	id  string
	ask string
	// typed is the line.
	typed string
	// refused says why the line before was not taken.
	refused string
}

// NewPrompt returns a prompt. ask says what to type and what happens
// then: "Type approve to sign with this key".
func NewPrompt(id, ask string) Prompt {
	return Prompt{
		id:  id,
		ask: ask,
	}
}

// ID returns the ID of the prompt, which its messages carry.
func (p Prompt) ID() string {
	return p.id
}

// Text returns what is typed.
func (p Prompt) Text() string {
	return p.typed
}

// Refuse returns the prompt with an empty line and the reason the line
// before was not taken. The prompt stays open.
func (p Prompt) Refuse(reason string) Prompt {
	p.typed, p.refused = "", reason
	return p
}

// Update handles a key: a character is added to the line, backspace takes
// the last one away, enter gives the line to the owner and esc leaves.
// Every other message, a paste included, changes nothing.
func (p Prompt) Update(msg tea.Msg) (Prompt, tea.Cmd) {
	press, ok := msg.(tea.KeyPressMsg)
	if !ok {
		return p, nil
	}
	id := p.id
	switch {
	case key.Matches(press, promptSendKey):
		text := p.typed
		return p, func() tea.Msg { return PromptMsg{ID: id, Text: text} }
	case key.Matches(press, promptCancelKey):
		return p, func() tea.Msg { return PromptCancelledMsg{ID: id} }
	case key.Matches(press, promptEraseKey):
		if _, size := utf8.DecodeLastRuneInString(p.typed); size > 0 {
			p.typed = p.typed[:len(p.typed)-size]
		}
	case press.Text != "":
		if text := p.typed + Typed(press.Text); utf8.RuneCountInString(text) <= maxPromptText {
			p.typed = text
		}
		p.refused = ""
	}
	return p, nil
}

// Keys are the keys of the prompt.
func (p Prompt) Keys() []key.Binding {
	return []key.Binding{promptSendKey, promptCancelKey}
}

// View draws the prompt for a body of the given width: what is asked, the
// line, and why the line before was not taken.
func (p Prompt) View(theme Theme, width int) []string {
	lines := []string{" " + theme.Title.Render(SanitizeLine(p.ask)+":")}
	lines = append(lines, " > "+SanitizeLine(p.typed)+promptCursor)
	if p.refused != "" {
		for line := range strings.SplitSeq(ansi.Wrap(SanitizeLine(p.refused), max(width-2, 1), ""), "\n") {
			lines = append(lines, " "+theme.Warn.Render(line))
		}
	}
	return lines
}

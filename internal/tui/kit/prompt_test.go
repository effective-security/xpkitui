package kit

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// typeInto gives the messages to a prompt and returns it with what it
// sent.
func typeInto(p Prompt, msgs ...tea.Msg) (Prompt, []tea.Msg) {
	var sent []tea.Msg
	for _, msg := range msgs {
		var cmd tea.Cmd
		p, cmd = p.Update(msg)
		sent = append(sent, tuitest.Run(cmd)...)
	}
	return p, sent
}

func TestPrompt(t *testing.T) {
	t.Parallel()
	theme := NewTheme(false)
	p := NewPrompt("sign", "Type approve to sign with this key")
	assert.Equal(t, "sign", p.ID())
	assert.Empty(t, Prompt{}.ID())
	assert.Empty(t, p.Text())
	assert.Equal(t, []string{
		" Type approve to sign with this key:",
		" > _",
	}, strings.Split(tuitest.Plain(strings.Join(p.View(theme, 60), "\n")), "\n"))

	p, sent := typeInto(p, tuitest.Text("aprove")...)
	assert.Empty(t, sent, "a character sends nothing")
	assert.Equal(t, "aprove", p.Text())

	// backspace takes the last character away, and none from an empty line
	p, sent = typeInto(p, tuitest.Key("backspace"), tuitest.Key("backspace"), tuitest.Key("backspace"), tuitest.Key("backspace"))
	assert.Empty(t, sent)
	assert.Equal(t, "ap", p.Text())
	p, _ = typeInto(p, tuitest.Text("prove")...)
	assert.Equal(t, "approve", p.Text())
	assert.Contains(t, tuitest.Plain(strings.Join(p.View(theme, 60), "\n")), " > approve_")

	// enter gives the line to the owner and leaves it as it is
	p, sent = typeInto(p, tuitest.Key("enter"))
	assert.Equal(t, []tea.Msg{PromptMsg{ID: "sign", Text: "approve"}}, sent)
	assert.Equal(t, "approve", p.Text())

	p, sent = typeInto(p, tuitest.Key("esc"))
	assert.Equal(t, []tea.Msg{PromptCancelledMsg{ID: "sign"}}, sent)
	assert.Equal(t, "approve", p.Text())

	assert.Equal(t, []string{"enter", "esc"}, []string{p.Keys()[0].Help().Key, p.Keys()[1].Help().Key})
}

// The text of a prompt is made by keys only, and by nothing that cannot
// be drawn.
func TestPromptTakesOnlyTypedText(t *testing.T) {
	t.Parallel()
	p := NewPrompt("sign", "Type approve")

	p, sent := typeInto(p,
		tea.PasteMsg{Content: "approve"},
		tea.WindowSizeMsg{Width: 80, Height: 24},
		tuitest.Key("tab"),
		tuitest.Key("up"),
		tuitest.Key("ctrl+v"),
		tuitest.Key("f2"),
	)
	assert.Empty(t, sent)
	assert.Empty(t, p.Text(), "a paste and a key that is no character type nothing")

	// enter on an empty line sends the empty line: the owner refuses it
	_, sent = typeInto(p, tuitest.Key("enter"))
	assert.Equal(t, []tea.Msg{PromptMsg{ID: "sign"}}, sent)

	p, _ = typeInto(p, tea.KeyPressMsg{Code: 'a', Text: "a\x1b[2J\U0000202eb"})
	assert.Equal(t, "a[2Jb", p.Text(), "an escape and a character that turns the text are not taken")

	p, _ = typeInto(NewPrompt("sign", "Type approve"), tuitest.Text(strings.Repeat("x", maxPromptText+10))...)
	assert.Len(t, p.Text(), maxPromptText)

	p, _ = typeInto(NewPrompt("sign", "Type approve"), tuitest.Text("d\u00e9j\u00e0")...)
	p, _ = typeInto(p, tuitest.Key("backspace"))
	assert.Equal(t, "d\u00e9j", p.Text(), "backspace takes a character, not a byte")
}

func TestPromptRefuse(t *testing.T) {
	t.Parallel()
	theme := NewTheme(false)
	p, _ := typeInto(NewPrompt("sign", "Type approve to sign"), tuitest.Text("yes")...)

	p = p.Refuse("Nothing was signed: the word is approve.")
	assert.Empty(t, p.Text())
	view := tuitest.Plain(strings.Join(p.View(theme, 30), "\n"))
	assert.Equal(t, " Type approve to sign:\n > _\n Nothing was signed: the word\n is approve.", view)

	// the reason stays until something is typed
	p, _ = typeInto(p, tuitest.Key("backspace"))
	assert.Len(t, p.View(theme, 60), 3)
	p, _ = typeInto(p, tuitest.Text("a")...)
	require.Len(t, p.View(theme, 60), 2)

	// what is asked and what is said come from the caller and are drawn safely
	hostile := NewPrompt("x", "Type \x1b[31mapprove").Refuse("no\nway\x07")
	drawn := strings.Join(hostile.View(theme, 60), "\n")
	assert.NotContains(t, drawn, "\x1b[31m")
	assert.NotContains(t, drawn, "\x07")
}

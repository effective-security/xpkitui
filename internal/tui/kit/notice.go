package kit

import tea "charm.land/bubbletea/v2"

// NoticeMsg asks the root model to show one line in the footer, until the
// next key press. A workspace sends it to report what an action did.
type NoticeMsg struct {
	// Text is the message. It is sanitized when it is drawn.
	Text string
	// Error marks a failure.
	Error bool
}

// Notify returns the command that shows text in the footer.
func Notify(text string) tea.Cmd {
	return func() tea.Msg { return NoticeMsg{Text: text} }
}

// NotifyError returns the command that shows an error in the footer.
func NotifyError(err error) tea.Cmd {
	return func() tea.Msg { return NoticeMsg{Text: err.Error(), Error: true} }
}

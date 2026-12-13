package screentest

import (
	"context"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// maxSteps ends a drive that does not come to rest.
const maxSteps = 2000

// Drive gives the messages to the workspace one after the other. After
// each it runs the commands the workspace returns and gives their messages
// back to it, until the workspace is at rest, and only then gives the next:
// a key is typed when the one before has had its effect, as a person types.
// An operation is run at once and its result is given to the workspace.
//
// It returns the workspace and the messages that are for the root model:
// a notice, the level of the log, the provider in use, the working folder,
// a request to cancel, a request to show another workspace (kit.ShowMsg),
// the marker of the header (kit.SessionMsg) and lines to print after the
// screen ends (kit.KeepMsg). The two the root model gives to every workspace,
// kit.ProviderMsg and kit.WorkDirMsg, are given to the workspace as well.
func Drive(t testing.TB, w kit.Workspace, msgs ...tea.Msg) (kit.Workspace, []tea.Msg) {
	t.Helper()
	var out []tea.Msg
	steps := 0
	for _, first := range msgs {
		queue := []tea.Msg{first}
		for ; len(queue) > 0; steps++ {
			require.Less(t, steps, maxSteps, "the workspace does not come to rest")
			msg := queue[0]
			queue = queue[1:]
			switch msg := msg.(type) {
			case kit.NoticeMsg, kit.LogLevelMsg, kit.CancelOperationMsg, kit.ShowMsg, kit.SessionMsg, kit.KeepMsg:
				out = append(out, msg)
				continue
			case kit.ProviderMsg, kit.WorkDirMsg:
				out = append(out, msg)
			case kit.StartOperationMsg:
				if result := msg.Operation.Run(context.Background()); result != nil {
					queue = append(queue, result)
				}
				continue
			}
			var cmd tea.Cmd
			w, cmd = w.Update(msg)
			queue = append(queue, tuitest.Run(cmd)...)
		}
	}
	return w, out
}

// Keys returns the messages of key presses, for Drive.
func Keys(names ...string) []tea.Msg {
	out := make([]tea.Msg, len(names))
	for i, name := range names {
		out[i] = tuitest.Key(name)
	}
	return out
}

// Notices returns the texts of the notices among the messages for the
// root model, and whether one of them is an error.
func Notices(msgs []tea.Msg) (texts []string, failed bool) {
	for _, msg := range msgs {
		if notice, ok := msg.(kit.NoticeMsg); ok {
			texts = append(texts, notice.Text)
			failed = failed || notice.Error
		}
	}
	return texts, failed
}

// Provider returns the text of the last kit.ProviderMsg among the messages
// for the root model, and whether there was one.
func Provider(msgs []tea.Msg) (string, bool) {
	var text string
	var found bool
	for _, msg := range msgs {
		if p, ok := msg.(kit.ProviderMsg); ok {
			text, found = p.Text, true
		}
	}
	return text, found
}

// Session returns the kit.SessionMsg with the highest number among the
// messages for the root model, as the header keeps it, and whether there
// was one.
func Session(msgs []tea.Msg) (kit.SessionMsg, bool) {
	var last kit.SessionMsg
	var found bool
	for _, msg := range msgs {
		if s, ok := msg.(kit.SessionMsg); ok && (!found || s.Seq >= last.Seq) {
			last, found = s, true
		}
	}
	return last, found
}

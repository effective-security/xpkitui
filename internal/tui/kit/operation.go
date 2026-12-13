package kit

import (
	"context"

	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"
)

// ErrBusy is the reason an operation was not started: another one runs.
var ErrBusy = errors.New("another operation is running")

// Operation is work that takes time: a call into a library that may wait
// for a device or the network. The root model runs one operation at a
// time, on a goroutine of its own, and keeps the function that cancels it.
//
// A workspace starts one with StartOperation and knows that it runs until
// the message of Run or of Failed comes back to it.
type Operation struct {
	// Title says what runs, for the header and the log: "Generate key".
	Title string
	// Run does the work and returns the message with the result. It gives
	// ctx to every call that takes one; when ctx has ended, the result is
	// the error of the context. The message goes to every workspace, so
	// its type belongs to the workspace that starts the operation.
	Run func(ctx context.Context) tea.Msg
	// Failed makes the message that is given in place of the result when
	// Run gave none: the operation was not started because another one
	// runs (ErrBusy), or Run panicked. The footer has the reason in both
	// cases; without Failed the workspaces get no message.
	Failed func(err error) tea.Msg
}

// StartOperationMsg asks the root model to run an operation.
type StartOperationMsg struct {
	// Operation is what to run.
	Operation Operation
}

// StartOperation returns the command that runs op.
func StartOperation(op Operation) tea.Cmd {
	return func() tea.Msg { return StartOperationMsg{Operation: op} }
}

// CancelOperationMsg asks the root model to end the context of the
// operation that runs. The operation still returns its result.
type CancelOperationMsg struct{}

// CancelOperation returns the command that cancels the running operation.
// A workspace gives it for esc while its operation runs.
func CancelOperation() tea.Cmd {
	return func() tea.Msg { return CancelOperationMsg{} }
}

// LogLevelMsg tells the root model the level of the log, for the header.
type LogLevelMsg struct {
	// Level is the name of the level.
	Level string
	// Seq is the number of the change. Commands return in any order: the
	// root model keeps the level with the highest number.
	Seq int
}

// SetLogLevel returns the command that shows level in the header. seq is
// the number of the change, which grows with every one.
func SetLogLevel(level string, seq int) tea.Cmd {
	return func() tea.Msg { return LogLevelMsg{Level: level, Seq: seq} }
}

// ProviderMsg tells that the providers in use have changed. The root model
// shows Text in the header and gives the message to every workspace, so
// that one that shows keys or tokens reads them again.
type ProviderMsg struct {
	// Text names the default provider; empty when no provider is open. It
	// is sanitized when it is drawn.
	Text string
	// Seq is the number of the change: the generation of the provider
	// manager (provider.Manager.Current), which every workspace that opens
	// or closes the providers of the program gives. Commands return in any
	// order: the root model keeps the text with the highest number.
	Seq int
}

// SetProvider returns the command that tells which provider is in use.
// seq is the number of the change, the generation of the provider manager,
// which grows with every one.
func SetProvider(text string, seq int) tea.Cmd {
	return func() tea.Msg { return ProviderMsg{Text: text, Seq: seq} }
}

// WorkDirMsg tells every workspace the folder the run works in, from which
// files are picked: the one that was looked at last in Home. The root
// model gives it to every workspace, unless a newer one was given before.
type WorkDirMsg struct {
	// Dir is the folder.
	Dir string
	// Seq is the number of the change. Commands return in any order: the
	// root model does not give the workspaces a folder with a lower
	// number than the one they have.
	Seq int
}

// The markers of the header during a ceremony (ceremony.md, section 6): a
// session of each type, and a rehearsal.
const (
	MarkerRequest   = "REQUEST"
	MarkerSigning   = "SIGNING"
	MarkerRehearsal = "REHEARSAL"
)

// SessionMsg tells what the header says about a ceremony: the marker of a
// session or a rehearsal, which cannot be missed, the name of its plan and
// how far its steps came. An empty Marker says that none runs. The root
// model keeps the message with the highest Seq: commands return in any
// order.
type SessionMsg struct {
	// Marker is MarkerRequest, MarkerSigning or MarkerRehearsal; empty
	// when no session is open and no rehearsal runs.
	Marker string
	// Name is the name of the plan, and Step how far the steps came: "step
	// 1 of 3". Both are sanitized when they are drawn.
	Name string
	Step string
	// Seq is the number of the change, which grows with every one.
	Seq int
}

// KeepMsg asks the root model to keep lines that the program prints to
// the terminal after the screen ends, so that they stay in its scrollback:
// the head of the transcript and the digest of the manifest of a session
// that was sealed (ceremony.md, "Close"). The lines are sanitized when they
// are printed.
type KeepMsg struct {
	Lines []string
}

// Keep returns the command that keeps lines to print after the screen
// ends.
func Keep(lines ...string) tea.Cmd {
	return func() tea.Msg { return KeepMsg{Lines: lines} }
}

// SetSession returns the command that tells the header about a ceremony.
func SetSession(msg SessionMsg) tea.Cmd {
	return func() tea.Msg { return msg }
}

// SetWorkDir returns the command that tells the folder the run works in.
// seq is the number of the change, which grows with every one.
func SetWorkDir(dir string, seq int) tea.Cmd {
	return func() tea.Msg { return WorkDirMsg{Dir: dir, Seq: seq} }
}

// ShownMsg is given to a workspace when it becomes the open one. A
// workspace that shows what a provider has reads it then, and not before
// the operator looks at it.
type ShownMsg struct{}

// ShowMsg asks the root model to open the workspace whose title is Title
// and to give it Msg, after kit.ShownMsg. It is how a workspace hands a
// file over to the one that works on it: the Ceremony workspace opens a
// CSR profile of a plan in CSR Profiles. Msg is a message of the workspace
// that gets it, made by a function of its package; no other workspace is
// given it. A title that no workspace has opens nothing.
type ShowMsg struct {
	// Title is the title of the workspace.
	Title string
	// Msg is given to it.
	Msg tea.Msg
}

// Show returns the command that opens the workspace with the title and
// gives it msg.
func Show(title string, msg tea.Msg) tea.Cmd {
	return func() tea.Msg { return ShowMsg{Title: title, Msg: msg} }
}

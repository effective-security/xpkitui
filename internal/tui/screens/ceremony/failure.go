package ceremony

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/review"
)

// The prefixes of the IDs of the prompts of an abort and of a destroy: each
// prompt has an ID of its own.
const (
	abortPrefix   = "ceremony/abort/"
	destroyPrefix = "ceremony/destroy/"
	// listID is the browser of the folder the list of the sessions is of.
	listID = "ceremony/list"
)

// The texts of a failure, an abort, a key left over and the list of the
// sessions.
const (
	abortAsk        = "Type the reason the session is aborted"
	noReasonText    = "A session is aborted with a reason: type it, or esc to go back."
	destroyAsk      = "Type the label of the key to destroy it"
	notLabelText    = "That is not the label of the key: nothing was destroyed. Type it, or esc to go back."
	abortingText    = "Aborting and sealing the session."
	destroyingText  = "Destroying the key. esc cancels it."
	noDestroyText   = "The session has no key left over that it can destroy."
	noIDText        = "The provider gave no ID for this key: it is destroyed outside the session."
	sessionOpenText = "A session is open: it is aborted or closed before another one goes on."
	notResumeText   = "This session cannot go on: it is sealed, or its transcript cannot be read."
	otherPlanText   = "The session was opened with another plan digest: the plan changed since, and the session cannot go on with it."
	noSessionsText  = "No session of this plan is in this folder."
	leftOverText    = "A key the session left over has the label of the new key: d destroys it first, " +
		"or, when its provider gave no ID for it, it is destroyed outside the session and the session is aborted."
	sealFailedText = "The abort is recorded, and the seal of the session failed: the session runs no step. a seals it again."
	resumingText   = "Reading the providers of the plan. esc cancels it."
)

var (
	abortKey   = key.NewBinding(key.WithKeys("a"), key.WithHelp("a", "abort the session"))
	destroyKey = key.NewBinding(key.WithKeys("d"), key.WithHelp("d", "destroy a left-over key"))
	listKey    = key.NewBinding(key.WithKeys("l"), key.WithHelp("l", "sessions"))
	resumeKey  = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "resume the session"))
	listDirKey = key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "another folder"))
)

// destroyer is a session that destroys a key it left over: a request
// session.
type destroyer interface {
	DestroyLeftOver(ctx context.Context, key evidence.Key, confirm string) (*ops.DestroyKeyResult, error)
}

// sealed is a session that was sealed on this page: what the witnesses
// keep of it.
type sealed struct {
	dir     string
	outcome evidence.Outcome
	reason  string
	seal    evidence.Seal
}

// sessionList is the list of the sessions of the open plan in a folder.
type sessionList struct {
	folder string
	// items are the sessions of the plan, in the order of their folders,
	// and broken the folders whose transcript could not be read.
	items  []*evidence.Glance
	broken []string
	// others counts the sessions of other plans, which are not shown.
	others int
	// inputs are the folders of the input sessions each session recorded
	// that are next to it, by the folder of the session.
	inputs map[string][]string
	cursor int
	seq    int
	// read says that the list was read.
	read bool
}

// abortedMsg is the result of an abort: the seal, or why the session is
// still open, with the function that points the log back at the files of
// the run when it was pointed at the session again.
type abortedMsg struct {
	seq       int
	dir       string
	reason    string
	seal      evidence.Seal
	err       error
	shown     bool
	detach    func()
	attachErr error
	// recorded says that the session ended, and only its seal failed: it
	// is sealed again, with the reason it recorded.
	recorded bool
}

// destroyedMsg is the result of the destroy of a key left over.
type destroyedMsg struct {
	seq      int
	key      evidence.Key
	leftOver []evidence.Key
	err      error
	shown    bool
}

// sessionsMsg is the list of the sessions in a folder.
type sessionsMsg struct {
	seq    int
	folder string
	list   []*evidence.Glance
	broken map[string]error
	inputs map[string][]string
	err    error
}

// ender is a session that says how it ended: once its last record is
// written, also when its seal failed after it.
type ender interface {
	Ended() evidence.Outcome
}

// sessionsFolder is the folder sessions are made in and listed from: the
// one of the last session, or the one the folder of the plan is in.
func (m Model) sessionsFolder() string {
	return cmp.Or(m.store.Folder(state.KindSession), filepath.Dir(filepath.Dir(m.report.Path)))
}

// askAbort asks for the reason of an abort.
func (m Model) askAbort() (Model, tea.Cmd) {
	if m.start.session == nil {
		return m, nil
	}
	if m.start.abortedAs != "" {
		// the abort is recorded: only the seal is tried again
		return m.abort(m.start.abortedAs)
	}
	m.seq++
	m.start.back = m.stage
	m.start.ask = kit.NewPrompt(abortPrefix+strconv.Itoa(m.seq), abortAsk)
	m.start.scroll = 0
	m.stage = stageAbort
	return m, nil
}

// destroyables are the keys the session left over that it can destroy:
// those their provider gave an ID for, of a session that destroys keys.
func (m Model) destroyables() []evidence.Key {
	if _, ok := m.start.session.(destroyer); !ok {
		return nil
	}
	var out []evidence.Key
	for _, k := range m.start.leftOver {
		if k.KeyID != "" {
			out = append(out, k)
		}
	}
	return out
}

// destroyable is the first key the session left over that it can destroy.
func (m Model) destroyable() (evidence.Key, bool) {
	list := m.destroyables()
	if len(list) == 0 {
		return evidence.Key{}, false
	}
	return list[0], true
}

// askDestroy asks for the label of a key the session left over that it
// can destroy: the first, and up and down choose another.
func (m Model) askDestroy() (Model, tea.Cmd) {
	k, ok := m.destroyable()
	if !ok {
		return m, kit.Notify(noDestroyText)
	}
	m.seq++
	m.start.back = m.stage
	m.start.target, m.start.targetAt = k, 0
	m.start.ask = kit.NewPrompt(destroyPrefix+strconv.Itoa(m.seq), destroyAsk)
	m.start.scroll = 0
	m.stage = stageDestroy
	return m, nil
}

// chooseTarget makes the next key the session can destroy, or the one
// before, the key of the prompt: a new prompt, so that a label typed for
// one key destroys no other.
func (m Model) chooseTarget(next bool) Model {
	list := m.destroyables()
	if len(list) < 2 {
		return m
	}
	at := m.start.targetAt - 1
	if next {
		at = m.start.targetAt + 1
	}
	at = max(min(at, len(list)-1), 0)
	if at == m.start.targetAt {
		return m
	}
	m.seq++
	m.start.target, m.start.targetAt = list[at], at
	m.start.ask = kit.NewPrompt(destroyPrefix+strconv.Itoa(m.seq), destroyAsk)
	return m
}

// asking reports whether the prompt of an abort or a destroy with the ID
// is shown and takes what is typed.
func (m Model) asking(id string) bool {
	return (m.stage == stageAbort || m.stage == stageDestroy) && m.busy == "" && id == m.start.ask.ID()
}

// answered takes the line of the prompt of an abort or of a destroy.
func (m Model) answered(text string) (Model, tea.Cmd) {
	if m.stage == stageAbort {
		reason := strings.TrimSpace(text)
		if reason == "" {
			m.start.ask = m.start.ask.Refuse(noReasonText)
			return m, nil
		}
		return m.abort(reason)
	}
	if text != m.start.target.Label {
		m.start.ask = m.start.ask.Refuse(notLabelText)
		return m, nil
	}
	return m.destroy(text)
}

// abort points the log back at the files of the run and seals the session
// as aborted, with its reason. A session that is not sealed stays open,
// with its log pointed at it again.
func (m Model) abort(reason string) (Model, tea.Cmd) {
	s, ok := m.start.session.(session)
	if !ok {
		return m, nil
	}
	m.seq++
	m.busy = abortingText
	seq := m.seq
	detach, attach := m.start.detach, m.attach
	// the job detaches: the model does not call it again
	m.start.detach = nil
	// undo is the detach of a log the job attached again after a panic:
	// Failed gives it to the model in the place of the one that ran
	var undo atomic.Pointer[func()]
	again := func() (func(), error) {
		if attach == nil {
			return nil, nil
		}
		stdout, stderr := s.Streams()
		return attach(s.Log(), stdout, stderr)
	}
	run := func(context.Context) (msg tea.Msg) {
		out := abortedMsg{seq: seq, dir: s.Dir(), reason: reason}
		if detach != nil {
			detach()
		}
		defer func() {
			if r := recover(); r != nil {
				// the session is still open: its log is pointed at it
				// again before the root model reports the panic
				if d, err := again(); err == nil && d != nil {
					undo.Store(&d)
				}
				panic(r)
			}
		}()
		out.seal, out.err = s.Abort(reason)
		if out.err == nil {
			return out
		}
		if e, ok := s.(ender); ok && e.Ended() != "" {
			// the abort is recorded and the files of the session are
			// closed: nothing is pointed at them again
			out.recorded = true
			return out
		}
		out.detach, out.attachErr = again()
		return out
	}
	return m, kit.StartOperation(kit.Operation{
		Title: "Abort the session",
		Run:   run,
		Failed: func(err error) tea.Msg {
			// the job did not run, and the log is still pointed at the
			// session; or it panicked, and pointed the log at the session
			// again: the model keeps the detach of that
			if d := undo.Load(); d != nil {
				return abortedMsg{seq: seq, err: err, shown: true, detach: *d}
			}
			return abortedMsg{seq: seq, err: err, shown: true, detach: detach}
		},
	})
}

// aborted takes the result of an abort: the page of the seal, or the
// session that is still open.
func (m Model) aborted(msg abortedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	if msg.err != nil && msg.recorded {
		// the session ended: a sealed it again, with the reason recorded
		if m.start.abortedAs == "" {
			m.start.abortedAs = msg.reason
		}
		m.stage = m.start.back
		return m, notifyUnlessShown(errors.WithMessage(msg.err, sealFailedText), msg.shown)
	}
	if msg.err != nil {
		m.start.detach = msg.detach
		m.stage = m.start.back
		err := errors.WithMessage(msg.err, "the session was not aborted")
		if msg.attachErr != nil {
			err = errors.Join(err, msg.attachErr)
		}
		return m, notifyUnlessShown(err, msg.shown)
	}
	m.start.sealed = &sealed{
		dir:     msg.dir,
		outcome: evidence.OutcomeAborted,
		reason:  cmp.Or(m.start.abortedAs, msg.reason),
		seal:    msg.seal,
	}
	m.start.session, m.start.stepper = nil, nil
	// the lines of the log of the session are not waited for any more
	m.logGens++
	m.start.scroll = 0
	m.stage = stageSealed
	m, mark := m.marked()
	return m, tea.Batch(mark, kit.Notify("The session was aborted and sealed: "+msg.dir))
}

// destroy destroys the key the prompt asked for, in the session, which
// checks the label again and records it.
func (m Model) destroy(label string) (Model, tea.Cmd) {
	d, ok := m.start.session.(destroyer)
	s, isSession := m.start.session.(session)
	if !ok || !isSession {
		return m, nil
	}
	m.seq++
	m.busy = destroyingText
	seq, k := m.seq, m.start.target
	return m, kit.StartOperation(kit.Operation{
		Title: "Destroy the key " + kit.SanitizeLine(k.Label),
		Run: func(ctx context.Context) tea.Msg {
			_, err := d.DestroyLeftOver(ctx, k, label)
			return destroyedMsg{seq: seq, key: k, leftOver: s.LeftOver(), err: err}
		},
		Failed: func(err error) tea.Msg {
			return destroyedMsg{seq: seq, key: k, err: err, shown: true}
		},
	})
}

// destroyed takes the result of a destroy: the page the operator came
// from, with the keys left over now.
func (m Model) destroyed(msg destroyedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	if msg.leftOver != nil || msg.err == nil {
		m.start.leftOver = msg.leftOver
	}
	m.stage = m.start.back
	if msg.err != nil {
		return m, notifyUnlessShown(errors.WithMessage(msg.err, "the key was not destroyed"), msg.shown)
	}
	return m, kit.Notify("The key " + kit.SanitizeLine(msg.key.Label) + " was destroyed, and the session recorded it.")
}

// promptLines are the lines of the page of an abort or a destroy: what
// the word does, and the prompt.
func (m Model) promptLines(width int) []string {
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, review.NameWidth, width)
	}
	lines := []string{""}
	if m.stage == stageAbort {
		lines = append(lines, " "+m.theme.Title.Render("Abort the session"), "")
		lines = append(lines, m.theme.HintLines("The session is sealed as aborted, with the reason: it runs no step after. "+
			"Its folder stays, as evidence of what it did; a key it left over stays in its provider and is listed in its report.", width)...)
		if n := len(m.start.leftOver); n > 0 {
			lines = append(lines, "", review.Section(m.theme, "Keys left over"))
			for _, k := range m.start.leftOver {
				lines = append(lines, m.leftOverLines(k, width)...)
			}
		}
	} else {
		k := m.start.target
		lines = append(lines, " "+m.theme.Title.Render("Destroy a key the session left over"), "")
		if n := len(m.destroyables()); n > 1 {
			lines = append(lines, m.theme.HintLines(fmt.Sprintf("Key %d of %d the session can destroy: up and down choose another.",
				m.start.targetAt+1, n), width)...)
			lines = append(lines, "")
		}
		lines = append(lines, value("Label", k.Label)...)
		lines = append(lines, value("Provider", k.Provider)...)
		lines = append(lines, value("Key ID", k.KeyID)...)
		lines = append(lines, "")
		lines = append(lines, m.theme.HintLines("The key is destroyed in its provider, and the session records it. "+
			"It cannot be undone. The session destroys no key other than one it left over.", width)...)
	}
	lines = append(lines, "")
	return append(lines, m.start.ask.View(m.theme, width)...)
}

// leftOverLines draw a key the session left over.
func (m Model) leftOverLines(k evidence.Key, width int) []string {
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, review.NameWidth, width)
	}
	lines := value("Label", k.Label)
	lines = append(lines, value("Provider", k.Provider)...)
	if k.KeyID == "" {
		return append(lines, value("Key ID", noIDText)...)
	}
	return append(lines, value("Key ID", k.KeyID)...)
}

// sealedLines are the page of a session that was sealed here.
func (m Model) sealedLines(width int) []string {
	s := m.start.sealed
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, review.NameWidth, width)
	}
	lines := []string{"", " " + m.theme.Title.Render("The session is sealed: "+string(s.outcome)), ""}
	lines = append(lines, value("Session", filepath.Base(s.dir))...)
	if s.reason != "" {
		lines = append(lines, value("Reason", s.reason)...)
	}
	lines = append(lines, value("Transcript", s.seal.TranscriptHead)...)
	lines = append(lines, value("Manifest", s.seal.ManifestDigest)...)
	lines = append(lines, "")
	return append(lines, m.theme.HintLines("The witnesses keep the head of the transcript and the digest of the manifest: "+
		"xpkitui ceremony verify with the folder of the session checks it against them. esc goes back to the plan.", width)...)
}

// listSessions reads the sessions of the open plan in a folder.
func (m Model) listSessions(folder string) (Model, tea.Cmd) {
	if m.report == nil || m.report.Plan == nil {
		return m, kit.Notify(notReadText)
	}
	// the list of before is not shown under the folder of now
	m.list = sessionList{folder: folder, seq: m.list.seq + 1, cursor: m.list.cursor}
	m.stage = stageSessions
	seq := m.list.seq
	return m, func() tea.Msg {
		list, broken, err := evidence.LookAll(folder)
		inputs := map[string][]string{}
		for _, g := range list {
			inputs[g.Dir] = inputsNextTo(g)
		}
		return sessionsMsg{seq: seq, folder: folder, list: list, broken: broken, inputs: inputs, err: err}
	}
}

// inputsNextTo returns the folders of the input sessions a session
// recorded that are next to it, each once. A recorded name is a name of a
// folder: one that is no name ("", ".", "..") is left out.
func inputsNextTo(g *evidence.Glance) []string {
	folder := filepath.Dir(g.Dir)
	var out []string
	for _, in := range g.Inputs {
		name := filepath.Base(in.Session)
		if name == "" || name == "." || name == ".." || name == string(filepath.Separator) {
			continue
		}
		path := filepath.Join(folder, name)
		if slices.Contains(out, path) {
			continue
		}
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			out = append(out, path)
		}
	}
	return out
}

// listed takes the sessions in the folder: those of the open plan are
// listed.
func (m Model) listed(msg sessionsMsg) (Model, tea.Cmd) {
	if msg.seq != m.list.seq || m.report == nil || m.report.Plan == nil {
		return m, nil
	}
	name := m.report.Plan.Name
	l := sessionList{folder: msg.folder, seq: m.list.seq, read: true, inputs: msg.inputs}
	for _, g := range msg.list {
		if g.Name == name {
			l.items = append(l.items, g)
		} else {
			l.others++
		}
	}
	for dir := range msg.broken {
		l.broken = append(l.broken, dir)
	}
	slices.Sort(l.broken)
	l.cursor = max(min(m.list.cursor, len(l.items)-1), 0)
	m.list = l
	if msg.err != nil {
		return m, kit.NotifyError(msg.err)
	}
	return m, nil
}

// glanceState says how far a session came and whether it goes on.
func (m Model) glanceState(g *evidence.Glance) string {
	switch {
	case g.Sealed:
		return "sealed, " + string(g.Ended)
	case g.Ended != "":
		return string(g.Ended) + ", not sealed"
	case g.PlanDigest != m.report.Digest:
		return "plan changed"
	}
	return "can go on"
}

// sessionLines are the lines of the list of the sessions, and the line of
// the cursor.
func (m Model) sessionLines(width int) (lines []string, at int) {
	l := m.list
	lines = []string{
		"",
		" " + m.theme.Title.Render("The sessions of "+kit.SanitizeLine(m.report.Plan.Name)),
		"",
		m.theme.ValueLine("Folder", l.folder, labelWidth, width),
		"",
	}
	at = -1
	switch {
	case !l.read:
		return append(lines, " "+m.theme.Muted.Render("Reading...")), at
	case len(l.items) == 0:
		lines = append(lines, m.theme.HintLines(noSessionsText, width)...)
	default:
		table := kit.Table{
			Theme: m.theme,
			Columns: []kit.Column{
				{Title: "Session", Max: 48},
				{Title: "Type", Width: 8},
				{Title: "Steps", Width: 8},
				{Title: "State", Max: 24},
			},
			Cursor: l.cursor,
		}
		for _, g := range l.items {
			table.Rows = append(table.Rows, []string{
				filepath.Base(g.Dir),
				string(g.Type),
				fmt.Sprintf("%d of %d", len(g.Done), len(g.Steps)),
				m.glanceState(g),
			})
		}
		at = len(lines) + 1 + l.cursor
		lines = append(lines, strings.Split(table.View(width, len(table.Rows)+1), "\n")...)
		g := l.items[l.cursor]
		lines = append(lines, "", " "+m.theme.Title.Render("The session under the cursor"))
		lines = append(lines, m.glanceLines(g, width)...)
	}
	if len(l.broken) > 0 {
		lines = append(lines, "", " "+m.theme.Title.Render("Folders whose transcript cannot be read"))
		for _, dir := range l.broken {
			lines = append(lines, "   "+kit.FitPath(filepath.Base(dir), max(width-4, 1)))
		}
	}
	if l.others > 0 {
		lines = append(lines, "")
		lines = append(lines, m.theme.HintLines(fmt.Sprintf("%d sessions of other plans are not listed.", l.others), width)...)
	}
	lines = append(lines, "")
	return append(lines, m.theme.HintLines("enter resumes a session that can go on: the providers of the plan are loaded, "+
		"the transcript is checked, a step that ran when the program stopped is failed, and the preflight runs again. "+
		"f lists another folder.", width)...), at
}

// glanceLines say when a session was opened and what it recorded last.
func (m Model) glanceLines(g *evidence.Glance, width int) []string {
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, review.NameWidth, width)
	}
	lines := value("Opened", g.Opened.UTC().Format(time.DateTime)+" UTC")
	last := string(g.Last.Type)
	if g.Last.Step != "" {
		last += " of " + g.Last.Step
	}
	lines = append(lines, value("Last record", last+", "+g.Last.Time)...)
	if len(g.Done) > 0 {
		lines = append(lines, value("Done", strings.Join(g.Done, ", "))...)
	}
	if g.Torn {
		lines = append(lines, value("Transcript", "its last line was not written whole: a resume takes it out")...)
	}
	return lines
}

// sessionsKey handles a key of the list of the sessions.
func (m Model) sessionsKey(press tea.KeyPressMsg) (Model, tea.Cmd) {
	l := m.list
	switch {
	case key.Matches(press, backKey):
		m.stage = stagePlan
	case press.String() == "up":
		m.list.cursor = max(l.cursor-1, 0)
	case press.String() == "down":
		m.list.cursor = max(min(l.cursor+1, len(l.items)-1), 0)
	case key.Matches(press, reloadKey):
		return m.listSessions(l.folder)
	case key.Matches(press, listDirKey):
		m.browser = kit.NewBrowser(m.theme, kit.BrowserOptions{
			ID:      listID,
			Dir:     l.folder,
			Title:   "Pick the folder whose sessions are listed",
			Folders: true,
		})
		m.stage = stageBrowse
		return m, m.browser.Init()
	case key.Matches(press, resumeKey) && m.resumable():
		return m.resume(l.items[l.cursor])
	}
	return m, nil
}

// resume shows the start of a session that goes on: a signing session
// takes the sealed sessions it recorded, found next to it, and enter loads
// the providers of the plan and resumes it.
func (m Model) resume(g *evidence.Glance) (Model, tea.Cmd) {
	switch {
	case m.start.session != nil:
		return m, kit.Notify(sessionOpenText)
	case g.Sealed:
		return m, kit.Notify(notResumeText)
	case g.PlanDigest != m.report.Digest:
		return m, kit.Notify(otherPlanText)
	}
	m.start = start{
		typ:     g.Type,
		skipped: map[string]bool{},
		folder:  filepath.Dir(g.Dir),
		inputs:  slices.Clone(m.list.inputs[g.Dir]),
		resume:  g,
	}
	m.stage = stageSetup
	return m, nil
}

// resumeLines are the lines of the start of a session that goes on, and the
// line of the cursor.
func (m Model) resumeLines(width int) (lines []string, at int) {
	s := m.start
	g := s.resume
	lines = []string{
		"",
		" " + m.theme.Title.Render("Resume the "+string(g.Type)+" session of "+kit.SanitizeLine(g.Name)),
		"",
	}
	// the names have the width of those of glanceLines
	for _, v := range [][2]string{
		{"Session", filepath.Base(g.Dir)},
		{"Providers", m.report.Plan.Crypto},
		{"Steps", fmt.Sprintf("%d of %d done", len(g.Done), len(g.Steps))},
	} {
		lines = append(lines, m.theme.ValueLines(v[0], v[1], review.NameWidth, width)...)
	}
	lines = append(lines, m.glanceLines(g, width)...)
	at = -1
	if s.typ == evidence.SessionSigning {
		lines = append(lines, "", " "+m.theme.Title.Render("Input sessions"))
		if len(s.inputs) < len(g.Inputs) {
			lines = append(lines, m.theme.HintLines(fmt.Sprintf("The session took from %d sealed sessions, and %d are next to it: "+
				"a adds the others.", len(g.Inputs), len(s.inputs)), width)...)
		}
		for i, path := range s.inputs {
			mark := "  "
			if s.cursor == i {
				mark, at = " >", len(lines)
			}
			lines = append(lines, mark+" "+kit.FitPath(path, max(width-4, 1)))
		}
	}
	lines = append(lines, "")
	hint := "enter loads the providers of the plan, in the place of the ones the program has open, and resumes the session: " +
		"its transcript is checked, a step that ran when the program stopped is failed, and the preflight runs again."
	if s.typ == evidence.SessionSigning {
		hint += " a adds an input session, d removes the one under the cursor."
	}
	return append(lines, m.theme.HintLines(hint, width)...), at
}

// resumedLines say what the transcript of a session that goes on had.
func (m Model) resumedLines(r *plan.Resumed, width int) []string {
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, review.NameWidth, width)
	}
	lines := []string{"", " " + m.theme.Title.Render("Resumed")}
	last := string(r.Last.Type)
	if r.Last.Step != "" {
		last += " of " + r.Last.Step
	}
	lines = append(lines, value("Last record", last+", "+r.Last.Time)...)
	if r.Interrupted != "" {
		lines = append(lines, value("Interrupted", "the step "+r.Interrupted+
			" ran when the program stopped: it failed, and runs again after a new review and approval")...)
	}
	if r.Torn > 0 {
		lines = append(lines, value("Transcript", fmt.Sprintf("its last line, %d bytes, was not written whole and was taken out", r.Torn))...)
	}
	return lines
}

// resumable reports whether enter resumes the session under the cursor:
// it is not sealed, of the plan as it is, and no other session is open.
func (m Model) resumable() bool {
	l := m.list
	if !l.read || len(l.items) == 0 || m.start.session != nil {
		return false
	}
	g := l.items[l.cursor]
	return !g.Sealed && g.PlanDigest == m.report.Digest
}

// sessionsKeys are the keys of the list of the sessions.
func (m Model) sessionsKeys() []key.Binding {
	var keys []key.Binding
	l := m.list
	if m.resumable() {
		keys = append(keys, resumeKey)
	}
	if len(l.items) > 1 {
		keys = append(keys, moveKey)
	}
	return append(keys, listDirKey, reloadKey, backKey)
}

// failureKeys are the keys of an open session that a failure needs: the
// abort, and the destroy of a key left over.
func (m Model) failureKeys() []key.Binding {
	if m.start.session == nil {
		return nil
	}
	keys := []key.Binding{abortKey}
	if _, ok := m.destroyable(); ok {
		keys = append(keys, destroyKey)
	}
	return keys
}

// failureKey handles the keys of failureKeys; false for another key.
func (m Model) failureKey(press tea.KeyPressMsg) (Model, tea.Cmd, bool) {
	switch {
	case m.start.session == nil:
		return m, nil, false
	case key.Matches(press, abortKey):
		m, cmd := m.askAbort()
		return m, cmd, true
	case key.Matches(press, destroyKey):
		if _, ok := m.destroyable(); !ok {
			return m, nil, false
		}
		m, cmd := m.askDestroy()
		return m, cmd, true
	}
	return m, nil, false
}

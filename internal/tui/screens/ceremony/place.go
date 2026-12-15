package ceremony

import (
	"cmp"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// outputID is the browser the output folder is picked in.
const outputID = "ceremony/output"

// errPlanRenamed is a plan whose name changed between the question of the
// folder of its rehearsal and the rehearsal.
var errPlanRenamed = errors.New("the name of the plan changed, and the folder of its rehearsal with it: h asks again")

var (
	confirmKey = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "rehearse"))
	replaceKey = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "rehearse and replace"))
	outputKey  = key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "another output folder"))
)

// placement is the question before a rehearsal: the folder it is written
// to.
type placement struct {
	// output is the output folder that was looked at.
	output string
	// place is the folder of the rehearsal in it; err says why none can be
	// written there, and there is no place then.
	place *plan.Place
	err   error
	// back is the stage the question was asked from.
	back stage
}

// placedMsg is the look at the folder of a rehearsal.
type placedMsg struct {
	seq    int
	output string
	place  *plan.Place
	// found is the rehearsal of the plan in the output folder, and findErr
	// why it was not read.
	found   *plan.Found
	findErr error
	err     error
}

// output is the output folder of the program, the one of Home: the
// rehearsals are in it. Empty when none was picked.
func (m Model) output() string {
	return m.store.Selected(state.KindOutput)
}

// rehearse asks where the rehearsal of the open plan is written: the folder
// is shown, and what is in it, before anything runs. Without an output
// folder one is picked first.
func (m Model) rehearse() (Model, tea.Cmd) {
	switch {
	case m.report == nil || m.report.Plan == nil:
		return m, kit.Notify(notReadText)
	case m.report.BlocksRehearsal():
		return m, kit.Notify(blockedText)
	}
	m.placement = placement{back: m.stage}
	if m.output() == "" {
		return m.browseOutput()
	}
	return m.look()
}

// browseOutput shows the browser of the output folder.
func (m Model) browseOutput() (Model, tea.Cmd) {
	dir := cmp.Or(m.output(), m.store.Folder(state.KindOutput), m.base)
	m.browser = kit.NewBrowser(m.theme, kit.BrowserOptions{
		ID:      outputID,
		Title:   "Pick the output folder: the rehearsal is written to " + plan.RehearsalFolder + "/ in it",
		Dir:     dir,
		Folders: true,
	})
	m.stage = stageBrowse
	return m, m.browser.Init()
}

// pickedOutput takes the output folder that was picked: it is the one of
// Home from now on.
func (m Model) pickedOutput(path string) (Model, tea.Cmd) {
	m.store.Select(state.KindOutput, path)
	m.store.SetFolder(state.KindOutput, path)
	m.stage = stagePlan
	// the page of a rehearsal in another folder is not gone back to
	m.placement.back = stagePlan
	m, look := m.look()
	return m, tea.Batch(m.save, look)
}

// closedOutput goes back from the browser of the output folder.
func (m Model) closedOutput() Model {
	m.stage = m.placement.back
	if m.placement.output != "" {
		m.stage = stagePlace
	}
	return m
}

// look looks at the folder of the rehearsal, as a command.
func (m Model) look() (Model, tea.Cmd) {
	m.seq++
	m.reading = true
	seq, report, output := m.seq, m.report, m.output()
	return m, func() tea.Msg {
		msg := placedMsg{seq: seq, output: output}
		msg.place, msg.err = plan.FindPlace(output, report)
		msg.found, msg.findErr = plan.FindRehearsal(report, output)
		return msg
	}
}

// placed takes the look at the folder of the rehearsal: the question is
// shown.
func (m Model) placed(msg placedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.reading = false
	m.found, m.findErr = msg.found, msg.findErr
	m.placement.output, m.placement.place, m.placement.err = msg.output, msg.place, msg.err
	m.stage = stagePlace
	return m, nil
}

// placeKey handles a key of the question.
func (m Model) placeKey(press tea.KeyPressMsg) (Model, tea.Cmd) {
	switch {
	case key.Matches(press, backKey):
		m.stage = m.placement.back
		if m.found == nil {
			// the page of a rehearsal that is gone
			m.stage = stagePlan
		}
	case key.Matches(press, outputKey):
		return m.browseOutput()
	case key.Matches(press, confirmKey) && m.placement.place != nil:
		return m.runRehearsal()
	}
	return m, nil
}

// placeKeys are the keys of the question.
func (m Model) placeKeys() []key.Binding {
	switch {
	case m.placement.place == nil:
		return []key.Binding{outputKey, backKey}
	case m.placement.place.There:
		return []key.Binding{replaceKey, outputKey, backKey}
	}
	return []key.Binding{confirmKey, outputKey, backKey}
}

// placeLines are the lines of the question.
func (m Model) placeLines(width int) []string {
	p := m.placement
	lines := []string{"", " " + m.theme.Title.Render("Rehearse "+kit.SanitizeLine(m.report.Plan.Name)), ""}
	lines = append(lines, m.theme.ValueLines("Output", p.output, labelWidth, width)...)
	other := m.theme.Key.Render("f") + " picks another output folder; " + m.theme.Key.Render("esc") + " goes back."
	if p.place == nil {
		text := "the folder cannot be used"
		if p.err != nil {
			text = p.err.Error()
		}
		lines = append(lines, "", " "+m.theme.Error.Render("The rehearsal cannot be written there."))
		lines = append(lines, m.wrapped(text, width)...)
		lines = append(lines, "")
		if errors.Is(p.err, plan.ErrNotRehearsal) {
			other = "A folder that is not one of a rehearsal is never replaced. " + other
		}
		return append(lines, m.theme.HintLines(other, width)...)
	}
	lines = append(lines, m.theme.ValueLines("Folder", p.place.Dir, labelWidth, width)...)
	lines = append(lines, "")
	confirm := " rehearses the plan and writes the folder. "
	if p.place.There {
		confirm = " rehearses the plan and replaces it. "
		lines = append(lines, " "+m.theme.Warn.Render("The folder has a rehearsal, which is replaced:"))
		name := p.place.Plan
		if name == "" {
			name = "not known: its " + plan.ExpectFile + " cannot be read"
		}
		lines = append(lines, m.theme.ValueLine("Plan", name, labelWidth, width))
		if !p.place.Made.IsZero() {
			lines = append(lines, m.theme.ValueLine("Made", p.place.Made.UTC().Format(time.DateTime)+" UTC", labelWidth, width))
		}
		lines = append(lines, m.labeled("State", m.rehearsalState(m.found, m.findErr)))
	} else {
		lines = append(lines, " The folder has no rehearsal: it is created when it is not there.")
	}
	lines = append(lines, "")
	return append(lines, m.theme.HintLines("The plan runs in memory: no provider of it is loaded, and the folder of the plan is not changed. "+
		m.theme.Key.Render("enter")+confirm+other, width)...)
}

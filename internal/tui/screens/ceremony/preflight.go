package ceremony

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/cockroachdb/errors"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// preflightID is the ID of the form of the preflight.
const preflightID = "ceremony/preflight"

// The fields of the form of the preflight.
const (
	operatorField     = "operator"
	witnessesField    = "witnesses"
	clockField        = "clock"
	warningsField     = "warnings"
	notRehearsedField = "rehearsal"
	labelsField       = "labels"
	requestField      = "request"
)

const (
	// witnessSeparator separates the names of the witnesses in their field.
	witnessSeparator = ";"
	// clockLayout is how the clock of the session is shown.
	clockLayout = "2006-01-02 15:04:05 UTC"
	// listed is the number of warnings and labels a question names; the
	// others are counted.
	listed = 3
	// checkingText is the busy line of the preflight.
	checkingText = "Running the checks of the preflight. esc cancels it."
)

// clockHint is under the time of the preflight. The time is the clock of
// the machine when the preflight was prepared, which the operator compares
// with a clock of the room: it does not run.
var clockHint = fmt.Sprintf("That is when this question was prepared: compare it with a clock of the room, counting the time since. "+
	"The certificates are dated by this clock, and the answer counts for %d minutes from that time.", int(plan.ClockSkew/time.Minute))

var (
	againKey   = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "answer again"))
	answersKey = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "answer"))
	toPlanKey  = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back to the plan"))
)

// checkedMsg is the result of a preflight. When it did not pass, survey is
// what the next one shows: the clock has gone on.
type checkedMsg struct {
	seq    int
	result *plan.Preflight
	survey *plan.Survey
	err    error
	// shown says that the footer has the error already.
	shown bool
}

// preflightForm shows the form of the preflight of the open session: the
// people present, the time, and what the operator acknowledges or
// compares. The names typed before are kept; the time is confirmed again.
func (m Model) preflightForm() (Model, tea.Cmd) {
	spec := m.preflightSpec()
	m.form = form.New(m.theme, spec, m.width, m.height)
	m.stage = stageForm
	return m, m.form.Init()
}

// listText names the first items of a list and counts the others.
func listText(items []string) string {
	text := strings.Join(items[:min(len(items), listed)], "; ")
	if more := len(items) - listed; more > 0 {
		text += fmt.Sprintf("; and %d more", more)
	}
	return text
}

// preflightSpec is the form of the preflight of the open session.
func (m Model) preflightSpec() form.Spec {
	s := m.start
	survey := s.survey
	kept := func(field string) string {
		return s.answers[field]
	}
	people := []form.Field{
		{
			Key:   operatorField,
			Title: "Operator",
			Hint:  "The name of the person at the keyboard.",
			Kind:  form.Text,
			Value: kept(operatorField),
			Validate: func(v string) error {
				if strings.TrimSpace(v) == "" {
					return errors.New("a session has an operator")
				}
				return nil
			},
		},
		{
			Key:   witnessesField,
			Title: "Witnesses",
			Hint:  "Their names, with " + witnessSeparator + " between two.",
			Kind:  form.Text,
			Value: kept(witnessesField),
		},
	}
	questions := []form.Field{{
		Key:     clockField,
		Title:   "The clock of this machine said " + survey.Clock.UTC().Format(clockLayout),
		Hint:    clockHint,
		Kind:    form.Choice,
		Options: yesNo("Yes, the time is right"),
	}}
	if n := len(survey.Warnings); n > 0 {
		var texts []string
		for _, f := range survey.Warnings {
			texts = append(texts, f.Message)
		}
		questions = append(questions, form.Field{
			Key:     warningsField,
			Title:   fmt.Sprintf("The plan has %d warnings", n),
			Hint:    kit.SanitizeLine(listText(texts)),
			Kind:    form.Choice,
			Value:   kept(warningsField),
			Options: yesNo("Go on with them"),
		})
	}
	if !survey.Rehearsed {
		questions = append(questions, form.Field{
			Key:     notRehearsedField,
			Title:   "The plan was not rehearsed as it is",
			Hint:    "The results of the steps are not compared with a rehearsal: h on the plan rehearses it.",
			Kind:    form.Choice,
			Value:   kept(notRehearsedField),
			Options: yesNo("Go on without a rehearsal"),
		})
	}
	if n := len(survey.Labels); n > 0 {
		var texts []string
		for _, l := range survey.Labels {
			texts = append(texts, fmt.Sprintf("%s gives %s, which %s of %s has", l.Step, l.Planned, l.Label, l.Provider))
		}
		questions = append(questions, form.Field{
			Key:     labelsField,
			Title:   labelsTitle(n),
			Hint:    kit.SanitizeLine(listText(texts)),
			Kind:    form.Choice,
			Value:   kept(labelsField),
			Options: yesNo("Go on: the new keys have the same labels"),
		})
	}
	pages := []form.Page{
		{Title: "The people present", Fields: people},
		{Title: "The time and the plan", Fields: questions},
	}
	if len(survey.Requests) > 0 {
		var digests []form.Field
		for i, r := range survey.Requests {
			digests = append(digests, form.Field{
				Key:   requestField + strconv.Itoa(i),
				Title: kit.SanitizeLine("SHA-256 of the request of " + r.Step),
				Hint:  kit.SanitizeLine(fmt.Sprintf("%s is %s here: type the digest that came with it.", r.File, r.SHA256)),
				Kind:  form.Text,
				Value: kept(requestField + strconv.Itoa(i)),
			})
		}
		pages = append(pages, form.Page{Title: "The requests from outside the plan", Fields: digests})
	}
	return form.Spec{
		ID:     preflightID,
		Title:  "The preflight of the " + string(m.start.typ) + " session",
		Action: "run the checks",
		Pages:  pages,
	}
}

// participants are the people the form of the preflight names.
func participants(values form.Values) []evidence.Participant {
	out := []evidence.Participant{{
		Role: plan.RoleOperator,
		Name: strings.TrimSpace(values[operatorField]),
	}}
	for name := range strings.SplitSeq(values[witnessesField], witnessSeparator) {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, evidence.Participant{Role: plan.RoleWitness, Name: name})
		}
	}
	return out
}

// answersOf turns the values of the form of the preflight into its
// answers.
func answersOf(survey *plan.Survey, values form.Values) plan.Answers {
	a := plan.Answers{
		Participants: participants(values),
		Warnings:     values[warningsField] == answerYes,
		NotRehearsed: values[notRehearsedField] == answerYes,
		Labels:       values[labelsField] == answerYes,
		Requests:     map[string]string{},
	}
	if values[clockField] == answerYes {
		a.Clock = survey.Clock
	}
	for i, r := range survey.Requests {
		a.Requests[r.File] = strings.ToLower(strings.TrimSpace(values[requestField+strconv.Itoa(i)]))
	}
	return a
}

// submittedPreflight runs the preflight with the answers of its form.
func (m Model) submittedPreflight(values form.Values) (Model, tea.Cmd) {
	m.form = form.Model{}
	m.stage = stageChecks
	// what is kept is what was typed, without the time: it is confirmed
	// each time
	kept := form.Values{}
	for k, v := range values {
		if k != clockField {
			kept[k] = v
		}
	}
	m.start.answers = kept
	answers := answersOf(m.start.survey, values)
	s := m.start.session
	m.seq++
	m.busy = checkingText
	seq := m.seq
	return m, kit.StartOperation(kit.Operation{
		Title: "Run the preflight",
		Run: func(ctx context.Context) tea.Msg {
			result, err := s.Preflight(ctx, answers)
			msg := checkedMsg{seq: seq, result: result, err: err}
			if err == nil && !result.Passed {
				// the next answers are to what the session shows then
				msg.survey, msg.err = s.Survey(ctx)
			}
			return msg
		},
		Failed: func(err error) tea.Msg {
			return checkedMsg{seq: seq, err: err, shown: true}
		},
	})
}

// checked takes the result of a preflight.
func (m Model) checked(msg checkedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	m.stage = stageChecks
	m.start.scroll = 0
	if msg.result != nil {
		m.start.result = msg.result
	}
	if msg.survey != nil {
		m.start.survey = msg.survey
	}
	if msg.err != nil {
		return m, notifyUnlessShown(msg.err, msg.shown)
	}
	if msg.result.Passed {
		return m, kit.Notify("The preflight passed: the steps of the session can run.")
	}
	return m, kit.Notify("The preflight did not pass: the session runs no step until it does.")
}

// checksKey handles a key of the page of the preflight.
func (m Model) checksKey(press tea.KeyPressMsg) (Model, tea.Cmd) {
	switch {
	case key.Matches(press, toPlanKey):
		m.stage = stagePlan
		if m.report == nil {
			m.stage = stageStart
		}
		return m, nil
	case key.Matches(press, sealAgainKey) && m.start.ending != nil:
		return m.sealAgain()
	case m.start.ending != nil:
		// the session runs nothing more: it is sealed again
	case key.Matches(press, againKey) && !m.passed():
		return m.preflightForm()
	case key.Matches(press, stepKey) && m.passed():
		return m.reviewStep()
	}
	if m, cmd, ok := m.failureKey(press); ok {
		return m, cmd
	}
	bottom := max(len(m.checkLines(m.width))-m.height, 0)
	switch press.String() {
	case "up":
		m.start.scroll = max(m.start.scroll-1, 0)
	case "down":
		m.start.scroll = min(m.start.scroll+1, bottom)
	case "pgup":
		m.start.scroll = max(m.start.scroll-draftPage, 0)
	case "pgdown":
		m.start.scroll = min(m.start.scroll+draftPage, bottom)
	}
	return m, nil
}

// passed reports a session whose preflight passed.
func (m Model) passed() bool {
	return m.start.result != nil && m.start.result.Passed
}

// checkLines are the lines of the page of the open session: its
// preflight, and its steps.
func (m Model) checkLines(width int) []string {
	s := m.start
	lines := []string{
		"",
		" " + m.theme.Title.Render("The "+string(s.typ)+" session of "+kit.SanitizeLine(s.name)),
		"",
		m.theme.ValueLine("Folder", s.session.Dir(), labelWidth, width),
	}
	switch {
	case s.result == nil:
		lines = append(lines, m.labeled("Preflight", m.theme.Muted.Render("not run")))
	case s.result.Passed:
		lines = append(lines, m.labeled("Preflight", m.theme.OK.Render("passed")))
	default:
		lines = append(lines, m.labeled("Preflight", m.theme.Error.Render("not passed: the session runs no step")))
	}
	if s.result != nil {
		lines = append(lines, "", " "+m.theme.Title.Render("Checks"))
		for _, c := range s.result.Checks {
			lines = append(lines, m.checkLine(c, checkWidth(s.result.Checks), width)...)
		}
	}
	lines = append(lines, "", " "+m.theme.Title.Render("Steps"))
	next, more := s.steps.next()
	for i, st := range s.steps.list {
		mark := "   "
		if m.passed() && more && i == next {
			mark = " > "
		}
		lines = append(lines, mark+kit.SanitizeLine(fmt.Sprintf("%-8s %-10s %s", kindName(st.Kind), st.ID, st.State)))
	}
	if s.resumed != nil {
		lines = append(lines, m.resumedLines(s.resumed, width)...)
	}
	if len(s.leftOver) > 0 {
		lines = append(lines, "", " "+m.theme.Title.Render("Keys left over"))
		for _, k := range s.leftOver {
			lines = append(lines, m.leftOverLines(k, width)...)
		}
	}
	lines = append(lines, "")
	var hint string
	switch {
	case m.start.ending != nil:
		return append(lines, m.theme.HintLines(strings.Replace(m.endingText(), "enter", m.theme.Key.Render("enter"), 1), width)...)
	case m.passed() && more:
		hint = "The checks are recorded in the transcript of the session. " + m.theme.Key.Render("enter") + " reviews the next step: " +
			"what it makes and with which key, and, when a key signs, the word that approves it."
	case m.passed():
		hint = strings.Replace(allDoneText, "enter", m.theme.Key.Render("enter"), 1)
	case s.result == nil:
		hint = m.theme.Key.Render("enter") + " answers the questions of the preflight."
	default:
		hint = m.theme.Key.Render("enter") + " answers again: the clock is confirmed again, and what was typed is kept. Each run of the preflight is recorded."
	}
	hint += " " + m.theme.Key.Render("a") + " aborts the session: it is sealed as aborted, with a reason."
	if _, ok := m.destroyable(); ok {
		hint += " " + m.theme.Key.Render("d") + " destroys a key the session left over, after its label is typed."
	}
	return append(lines, m.theme.HintLines(hint, width)...)
}

// checkNameWidth is the narrowest column of the names of checks: the
// names of the checks of a preflight fit in it.
const checkNameWidth = 12

// checkWidth is the width of the column of the names of the checks of a
// list: the longest name, and checkNameWidth at least.
func checkWidth(list []evidence.Check) int {
	width := checkNameWidth
	for _, c := range list {
		width = max(width, ansi.StringWidth(kit.SanitizeLine(c.Name)))
	}
	return width
}

// checkLine draws a check: its name in a column of nameWidth, its result,
// and what it found.
func (m Model) checkLine(c evidence.Check, nameWidth, width int) []string {
	mark := m.theme.OK.Render("pass")
	if c.Result != evidence.CheckPassed {
		mark = m.theme.Error.Render("FAIL")
	}
	name := kit.SanitizeLine(c.Name)
	name += strings.Repeat(" ", max(nameWidth-ansi.StringWidth(name), 0))
	head := "   " + mark + "  " + m.theme.Label.Render(name)
	if c.Details == "" {
		return []string{head}
	}
	// the mark, the two spaces after it, the name and a space
	indent := 3 + 4 + 2 + nameWidth + 1
	room := max(width-indent-1, 10)
	parts := strings.Split(ansi.Wrap(kit.SanitizeLine(c.Details), room, ""), "\n")
	out := []string{head + " " + parts[0]}
	for _, line := range parts[1:] {
		out = append(out, strings.Repeat(" ", indent)+line)
	}
	return out
}

// checksKeys are the keys of the page of the open session.
func (m Model) checksKeys() []key.Binding {
	if m.start.ending != nil {
		return m.sealedAgainKeys()
	}
	var keys []key.Binding
	switch {
	case m.allDone():
		keys = append(keys, closeKey)
	case m.passed():
		if _, more := m.start.steps.next(); more {
			keys = append(keys, stepKey)
		}
	case m.start.result == nil:
		keys = append(keys, answersKey)
	default:
		keys = append(keys, againKey)
	}
	keys = append(keys, m.failureKeys()...)
	return append(keys, toPlanKey, scrollKey)
}

// labelsTitle is the question about the keys that have a label of a step:
// "1 key has", "2 keys have".
func labelsTitle(n int) string {
	if n == 1 {
		return "1 key has a label a step gives"
	}
	return fmt.Sprintf("%d keys have a label a step gives", n)
}

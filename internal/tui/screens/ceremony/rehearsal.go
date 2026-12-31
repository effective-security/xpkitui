package ceremony

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"github.com/cockroachdb/errors"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screens/inspect"
)

// The texts of the rehearsal.
const (
	blockedText   = "The plan has an error a rehearsal meets: put it right, then rehearse it."
	noRehearsal   = "The plan has no rehearsal: h rehearses it."
	rehearsedText = "Rehearsed the plan: its certificates are in the folder that is shown."
	notInspected  = "The step has no certificate of its own: a request is signed in the signing session."
	rehearsingTxt = "Rehearsing the plan in memory. esc cancels it."
)

var (
	rehearseKey = key.NewBinding(key.WithKeys("h"), key.WithHelp("h", "rehearse"))
	viewKey     = key.NewBinding(key.WithKeys("v"), key.WithHelp("v", "rehearsal"))
	inspectKey  = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open in Inspect"))
	cancelKey   = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "cancel"))
	planKey     = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back to the plan"))
)

// rehearsal is the rehearsal the workspace shows.
type rehearsal struct {
	// found is the rehearsal of the plan in the output folder.
	found *plan.Found
	// ran says that the last run made it; earlier is the rehearsal that
	// was there before it, and changes what differs from that one.
	ran     bool
	earlier *plan.Found
	changes []plan.Change
	// err is why the run failed; nothing else is set then.
	err error
	// cursor is the step whose preview is shown.
	cursor int
}

// rehearsedMsg is the result of a rehearsal.
type rehearsedMsg struct {
	seq  int
	path string
	// report is the check of the plan the rehearsal ran: the plan is
	// checked again first, and rehearsed as it is then.
	report *plan.Report
	// found is the rehearsal of the plan after the run, and findErr
	// why it was not read.
	found   *plan.Found
	findErr error
	// earlier is the rehearsal that was there before; changes what
	// differs from it.
	earlier *plan.Found
	changes []plan.Change
	err     error
}

// rehearsalJob is what an operation of a rehearsal needs: the model is not
// read on the goroutine of the operation.
type rehearsalJob struct {
	path string
	// output is the output folder, dir the folder of the rehearsal in it
	// the operator was shown, and replace says that it had a rehearsal.
	output   string
	dir      string
	replace  bool
	lint     plan.LintOptions
	scratch  string
	redactor *logcapture.Redactor
	now      func() time.Time
}

// run checks the plan again and rehearses it: the rehearsal that was
// there is read first, to compare the new one with.
func (j rehearsalJob) run(ctx context.Context, seq int) tea.Msg {
	msg := rehearsedMsg{seq: seq, path: j.path}
	report, err := plan.Lint(j.path, j.lint)
	if err != nil {
		msg.err = err
		return msg
	}
	msg.report = report
	if report.Plan != nil && plan.RehearsalPath(j.output, report) != j.dir {
		// the operator confirmed the folder of another name
		msg.found, msg.findErr = plan.FindRehearsal(report, j.output)
		msg.err = errPlanRenamed
		return msg
	}
	// what was there is read before the rehearsal replaces it; one that
	// cannot be read is no earlier rehearsal
	msg.earlier, _ = plan.FindRehearsal(report, j.output)
	out, err := plan.Rehearse(ctx, report, plan.RehearseOptions{
		Output:   j.output,
		Replace:  j.replace,
		Folder:   j.scratch,
		Redactor: j.redactor,
		Clock:    j.now,
	})
	if err != nil {
		msg.err = err
		msg.found, msg.findErr = plan.FindRehearsal(report, j.output)
		return msg
	}
	msg.found, msg.findErr = plan.FindRehearsal(report, j.output)
	switch {
	case msg.findErr != nil:
		// the folder was changed between the write and the read
		msg.err = errors.WithMessage(msg.findErr, "read the rehearsal that was written")
		return msg
	case msg.found == nil:
		msg.err = errors.Newf("the rehearsal that was written is not in %s any more", out.Dir)
		return msg
	}
	if msg.earlier != nil {
		msg.changes = plan.CompareRehearsals(msg.earlier.Expect, out.Expect)
	}
	return msg
}

// runRehearsal starts the rehearsal of the open plan, as an operation: it
// is written to the folder the operator confirmed.
func (m Model) runRehearsal() (Model, tea.Cmd) {
	m.seq++
	m.busy = rehearsingTxt
	seq := m.seq
	// the header says that a rehearsal runs
	m, mark := m.marked()
	job := rehearsalJob{
		path:     m.report.Path,
		output:   m.placement.output,
		dir:      m.placement.place.Dir,
		replace:  m.placement.place.There,
		lint:     m.lintOptions(),
		scratch:  m.scratch,
		redactor: m.redactor,
		now:      m.now,
	}
	return m, tea.Batch(mark, kit.StartOperation(kit.Operation{
		Title: "Rehearse the plan " + kit.SanitizeLine(m.report.Plan.Name),
		Run:   func(ctx context.Context) tea.Msg { return job.run(ctx, seq) },
		Failed: func(err error) tea.Msg {
			return rehearsedMsg{seq: seq, path: job.path, err: err}
		},
	}))
}

// rehearsed takes the result of a rehearsal: the plan as it was checked
// for it, and the rehearsal, or why it failed.
func (m Model) rehearsed(msg rehearsedMsg) (Model, tea.Cmd) {
	if msg.seq != m.seq {
		return m, nil
	}
	m.busy = ""
	m, mark := m.marked()
	if msg.report != nil {
		m.report, m.rows = msg.report, rowsOf(msg.report)
		m.cursor = max(min(m.cursor, m.items()-1), 0)
		m.found, m.findErr = msg.found, msg.findErr
	}
	// the cursor stays on its step when the plan is rehearsed again
	cursor := 0
	if m.placement.back == stageRehearsal {
		cursor = m.rehearsal.cursor
	}
	m.rehearsal = rehearsal{
		found:   m.found,
		ran:     msg.err == nil,
		earlier: msg.earlier,
		changes: msg.changes,
		err:     msg.err,
	}
	m.rehearsal.cursor = max(min(cursor, len(m.steps())-1), 0)
	m.stage = stageRehearsal
	if msg.err != nil {
		return m, tea.Batch(mark, kit.NotifyError(errors.WithMessage(msg.err, "the rehearsal failed")))
	}
	return m, tea.Batch(mark, kit.Notify(rehearsedText))
}

// showRehearsal shows the rehearsal of the open plan in the output folder, as
// it is.
func (m Model) showRehearsal() (Model, tea.Cmd) {
	if m.found == nil {
		return m, kit.Notify(noRehearsal)
	}
	m.rehearsal = rehearsal{found: m.found}
	m.stage = stageRehearsal
	return m, nil
}

// rehearsalKey handles a key of the page of a rehearsal.
func (m Model) rehearsalKey(press tea.KeyPressMsg) (Model, tea.Cmd) {
	steps := m.steps()
	switch {
	case key.Matches(press, planKey):
		m.stage = stagePlan
		return m, nil
	case press.String() == "up":
		m.rehearsal.cursor = max(m.rehearsal.cursor-1, 0)
	case press.String() == "down":
		m.rehearsal.cursor = max(min(m.rehearsal.cursor+1, len(steps)-1), 0)
	case key.Matches(press, rehearseKey):
		return m.rehearse()
	case key.Matches(press, inspectKey):
		if m.rehearsal.cursor >= len(steps) {
			return m, nil
		}
		if file := steps[m.rehearsal.cursor].file; file != "" {
			return m, inspect.Open(file)
		}
		return m, kit.Notify(notInspected)
	}
	return m, nil
}

// step is a step of a plan as its rehearsal made it.
type step struct {
	kind string
	id   string
	// expect is what the rehearsal made of it; nil for a bundle, and for
	// an entry the rehearsal does not have.
	expect *plan.Expectation
	// file is its certificate or its CRL in the folder of the rehearsal.
	file string
	// change is what differs from the earlier rehearsal; nil for none.
	change *plan.Change
}

// steps are the entries of the open plan with what the rehearsal made of
// them, then the entries only the earlier rehearsal had.
func (m Model) steps() []step {
	r := m.rehearsal
	if r.found == nil {
		return nil
	}
	changeOf := func(kind, id string) *plan.Change {
		i := slices.IndexFunc(r.changes, func(c plan.Change) bool { return c.Kind == kind && c.ID == id })
		if i < 0 {
			return nil
		}
		return &r.changes[i]
	}
	var out []step
	for _, row := range m.rows {
		s := step{
			kind:   row.kind,
			id:     row.id,
			change: changeOf(row.kind, row.id),
		}
		s.file = fileOf(r.found, row.kind, row.id)
		if e := r.found.Expect; e != nil {
			i := slices.IndexFunc(e.Entries, func(x plan.Expectation) bool { return x.Kind == row.kind && x.ID == row.id })
			if i >= 0 {
				s.expect = &e.Entries[i]
			}
		}
		out = append(out, s)
	}
	for i, c := range r.changes {
		if c.State == plan.ChangeGone {
			s := step{
				kind:   c.Kind,
				id:     c.ID,
				change: &r.changes[i],
			}
			s.file = fileOf(r.found, c.Kind, c.ID)
			out = append(out, s)
		}
	}
	return out
}

// fileOf is the file a rehearsal has of an entry: its certificate or its
// CRL; empty for a request.
func fileOf(found *plan.Found, kind, id string) string {
	switch kind {
	case evidence.KindRequest:
		return ""
	case evidence.KindCRL:
		return found.CRLs[id]
	}
	return found.Certificates[id]
}

// rehearsalState says what the rehearsal of a plan in the output folder is to
// it.
func (m Model) rehearsalState(found *plan.Found, findErr error) string {
	switch {
	case findErr != nil:
		return m.theme.Error.Render(kit.SanitizeLine(findErr.Error()))
	case found == nil:
		return m.theme.Muted.Render("none")
	case found.Current:
		return m.theme.OK.Render("of this plan")
	case found.Stale:
		return m.theme.Warn.Render("of an earlier version of the plan: it changed since")
	}
	return m.theme.Error.Render(kit.SanitizeLine(found.Problem))
}

// earlierText compares a rehearsal that was just made with the one before
// it.
func (m Model) earlierText() string {
	r := m.rehearsal
	switch {
	case r.earlier == nil:
		return m.theme.Muted.Render("there was none")
	case r.earlier.Expect == nil:
		return m.theme.Warn.Render("not compared: " + kit.SanitizeLine(r.earlier.Problem))
	case len(r.changes) == 0:
		return m.theme.OK.Render("the same certificates, requests and CRLs")
	case len(r.changes) == 1:
		return m.theme.Warn.Render("1 entry differs")
	}
	return m.theme.Warn.Render(strconv.Itoa(len(r.changes)) + " entries differ")
}

// rehearsalLines are the lines of the page of a rehearsal, the line the
// step under the cursor is at, and the line after its preview.
func (m Model) rehearsalLines(width int) (lines []string, at, end int) {
	r := m.rehearsal
	name := ""
	if m.report != nil && m.report.Plan != nil {
		name = " of " + kit.SanitizeLine(m.report.Plan.Name)
	}
	lines = []string{"", " " + m.theme.Title.Render("Rehearsal"+name), ""}
	if r.err != nil || r.found == nil {
		err := r.err
		if err == nil {
			err = errors.New(noRehearsal)
		}
		lines = append(lines, " "+m.theme.Error.Render("The rehearsal failed."))
		lines = append(lines, m.wrapped(err.Error(), width)...)
		lines = append(lines, "")
		lines = append(lines, m.theme.HintLines("A rehearsal that was there before is kept as it was. "+
			m.theme.Key.Render("h")+" rehearses the plan again; "+m.theme.Key.Render("esc")+" goes back to the plan.", width)...)
		return lines, 0, 0
	}
	lines = append(lines, m.theme.ValueLine("Folder", r.found.Dir, labelWidth, width))
	lines = append(lines, m.labeled("State", m.rehearsalState(r.found, nil)))
	if r.ran {
		lines = append(lines, m.labeled("Earlier", m.earlierText()))
	}

	steps := m.steps()
	lines = append(lines, "", " "+m.theme.Title.Render("Steps"))
	columns := []kit.Column{
		{Title: "Kind", Width: 8},
		{Title: "ID", Width: 10},
		{Title: "Result", Max: 40},
	}
	// what differs from the earlier rehearsal, when there is one to
	// compare with
	compared := r.ran && r.earlier != nil && r.earlier.Expect != nil
	if compared {
		columns = append(columns, kit.Column{Title: "Since the earlier", Width: 17})
	}
	table := kit.Table{
		Theme:   m.theme,
		Columns: columns,
		Cursor:  r.cursor,
	}
	for _, s := range steps {
		file := "request only"
		switch {
		case s.file != "":
			file = filepath.Base(s.file)
		case s.kind != evidence.KindRequest:
			file = "none"
		}
		cells := []string{kindName(s.kind), s.id, file}
		if compared {
			state := ""
			if s.change != nil {
				state = s.change.State
			}
			cells = append(cells, state)
		}
		table.Rows = append(table.Rows, cells)
	}
	// the head of the table is a line before the rows
	at = len(lines) + 1 + r.cursor
	lines = append(lines, strings.Split(table.View(width, len(steps)+1), "\n")...)
	hint := m.theme.Key.Render("h") + " rehearses the plan again; " + m.theme.Key.Render("esc") + " goes back to the plan."
	if r.cursor < len(steps) {
		lines = append(lines, "")
		lines = append(lines, m.stepLines(steps[r.cursor], width)...)
		if steps[r.cursor].file != "" {
			hint = m.theme.Key.Render("enter") + " opens what the step made in Inspect. " + hint
		}
	}
	end = len(lines)
	lines = append(lines, "")
	if !r.found.Current {
		hint = "The rehearsal is not of the plan as it is: a session does not take it. " + hint
	}
	return append(lines, m.theme.HintLines(hint, width)...), at, end
}

// previewWindow returns the lines a body of the given height shows of the
// page of a rehearsal: the line at of the cursor, and as much of the
// preview under it, up to the line end, as there is room for.
func previewWindow(lines []string, at, end, height int) []string {
	if len(lines) <= height {
		return lines
	}
	top := max(min(end-height, at, len(lines)-height), 0)
	return lines[top : top+height]
}

// wrapped draws a text from outside the program, sanitized, on the lines
// it needs.
func (m Model) wrapped(text string, width int) []string {
	var lines []string
	for line := range strings.SplitSeq(kit.Sanitize(text), "\n") {
		lines = append(lines, m.theme.HintLines(line, width)...)
	}
	return lines
}

// stepLines are the preview of a step: the certificate, the request or the
// CRL its rehearsal made, and what differs from the earlier rehearsal.
func (m Model) stepLines(s step, width int) []string {
	lines := []string{" " + m.theme.Title.Render(fmt.Sprintf("%s %q", kindName(s.kind), kit.SanitizeLine(s.id)))}
	value := func(name, text string) {
		lines = append(lines, m.theme.ValueLines(name, text, labelWidth, width)...)
	}
	switch {
	case s.change != nil && s.change.State == plan.ChangeGone:
		lines = append(lines, m.theme.HintLines("The earlier rehearsal had this entry, and the plan does not have it any more.", width)...)
	case s.kind == evidence.KindBundle:
		value("File", filepath.Base(s.file))
		lines = append(lines, m.theme.HintLines("A bundle is the certificates of its CAs in one file; Inspect shows them.", width)...)
	case s.expect == nil:
		lines = append(lines, m.theme.HintLines("The rehearsal has no such step: it is of another version of the plan.", width)...)
	default:
		if c := s.expect.Certificate; c != nil {
			issuer := c.Issuer
			if s.kind == evidence.KindRoot && c.Issuer == c.Subject {
				issuer = "itself"
			}
			value("Subject", c.Subject)
			value("Issuer", issuer)
			value("Key", keyText(c.Key))
			value("CA", caText(c))
			value("Key usage", strings.Join(c.KeyUsage, ", "))
			value("Ext usage", strings.Join(c.ExtKeyUsage, ", "))
			value("Names", strings.Join(c.Names, ", "))
			value("Lifetime", lifetimeText(c.Lifetime))
			value("Extensions", extensionsText(c.Extensions))
		} else if q := s.expect.Request; q != nil {
			value("Subject", q.Subject)
			value("Key", keyText(q.Key))
			value("Names", strings.Join(q.Names, ", "))
			value("Extensions", extensionsText(q.Extensions))
			lines = append(lines, m.theme.HintLines("The request session makes the key and this request; the signing session signs it.", width)...)
		} else if l := s.expect.CRL; l != nil {
			value("CA", l.Issuer)
			value("Number", l.Number)
			value("Revoked", cmp.Or(strings.Join(l.Revoked, ", "), "none"))
			value("Lifetime", lifetimeText(l.Lifetime))
			value("Extensions", extensionsText(l.Extensions))
		}
	}
	if s.change != nil && len(s.change.Differences) > 0 {
		lines = append(lines, "", " "+m.theme.Title.Render("Since the earlier rehearsal"))
		for _, d := range s.change.Differences {
			lines = append(lines, m.wrapped(d, width)...)
		}
	}
	return lines
}

// keyText is the kind of a key: "ECDSA 384".
func keyText(k plan.KeyShape) string {
	if k.Size == 0 {
		return k.Algorithm
	}
	return k.Algorithm + " " + strconv.Itoa(k.Size)
}

// caText says whether a certificate is of a CA, and its path length.
func caText(c *plan.CertShape) string {
	switch {
	case !c.CA:
		return "no"
	case c.PathLength == nil:
		return "yes, no limit of the path"
	}
	return "yes, path length " + strconv.Itoa(*c.PathLength)
}

// lifetimeText is a lifetime in years or days when it is whole ones.
func lifetimeText(lifetime string) string {
	d, err := time.ParseDuration(lifetime)
	if err != nil || d <= 0 {
		return lifetime
	}
	return formatValidity(d)
}

// extensionsText lists extensions by their names.
func extensionsText(list []plan.ExtensionShape) string {
	var out []string
	for _, x := range list {
		if x.Critical {
			out = append(out, x.Name()+" (critical)")
		} else {
			out = append(out, x.Name())
		}
	}
	return strings.Join(out, ", ")
}

package ceremony

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/form"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// The people of the preflight of a test.
const (
	operatorName = "Ann Operator"
	witnessNames = "Bob Witness; Carol Witness"
)

// preflightValues are answers of the form of a preflight: the clock is
// confirmed with clock, and the rest acknowledged.
func preflightValues(clock string) form.Values {
	return form.Values{
		operatorField:     operatorName,
		witnessesField:    witnessNames,
		clockField:        clock,
		warningsField:     answerYes,
		notRehearsedField: answerYes,
		labelsField:       answerYes,
	}
}

// submit confirms the form that is shown with the values, as its review
// page does, and returns the workspace with the notices; the operations
// that follow run to their end.
func (f *fixture) submit(w kit.Workspace, values form.Values) (kit.Workspace, []string) {
	f.t.Helper()
	m := w.(Model)
	require.Equal(f.t, stageForm, m.stage)
	w, msgs := screentest.Drive(f.t, w, form.SubmittedMsg{ID: m.form.ID(), Values: values})
	texts, _ := screentest.Notices(msgs)
	return w, texts
}

// stepsRefused checks that the open session runs no step.
func stepsRefused(t *testing.T, s opened) {
	t.Helper()
	var err error
	switch s := s.(type) {
	case *plan.RequestSession:
		_, err = s.Review(context.Background())
	case *plan.SigningSession:
		_, err = s.Review(context.Background())
	default:
		require.Fail(t, "not a session", "%T", s)
	}
	assert.ErrorIs(t, err, plan.ErrPreflight)
}

// TestSessionRequest starts a request session of a new plan: the entries
// of its type only, a failed preflight that blocks it, and one that
// passes.
func TestSessionRequest(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()

	w, _ = f.press(w, "s")
	m := w.(Model)
	require.Equal(t, stageSetup, m.stage)
	assert.Equal(t, evidence.SessionRequest, m.start.typ)
	assert.Equal(t, f.dir, m.start.folder, "next to the folder of the plan")
	for _, r := range m.entries(evidence.SessionRequest) {
		assert.Contains(t, []string{evidence.KindRoot, evidence.KindRequest}, r.kind)
	}
	request := m.chosen()
	require.NotEmpty(t, request)
	f.golden("session_setup", w)
	assert.Equal(t, []string{"enter", "space", "t", "up/down", "f", "esc"}, helps(w.Keys()))

	// a signing session offers the signings and the bundles, and needs
	// the sessions it takes from
	w, _ = f.press(w, "t")
	m = w.(Model)
	assert.Equal(t, evidence.SessionSigning, m.start.typ)
	require.NotEmpty(t, m.chosen())
	for _, r := range m.entries(evidence.SessionSigning) {
		assert.Contains(t, []string{evidence.KindSigning, evidence.KindBundle}, r.kind)
	}
	assert.Contains(t, f.view(w), "Input sessions")
	_, texts := f.press(w, "enter")
	assert.Equal(t, []string{noInputText}, texts)
	w, _ = f.press(w, "t")
	assert.Equal(t, request, w.(Model).chosen())

	// space says whether an entry runs; without one nothing opens
	w, _ = f.press(w, "space")
	assert.Equal(t, request[1:], w.(Model).chosen())
	assert.Contains(t, f.view(w), " no ")
	w, _ = f.press(w, "space")
	assert.Equal(t, request, w.(Model).chosen())
	none := w
	for range request {
		none, _ = f.press(none, "space", "down")
	}
	_, texts = f.press(none, "enter")
	assert.Equal(t, []string{noEntryText}, texts)

	// f picks the folder; leaving the browser changes nothing
	w, _ = f.press(w, "f")
	assert.Equal(t, stageBrowse, w.(Model).stage)
	w, _ = screentest.Drive(t, w, kit.BrowserClosedMsg{ID: sessionsID})
	assert.Equal(t, stageSetup, w.(Model).stage)
	sessions := filepath.Join(f.dir, "sessions")
	require.NoError(t, os.Mkdir(sessions, 0o700))
	w, _ = f.press(w, "f")
	w, _ = screentest.Drive(t, w, kit.PickedMsg{ID: sessionsID, Path: sessions})
	assert.Equal(t, sessions, w.(Model).start.folder)

	// enter loads the providers of the plan and opens the session; the
	// provider in memory asks for nothing
	w, msgs := f.pressed(w, "enter")
	texts, failed := screentest.Notices(msgs)
	require.False(t, failed, texts)
	header, ok := screentest.Provider(msgs)
	require.True(t, ok)
	assert.Equal(t, "inmem (inmem, local)", header)
	m = w.(Model)
	require.NotNil(t, m.start.session, texts)
	dir := m.start.session.Dir()
	assert.Equal(t, sessions, filepath.Dir(dir))
	assert.Equal(t, []string{"Opened the session " + filepath.Base(dir) + ": its preflight is next."}, texts)
	assert.Equal(t, dir, f.store.Selected(state.KindSession))
	assert.Equal(t, sessions, f.store.Folder(state.KindSession))
	assert.Equal(t, stageForm, m.stage)
	assert.True(t, m.Modal())
	f.golden("preflight_form", w)
	stepsRefused(t, m.start.session)

	// a time that is not confirmed fails the preflight: no step runs
	w, texts = f.submit(w, preflightValues(answerNo))
	assert.Equal(t, []string{"The preflight did not pass: the session runs no step until it does."}, texts)
	m = w.(Model)
	require.Equal(t, stageChecks, m.stage)
	require.NotNil(t, m.start.result)
	assert.False(t, m.start.result.Passed)
	stepsRefused(t, m.start.session)
	view := f.view(w)
	assert.Contains(t, view, "FAIL  clock")
	assert.Contains(t, view, "not passed: the session runs no step")
	f.golden("preflight_failed", sessionView(w, dir))
	assert.Equal(t, []string{"enter", "a", "esc", "up/down"}, helps(w.Keys()))

	// at 80x24 the page scrolls to what enter does
	narrow, _ := screentest.Drive(t, w, small)
	assert.NotContains(t, f.viewAt(narrow, small), "enter answers again")
	narrow, _ = f.press(narrow, "pgdown", "pgdown")
	assert.Contains(t, f.viewAt(narrow, small), "enter answers again")
	narrow, _ = f.press(narrow, "pgup", "pgup", "up")
	assert.Zero(t, narrow.(Model).start.scroll)

	// enter answers again, with what was typed
	w, _ = f.press(w, "enter")
	m = w.(Model)
	require.Equal(t, stageForm, m.stage)
	assert.Equal(t, operatorName, m.start.answers[operatorField])
	assert.NotContains(t, m.start.answers, clockField, "the time is confirmed each time")
	w, texts = f.submit(w, preflightValues(answerYes))
	assert.Equal(t, []string{"The preflight passed: the steps of the session can run."}, texts)
	m = w.(Model)
	require.True(t, m.passed())
	f.golden("preflight_passed", sessionView(w, dir))
	assert.Equal(t, []string{"enter", "a", "esc", "up/down"}, helps(w.Keys()))

	// the transcript has both runs, with the people present
	transcript, err := os.ReadFile(filepath.Join(dir, "transcript.jsonl"))
	require.NoError(t, err)
	assert.Contains(t, string(transcript), "Carol Witness")
	assert.Equal(t, 2, strings.Count(string(transcript), `"name":"clock"`))

	// back on the plan, s shows the open session
	w, _ = f.press(w, "esc")
	assert.Equal(t, stagePlan, w.(Model).stage)
	assert.Contains(t, f.view(w), "s goes back to the session that is open.")
	w, _ = f.press(w, "s")
	assert.Equal(t, stageChecks, w.(Model).stage)
}

// sessionView is the workspace with the name of the folder of its session,
// which has the time in it, as <session>.
func sessionView(w kit.Workspace, dir string) kit.Workspace {
	m := w.(Model)
	m.start.session = named{opened: m.start.session, dir: filepath.Join(filepath.Dir(dir), "<session>")}
	return m
}

// named is a session with another name of its folder.
type named struct {
	opened
	dir string
}

func (n named) Dir() string { return n.dir }

// sealedRequest runs a request session of the plan of the fixture to its
// end, as an operator would in an earlier run, and returns its folder.
func (f *fixture) sealedRequest() string {
	f.t.Helper()
	ctx := context.Background()
	report, err := plan.Lint(f.planPath(), plan.LintOptions{Now: testNow})
	require.NoError(f.t, err)
	inspected, err := f.manager.Inspect(ctx, provider.Source{Config: provider.InMemory})
	require.NoError(f.t, err)
	loaded, err := f.manager.Open(ctx, inspected, inspected.Confirm())
	require.NoError(f.t, err)
	s, err := plan.NewRequestSession(plan.Options{
		Report:    report,
		Providers: loaded,
		Folder:    f.dir,
		Tool:      testTool,
		Redactor:  &logcapture.Redactor{},
		Clock:     func() time.Time { return testNow },
	})
	require.NoError(f.t, err)
	survey, err := s.Survey(ctx)
	require.NoError(f.t, err)
	pre, err := s.Preflight(ctx, answersOf(survey, preflightValues(answerYes)))
	require.NoError(f.t, err)
	require.True(f.t, pre.Passed, "%v", pre.Checks)
	for {
		if _, ok := s.Current(); !ok {
			break
		}
		review, err := s.Review(ctx)
		require.NoError(f.t, err)
		var a ops.Approval
		if req := review.Request(); req != nil {
			a, err = ops.Approve(req, ops.ApprovalWord)
			require.NoError(f.t, err)
		}
		_, err = s.Run(ctx, review, a)
		require.NoError(f.t, err)
	}
	_, err = s.Close(ctx)
	require.NoError(f.t, err)
	return s.Dir()
}

// TestSessionSigning starts a signing session that takes from a sealed
// request session, picked in the browser, and passes its preflight.
func TestSessionSigning(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	sealed := f.sealedRequest()

	w, _ = f.press(w, "s", "t")
	require.Equal(t, evidence.SessionSigning, w.(Model).start.typ)
	assert.Equal(t, []string{"enter", "space", "a", "t", "up/down", "f", "esc"}, helps(w.Keys()))

	// a folder that is not a session is not taken
	w, _ = f.press(w, "a")
	require.Equal(t, stageBrowse, w.(Model).stage)
	w, msgs := screentest.Drive(t, w, kit.PickedMsg{ID: inputsID, Path: f.dir, Info: describeSession(f.dir)})
	texts, _ := screentest.Notices(msgs)
	assert.Equal(t, []string{notSessionText}, texts)
	assert.Empty(t, w.(Model).start.inputs)

	// a message of another browser changes nothing
	w, _ = f.press(w, "a")
	w, _ = screentest.Drive(t, w, kit.PickedMsg{ID: browseID, Path: sealed})
	assert.Equal(t, stageBrowse, w.(Model).stage)
	w, _ = screentest.Drive(t, w, kit.PickedMsg{ID: inputsID, Path: sealed, Info: describeSession(sealed)})
	m := w.(Model)
	require.Equal(t, stageSetup, m.stage)
	assert.Equal(t, []string{sealed}, m.start.inputs)
	assert.Equal(t, len(m.entries(evidence.SessionSigning)), m.start.cursor, "the cursor is on the input")
	assert.Equal(t, []string{"enter", "a", "d", "t", "up/down", "f", "esc"}, helps(w.Keys()))
	f.golden("session_signing", inputView(w, sealed))

	// d removes it, and a adds it again
	w, _ = f.press(w, "d")
	assert.Empty(t, w.(Model).start.inputs)
	w, _ = f.press(w, "a")
	w, _ = screentest.Drive(t, w, kit.PickedMsg{ID: inputsID, Path: sealed, Info: describeSession(sealed)})

	// the providers are loaded again, and the session takes the requests
	// and the certificate of the issuer from its input
	w, msgs = f.pressed(w, "enter")
	texts, failed := screentest.Notices(msgs)
	require.False(t, failed, texts)
	m = w.(Model)
	require.NotNil(t, m.start.session)
	assert.IsType(t, &plan.SigningSession{}, m.start.session)
	stepsRefused(t, m.start.session)
	w, _ = f.submit(w, preflightValues(answerYes))
	m = w.(Model)
	require.True(t, m.passed())
	view := f.view(w)
	for _, check := range []string{"inputs", "requests", "issuers"} {
		assert.Contains(t, view, "pass  "+check)
	}
	assert.NotContains(t, view, "FAIL")
	for _, id := range m.chosen() {
		assert.Contains(t, view, id)
	}
}

// inputView is the workspace with the name of its input, which has the
// time in it, as <request>.
func inputView(w kit.Workspace, sealed string) kit.Workspace {
	m := w.(Model)
	m.start.inputs = []string{filepath.Join(filepath.Dir(sealed), "<request>")}
	return m
}

// TestSessionProviders confirms the module of a PKCS#11 provider and types
// the PIN of its token: the redactor has the PIN before the token, and a
// module that is not confirmed, or a plan that changed during the
// confirmation, loads nothing.
func TestSessionProviders(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	w, _ = f.press(w, "s")

	module, err := providertest.WriteModule(f.dir)
	require.NoError(t, err)
	config, err := providertest.WriteConfig(f.dir, module, "ceremony")
	require.NoError(t, err)
	read, err := f.manager.Inspect(context.Background(), provider.Source{Config: config})
	require.NoError(t, err)
	require.Len(t, read.Modules(), 1)

	m := w.(Model)
	m.seq++
	w, _ = screentest.Drive(t, m, inspectedMsg{seq: m.seq, providers: read, report: m.report})
	m = w.(Model)
	require.Equal(t, stageForm, m.stage)
	view := f.view(w)
	assert.Contains(t, view, "Load the module <dir>/"+providertest.ModuleName)
	assert.Contains(t, view, read.Modules()[0].SHA256[:16])

	// not confirmed: nothing is loaded
	w, texts := f.submit(w, form.Values{moduleField + "0": answerNo, pinField + "0": hsmPIN})
	assert.Equal(t, []string{notConfirmedText}, texts)
	assert.Equal(t, stageSetup, w.(Model).stage)
	assert.Zero(t, f.hsm.Logins())

	// a file of the plan changed while the operator confirmed: what was
	// read is not loaded, and the plan as it is now is shown
	confirmed := form.Values{
		moduleField + "0": answerYes,
		pinField + "0":    hsmPIN,
	}
	w, _ = screentest.Drive(t, w, inspectedMsg{seq: w.(Model).seq, providers: read, report: w.(Model).report})
	require.Equal(t, stageForm, w.(Model).stage)
	before := w.(Model).report.Digest
	f.changePlan()
	w, msgs := screentest.Drive(t, w, form.SubmittedMsg{ID: providerID, Values: confirmed})
	texts, _ = screentest.Notices(msgs)
	assert.Equal(t, []string{planChangedText}, texts)
	_, ok := screentest.Provider(msgs)
	assert.False(t, ok, "the providers are not changed")
	assert.Zero(t, f.hsm.Logins())
	m = w.(Model)
	assert.Equal(t, stageSetup, m.stage)
	assert.Nil(t, m.start.session)
	assert.NotEqual(t, before, m.report.Digest)

	// confirmed, with the PIN: one login, the PIN known to the redactor
	// first, and the form gone
	w, _ = screentest.Drive(t, w, inspectedMsg{seq: w.(Model).seq, providers: read, report: w.(Model).report})
	m = w.(Model)
	require.Equal(t, stageForm, m.stage)
	w, msgs = screentest.Drive(t, w, form.SubmittedMsg{ID: providerID, Values: confirmed})
	assert.Equal(t, 1, f.hsm.Logins())
	assert.Contains(t, f.redacted, hsmPIN)
	assert.Empty(t, f.early)
	header, ok := screentest.Provider(msgs)
	require.True(t, ok)
	assert.Equal(t, "SoftHSM/ceremony (pkcs11, local)", header)
	// the form of the PINs is gone: the one of the preflight is next
	assert.NotEqual(t, providerID, w.(Model).form.ID())
}

// blockingFinding is an error of a plan.
func blockingFinding() pkiconf.Finding {
	return pkiconf.Finding{Severity: pkiconf.Error, Rule: "test", Message: "an error"}
}

// noticesOf runs a command and returns the notices it gave.
func noticesOf(t *testing.T, cmd tea.Cmd) []string {
	t.Helper()
	texts, _ := screentest.Notices(tuitest.Run(cmd))
	return texts
}

// changePlan changes the plan file of the fixture, and so its digest.
func (f *fixture) changePlan() {
	f.t.Helper()
	data, err := os.ReadFile(f.planPath())
	require.NoError(f.t, err)
	require.NoError(f.t, os.WriteFile(f.planPath(), append(data, "# changed\n"...), 0o600))
}

// TestSessionPlanChanged: a file of the plan changed after it was checked
// and before its providers were read. What was read is not taken, and the
// plan is checked again; the next enter reads the providers of the plan
// as it is.
func TestSessionPlanChanged(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()
	w, _ = f.press(w, "s")
	before := w.(Model).report.Digest

	f.changePlan()
	w, msgs := f.pressed(w, "enter")
	texts, _ := screentest.Notices(msgs)
	assert.Equal(t, []string{planChangedText}, texts)
	_, ok := screentest.Provider(msgs)
	assert.False(t, ok, "nothing is loaded")
	m := w.(Model)
	assert.Equal(t, stageSetup, m.stage)
	assert.Nil(t, m.start.providers)
	assert.NotEqual(t, before, m.report.Digest)

	w, msgs = f.pressed(w, "enter")
	texts, failed := screentest.Notices(msgs)
	require.False(t, failed, texts)
	require.NotNil(t, w.(Model).start.session, texts)
	assert.Equal(t, stageForm, w.(Model).stage)
}

// TestSessionRefused: a plan without a session type, one that blocks a
// session, and a workspace without a manager.
func TestSessionRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	w := f.made()

	m := w.(Model)
	blocked := *m.report
	blocked.Findings = append(blocked.Findings, blockingFinding())
	m.report = &blocked
	_, cmd := m.setup()
	assert.Equal(t, []string{sessionBlockedText}, noticesOf(t, cmd))

	m = w.(Model)
	m.rows = nil
	_, cmd = m.setup()
	assert.Equal(t, []string{noTypeText}, noticesOf(t, cmd))

	m = w.(Model)
	m.manager = nil
	w, texts := f.press(m, "s", "enter")
	assert.Equal(t, []string{noManagerText}, texts)
	assert.Equal(t, stageSetup, w.(Model).stage)
}

// TestLabelsTitle: the question about keys with a label of a step counts
// one key in the singular ("1 keys" was found by the walk-through of the
// operator guide).
func TestLabelsTitle(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "1 key has a label a step gives", labelsTitle(1))
	assert.Equal(t, "3 keys have a label a step gives", labelsTitle(3))
}

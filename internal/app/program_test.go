package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tuitest"
)

// The keys an operator types, as a terminal sends them.
const (
	keyEnter  = "\r"
	keyDown   = "\x1b[B"
	keyEscape = "\x1b"
	keyCtrlC  = "\x03"
)

// The answers of the preflight of the program tests.
const (
	programOperator = "Ann Operator"
	programWitness  = "Bob Witness"
	programPlan     = "test-ca"
)

// frames keeps the last frame the program drew, as text: what the
// operator sees. The terminal gets the differences between two frames
// only, in which a text of the screen is not whole.
type frames struct {
	mu   sync.Mutex
	last string
	// keep says to keep every frame in all, one after the other: a test
	// that looks for a text in what was drawn reads them, since the
	// terminal gets differences between frames.
	keep bool
	all  strings.Builder
}

func (f *frames) set(frame string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = frame
	if f.keep {
		f.all.WriteString(frame)
		f.all.WriteString("\n")
	}
}

// drawn returns every frame that was kept.
func (f *frames) drawn() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.all.String()
}

// String returns the last frame.
func (f *frames) String() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last
}

// framed is the root model of the program, whose frames are kept.
type framed struct {
	tea.Model
	frames *frames
}

func (m framed) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	next, cmd := m.Model.Update(msg)
	return framed{Model: next, frames: m.frames}, cmd
}

func (m framed) View() tea.View {
	v := m.Model.View()
	m.frames.set(tuitest.Plain(v.Content))
	return v
}

// programRun is what a run of the whole program left: its exit code, what
// it printed, the last frame, every byte the terminal got, and the folder
// of its logs.
type programRun struct {
	code   int
	out    string
	errOut string
	frame  string
	screen string
	logs   string
}

// runProgram runs the program as it is started, at 120 by 40, with the
// state file and a folder of logs of the test, and an operator that types
// the keys of each step when its condition holds on the last frame.
func runProgram(t *testing.T, statePath string, steps []step, args ...string) programRun {
	t.Helper()
	var out, errOut bytes.Buffer
	var screen screenBuffer
	seen := &frames{}
	logs := t.TempDir()
	input := &operator{screen: seen, steps: steps, patience: time.Minute, done: make(chan struct{})}
	code := run(config{
		args:   append([]string{"xpkitui"}, args...),
		out:    &out,
		errOut: &errOut,
		open: func() (terminal, error) {
			return terminal{in: input, out: &screen, release: func() {}}, nil
		},
		harden:    func() error { return nil },
		statePath: statePath,
		logBase:   logs,
		options:   []tea.ProgramOption{tea.WithWindowSize(120, 40), tea.WithoutSignalHandler()},
		// the program asks nothing unless it is asked to
		api: noAPI(t),
		observe: func(m tea.Model) tea.Model {
			return framed{Model: m, frames: seen}
		},
	})
	close(input.done)
	require.False(t, input.late.Load(), "step %d of %d waited for the screen in vain; the last frame:\n%s",
		input.typed.Load()+1, len(steps), seen.String())
	require.Equal(t, len(steps), int(input.typed.Load()), "the program ended before its steps; the last frame:\n%s", seen.String())
	return programRun{
		code:   code,
		out:    out.String(),
		errOut: errOut.String(),
		frame:  seen.String(),
		screen: screen.String(),
		logs:   logs,
	}
}

// writePlan writes a plan of the hierarchy template on inmem in the
// folder, as New plan does, and returns the path of its plan file.
func writePlan(t *testing.T, dir string) string {
	t.Helper()
	req, err := plan.NewPlan(plan.TemplateHierarchy)
	require.NoError(t, err)
	req.Folder = dir
	req.Name = programPlan
	req.Organization = "Example"
	req.Country = "US"
	req.Crypto = provider.InMemory
	d, err := plan.NewDraft(req, plan.LintOptions{})
	require.NoError(t, err)
	require.False(t, d.Report.Findings.HasErrors())
	_, err = d.Save()
	require.NoError(t, err)
	return filepath.Join(d.Dir, plan.PlanFile)
}

// openPlan opens the Ceremony workspace and the plan in use there.
func openPlan() []step {
	return []step{
		{until: drawn, keys: "7"},
		{until: shows("Check selected plan"), keys: keyEnter},
	}
}

// onPlan is true on the page of the plan.
var onPlan = shows("Request session: creates the keys")

// The questions of the preflight of the plan of the tests, which has
// warnings and is rehearsed.
const (
	clockQuestion    = "The clock of this machine said"
	warningsQuestion = "The plan has 3 warnings"
)

// focused is the start of a line of the field that has the focus, on the
// page of a form in the frame of a workspace: the border of the frame,
// then the one huh draws on the left of that field. A change of either
// fails the test, which then waits in vain.
const focused = "│ │ "

// preflight answers the preflight form: the people, then yes to each
// question of the second page, which the frame names. A key that moves
// to another field is the last of what is typed at once: the form moves
// in a command, and a key typed ahead would go to the field before.
func preflight(questions ...string) []step {
	steps := []step{
		{until: shows("The people present (page 1 of 2)"), keys: programOperator + keyNext},
		{until: shows(focused + "Witnesses"), keys: programWitness + keyEnter},
	}
	for _, q := range questions {
		// the options of a choice are loaded in a command too: the
		// selector is drawn once they are
		steps = append(steps, step{until: both(shows(focused+q), shows(focused+"> No")), keys: keyDown + keyEnter})
	}
	return append(steps, step{until: shows("Press enter to"), keys: keyEnter})
}

// sessionStep is a step of a session as the title of its page names it,
// and whether a key signs in it: a bundle is written with enter.
type sessionStep struct {
	kind, id string
	signs    bool
}

// runSteps reviews and runs the steps of a session, from the page of its
// preflight to its seal, and quits.
func runSteps(list ...sessionStep) []step {
	total := strconv.Itoa(len(list))
	steps := []step{{until: shows("enter reviews the next step"), keys: keyEnter}}
	for i, s := range list {
		title := "Step " + strconv.Itoa(i+1) + " of " + total + ": " + s.kind + " " + s.id
		if s.signs {
			steps = append(steps, step{until: both(shows(title), shows("Type approve to")), keys: "approve" + keyEnter})
		} else {
			steps = append(steps, step{until: both(shows(title), shows("enter writes the bundle")), keys: keyEnter})
		}
		// enter on the result reviews the next step, or shows the close
		steps = append(steps, step{until: shows(title + "  done"), keys: keyEnter})
	}
	return append(steps,
		step{until: shows("enter closes and seals the session"), keys: keyEnter},
		// The header loses the marker of the session with a message that
		// comes after the sealed page is drawn, and ctrl+c asks while it
		// has one: the second press quits then, and is not read when the
		// first did.
		step{until: shows("The session is sealed: closed"), keys: keyCtrlC + keyCtrlC},
	)
}

// both is true when both conditions are.
func both(a, b func(string) bool) func(string) bool {
	return func(screen string) bool { return a(screen) && b(screen) }
}

// TestProgramCeremony runs the whole program three times on one state
// file, as an operator does on a machine: a rehearsal of a plan on inmem,
// its request session, and its signing session, which takes the sealed
// request session as its input. Each session is closed; the values the
// witnesses keep are on the screen and printed after it, and are the ones
// evidence.Verify reads. It does not run in parallel: a session points
// the log of the process at its folder.
func TestProgramCeremony(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	plans := filepath.Join(base, "plans")
	require.NoError(t, os.Mkdir(plans, 0o700))
	planPath := writePlan(t, plans)
	statePath := filepath.Join(base, state.FileName)
	store := state.New(statePath)
	store.Select(state.KindPlan, planPath)
	store.Select(state.KindOutput, plans)
	require.NoError(t, store.Save())

	// the rehearsal
	steps := append(openPlan(),
		step{until: onPlan, keys: "h"},
		step{until: shows("The folder has no rehearsal"), keys: keyEnter},
		step{until: shows("h rehearses the plan again"), keys: keyEscape},
		step{until: both(onPlan, shows("of this plan")), keys: keyCtrlC},
	)
	res := runProgram(t, statePath, steps)
	require.Equal(t, exitOK, res.code, res.errOut)
	rehearsal, err := os.ReadDir(filepath.Join(plans, "rehearsal", programPlan))
	require.NoError(t, err)
	assert.NotEmpty(t, rehearsal)

	// the request session: the plan is rehearsed, so the preflight asks
	// for the clock and the warnings only
	steps = append(openPlan(),
		step{until: onPlan, keys: "s"},
		step{until: shows("its preflight is next"), keys: keyEnter},
	)
	steps = append(steps, preflight(clockQuestion, warningsQuestion)...)
	steps = append(steps, runSteps(
		sessionStep{"root", "root", true},
		sessionStep{"request", "l1_ca", true},
		sessionStep{"request", "l2_ca", true},
	)...)
	res = runProgram(t, statePath, steps)
	require.Equal(t, exitOK, res.code, res.errOut)
	request := sessionDir(t, plans, evidence.SessionRequest)
	assertSealed(t, res, request, evidence.SessionRequest, 3)

	// the signing session takes the request session, picked in the
	// browser
	steps = append(openPlan(),
		step{until: onPlan, keys: "s"},
		step{until: shows("its preflight is next"), keys: "t"},
		step{until: shows("signing: signs the requests"), keys: "a"},
		// the browser lists the rehearsals, then the sealed session, which
		// enter picks
		step{until: both(shows("Pick a sealed session"), shows(">  rehearsal/")), keys: keyDown},
		step{until: both(shows("Pick a sealed session"), shows(">* "+filepath.Base(request))), keys: keyEnter},
		step{until: both(shows("Input sessions"), shows(filepath.Base(request))), keys: keyEnter},
	)
	steps = append(steps, preflight(clockQuestion, warningsQuestion)...)
	steps = append(steps, runSteps(
		sessionStep{"signing", "l1_ca", true},
		sessionStep{"signing", "l2_ca", true},
		sessionStep{"bundle", "cabundle", false},
	)...)
	res = runProgram(t, statePath, steps)
	require.Equal(t, exitOK, res.code, res.errOut)
	signing := sessionDir(t, plans, evidence.SessionSigning)
	assertSealed(t, res, signing, evidence.SessionSigning, 3)
	_, err = os.Stat(filepath.Join(signing, "out", programPlan+"_cabundle.pem"))
	require.NoError(t, err, "the bundle was written")
}

// sessionDir returns the folder of the one session of a type in the
// folder of the plans.
func sessionDir(t *testing.T, plans string, typ evidence.SessionType) string {
	t.Helper()
	return sessionOf(t, plans, typ, programPlan)
}

// sessionOf returns the folder of the one session of a type of the plan of
// a name in the folder of the plans.
func sessionOf(t *testing.T, plans string, typ evidence.SessionType, name string) string {
	t.Helper()
	list, err := filepath.Glob(filepath.Join(plans, string(typ)+"-*-"+name))
	require.NoError(t, err)
	require.Len(t, list, 1)
	return list[0]
}

// assertSealed checks that the session is sealed and verifies, and that
// the head of its transcript and the digest of its manifest are on the
// last frame and in the lines printed after it.
func assertSealed(t *testing.T, res programRun, dir string, typ evidence.SessionType, steps int) {
	t.Helper()
	transcript, err := os.ReadFile(filepath.Join(dir, evidence.TranscriptFile))
	require.NoError(t, err)
	confirmed := 0
	for line := range strings.SplitSeq(strings.TrimSpace(string(transcript)), "\n") {
		var rec struct {
			Type string            `json:"type"`
			Data evidence.Decision `json:"data"`
		}
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		if rec.Type == string(evidence.TypeDecision) && rec.Data.Prompt == "result" && rec.Data.Answer == "confirmed" {
			confirmed++
		}
	}
	assert.Equal(t, steps, confirmed, "the result of each step was confirmed, and recorded")
	_, err = os.Stat(filepath.Join(dir, "xpki.log"))
	assert.NoError(t, err, "the session has the log of the program")

	results := evidence.Verify(context.Background(), evidence.VerifyOptions{
		Dirs:           []string{dir},
		ApprovalDigest: plan.ApprovalDigest,
	})
	require.NotEmpty(t, results)
	for _, r := range results {
		require.True(t, r.OK(), "%s: %v", r.Dir, r.Findings)
	}
	seal := results[0].Seal
	require.NotEmpty(t, seal.TranscriptHead)
	assert.Contains(t, res.frame, seal.TranscriptHead)
	assert.Contains(t, res.frame, seal.ManifestDigest)
	assert.Contains(t, res.out, "The "+string(typ)+" session of "+programPlan+" was closed and sealed: "+dir)
	assert.Contains(t, res.out, "  Transcript head: "+seal.TranscriptHead)
	assert.Contains(t, res.out, "  Manifest digest: "+seal.ManifestDigest)
	assert.True(t, strings.HasPrefix(res.out, "\n"), "an empty line before them")
}

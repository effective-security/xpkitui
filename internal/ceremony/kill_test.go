package ceremony

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
)

// The environment of the child process of TestResumeAfterKill: the plan
// it runs and the folder of its sessions.
const (
	childPlanEnv     = "XPKITUI_CEREMONY_CHILD_PLAN"
	childSessionsEnv = "XPKITUI_CEREMONY_CHILD_SESSIONS"
	// stoppedLine starts the line the child writes when its step is
	// stopped, with the folder of its session.
	stoppedLine = "stopped in "
	// childTimeout ends a child that does not stop.
	childTimeout = time.Minute
)

func TestMain(m *testing.M) {
	if plan := os.Getenv(childPlanEnv); plan != "" {
		if err := stopInStep(plan, os.Getenv(childSessionsEnv)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// stopInStep is the child of TestResumeAfterKill: it runs a request session
// of a plan in memory, with its root, to the checks of the step l1, says
// where its session is, and waits there to be killed.
func stopInStep(planFile, sessions string) error {
	ctx := context.Background()
	report, err := Lint(planFile, LintOptions{})
	if err != nil {
		return err
	}
	manager := provider.New(provider.Options{})
	plan, err := manager.Inspect(ctx, provider.Source{Config: provider.InMemory})
	if err != nil {
		return err
	}
	if _, err := manager.Open(ctx, plan, plan.Confirm()); err != nil {
		return err
	}
	s, err := NewRequestSession(Options{
		Report:    report,
		Providers: manager.Session(),
		Folder:    sessions,
		Tool:      testTool,
		Redactor:  &logcapture.Redactor{},
	})
	if err != nil {
		return err
	}
	survey, err := s.Survey(ctx)
	if err != nil {
		return err
	}
	res, err := s.Preflight(ctx, Answers{
		Participants: []evidence.Participant{{Role: RoleOperator, Name: "Olga Operator"}},
		Clock:        survey.Clock,
		Warnings:     true,
		NotRehearsed: true,
		Labels:       true,
	})
	if err != nil {
		return err
	}
	if !res.Passed {
		return errors.Errorf("the preflight failed: %v", res.Checks)
	}
	s.fault = func(point string) error {
		if point == pointChecks && s.running == "l1" {
			fmt.Println(stoppedLine + s.Dir())
			select {}
		}
		return nil
	}
	for {
		review, err := s.Review(ctx)
		if err != nil {
			return err
		}
		a, err := ops.Approve(review.Request(), ops.ApprovalWord)
		if err != nil {
			return err
		}
		if _, err := s.Run(ctx, review, a); err != nil {
			return err
		}
	}
}

// TestResumeAfterKill: a child process is killed in the middle of the step
// l1, after its key was made and its files written, and the session goes on
// in this process to its seal.
func TestResumeAfterKill(t *testing.T) {
	t.Parallel()
	e := newInMemoryEngine(t)
	ctx, cancel := context.WithTimeout(e.ctx, childTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(),
		childPlanEnv+"="+filepath.Join(e.planDir, PlanFile),
		childSessionsEnv+"="+e.sessions,
	)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	dir := ""
	lines := bufio.NewScanner(stdout)
	for lines.Scan() {
		if found, ok := strings.CutPrefix(lines.Text(), stoppedLine); ok {
			dir = found
			break
		}
	}
	require.NotEmpty(t, dir, "the child did not stop in its step: %s", stderr.String())
	require.NoError(t, cmd.Process.Kill())
	err = cmd.Wait()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "the child was killed")
	assert.False(t, exit.Success())

	// what the child left: the step l1 started, its key and its files, and
	// nothing after them
	list := records(t, dir)
	last := list[len(list)-1]
	assert.Equal(t, evidence.TypeFileWritten, last.Type)
	assert.Equal(t, "l1", last.Step)
	killed := keysCreated(t, list, "l1")
	require.Len(t, killed, 1)
	assert.NoFileExists(t, filepath.Join(dir, evidence.ManifestFile))

	opts := e.options()
	opts.Clock = nil
	s, resumed, err := ResumeRequestSession(e.ctx, opts, dir)
	require.NoError(t, err)
	assert.Equal(t, "l1", resumed.Interrupted)
	assert.Equal(t, last.Seq, resumed.Last.Seq)
	assert.Equal(t, []Step{
		{ID: "root", Kind: KindRoot, State: evidence.StepDone, Attempts: 1},
		{ID: "l1", Kind: KindRequest, State: evidence.StepFailed, Attempts: 1},
		{ID: "leaf", Kind: KindRequest, State: evidence.StepNotStarted},
	}, s.Steps())
	pass(t, s)
	all(t, s)
	_, err = s.Close(e.ctx)
	require.NoError(t, err)

	list = records(t, dir)
	require.Len(t, ofType(list, evidence.TypeResume, ""), 1)
	fails := ofType(list, evidence.TypeStepFail, "l1")
	require.Len(t, fails, 1)
	assert.Contains(t, string(fails[0].Data), stoppedError)
	assert.Contains(t, string(fails[0].Data), killed[0].KeyID, "the key of the killed run is left over")
	// the key of the killed process is gone with it: the step made another
	assert.Len(t, keysCreated(t, list, "l1"), 2)
	m := manifest(t, dir)
	assert.Equal(t, evidence.OutcomeClosed, m.Result)
	assert.Len(t, m.Results, 3)

	// the session signs as one that was not stopped
	sign := e.signing(dir)
	all(t, sign)
	_, err = sign.Close(e.ctx)
	require.NoError(t, err)
}

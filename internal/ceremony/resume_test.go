package ceremony

import (
	"context"
	"github.com/effective-security/xpkitui/internal/provider"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
)

// stopped is the panic of a test that stops a step where it is, as a
// program that is killed leaves it: nothing more is recorded.
type stopped struct{}

// stopAt makes the next run of a step of a session stop at a point.
func stopAt(c *core, point string) {
	c.fault = func(at string) error {
		if at == point {
			panic(stopped{})
		}
		return nil
	}
}

// runStopped reviews and runs the next step of a session, which stops.
func runStopped(t *testing.T, s stepper) {
	t.Helper()
	review, err := s.Review(context.Background())
	require.NoError(t, err)
	a := approval(t, review)
	defer func() {
		require.IsType(t, stopped{}, recover(), "the step stopped")
	}()
	_, _ = s.Run(context.Background(), review, a)
}

// TestResumeRequest: a request session stopped in a request step, after
// its key was made, goes on in a session that signs with that key and
// makes no other.
func TestResumeRequest(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	s := e.request()
	next(t, s)
	stopAt(s.core, PointChecks)
	runStopped(t, s)
	made := keysCreated(t, records(t, s.Dir()), "l1")
	require.Len(t, made, 1)

	again, resumed, err := ResumeRequestSession(e.ctx, e.options(), s.Dir())
	require.NoError(t, err)
	assert.Equal(t, "l1", resumed.Interrupted)
	assert.Equal(t, evidence.TypeFileWritten, resumed.Last.Type, "the last record is the request the step wrote")
	assert.Zero(t, resumed.Torn)
	assert.Equal(t, []Step{
		{ID: "root", Kind: KindRoot, State: evidence.StepDone, Attempts: 1},
		{ID: "l1", Kind: KindRequest, State: evidence.StepFailed, Attempts: 1},
		{ID: "l2", Kind: KindRequest, State: evidence.StepNotStarted},
	}, again.Steps())
	assert.Equal(t, []evidence.Key{made[0]}, again.LeftOver())

	_, err = again.Review(e.ctx)
	require.ErrorIs(t, err, ErrPreflight, "a resumed session has a preflight again")
	pass(t, again)
	review, err := again.Review(e.ctx)
	require.NoError(t, err)
	assert.Equal(t, made[0].KeyID, review.CSR.Request.KeyID, "the key the step made signs")
	all(t, again)
	_, err = again.Close(e.ctx)
	require.NoError(t, err)

	list := records(t, s.Dir())
	assert.Len(t, keysCreated(t, list, "l1"), 1, "no second key")
	require.Len(t, ofType(list, evidence.TypeResume, ""), 1)
	fails := ofType(list, evidence.TypeStepFail, "l1")
	require.Len(t, fails, 1)
	assert.Contains(t, string(fails[0].Data), stoppedError)
	m := manifest(t, s.Dir())
	assert.Equal(t, evidence.OutcomeClosed, m.Result)
	assert.Len(t, m.Results, 3)
	assert.Len(t, m.Participants, 2, "the people of both preflights, once")
}

// TestResumeFixedRoot: a root stopped after its key was made leaves the
// key; with a fixed label it is destroyed before the root runs again.
func TestResumeFixedRoot(t *testing.T) {
	t.Parallel()
	e := newEngine(t, true)
	s := e.request()
	stopAt(s.core, PointChecks)
	runStopped(t, s)

	again, resumed, err := ResumeRequestSession(e.ctx, e.options(), s.Dir())
	require.NoError(t, err)
	assert.Equal(t, "root", resumed.Interrupted)
	pass(t, again)
	left := again.LeftOver()
	require.Len(t, left, 1)
	_, err = again.Review(e.ctx)
	require.ErrorIs(t, err, ErrLeftOverKey)
	_, err = again.DestroyLeftOver(e.ctx, left[0], left[0].Label)
	require.NoError(t, err)
	all(t, again)
	_, err = again.Close(e.ctx)
	require.NoError(t, err)
	list := records(t, s.Dir())
	assert.Len(t, keysCreated(t, list, "root"), 2)
	assert.Len(t, ofType(list, evidence.TypeKeyDestroyed, "root"), 1)
}

// TestResumeBetweenSteps: a session stopped between two steps has no step
// that failed, and goes on with the next one.
func TestResumeBetweenSteps(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	s := e.request()
	next(t, s)

	again, resumed, err := ResumeRequestSession(e.ctx, e.options(), s.Dir())
	require.NoError(t, err)
	assert.Empty(t, resumed.Interrupted)
	assert.Equal(t, evidence.TypeStepFinish, resumed.Last.Type)
	current, ok := again.Current()
	require.True(t, ok)
	assert.Equal(t, "l1", current.ID)
	// the root the session made has a label of the plan, and is its own:
	// the preflight does not ask about it (found by the walk-through of
	// the operator guide, M7.4)
	survey, err := again.Survey(e.ctx)
	require.NoError(t, err)
	assert.Empty(t, survey.Labels)
	res, err := again.Preflight(e.ctx, answers(t, again))
	require.NoError(t, err)
	for _, c := range res.Checks {
		if c.Name == checkLabels {
			assert.Equal(t, evidence.CheckPassed, c.Result)
			assert.Equal(t, "no key has a planned label but the key this session made", c.Details)
		}
	}
	require.True(t, res.Passed)
	all(t, again)
	_, err = again.Close(e.ctx)
	require.NoError(t, err)
	assert.Empty(t, ofType(records(t, s.Dir()), evidence.TypeStepFail, ""))
}

// TestResumeLabelsOfOthers: a resumed session leaves out only its own key:
// a key with a planned label that the session did not make is still listed
// and asked about.
func TestResumeLabelsOfOthers(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	s := e.request()
	next(t, s)
	token, err := e.providers.Provider(provider.Ref{})
	require.NoError(t, err)
	_, err = token.GenerateKey(e.ctx, keyRequest("test_root_other"))
	require.NoError(t, err)

	again, _, err := ResumeRequestSession(e.ctx, e.options(), s.Dir())
	require.NoError(t, err)
	survey, err := again.Survey(e.ctx)
	require.NoError(t, err)
	require.Len(t, survey.Labels, 1)
	assert.Equal(t, "test_root_other", survey.Labels[0].Label)
	a := answers(t, again)
	a.Labels = false
	fails(t, again, a, checkLabels, "1 key has a planned label, and not acknowledged")
}

// TestResumeOverlappingLabels: when the label of a step starts with the
// prefix of another, the listing of both has the key of the first; a
// resumed session leaves it out of both, and counts it once.
func TestResumeOverlappingLabels(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	file := filepath.Join(e.planDir, PlanFile)
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Contains(t, string(data), "key_label: test_l1*")
	e.write(PlanFile, strings.Replace(string(data), "key_label: test_l1*", "key_label: test_root_l1*", 1))
	e.report, err = Lint(file, LintOptions{})
	require.NoError(t, err)
	s := e.request()
	next(t, s)
	next(t, s)

	again, _, err := ResumeRequestSession(e.ctx, e.options(), s.Dir())
	require.NoError(t, err)
	survey, err := again.Survey(e.ctx)
	require.NoError(t, err)
	assert.Empty(t, survey.Labels, "the root and l1 are the keys of the session")
	res, err := again.Preflight(e.ctx, answers(t, again))
	require.NoError(t, err)
	require.True(t, res.Passed)
	for _, c := range res.Checks {
		if c.Name == checkLabels {
			assert.Equal(t, "no key has a planned label but the 2 keys this session made", c.Details)
		}
	}
}

// TestResumeSigning: a signing session stopped in a step goes on with its
// inputs, and is not resumed with other ones.
func TestResumeSigning(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	req := sealedRequest(t, e)
	s := e.signing(req)
	next(t, s)
	stopAt(s.core, PointFiles)
	runStopped(t, s)
	before, err := os.ReadFile(filepath.Join(s.Dir(), evidence.TranscriptFile))
	require.NoError(t, err)

	// another plan, no input: the session is left as it is
	_, _, err = ResumeSigningSession(e.ctx, e.options(), s.Dir())
	require.ErrorIs(t, err, ErrInput)
	other := *e.report
	other.Digest = "0"
	opts := e.options(req)
	opts.Report = &other
	_, _, err = ResumeSigningSession(e.ctx, opts, s.Dir())
	require.ErrorIs(t, err, evidence.ErrChanged)
	_, _, err = ResumeRequestSession(e.ctx, e.options(), s.Dir())
	require.ErrorContains(t, err, "a signing session, and a request session is resumed")
	after, err := os.ReadFile(filepath.Join(s.Dir(), evidence.TranscriptFile))
	require.NoError(t, err)
	assert.Equal(t, before, after, "nothing is written when a session is not resumed")

	again, resumed, err := ResumeSigningSession(e.ctx, e.options(req), s.Dir())
	require.NoError(t, err)
	assert.Equal(t, "l2", resumed.Interrupted)
	pass(t, again)
	all(t, again)
	_, err = again.Close(e.ctx)
	require.NoError(t, err)
	m := manifest(t, s.Dir())
	assert.Equal(t, evidence.OutcomeClosed, m.Result)
	assert.Len(t, m.Inputs, 1)
}

// TestResumeSealed: a session that is sealed is not resumed, and one whose
// last record was written and whose manifest was not is sealed.
func TestResumeSealed(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	s := e.request()
	all(t, s)
	_, err := s.Close(e.ctx)
	require.NoError(t, err)
	_, _, err = ResumeRequestSession(e.ctx, e.options(), s.Dir())
	require.ErrorIs(t, err, evidence.ErrSealed)

	// the program stopped after the last record, before the manifest
	manifestFile := filepath.Join(s.Dir(), evidence.ManifestFile)
	want, err := os.ReadFile(manifestFile)
	require.NoError(t, err)
	require.NoError(t, os.Remove(manifestFile))
	// a seal that fails says so
	require.NoError(t, os.Chmod(s.Dir(), 0o500))
	_, _, err = ResumeRequestSession(e.ctx, e.options(), s.Dir())
	require.NoError(t, os.Chmod(s.Dir(), 0o700))
	require.ErrorIs(t, err, ErrEnded)
	require.ErrorIs(t, err, ErrNotSealed)
	require.NoFileExists(t, manifestFile)
	_, _, err = ResumeRequestSession(e.ctx, e.options(), s.Dir())
	require.ErrorIs(t, err, ErrEnded)
	assert.NotErrorIs(t, err, ErrNotSealed)
	assert.Contains(t, err.Error(), "is sealed now")
	got, err := os.ReadFile(manifestFile)
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got), "the same manifest")
}

// TestResumeInMemory: a plan in memory with keys in plain is resumed in a
// signing session whose issuer has its key in plain.
func TestResumeInMemory(t *testing.T) {
	t.Parallel()
	e := newInMemoryEngine(t)
	req := e.request()
	all(t, req)
	_, err := req.Close(e.ctx)
	require.NoError(t, err)
	s := e.signing(req.Dir())
	stopAt(s.core, PointChecks)
	runStopped(t, s)

	again, resumed, err := ResumeSigningSession(e.ctx, e.options(req.Dir()), s.Dir())
	require.NoError(t, err)
	assert.Equal(t, "l1", resumed.Interrupted)
	pass(t, again)
	all(t, again)
	_, err = again.Close(e.ctx)
	require.NoError(t, err)
	assert.NoFileExists(t, filepath.Join(s.Dir(), "in", "m_root.key"), "the key in plain is not copied")
}

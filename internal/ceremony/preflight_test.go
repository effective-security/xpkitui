package ceremony

import (
	"context"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
)

// checkOfName returns the check of a preflight with a name.
func checkOfName(t *testing.T, res *Preflight, name string) evidence.Check {
	t.Helper()
	for _, c := range res.Checks {
		if c.Name == name {
			return c
		}
	}
	require.Failf(t, "no check", "the preflight has no check %q", name)
	return evidence.Check{}
}

// fails runs a preflight with answers and checks that it fails, with the
// check name failing with a message, and every other check passing.
func fails(t *testing.T, s preflighter, a Answers, name, message string) {
	t.Helper()
	res, err := s.Preflight(context.Background(), a)
	require.NoError(t, err)
	assert.False(t, res.Passed)
	for _, c := range res.Checks {
		if c.Name == name {
			assert.Equal(t, evidence.CheckFailed, c.Result, "%s: %s", c.Name, c.Details)
			assert.Contains(t, c.Details, message)
		} else {
			assert.Equal(t, evidence.CheckPassed, c.Result, "%s: %s", c.Name, c.Details)
		}
	}
}

// TestPreflightRequest runs the preflight of a request session: the
// checks of both session types and the labels, and what each fails on.
func TestPreflightRequest(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	s, err := NewRequestSession(e.options())
	require.NoError(t, err)

	_, err = s.Review(e.ctx)
	require.ErrorIs(t, err, ErrPreflight, "no step before the preflight")

	survey, err := s.Survey(e.ctx)
	require.NoError(t, err)
	assert.False(t, survey.Rehearsed)
	assert.Empty(t, survey.Labels)
	require.Len(t, survey.Modules, 1)
	assert.NotEmpty(t, survey.Modules[0].SHA256)

	good := answers(t, s)
	at := func(change func(*Answers)) Answers {
		a := good
		a.Participants = append([]evidence.Participant(nil), good.Participants...)
		a.Clock = e.clock()
		change(&a)
		return a
	}

	// the clock
	fails(t, s, at(func(a *Answers) { a.Clock = time.Time{} }), checkClock, "did not confirm")
	fails(t, s, at(func(a *Answers) { a.Clock = a.Clock.Add(-10 * time.Minute) }), checkClock, "from the clock of the session")

	// the plan
	fails(t, s, at(func(a *Answers) { a.NotRehearsed = false }), checkPlan, "not rehearsed")
	if len(survey.Warnings) > 0 {
		fails(t, s, at(func(a *Answers) { a.Warnings = false }), checkPlan, "warnings of the plan are not acknowledged")
	}

	// the participants
	for _, tc := range []struct {
		people  []evidence.Participant
		message string
	}{
		{nil, "no operator"},
		{[]evidence.Participant{{Role: RoleWitness, Name: "Walter"}}, "no operator"},
		{[]evidence.Participant{{Role: RoleOperator, Name: "Olga"}, {Role: "auditor", Name: "Ann"}}, `the role "auditor"`},
		{[]evidence.Participant{{Role: RoleOperator, Name: " "}}, "has no name"},
		{[]evidence.Participant{{Role: RoleOperator, Name: "Olga\x1b[2J"}}, "control character"},
		{[]evidence.Participant{{Role: RoleOperator, Name: strings.Repeat("O", maxParticipant+1)}}, "longer than"},
	} {
		fails(t, s, at(func(a *Answers) { a.Participants = tc.people }), checkParticipants, tc.message)
	}

	// the session: its folder is for its owner only
	require.NoError(t, os.Chmod(s.Dir(), 0o750))
	fails(t, s, at(func(*Answers) {}), checkSession, "has the mode")
	require.NoError(t, os.Chmod(s.Dir(), 0o700))

	// the network: the plan has none, and the operations would reach it
	runner := s.runner
	s.runner = ops.New(s.guard, ops.Options{})
	fails(t, s, at(func(*Answers) {}), checkNetwork, "would reach it")
	s.runner = runner

	// the program
	s.tool = evidence.Tool{}
	fails(t, s, at(func(*Answers) {}), checkTool, "is not known")
	s.tool = testTool

	res, err := s.Preflight(e.ctx, at(func(*Answers) {}))
	require.NoError(t, err)
	require.True(t, res.Passed)
	assert.Equal(t, []string{
		checkTool, checkClock, checkPlan, checkSession, checkParticipants,
		checkModules, checkProviders, checkLabels, checkNetwork,
	}, checkNames(res.Checks))
	assert.Contains(t, checkOfName(t, res, checkNetwork).Details, "off")
	assert.Contains(t, checkOfName(t, res, checkProviders).Details, ": 1 token")
	assert.NotContains(t, checkOfName(t, res, checkProviders).Details, "1 tokens")
	_, err = s.Preflight(e.ctx, good)
	require.ErrorIs(t, err, ErrStepOrder, "a preflight passes once")

	// what is recorded: the participants, the answers, the module and
	// the provider with its token
	list := records(t, s.Dir())
	assert.NotEmpty(t, ofType(list, evidence.TypeParticipant, ""))
	assert.NotEmpty(t, ofType(list, evidence.TypeDecision, ""))
	assert.NotEmpty(t, ofType(list, evidence.TypeModule, ""))
	opened := ofType(list, evidence.TypeProvider, "")
	require.NotEmpty(t, opened)
	assert.Contains(t, string(opened[len(opened)-1].Data), `"serial":"0001"`)

	all(t, s)
	_, err = s.Close(e.ctx)
	require.NoError(t, err)
	_, err = s.Survey(e.ctx)
	require.ErrorIs(t, err, ErrEnded)
	_, err = s.Preflight(e.ctx, good)
	require.ErrorIs(t, err, ErrEnded)

	// a second session finds the keys of the first by their labels
	again, err := NewRequestSession(e.options())
	require.NoError(t, err)
	survey, err = again.Survey(e.ctx)
	require.NoError(t, err)
	require.Len(t, survey.Labels, 3)
	assert.Equal(t, "root", survey.Labels[0].Step)
	assert.True(t, strings.HasPrefix(survey.Labels[0].Label, "test_root"), survey.Labels[0].Label)
	a := answers(t, again)
	a.Labels = false
	fails(t, again, a, checkLabels, "3 keys have a planned label")
	pass(t, again)
	_, err = again.Abort("the test is over")
	require.NoError(t, err)
}

// checkNames returns the names of checks.
func checkNames(list []evidence.Check) []string {
	var out []string
	for _, c := range list {
		out = append(out, c.Name)
	}
	return out
}

// noModule are providers whose PKCS#11 module was not confirmed.
type noModule struct {
	of Providers
}

// Provider returns the provider ref names.
func (p noModule) Provider(ref provider.Ref) (cryptoprov.Provider, error) {
	return p.of.Provider(ref)
}

// Providers describes the providers without their modules.
func (p noModule) Providers() []provider.Info {
	list := p.of.Providers()
	for i := range list {
		list[i].Module = nil
	}
	return list
}

// TestPreflightModules: a PKCS#11 provider whose module was not confirmed
// fails the check of the modules.
func TestPreflightModules(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.providers = noModule{e.providers}
	s, err := NewRequestSession(e.options())
	require.NoError(t, err)
	fails(t, s, answers(t, s), checkModules, "its module was not confirmed")
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
}

// endless are providers whose listing of keys never ends.
type endless struct {
	of Providers
}

// Provider returns the provider ref names, with a listing that never ends.
func (p endless) Provider(ref provider.Ref) (cryptoprov.Provider, error) {
	prov, err := p.of.Provider(ref)
	if err != nil {
		return nil, err
	}
	keys, ok := prov.(cryptoprov.KeyManager)
	if !ok {
		return nil, errors.New("the provider does not list its keys")
	}
	return endlessKeys{
		Provider:   prov,
		KeyManager: keys,
	}, nil
}

// Providers describes the providers.
func (p endless) Providers() []provider.Info {
	return p.of.Providers()
}

// endlessKeys is a provider whose every page of keys has a next one.
type endlessKeys struct {
	cryptoprov.Provider
	cryptoprov.KeyManager
}

// ListKeys returns a page without a key and with a next one.
func (endlessKeys) ListKeys(context.Context, *cryptoprov.ListKeysRequest) (*cryptoprov.ListKeysResponse, error) {
	return &cryptoprov.ListKeysResponse{
		NextPageToken: "more",
	}, nil
}

// TestPreflightLabelsCut: a listing of keys that is cut by the limit of
// pages fails the check of the labels, and is not taken as whole.
func TestPreflightLabelsCut(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.providers = endless{e.providers}
	s, err := NewRequestSession(e.options())
	require.NoError(t, err)
	_, err = s.Survey(e.ctx)
	require.ErrorContains(t, err, "cannot all be listed")
	a := Answers{
		Participants: []evidence.Participant{{Role: RoleOperator, Name: "Olga Operator"}},
		Clock:        e.clock(),
		NotRehearsed: true,
		Labels:       true,
	}
	fails(t, s, a, checkLabels, fmt.Sprintf("more than %d pages of keys", maxKeyPages))
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
}

// TestPreflightSigning runs the preflight of a signing session: the
// inputs, the requests and the issuers, and what each fails on.
func TestPreflightSigning(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	req := sealedRequest(t, e)

	s, err := NewSigningSession(e.options(req))
	require.NoError(t, err)
	res, err := s.Preflight(e.ctx, answers(t, s))
	require.NoError(t, err)
	require.True(t, res.Passed, "%v", res.Checks)
	assert.Equal(t, []string{
		checkTool, checkClock, checkPlan, checkSession, checkParticipants,
		checkModules, checkProviders, checkInputs, checkRequests, checkIssuers, checkNetwork,
	}, checkNames(res.Checks))
	assert.Contains(t, checkOfName(t, res, checkInputs).Details, "manifest sha256")
	assert.Contains(t, checkOfName(t, res, checkRequests).Details, "as the manifest of its session has it")
	assert.Contains(t, checkOfName(t, res, checkIssuers).Details, "the issuer of l1")
	_, err = s.Abort("the test is over")
	require.NoError(t, err)

	// a file of the input session that changed after the signing session
	// took it
	s, err = NewSigningSession(e.options(req))
	require.NoError(t, err)
	csr := filepath.Join(req, "out", "t_l2.csr")
	data, err := os.ReadFile(csr)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(csr, append(data, '\n'), 0o600))
	fails(t, s, answers(t, s), checkInputs, "out/t_l2.csr is not the file of the manifest")
	require.NoError(t, os.WriteFile(csr, data, 0o600))

	// the request that was taken, changed in the folder of the session
	taken := filepath.Join(s.Dir(), "in", "t_l1.csr")
	other, err := os.ReadFile(filepath.Join(s.Dir(), "in", "t_l2.csr"))
	require.NoError(t, err)
	require.NoError(t, os.Chmod(taken, 0o600))
	require.NoError(t, os.WriteFile(taken, other, 0o600))
	fails(t, s, answers(t, s), checkRequests, "l1: the request has the digest")

	// the key reference of the issuer of l1, the root, that leads to
	// another key
	key := filepath.Join(s.Dir(), "in", "t_root.key")
	l1Key, err := os.ReadFile(filepath.Join(s.Dir(), "in", "t_l1.key"))
	require.NoError(t, err)
	require.NoError(t, os.Chmod(key, 0o600))
	require.NoError(t, os.WriteFile(key, l1Key, 0o600))
	res, err = s.Preflight(e.ctx, answers(t, s))
	require.NoError(t, err)
	assert.False(t, res.Passed)
	issuers := checkOfName(t, res, checkIssuers)
	assert.Equal(t, evidence.CheckFailed, issuers.Result)
	assert.Contains(t, issuers.Details, "the key is not the key of the certificate")
	_, err = s.Abort("the test is over")
	require.NoError(t, err)

	// a manifest that is not the one recorded
	s, err = NewSigningSession(e.options(req))
	require.NoError(t, err)
	manifest := filepath.Join(req, evidence.ManifestFile)
	data, err = os.ReadFile(manifest)
	require.NoError(t, err)
	require.NoError(t, os.Chmod(manifest, 0o600))
	require.NoError(t, os.WriteFile(manifest, append(data, ' '), 0o600))
	fails(t, s, answers(t, s), checkInputs, "was recorded")
	require.NoError(t, os.WriteFile(manifest, data, 0o600))
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
}

// TestPreflightOutsideRequest: a request from outside the plan is signed
// when the operator confirmed its digest.
func TestPreflightOutsideRequest(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	useExternalPlan(t, e)
	s, err := NewSigningSession(e.options())
	require.NoError(t, err)
	survey, err := s.Survey(e.ctx)
	require.NoError(t, err)
	require.Len(t, survey.Requests, 1)
	assert.Equal(t, "external/l2.csr", survey.Requests[0].File)

	a := answers(t, s)
	a.Requests = nil
	fails(t, s, a, checkRequests, "was not confirmed by the operator")
	a.Requests = map[string]string{"external/l2.csr": strings.Repeat("0", 64)}
	fails(t, s, a, checkRequests, "and the operator has")

	// a request whose signature does not verify
	csrFile := filepath.Join(s.Dir(), evidence.PlanFolder, "external", "l2.csr")
	good, err := os.ReadFile(csrFile)
	require.NoError(t, err)
	block, _ := pem.Decode(good)
	require.NotNil(t, block)
	block.Bytes[len(block.Bytes)-1] ^= 0xff
	require.NoError(t, os.Chmod(csrFile, 0o600))
	require.NoError(t, os.WriteFile(csrFile, pem.EncodeToMemory(block), 0o600))
	fails(t, s, answers(t, s), checkRequests, "the signature of the request")
	require.NoError(t, os.WriteFile(csrFile, good, 0o600))

	// the key reference of the CA from outside the plan that names a
	// provider that is not loaded
	keyRef := filepath.Join(s.Dir(), evidence.PlanFolder, "external", "ca.key")
	data, err := os.ReadFile(keyRef)
	require.NoError(t, err)
	require.NoError(t, os.Chmod(keyRef, 0o600))
	require.NoError(t, os.WriteFile(keyRef, []byte(strings.Replace(string(data), "manufacturer=SoftHSM", "manufacturer=Other", 1)), 0o600))
	res, err := s.Preflight(e.ctx, answers(t, s))
	require.NoError(t, err)
	assert.False(t, res.Passed)
	assert.Equal(t, evidence.CheckFailed, checkOfName(t, res, checkProviders).Result)
	assert.Equal(t, evidence.CheckFailed, checkOfName(t, res, checkIssuers).Result)
	require.NoError(t, os.WriteFile(keyRef, data, 0o600))

	pass(t, s)
	all(t, s)
	_, err = s.Close(e.ctx)
	require.NoError(t, err)
	decisions := ofType(records(t, s.Dir()), evidence.TypeDecision, "")
	var request []string
	for _, d := range decisions {
		if strings.Contains(string(d.Data), promptRequest) {
			request = append(request, string(d.Data))
		}
	}
	require.NotEmpty(t, request)
	assert.Contains(t, request[len(request)-1], survey.Requests[0].SHA256)
}

// TestPreflightWarnings: the warnings of the plan are acknowledged, or
// the preflight fails.
func TestPreflightWarnings(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	report := *e.report
	report.Findings = append(slices.Clone(report.Findings), pkiconf.Finding{
		Severity: pkiconf.Warning,
		Rule:     "test",
		File:     "plan.yaml",
		Message:  "a warning of the test",
	})
	opts := e.options()
	opts.Report = &report
	s, err := NewRequestSession(opts)
	require.NoError(t, err)
	survey, err := s.Survey(e.ctx)
	require.NoError(t, err)
	require.NotEmpty(t, survey.Warnings)
	a := answers(t, s)
	a.Warnings = false
	fails(t, s, a, checkPlan, "warnings of the plan are not acknowledged")
	res, err := s.Preflight(e.ctx, answers(t, s))
	require.NoError(t, err)
	require.True(t, res.Passed, "%v", res.Checks)
	assert.Contains(t, checkOfName(t, res, checkPlan).Details, "warnings acknowledged")
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
}

// TestPreflightRehearsed: a session with a rehearsal needs no
// acknowledgment of its absence, and a plan with network has it on.
func TestPreflightRehearsed(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.rehearse()
	expect, err := ReadRehearsal(e.report, e.output)
	require.NoError(t, err)
	opts := e.options()
	opts.Rehearsal = expect
	s, err := NewRequestSession(opts)
	require.NoError(t, err)
	a := answers(t, s)
	a.NotRehearsed = false
	res, err := s.Preflight(e.ctx, a)
	require.NoError(t, err)
	require.True(t, res.Passed, "%v", res.Checks)
	assert.Contains(t, checkOfName(t, res, checkPlan).Details, "rehearsed: plan digest")
	_, err = s.Abort("the test is over")
	require.NoError(t, err)

	plan := *e.report.Plan
	plan.Options.Network = true
	report := *e.report
	report.Plan = &plan
	opts = e.options()
	opts.Report = &report
	s, err = NewRequestSession(opts)
	require.NoError(t, err)
	assert.False(t, s.runner.Offline())
	res, err = s.Preflight(e.ctx, answers(t, s))
	require.NoError(t, err)
	assert.Contains(t, checkOfName(t, res, checkNetwork).Details, "on")
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
}

// TestPreflightPlainIssuer: the key in plain of an issuer of a plan in
// memory is the key of its certificate, and one that changed is not taken.
func TestPreflightPlainIssuer(t *testing.T) {
	t.Parallel()
	e := newInMemoryEngine(t)
	req := e.request()
	all(t, req)
	_, err := req.Close(e.ctx)
	require.NoError(t, err)

	s, err := NewSigningSession(e.options(req.Dir()))
	require.NoError(t, err)
	res, err := s.Preflight(e.ctx, answers(t, s))
	require.NoError(t, err)
	require.True(t, res.Passed, "%v", res.Checks)
	assert.Contains(t, checkOfName(t, res, checkModules).Details, "no PKCS#11 module")
	_, err = s.Abort("the test is over")
	require.NoError(t, err)

	s, err = NewSigningSession(e.options(req.Dir()))
	require.NoError(t, err)
	rootKey := filepath.Join(req.Dir(), "out", "m_root.key")
	data, err := os.ReadFile(rootKey)
	require.NoError(t, err)
	l1Key, err := os.ReadFile(filepath.Join(req.Dir(), "out", "m_l1.key"))
	require.NoError(t, err)
	require.NoError(t, os.Chmod(rootKey, 0o600))
	require.NoError(t, os.WriteFile(rootKey, l1Key, 0o600))
	res, err = s.Preflight(e.ctx, answers(t, s))
	require.NoError(t, err)
	assert.Equal(t, evidence.CheckFailed, checkOfName(t, res, checkIssuers).Result)
	assert.Contains(t, checkOfName(t, res, checkIssuers).Details, "is not the file the manifest of its session has")
	require.NoError(t, os.WriteFile(rootKey, data, 0o600))
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
}

func TestTokenCount(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "0 tokens", tokenCount(0))
	assert.Equal(t, "1 token", tokenCount(1))
	assert.Equal(t, "2 tokens", tokenCount(2))
}

package ceremony

import (
	"context"
	"crypto"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errFault is what a point of a step that a test fails returns.
var errFault = errors.New("the test fails here")

// The points a provider fails at.
const (
	faultGenerate = "generate"
	faultIdentify = "identify"
	faultExport   = "export"
	faultGetKey   = "getkey"
	faultSign     = "sign"
	// faultKeyInfo makes the token describe a key with another label,
	// faultExtractable as one that can be exported, and faultReadable as
	// one whose value can be read.
	faultKeyInfo     = "keyinfo"
	faultExtractable = "extractable"
	faultReadable    = "readable"
)

// faults are the failures a test arms: each point fails as many times as
// it is armed.
type faults struct {
	mu   sync.Mutex
	left map[string]int
}

func (f *faults) arm(point string, times int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.left == nil {
		f.left = make(map[string]int)
	}
	f.left[point] = times
}

func (f *faults) fail(point string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.left[point] > 0 {
		f.left[point]--
		return errors.Wrapf(errFault, "%s", point)
	}
	return nil
}

// faultyProviders are providers whose token fails where a test armed it.
type faultyProviders struct {
	inner Providers
	f     *faults
}

func (p faultyProviders) Providers() []provider.Info {
	return p.inner.Providers()
}

func (p faultyProviders) Provider(ref provider.Ref) (cryptoprov.Provider, error) {
	inner, err := p.inner.Provider(ref)
	if err != nil {
		return nil, err
	}
	return &faultyToken{Token: inner.(*providertest.Token), f: p.f}, nil
}

// faultyToken is a token that fails where a test armed it.
type faultyToken struct {
	*providertest.Token
	f *faults
}

func (t *faultyToken) GenerateKey(ctx context.Context, req *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	if err := t.f.fail(faultGenerate); err != nil {
		return nil, err
	}
	prv, err := t.Token.GenerateKey(ctx, req)
	if err != nil {
		return nil, err
	}
	return faultySigner{Signer: prv.(crypto.Signer), f: t.f}, nil
}

func (t *faultyToken) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	if err := t.f.fail(faultGetKey); err != nil {
		return nil, err
	}
	prv, err := t.Token.GetKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	return faultySigner{Signer: prv.(crypto.Signer), f: t.f}, nil
}

func (t *faultyToken) IdentifyKey(ctx context.Context, key crypto.PrivateKey) (string, string, error) {
	if err := t.f.fail(faultIdentify); err != nil {
		return "", "", err
	}
	if s, ok := key.(faultySigner); ok {
		key = s.Signer
	}
	return t.Token.IdentifyKey(ctx, key)
}

func (t *faultyToken) ExportKey(ctx context.Context, keyID string) (string, []byte, error) {
	if err := t.f.fail(faultExport); err != nil {
		return "", nil, err
	}
	return t.Token.ExportKey(ctx, keyID)
}

func (t *faultyToken) KeyInfo(ctx context.Context, keyID string, fields cryptoprov.KeyFields) (*cryptoprov.KeyInfo, error) {
	info, err := t.Token.KeyInfo(ctx, keyID, fields)
	if err != nil {
		return nil, err
	}
	if t.f.fail(faultKeyInfo) != nil {
		info.Label = "another label"
	}
	// a token that reports the attributes of a key
	info.Meta = map[string]string{
		cryptoprov.MetaExtractable:      "false",
		cryptoprov.MetaNeverExtractable: "true",
		cryptoprov.MetaSensitive:        "true",
		cryptoprov.MetaAlwaysSensitive:  "true",
	}
	if t.f.fail(faultExtractable) != nil {
		info.Meta[cryptoprov.MetaExtractable] = "true"
	}
	if t.f.fail(faultReadable) != nil {
		info.Meta[cryptoprov.MetaSensitive] = "false"
	}
	return info, nil
}

// faultySigner is a key that fails to sign where a test armed it.
type faultySigner struct {
	crypto.Signer
	f *faults
}

func (s faultySigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := s.f.fail(faultSign); err != nil {
		return nil, err
	}
	return s.Signer.Sign(rand, digest, opts)
}

// faulty makes the sessions of e fail where f is armed: at a point of the
// engine (core.fault) or of the provider.
func (e *engine) faulty(f *faults) {
	e.providers = faultyProviders{inner: e.providers, f: f}
}

// atPoints fails a session at the points of the engine f is armed with.
func atPoints(c *core, f *faults) {
	c.fault = f.fail
}

// TestNoSignatureWithoutApproval runs a step without its approval: nothing
// is recorded and no key is created.
func TestNoSignatureWithoutApproval(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	s := e.request()
	before := records(t, s.Dir())

	review, err := s.Review(e.ctx)
	require.NoError(t, err)
	_, err = s.Run(e.ctx, review, ops.Approval{})
	require.ErrorIs(t, err, ops.ErrNotApproved)
	_, err = ops.Approve(review.Request(), "yes")
	require.ErrorIs(t, err, ops.ErrNotApproved)

	// the approval of an earlier review of the step: the label of its key
	// is another
	again, err := s.Review(e.ctx)
	require.NoError(t, err)
	old := approval(t, review)
	_, err = s.Run(e.ctx, review, old)
	require.ErrorIs(t, err, ErrStepOrder, "a review that is not the last one")
	_, err = s.Run(e.ctx, again, old)
	require.ErrorIs(t, err, ops.ErrNotApproved)

	assert.Equal(t, before, records(t, s.Dir()), "nothing was recorded")
	assert.Empty(t, s.guard.created())
	st, ok := s.Current()
	require.True(t, ok)
	assert.Equal(t, evidence.StepNotStarted, st.State)

	// an approval is for one run: one that started is not given to another
	f := &faults{}
	atPoints(s.core, f)
	f.arm(PointStart, 1)
	a := approval(t, again)
	_, err = s.Run(e.ctx, again, a)
	require.ErrorIs(t, err, errFault)
	_, err = s.Run(e.ctx, again, a)
	require.ErrorIs(t, err, ops.ErrNotApproved)
	assert.Len(t, ofType(records(t, s.Dir()), evidence.TypeApproval, ""), 1)
	res, err := s.Run(e.ctx, again, approval(t, again))
	require.NoError(t, err)
	assert.Equal(t, evidence.StepDone, res.Step.State)

	list := records(t, s.Dir())
	assert.Len(t, ofType(list, evidence.TypeApproval, ""), 2)
	assert.Len(t, ofType(list, evidence.TypeStepStart, ""), 1)
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
}

// faultCase is a point a step fails at once, and what that leaves.
type faultCase struct {
	point string
	times int
	// engine says that the point is one of the engine.
	engine bool
	// keys is the number of keys the step created in the end, when it
	// was run again.
	keys int
	// started says that the step started before it failed.
	started bool
}

// requestFaults are the points of a request step.
var requestFaults = []faultCase{
	{point: PointApproval, engine: true, keys: 1},
	{point: PointStart, engine: true, keys: 1},
	{point: PointRun, engine: true, keys: 1, started: true},
	{point: faultGenerate, times: 1, keys: 1, started: true},
	// the key exists and has no ID: another is made
	{point: faultIdentify, times: 1, keys: 2, started: true},
	// the guard and then the operation ask for the URI
	{point: faultExport, times: 2, keys: 1, started: true},
	{point: faultSign, times: 1, keys: 1, started: true},
	{point: PointFiles, engine: true, keys: 1, started: true},
	{point: PointChecks, engine: true, keys: 1, started: true},
	{point: PointFinish, engine: true, keys: 1, started: true},
}

// rootFaults are the points of a root step: once the key exists, a step
// that runs again makes another.
var rootFaults = []faultCase{
	{point: PointApproval, engine: true, keys: 1},
	{point: PointStart, engine: true, keys: 1},
	{point: PointRun, engine: true, keys: 1, started: true},
	{point: faultGenerate, times: 1, keys: 1, started: true},
	{point: faultIdentify, times: 1, keys: 2, started: true},
	{point: faultExport, times: 2, keys: 2, started: true},
	{point: faultSign, times: 1, keys: 2, started: true},
	{point: PointFiles, engine: true, keys: 2, started: true},
	{point: PointChecks, engine: true, keys: 2, started: true},
	{point: PointFinish, engine: true, keys: 2, started: true},
}

// signingFaults are the points of a signing step, which creates no key.
var signingFaults = []faultCase{
	{point: PointApproval, engine: true},
	{point: PointStart, engine: true},
	{point: PointRun, engine: true, started: true},
	{point: faultGetKey, times: 1, started: true},
	{point: faultSign, times: 1, started: true},
	{point: PointFiles, engine: true, started: true},
	{point: PointChecks, engine: true, started: true},
	{point: PointFinish, engine: true, started: true},
}

// failOnce runs the next step of s with the fault armed, and checks what
// the failure left.
func failOnce(t *testing.T, s stepper, c *core, f *faults, fc faultCase) {
	t.Helper()
	ctx := context.Background()
	review, err := s.Review(ctx)
	require.NoError(t, err)
	times := max(fc.times, 1)
	if fc.engine {
		atPoints(c, f)
	}
	f.arm(fc.point, times)
	res, err := s.Run(ctx, review, approval(t, review))
	require.ErrorIs(t, err, errFault)
	f.arm(fc.point, 0)
	st, _ := s.Current()
	if !fc.started {
		assert.Nil(t, res)
		assert.Equal(t, evidence.StepNotStarted, st.State)
		return
	}
	require.NotNil(t, res)
	assert.Equal(t, evidence.StepFailed, res.Step.State)
	assert.Equal(t, evidence.StepFailed, st.State)
	fails := ofType(records(t, s.Dir()), evidence.TypeStepFail, st.ID)
	require.Len(t, fails, 1)
	assert.Contains(t, string(fails[0].Data), "the test fails here")
	_, err = s.Run(ctx, review, approval(t, review))
	require.ErrorIs(t, err, ErrStepOrder, "a step that ran is reviewed again")
}

// TestRequestFaults fails the request step of l1 at each point, then runs it
// again to the close, or aborts the session.
func TestRequestFaults(t *testing.T) {
	t.Parallel()
	for _, fc := range requestFaults {
		for _, abort := range []bool{false, true} {
			name := fc.point
			if abort {
				name += "/abort"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				e := newEngine(t, false)
				f := &faults{}
				e.faulty(f)
				s := e.request()
				next(t, s)
				failOnce(t, s, s.core, f, fc)
				if abort {
					aborted(t, s, s.core)
					return
				}
				res := next(t, s)
				assert.Equal(t, "l1", res.Step.ID)
				list := records(t, s.Dir())
				assert.Len(t, keysCreated(t, list, "l1"), fc.keys)
				last := keysCreated(t, list, "l1")[fc.keys-1]
				assert.Equal(t, last.KeyID, res.Finish.Key.KeyID, "the result has the last key")
				assert.Equal(t, last.SPKISHA256, res.Finish.Key.SPKISHA256)
				assert.NotEmpty(t, res.Finish.Key.URI)
				all(t, s)
				_, err := s.Close(e.ctx)
				require.NoError(t, err)
				assert.Len(t, s.LeftOver(), fc.keys-1)
			})
		}
	}
}

// TestRootFaults fails the root step at each point, then runs it again to
// the close, or aborts the session.
func TestRootFaults(t *testing.T) {
	t.Parallel()
	for _, fc := range rootFaults {
		for _, abort := range []bool{false, true} {
			name := fc.point
			if abort {
				name += "/abort"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				e := newEngine(t, false)
				f := &faults{}
				e.faulty(f)
				s := e.request()
				failOnce(t, s, s.core, f, fc)
				if abort {
					aborted(t, s, s.core)
					return
				}
				res := next(t, s)
				assert.Equal(t, "root", res.Step.ID)
				list := records(t, s.Dir())
				created := keysCreated(t, list, "root")
				assert.Len(t, created, fc.keys)
				assert.Equal(t, created[fc.keys-1].KeyID, res.Finish.Key.KeyID)
				assert.Equal(t, created[fc.keys-1].SPKISHA256, res.Finish.Key.SPKISHA256)
				all(t, s)
				_, err := s.Close(e.ctx)
				require.NoError(t, err)
				left := s.LeftOver()
				assert.Len(t, left, fc.keys-1)
				m := manifest(t, s.Dir())
				assert.Equal(t, evidence.OutcomeClosed, m.Result)
			})
		}
	}
}

// TestSigningFaults fails the signing of l1 at each point, then runs it
// again to the close, or aborts the session.
func TestSigningFaults(t *testing.T) {
	t.Parallel()
	for _, fc := range signingFaults {
		for _, abort := range []bool{false, true} {
			name := fc.point
			if abort {
				name += "/abort"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				e := newEngine(t, false)
				req := e.request()
				all(t, req)
				_, err := req.Close(e.ctx)
				require.NoError(t, err)

				f := &faults{}
				e.faulty(f)
				s := e.signing(req.Dir())
				failOnce(t, s, s.core, f, fc)
				if abort {
					aborted(t, s, s.core)
					return
				}
				all(t, s)
				_, err = s.Close(e.ctx)
				require.NoError(t, err)
				assert.Empty(t, ofType(records(t, s.Dir()), evidence.TypeKeyCreated, ""))
			})
		}
	}
}

// TestCRLFaults fails the step of the second CRL of the root at each point,
// then runs it again to the close, or aborts the session.
func TestCRLFaults(t *testing.T) {
	t.Parallel()
	for _, fc := range signingFaults {
		for _, abort := range []bool{false, true} {
			name := fc.point
			if abort {
				name += "/abort"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				e := newEngine(t, false)
				e.withCRLs()
				req := sealedRequest(t, e)

				f := &faults{}
				e.faulty(f)
				s := e.signing(req)
				for range 4 {
					next(t, s)
				}
				failOnce(t, s, s.core, f, fc)
				if abort {
					aborted(t, s, s.core)
					return
				}
				all(t, s)
				_, err := s.Close(e.ctx)
				require.NoError(t, err)
				list, err := readCRL(filepath.Join(s.Dir(), "out", "t_root_crl_2.crl"))
				require.NoError(t, err)
				assert.Equal(t, "2", list.Number.String(), "the number of a CRL that was not finished is used again")
				assert.Empty(t, ofType(records(t, s.Dir()), evidence.TypeKeyCreated, ""))
			})
		}
	}
}

// aborted aborts a session and checks that it is sealed as aborted, with
// every key it left over in the report.
func aborted(t *testing.T, s stepper, c *core) {
	t.Helper()
	left := c.LeftOver()
	_, err := c.Abort("the test aborts")
	require.NoError(t, err)
	m := manifest(t, s.Dir())
	assert.Equal(t, evidence.OutcomeAborted, m.Result)
	assert.Equal(t, "the test aborts", m.Reason)
	report, err := os.ReadFile(filepath.Join(s.Dir(), evidence.ReportFile))
	require.NoError(t, err)
	for _, key := range left {
		assert.Contains(t, string(report), key.Label)
	}
	_, err = s.Review(context.Background())
	require.ErrorIs(t, err, ErrEnded)
	_, err = c.Abort("again")
	require.ErrorIs(t, err, ErrEnded)
}

// TestLeftOverRootKey fails a root whose label is fixed after its key was
// created: the step runs again when the key is destroyed.
func TestLeftOverRootKey(t *testing.T) {
	t.Parallel()
	e := newEngine(t, true)
	f := &faults{}
	s := e.request()
	failOnce(t, s, s.core, f, faultCase{point: PointFinish, engine: true, started: true})

	_, err := s.Review(e.ctx)
	require.ErrorIs(t, err, ErrLeftOverKey)
	left := s.LeftOver()
	require.Len(t, left, 1)
	assert.Equal(t, "test_root", left[0].Label)

	_, err = s.DestroyLeftOver(e.ctx, left[0], "another label")
	require.ErrorIs(t, err, ops.ErrNotConfirmed)
	res, err := s.DestroyLeftOver(e.ctx, left[0], left[0].Label)
	require.NoError(t, err)
	assert.Equal(t, left[0].KeyID, res.Key.ID)
	assert.Empty(t, s.LeftOver())
	_, err = s.DestroyLeftOver(e.ctx, left[0], left[0].Label)
	require.ErrorIs(t, err, ErrNoKeyDestroyed, "it is destroyed")

	root := next(t, s)
	_, err = s.DestroyLeftOver(e.ctx, root.Finish.Key, root.Finish.Key.Label)
	require.ErrorIs(t, err, ErrNoKeyDestroyed, "the key of a result")
	all(t, s)
	_, err = s.Close(e.ctx)
	require.NoError(t, err)
	list := records(t, s.Dir())
	destroyed := ofType(list, evidence.TypeKeyDestroyed, "root")
	require.Len(t, destroyed, 1)
	assert.Contains(t, string(destroyed[0].Data), left[0].KeyID)
}

// TestCheckFails runs a step whose key the provider describes as another:
// the check fails, and the step runs again with the key.
func TestCheckFails(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	f := &faults{}
	e.faulty(f)
	s := e.request()
	review, err := s.Review(e.ctx)
	require.NoError(t, err)
	f.arm(faultKeyInfo, 1)
	res, err := s.Run(e.ctx, review, approval(t, review))
	require.ErrorIs(t, err, ErrCheck)
	assert.Contains(t, err.Error(), `the key has the label "another label"`)
	var failed []evidence.Check
	for _, c := range res.Checks {
		if c.Result != evidence.CheckPassed {
			failed = append(failed, c)
		}
	}
	require.Len(t, failed, 1)
	assert.Equal(t, checkKeyInfo, failed[0].Name)
	require.Len(t, res.LeftOver, 1)

	// a key whose value can leave the token
	for _, tc := range []struct {
		fault, message string
	}{
		{faultExtractable, "CKA_EXTRACTABLE"},
		{faultReadable, "CKA_SENSITIVE is false"},
	} {
		review, err = s.Review(e.ctx)
		require.NoError(t, err)
		f.arm(tc.fault, 1)
		_, err = s.Run(e.ctx, review, approval(t, review))
		require.ErrorIs(t, err, ErrCheck)
		assert.Contains(t, err.Error(), tc.message)
	}

	res = next(t, s)
	info := res.Checks[2]
	assert.Equal(t, checkKeyInfo, info.Name)
	assert.Contains(t, info.Details, "extractable=false, never_extractable=true, sensitive=true, always_sensitive=true")
	all(t, s)
	_, err = s.Close(e.ctx)
	require.NoError(t, err)
}

// TestCloseChecksFail changes a result before the close: the key does not
// read back as the key of its request, and the session is not sealed.
func TestCloseChecksFail(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	s := e.request()
	all(t, s)
	other, err := os.ReadFile(filepath.Join(s.Dir(), "out", "t_l2.csr"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(s.Dir(), "out", "t_l1.csr"), other, 0o600))
	_, err = s.Close(e.ctx)
	require.ErrorIs(t, err, ErrCheck)
	assert.Contains(t, err.Error(), "l1: the key is not the key of the request")
	_, err = s.Abort("a result was changed")
	require.NoError(t, err)
	assert.Equal(t, evidence.OutcomeAborted, manifest(t, s.Dir()).Result)
}

// TestOptionsFault gives the fault injection in the options, as a screen
// test does: a step fails at the point, and runs again after it.
func TestOptionsFault(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	f := &faults{}
	opts := e.options()
	opts.Fault = f.fail
	s, err := NewRequestSession(opts)
	require.NoError(t, err)
	pass(t, s)

	f.arm(PointRun, 1)
	review, err := s.Review(e.ctx)
	require.NoError(t, err)
	res, err := s.Run(e.ctx, review, approval(t, review))
	require.ErrorIs(t, err, errFault)
	require.NotNil(t, res)
	assert.Equal(t, evidence.StepFailed, res.Step.State)
	next(t, s)
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
}

// TestCloseSealedAgain fails the seal of a close after its last record:
// the session runs no step and is not aborted, and Close seals it again.
func TestCloseSealedAgain(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	s := e.request()
	all(t, s)
	require.NoError(t, os.Chmod(s.Dir(), 0o500))
	_, err := s.Close(e.ctx)
	require.NoError(t, os.Chmod(s.Dir(), 0o700))
	require.Error(t, err)
	assert.Equal(t, evidence.OutcomeClosed, s.Ended())
	assert.NoFileExists(t, filepath.Join(s.Dir(), evidence.ManifestFile))
	_, err = s.Abort("too late")
	require.Error(t, err, "a closed session is not aborted")

	seal, err := s.Close(e.ctx)
	require.NoError(t, err)
	assert.NotEmpty(t, seal.ManifestDigest)
	g, err := evidence.Look(s.Dir())
	require.NoError(t, err)
	assert.True(t, g.Sealed)
	assert.Equal(t, evidence.OutcomeClosed, g.Ended)
	_, err = s.Close(e.ctx)
	require.ErrorIs(t, err, ErrEnded)
}

// TestDecide records decisions of the operator between the steps: the
// session closes and verifies with them, and a session that ended records
// none.
func TestDecide(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	s := e.request()
	require.NoError(t, s.Decide("root", "approval", "declined"))
	next(t, s)
	require.NoError(t, s.Decide("root", "result", "confirmed"))
	all(t, s)
	require.NoError(t, s.Decide("", "close", "not now"))
	_, err := s.Close(e.ctx)
	require.NoError(t, err)
	require.ErrorIs(t, s.Decide("", "close", "again"), ErrEnded)

	data, err := os.ReadFile(filepath.Join(s.Dir(), evidence.TranscriptFile))
	require.NoError(t, err)
	assert.Contains(t, string(data), `"type":"decision","step":"root","data":{"prompt":"approval","answer":"declined"}`)
	assert.Contains(t, string(data), `"type":"decision","step":"root","data":{"prompt":"result","answer":"confirmed"}`)
	results := evidence.Verify(e.ctx, evidence.VerifyOptions{Dirs: []string{s.Dir()}, ApprovalDigest: ApprovalDigest})
	require.Len(t, results, 1)
	assert.True(t, results[0].OK(), results[0].Findings)
}

package ceremony

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// enginePlan is a root, two issuing CAs and a bundle, on one token. %[1]s
// starts the labels of the keys.
const enginePlan = `version: 1
name: test-ca
crypto: token.yaml
ca_config: ca-config.yaml
output:
  prefix: t_
roots:
  - id: root
    provider: default
    csr_profile: csr/root.yaml
    key_label: %[1]s_root%[2]s
    profile: ROOT
requests:
  - id: l1
    provider: default
    csr_profile: csr/l1.yaml
    key_label: %[1]s_l1*
  - id: l2
    provider: default
    csr_profile: csr/l2.yaml
    key_label: %[1]s_l2*
signings:
  - id: l1
    issuer: root
    profile: L1_CA
  - id: l2
    issuer: l1
    profile: L2_CA
    chain: true
bundles:
  - id: cabundle
    certs: [l2, l1]
`

// engine is a plan and the providers of its sessions, on a token of a
// providertest.HSM.
type engine struct {
	t        *testing.T
	ctx      context.Context
	dir      string
	planDir  string
	sessions string
	// output is the output folder of the rehearsals.
	output  string
	manager *provider.Manager
	report  *Report
	// providers are given to a session: the ones of the manager, or a
	// test wraps them.
	providers Providers

	mu  sync.Mutex
	now time.Time
}

// clock is the time of the sessions of a test: a second later at each
// call, so that two sessions do not have one folder.
func (e *engine) clock() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = e.now.Add(time.Second)
	return e.now
}

// newEngine writes the plan, checks it and opens its token. A root label
// without ops.LabelSuffix is fixed.
func newEngine(t *testing.T, fixedRoot bool) *engine {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	e := &engine{
		t:        t,
		ctx:      context.Background(),
		dir:      dir,
		planDir:  filepath.Join(dir, "plan"),
		sessions: filepath.Join(dir, "sessions"),
		output:   filepath.Join(dir, "output"),
		now:      time.Now(),
	}
	require.NoError(t, os.MkdirAll(e.sessions, 0o700))
	require.NoError(t, os.MkdirAll(e.output, 0o700))
	module, err := providertest.WriteModule(dir)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(e.planDir, "csr"), 0o700))
	_, err = providertest.WriteConfig(e.planDir, module, "token")
	require.NoError(t, err)
	suffix := ops.LabelSuffix
	if fixedRoot {
		suffix = ""
	}
	e.write(PlanFile, fmt.Sprintf(enginePlan, "test", suffix))
	e.write("ca-config.yaml", baseCA)
	e.write("csr/root.yaml", csrProfile("Test Root CA", "ECDSA", "384"))
	e.write("csr/l1.yaml", csrProfile("Test Level 1 CA", "ECDSA", "256"))
	e.write("csr/l2.yaml", csrProfile("Test Level 2 CA", "ECDSA", "256"))

	e.report, err = Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	require.False(t, e.report.BlocksSession(), text(e.report.Findings))

	e.manager = provider.New(provider.Options{Loaders: (&providertest.HSM{}).Loaders()})
	t.Cleanup(func() { _ = e.manager.Close() })
	plan, err := e.manager.Inspect(e.ctx, provider.Source{Config: filepath.Join(e.planDir, "token.yaml")})
	require.NoError(t, err)
	_, err = e.manager.Open(e.ctx, plan, plan.Confirm())
	require.NoError(t, err)
	e.providers = e.manager.Session()
	return e
}

func (e *engine) write(name, content string) {
	e.t.Helper()
	require.NoError(e.t, os.WriteFile(filepath.Join(e.planDir, filepath.FromSlash(name)), []byte(content), 0o600))
}

// options are the options of a session of the plan.
func (e *engine) options(inputs ...string) Options {
	return Options{
		Report:    e.report,
		Providers: e.providers,
		Folder:    e.sessions,
		Inputs:    inputs,
		Tool:      testTool,
		Redactor:  &logcapture.Redactor{},
		Clock:     e.clock,
	}
}

// testTool is the program of the sessions of the tests.
var testTool = evidence.Tool{
	Version: "v0.1.0-test",
	Go:      "go1.27",
	SHA256:  "5d41402abc4b2a76b9719d911017c5925d41402abc4b2a76b9719d911017c592",
}

func (e *engine) request() *RequestSession {
	e.t.Helper()
	s, err := NewRequestSession(e.options())
	require.NoError(e.t, err)
	pass(e.t, s)
	return s
}

func (e *engine) signing(inputs ...string) *SigningSession {
	e.t.Helper()
	s, err := NewSigningSession(e.options(inputs...))
	require.NoError(e.t, err)
	pass(e.t, s)
	return s
}

// preflighter is a session with a preflight.
type preflighter interface {
	Survey(ctx context.Context) (*Survey, error)
	Preflight(ctx context.Context, answers Answers) (*Preflight, error)
}

// answers are the answers of an operator who confirms and acknowledges
// what a survey shows.
func answers(t *testing.T, s preflighter) Answers {
	t.Helper()
	survey, err := s.Survey(context.Background())
	require.NoError(t, err)
	a := Answers{
		Participants: []evidence.Participant{
			{Role: RoleOperator, Name: "Olga Operator"},
			{Role: RoleWitness, Name: "Walter Witness"},
		},
		Clock:        survey.Clock,
		Warnings:     true,
		NotRehearsed: !survey.Rehearsed,
		Labels:       true,
		Requests:     map[string]string{},
	}
	for _, r := range survey.Requests {
		a.Requests[r.File] = r.SHA256
	}
	return a
}

// pass runs the preflight of a session with the answers of an operator
// who confirms and acknowledges what it shows.
func pass(t *testing.T, s preflighter) {
	t.Helper()
	res, err := s.Preflight(context.Background(), answers(t, s))
	require.NoError(t, err)
	for _, c := range res.Checks {
		require.Equal(t, evidence.CheckPassed, c.Result, "%s: %s", c.Name, c.Details)
	}
	require.True(t, res.Passed)
}

// stepper is a session of either type.
type stepper interface {
	Review(ctx context.Context) (*Review, error)
	Run(ctx context.Context, review *Review, a ops.Approval) (*Result, error)
	Current() (Step, bool)
	Dir() string
}

// approval returns the approval of a review; the zero value for a bundle.
func approval(t *testing.T, review *Review) ops.Approval {
	t.Helper()
	if review.Request() == nil {
		return ops.Approval{}
	}
	a, err := ops.Approve(review.Request(), ops.ApprovalWord)
	require.NoError(t, err)
	return a
}

// next reviews and runs the next step, which passes.
func next(t *testing.T, s stepper) *Result {
	t.Helper()
	review, err := s.Review(context.Background())
	require.NoError(t, err)
	res, err := s.Run(context.Background(), review, approval(t, review))
	require.NoError(t, err)
	require.Equal(t, evidence.StepDone, res.Step.State)
	return res
}

// all runs every step that is left.
func all(t *testing.T, s stepper) {
	t.Helper()
	for {
		if _, ok := s.Current(); !ok {
			return
		}
		next(t, s)
	}
}

// records returns the transcript of a session.
func records(t *testing.T, dir string) []evidence.Record {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, evidence.TranscriptFile))
	require.NoError(t, err)
	var list []evidence.Record
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		var r evidence.Record
		require.NoError(t, json.Unmarshal(scanner.Bytes(), &r))
		list = append(list, r)
	}
	require.NoError(t, scanner.Err())
	return list
}

// ofType returns the records of a type, of a step or of every step.
func ofType(list []evidence.Record, typ evidence.RecordType, step string) []evidence.Record {
	var out []evidence.Record
	for _, r := range list {
		if r.Type == typ && (step == "" || r.Step == step) {
			out = append(out, r)
		}
	}
	return out
}

// keysCreated returns the keys of the key.created records of a step.
func keysCreated(t *testing.T, list []evidence.Record, step string) []evidence.Key {
	t.Helper()
	var keys []evidence.Key
	for _, r := range ofType(list, evidence.TypeKeyCreated, step) {
		var k evidence.Key
		require.NoError(t, json.Unmarshal(r.Data, &k))
		keys = append(keys, k)
	}
	return keys
}

// manifest returns the manifest of a sealed session.
func manifest(t *testing.T, dir string) evidence.Manifest {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, evidence.ManifestFile))
	require.NoError(t, err)
	var m evidence.Manifest
	require.NoError(t, json.Unmarshal(data, &m))
	return m
}

// cert returns the certificates of a file.
func cert(t *testing.T, name string) []*x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(name)
	require.NoError(t, err)
	certs, err := parseCerts(data)
	require.NoError(t, err)
	return certs
}

// TestCeremony runs the plan as a request session and a signing session,
// each to its seal.
func TestCeremony(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)

	req := e.request()
	assert.NotNil(t, req.Log())
	stdout, stderr := req.Streams()
	assert.NotNil(t, stdout)
	assert.NotNil(t, stderr)
	steps := req.Steps()
	require.Len(t, steps, 3)
	assert.Equal(t, []string{KindRoot, KindRequest, KindRequest}, []string{steps[0].Kind, steps[1].Kind, steps[2].Kind})

	root := next(t, req)
	assert.True(t, root.Finish.CA)
	assert.NotEmpty(t, root.Finish.Key.URI)
	assert.Equal(t, []string{"out/t_root.key", "out/t_root.pem", "out/t_root.csr"}, root.Files)
	for _, c := range root.Checks {
		assert.Equal(t, evidence.CheckPassed, c.Result, "%s: %s", c.Name, c.Details)
	}
	l1 := next(t, req)
	assert.Equal(t, []string{"out/t_l1.key", "out/t_l1.csr"}, l1.Files)
	assert.False(t, l1.Finish.CA)
	next(t, req)
	_, err := req.Review(e.ctx)
	require.ErrorIs(t, err, ErrStepOrder)
	assert.Empty(t, req.LeftOver())

	seal, err := req.Close(e.ctx)
	require.NoError(t, err)
	assert.NotEmpty(t, seal.TranscriptHead)
	m := manifest(t, req.Dir())
	assert.Equal(t, evidence.OutcomeClosed, m.Result)
	assert.Len(t, m.Results, 3)

	// the only certificate of the request session is the root, which the
	// key its step created signs
	list := records(t, req.Dir())
	var certs []string
	for _, f := range m.Files {
		if strings.HasPrefix(f.Path, "out/") && strings.HasSuffix(f.Path, ops.ExtCertificate) {
			certs = append(certs, f.Path)
		}
	}
	assert.Equal(t, []string{"out/t_root.pem"}, certs)
	rootCert := cert(t, filepath.Join(req.Dir(), "out", "t_root.pem"))[0]
	require.NoError(t, rootCert.CheckSignatureFrom(rootCert))
	created := keysCreated(t, list, "root")
	require.Len(t, created, 1)
	assert.Equal(t, spkiDigest(rootCert.PublicKey), created[0].SPKISHA256)
	assert.Equal(t, root.Finish.Key, created[0])
	assert.Len(t, ofType(list, evidence.TypeKeyCreated, ""), 3)
	assert.Len(t, ofType(list, evidence.TypeApproval, ""), 3)
	assert.Len(t, ofType(list, evidence.TypeCheck, ""), 9+7+4+4+3, "the checks of the preflight, of the steps and of the close")

	sign := e.signing(req.Dir())
	assert.Equal(t, []Step{
		{ID: "l1", Kind: KindSigning, State: evidence.StepNotStarted},
		{ID: "l2", Kind: KindSigning, State: evidence.StepNotStarted},
		{ID: "cabundle", Kind: KindBundle, State: evidence.StepNotStarted},
	}, sign.Steps())
	review, err := sign.Review(e.ctx)
	require.NoError(t, err)
	require.NotNil(t, review.Sign)
	assert.Equal(t, certutil.NameToString(&rootCert.Subject), review.Sign.Issuer.Subject)
	res, err := sign.Run(e.ctx, review, approval(t, review))
	require.NoError(t, err)
	assert.True(t, res.Finish.CA)

	l2 := next(t, sign)
	assert.Contains(t, l2.Finish.Key.URI, "pkcs11:")
	chain := cert(t, filepath.Join(sign.Dir(), "out", "t_l2.pem"))
	require.Len(t, chain, 2, "the certificate and its issuer, without the root")
	require.NoError(t, chain[0].CheckSignatureFrom(chain[1]))
	require.NoError(t, chain[1].CheckSignatureFrom(rootCert))

	bundle := next(t, sign)
	assert.Equal(t, []string{"out/t_cabundle.pem"}, bundle.Files)
	got := cert(t, filepath.Join(sign.Dir(), "out", "t_cabundle.pem"))
	require.Len(t, got, 2)
	assert.True(t, got[0].Equal(chain[0]))
	assert.True(t, got[1].Equal(chain[1]))

	_, err = sign.Close(e.ctx)
	require.NoError(t, err)
	signed := records(t, sign.Dir())
	assert.Empty(t, ofType(signed, evidence.TypeKeyCreated, ""), "a signing session creates no key")
	assert.Len(t, ofType(signed, evidence.TypeApproval, ""), 2, "a bundle needs no approval")
	inputs := ofType(signed, evidence.TypeInput, "")
	require.Len(t, inputs, 1)
	m = manifest(t, sign.Dir())
	assert.Equal(t, filepath.Base(req.Dir()), m.Inputs[0].Session)
	handover, err := os.ReadFile(filepath.Join(sign.Dir(), filepath.FromSlash(evidence.HandoverFile)))
	require.NoError(t, err)
	assert.Contains(t, string(handover), l2.Finish.Key.URI)
	for _, name := range []string{"t_l1.csr", "t_l2.csr", "t_root.pem", "t_root.key", "t_l1.key", "t_l2.key"} {
		assert.FileExists(t, filepath.Join(sign.Dir(), "in", name))
	}

	_, err = sign.Close(e.ctx)
	require.ErrorIs(t, err, ErrEnded)
	_, err = sign.Review(e.ctx)
	require.ErrorIs(t, err, ErrEnded)
}

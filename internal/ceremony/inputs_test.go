package ceremony

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sealedRequest runs the request session of e to its seal and returns its
// folder.
func sealedRequest(t *testing.T, e *engine) string {
	t.Helper()
	s := e.request()
	all(t, s)
	_, err := s.Close(e.ctx)
	require.NoError(t, err)
	return s.Dir()
}

// TestSessionOptions checks what keeps a session from being opened.
func TestSessionOptions(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	blocked := *e.report
	blocked.Files = nil

	for _, tc := range []struct {
		name   string
		change func(*Options)
		want   error
	}{
		{"no plan", func(o *Options) { o.Report = nil }, ErrPlanBlocked},
		{"no files", func(o *Options) { o.Report = &blocked }, ErrPlanBlocked},
		{"no providers", func(o *Options) { o.Providers = nil }, nil},
		{"inputs", func(o *Options) { o.Inputs = []string{e.dir} }, nil},
		{"a step of the other kind", func(o *Options) { o.Steps = []string{"cabundle"} }, nil},
		{"no such step", func(o *Options) { o.Steps = []string{"l3"} }, nil},
		{"no folder", func(o *Options) { o.Folder = "relative" }, nil},
	} {
		opts := e.options()
		tc.change(&opts)
		_, err := NewRequestSession(opts)
		require.Error(t, err, tc.name)
		if tc.want != nil {
			require.ErrorIs(t, err, tc.want, tc.name)
		}
	}
	_, err := NewSigningSession(Options{})
	require.ErrorIs(t, err, ErrPlanBlocked)
	opts := e.options()
	opts.Steps = []string{"root"}
	_, err = NewSigningSession(opts)
	require.Error(t, err)

	entries, err := os.ReadDir(e.sessions)
	require.NoError(t, err)
	assert.Empty(t, entries, "no session was created")

	// a session of some of the entries
	opts = e.options()
	opts.Steps = []string{"l2", "l1"}
	s, err := NewRequestSession(opts)
	require.NoError(t, err)
	pass(t, s)
	steps := s.Steps()
	require.Len(t, steps, 2)
	assert.Equal(t, "l1", steps[0].ID, "the order of the plan")
	all(t, s)
	_, err = s.Close(e.ctx)
	require.NoError(t, err)
}

// TestReviewOfAnotherStep gives a step the review of another.
func TestReviewOfAnotherStep(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	s := e.request()
	review, err := s.Review(e.ctx)
	require.NoError(t, err)

	wrong := *review
	wrong.Step.ID = "l1"
	_, err = s.Run(e.ctx, &wrong, approval(t, review))
	require.ErrorIs(t, err, ErrStepOrder)
	_, err = s.Run(e.ctx, nil, approval(t, review))
	require.ErrorIs(t, err, ErrStepOrder)
	kind := *review
	kind.CSR, kind.Root = &ops.CSRReview{}, nil
	_, err = s.Run(e.ctx, &kind, approval(t, review))
	require.ErrorIs(t, err, ErrStepOrder)
	bundle := &Review{Step: review.Step, seq: review.seq}
	assert.Nil(t, bundle.Request())
	assert.Empty(t, bundle.Digest())
	_, err = s.Close(e.ctx)
	require.ErrorIs(t, err, ErrStepOrder, "a step is not done")
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
	_, err = s.Run(e.ctx, review, approval(t, review))
	require.ErrorIs(t, err, ErrEnded)
	_, err = s.Close(e.ctx)
	require.ErrorIs(t, err, ErrEnded)
	_, err = s.DestroyLeftOver(e.ctx, evidence.Key{}, "")
	require.ErrorIs(t, err, ErrEnded)
}

// TestInputs checks the sessions a signing session takes.
func TestInputs(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	sealed := sealedRequest(t, e)

	// a session that was aborted
	open := e.request()
	_, err := open.Abort("the test aborts")
	require.NoError(t, err)
	// the same files twice
	again := sealedRequest(t, e)

	other := filepath.Join(e.dir, "other")
	require.NoError(t, os.CopyFS(other, os.DirFS(sealed)))
	manifestFile := filepath.Join(other, evidence.ManifestFile)
	data, err := os.ReadFile(manifestFile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(manifestFile, []byte(strings.Replace(string(data), `"test-ca"`, `"another"`, 1)), 0o600))

	broken := filepath.Join(e.dir, "broken")
	require.NoError(t, os.MkdirAll(broken, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(broken, evidence.ManifestFile), []byte("{"), 0o600))

	for _, tc := range []struct {
		name   string
		inputs []string
	}{
		{"none", nil},
		{"aborted", []string{open.Dir()}},
		{"twice", []string{sealed, again}},
		{"another plan", []string{other}},
		{"not a manifest", []string{broken}},
		{"no session", []string{filepath.Join(e.dir, "nothing")}},
		{"a folder without a manifest", []string{e.planDir}},
		{"the second is not one", []string{sealed, filepath.Join(e.dir, "nothing")}},
	} {
		before, err := os.ReadDir(e.sessions)
		require.NoError(t, err)
		_, err = NewSigningSession(e.options(tc.inputs...))
		require.Error(t, err, tc.name)
		after, err := os.ReadDir(e.sessions)
		require.NoError(t, err)
		assert.Len(t, after, len(before), "%s: no session was created", tc.name)
	}

	// a file that is not what the manifest of its session has: the
	// session that was opened is aborted
	changed := filepath.Join(e.dir, "changed")
	require.NoError(t, os.CopyFS(changed, os.DirFS(sealed)))
	csr := filepath.Join(changed, "out", "t_l1.csr")
	require.NoError(t, os.Chmod(csr, 0o600))
	require.NoError(t, os.WriteFile(csr, []byte("changed"), 0o600))
	_, err = NewSigningSession(e.options(changed))
	require.ErrorIs(t, err, ErrInput)
	entries, err := os.ReadDir(e.sessions)
	require.NoError(t, err)
	var signing []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), string(evidence.SessionSigning)) {
			signing = append(signing, entry.Name())
		}
	}
	require.Len(t, signing, 1)
	m := manifest(t, filepath.Join(e.sessions, signing[0]))
	assert.Equal(t, evidence.OutcomeAborted, m.Result)
	assert.Contains(t, m.Reason, "t_l1.csr")
}

// inMemoryPlan is a plan on the provider in memory, with a leaf whose key
// is in plain.
const inMemoryPlan = `version: 1
name: test-mem
crypto: inmem
ca_config: ca-config.yaml
output:
  prefix: m_
roots:
  - id: root
    provider: default
    csr_profile: csr/root.yaml
    key_label: mem_root*
    profile: ROOT
requests:
  - id: l1
    provider: default
    csr_profile: csr/l1.yaml
    key_label: mem_l1*
  - id: leaf
    provider: default
    csr_profile: csr/leaf.yaml
    key_label: mem_leaf*
    plain_key: true
signings:
  - id: l1
    issuer: root
    profile: L1_CA
  - id: leaf
    issuer: l1
    profile: server
    chain: true
`

// newInMemoryEngine is the engine of inMemoryPlan, on the provider in
// memory.
func newInMemoryEngine(t *testing.T) *engine {
	t.Helper()
	e := newEngine(t, false)
	e.write(PlanFile, inMemoryPlan)
	e.write("csr/leaf.yaml", "common_name: localhost\nsan:\n  - localhost\nkey:\n  algo: ECDSA\n  size: 256\n")
	var err error
	e.report, err = Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	require.False(t, e.report.BlocksSession(), text(e.report.Findings))
	manager := provider.New(provider.Options{})
	t.Cleanup(func() { _ = manager.Close() })
	plan, err := manager.Inspect(e.ctx, provider.Source{Config: provider.InMemory})
	require.NoError(t, err)
	_, err = manager.Open(e.ctx, plan, plan.Confirm())
	require.NoError(t, err)
	e.providers = manager.Session()
	return e
}

// TestInMemoryCeremony runs a plan on the provider in memory: every key is
// in plain in its file, and a signing session takes the key of its issuer
// as a file.
func TestInMemoryCeremony(t *testing.T) {
	t.Parallel()
	e := newInMemoryEngine(t)
	var err error

	req := e.request()
	root := next(t, req)
	assert.Empty(t, root.Finish.Key.URI)
	next(t, req)
	leaf := next(t, req)
	assert.Empty(t, leaf.Finish.Key.Provider, "a key in plain is in no provider")
	assert.NotEmpty(t, leaf.Finish.Key.SPKISHA256)
	_, err = req.Close(e.ctx)
	require.NoError(t, err)
	list := records(t, req.Dir())
	assert.Len(t, keysCreated(t, list, "leaf"), 1)
	m := manifest(t, req.Dir())
	var plain []string
	for _, f := range m.Files {
		if strings.HasSuffix(f.Path, ops.ExtKey) {
			plain = append(plain, f.Path)
		}
	}
	assert.Len(t, plain, 3)

	sign := e.signing(req.Dir())
	all(t, sign)
	_, err = sign.Close(e.ctx)
	require.NoError(t, err)
	chain := cert(t, filepath.Join(sign.Dir(), "out", "m_leaf.pem"))
	require.Len(t, chain, 2)
	// the key of an issuer in plain is read where it is, and not copied
	rootKey := filepath.Join(req.Dir(), "out", "m_root.key")
	assert.NoFileExists(t, filepath.Join(sign.Dir(), "in", "m_root.key"))
	for _, f := range manifest(t, sign.Dir()).Files {
		data, err := os.ReadFile(filepath.Join(sign.Dir(), filepath.FromSlash(f.Path)))
		require.NoError(t, err)
		assert.NotContains(t, string(data), "PRIVATE KEY", "%s has a private key", f.Path)
	}
	starts := ofType(records(t, sign.Dir()), evidence.TypeStepStart, "l1")
	require.Len(t, starts, 1)
	assert.Contains(t, string(starts[0].Data), rootKey, "the step names the key it read")

	// a key in plain that is not what its manifest has
	again := e.signing(req.Dir())
	require.NoError(t, os.Chmod(rootKey, 0o600))
	data, err := os.ReadFile(rootKey)
	require.NoError(t, err)
	other, err := os.ReadFile(filepath.Join(req.Dir(), "out", "m_l1.key"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(rootKey, other, 0o600))
	_, err = again.Review(e.ctx)
	require.ErrorIs(t, err, ErrInput)
	require.NoError(t, os.WriteFile(rootKey, data, 0o600))
	_, err = again.Abort("the test is over")
	require.NoError(t, err)
}

// externalPlan signs a request from outside the plan with a CA from
// outside it, which is not a root: the chain ends at it.
const externalPlan = `version: 1
name: test-ca
crypto: token.yaml
ca_config: ca-config.yaml
output:
  prefix: x_
signings:
  - id: l2
    csr: external/l2.csr
    issuer:
      cert: external/ca.pem
      key: external/ca.key
    profile: L2_CA
    chain: true
`

// useExternalPlan runs the plan of e to make the files of externalPlan,
// and checks it: l1 is the CA from outside, and the request of l2 the one
// from outside.
func useExternalPlan(t *testing.T, e *engine) {
	t.Helper()
	sign := e.signing(sealedRequest(t, e))
	all(t, sign)
	_, err := sign.Close(e.ctx)
	require.NoError(t, err)

	// the files of l1, which the plan takes as a CA from outside
	external := filepath.Join(e.planDir, "external")
	require.NoError(t, os.MkdirAll(external, 0o700))
	copyFile := func(from, to string) {
		data, err := os.ReadFile(from)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(external, to), data, 0o600))
	}
	copyFile(filepath.Join(sign.Dir(), "out", "t_l1.pem"), "ca.pem")
	copyFile(filepath.Join(sign.Dir(), "in", "t_l1.key"), "ca.key")
	copyFile(filepath.Join(sign.Dir(), "in", "t_l2.csr"), "l2.csr")
	e.write(PlanFile, externalPlan)
	e.report, err = Lint(filepath.Join(e.planDir, PlanFile), LintOptions{})
	require.NoError(t, err)
	require.False(t, e.report.BlocksSession(), text(e.report.Findings))
}

// TestSignWithExternalIssuer signs a request from outside the plan with the key of
// a CA from outside it.
func TestSignWithExternalIssuer(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	useExternalPlan(t, e)

	s := e.signing()
	res := next(t, s)
	assert.Equal(t, []string{"out/x_l2.pem"}, res.Files)
	chain := cert(t, filepath.Join(s.Dir(), "out", "x_l2.pem"))
	require.Len(t, chain, 2, "the CA from outside is not a root: it is in the chain")
	_, err := s.Close(e.ctx)
	require.NoError(t, err)
	list := records(t, s.Dir())
	var chainCheck []string
	for _, r := range ofType(list, evidence.TypeCheck, "") {
		if r.Step == "" && strings.Contains(string(r.Data), `"name":"chain"`) {
			chainCheck = append(chainCheck, string(r.Data))
		}
	}
	require.Len(t, chainCheck, 1)
	assert.Contains(t, chainCheck[0], "Test Level 1 CA")
}

// TestUnknownProvider runs a step whose provider the session does not
// have.
func TestUnknownProvider(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	report := *e.report
	plan := *report.Plan
	plan.Roots = []Root{plan.Roots[0]}
	plan.Roots[0].Provider = "AWSKMS"
	report.Plan = &plan
	opts := e.options()
	opts.Report = &report
	opts.Redactor = &logcapture.Redactor{}
	s, err := NewRequestSession(opts)
	require.NoError(t, err)
	res, err := s.Preflight(e.ctx, answers(t, s))
	require.NoError(t, err)
	assert.False(t, res.Passed)
	providers := res.Checks[slices.IndexFunc(res.Checks, func(c evidence.Check) bool { return c.Name == checkProviders })]
	assert.Equal(t, evidence.CheckFailed, providers.Result)
	assert.Contains(t, providers.Details, `provider "AWSKMS" names 0 providers`)
	_, err = s.Review(e.ctx)
	require.ErrorIs(t, err, ErrPreflight)
	_, err = s.Abort("the test is over")
	require.NoError(t, err)
}

// TestSessionAfterASigningSession signs l2 in a session of its own: it
// takes l1, which an earlier signing session signed, and the root, which
// the chain check at the close needs, and takes no request and no key
// reference from a signing session.
func TestSessionAfterASigningSession(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	req := sealedRequest(t, e)

	opts := e.options(req)
	opts.Steps = []string{"l1"}
	first, err := NewSigningSession(opts)
	require.NoError(t, err)
	pass(t, first)
	all(t, first)
	_, err = first.Close(e.ctx)
	require.NoError(t, err)

	opts = e.options(req, first.Dir())
	opts.Steps = []string{"l2", "cabundle"}
	second, err := NewSigningSession(opts)
	require.NoError(t, err)
	pass(t, second)
	for _, name := range []string{"t_l1.pem", "t_root.pem", "t_l1.key", "t_l2.csr"} {
		assert.FileExists(t, filepath.Join(second.Dir(), "in", name))
	}
	all(t, second)
	_, err = second.Close(e.ctx)
	require.NoError(t, err, "the chain is checked up to the root")
	chain := cert(t, filepath.Join(second.Dir(), "out", "t_l2.pem"))
	require.Len(t, chain, 2)

	// a signing session has no request to give
	opts = e.options(first.Dir())
	opts.Steps = []string{"l2"}
	_, err = NewSigningSession(opts)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, err.Error(), "no session has t_l1.key")
}

// TestBundleInputChanged changes a certificate of a bundle after its
// review: the bundle is not written, and the step runs again after another
// review.
func TestBundleInputChanged(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	s := e.signing(sealedRequest(t, e))
	next(t, s)
	next(t, s)
	review, err := s.Review(e.ctx)
	require.NoError(t, err)
	require.NotNil(t, review.Bundle)
	require.Len(t, review.Bundle.Digests, 2)

	l1 := filepath.Join(s.Dir(), "out", "t_l1.pem")
	data, err := os.ReadFile(l1)
	require.NoError(t, err)
	l2, err := os.ReadFile(filepath.Join(s.Dir(), "out", "t_l2.pem"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(l1, l2, 0o600))
	res, err := s.Run(e.ctx, review, ops.Approval{})
	require.ErrorIs(t, err, ops.ErrInputChanged)
	assert.Empty(t, res.Files, "no bundle was written")
	assert.NoFileExists(t, filepath.Join(s.Dir(), "out", "t_cabundle.pem"))
	require.NoError(t, os.WriteFile(l1, data, 0o600))

	_, err = s.Run(e.ctx, review, ops.Approval{})
	require.ErrorIs(t, err, ErrStepOrder, "a step that ran is reviewed again")
	next(t, s)
	_, err = s.Close(e.ctx)
	require.NoError(t, err)
}

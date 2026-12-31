package ceremony

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
)

// The kinds of a step (ceremony.md, section 4).
const (
	KindRoot    = kindRoot
	KindRequest = kindRequest
	KindSigning = kindSigning
	KindBundle  = kindBundle
	KindCRL     = kindCRL
)

var (
	// ErrPlanBlocked is the cause when a session is opened on a plan whose
	// check has an error that blocks a session, or that has no files.
	ErrPlanBlocked = errors.New("the plan cannot be run")
	// ErrStepOrder is the cause when a step is reviewed or run before the
	// steps ahead of it are done, or with a review that is not the last
	// one of the step.
	ErrStepOrder = errors.New("the step is not the one to run")
	// ErrEnded is the cause when a session that was closed or aborted is
	// given something.
	ErrEnded = errors.New("the session ended")
	// ErrNotSealed is the cause when the seal of a session that ended
	// failed: the session runs no step, and it is sealed again. It is an
	// ErrEnded.
	ErrNotSealed = errors.WithMessage(ErrEnded, "the session was not sealed")
	// ErrLeftOverKey is the cause when a step would create a key with the
	// label of a key an earlier run of it left over: the left-over key is
	// destroyed first, or the label ends with ops.LabelSuffix.
	ErrLeftOverKey = errors.New("a left-over key has the label of the new key")
	// ErrCheck is the cause when a check after a step failed.
	ErrCheck = errors.New("a check of the step failed")
)

// keyURIPrefix starts the reference of a key a provider keeps.
const keyURIPrefix = "pkcs11:"

// The names of the checks after a step.
const (
	checkRequest     = "request"
	checkRequestKey  = "request key"
	checkKeyInfo     = "key info"
	checkKeyRef      = "key reference"
	checkCert        = "certificate"
	checkSelfSigned  = "self-signed"
	checkCertKey     = "certificate key"
	checkSignature   = "certificate signature"
	checkChain       = "chain"
	checkKeyReadBack = "key read back"
	checkBundle      = "bundle"
	checkCRL         = "CRL"
	checkCRLSigned   = "CRL signature"
	checkCRLFollows  = "CRL number"
	checkCRLEntries  = "CRL entries"
)

// Options say what session is opened.
type Options struct {
	// Report is the check of the plan (Lint). A session runs a plan whose
	// check has no error that blocks a session, and copies its Files.
	Report *Report
	// Providers are the providers of the open session: those the entries
	// of the plan name.
	Providers Providers
	// Folder is the folder the folder of the session is made in.
	Folder string
	// Steps are the IDs of the entries to run, which are of the kinds of
	// the session; every entry of those kinds when it is empty. The steps
	// run in the order of the plan.
	Steps []string
	// Inputs are the folders of the sealed sessions a signing session
	// takes from: requests, key references and certificates from request
	// sessions, and the certificates of issuers and the CRLs an earlier
	// signing session signed. A request session has none.
	Inputs []string
	// Rehearsal is ExpectFile of the rehearsal of the plan (ReadRehearsal);
	// nil when it was not rehearsed. Each request and certificate of a
	// step is compared with it.
	Rehearsal []byte
	// Tool and Host are the program and the machine.
	Tool evidence.Tool
	Host evidence.Host
	// Redactor has the secrets of the run.
	Redactor *logcapture.Redactor
	// Clock is the time, time.Now when it is nil.
	Clock func() time.Time
	// Fault, when it is set, is asked at each point of a step (PointStart
	// and the others) and fails the step there with its error: the fault
	// injection of the tests, of the engine and of a screen. A program
	// leaves it nil.
	Fault func(point string) error

	// rehearsing opens a session of a rehearsal (Rehearse): on its own
	// providers, of a plan that a rehearsal takes, with no key in plain.
	rehearsing bool
}

// Step is a step of a session and how far it came.
type Step struct {
	// ID is the ID of the entry of the plan, and Kind its kind: KindRoot,
	// KindRequest, KindSigning, KindBundle or KindCRL.
	ID   string
	Kind string
	// State is how far the step came.
	State evidence.StepState
	// Attempts counts the runs of the step that started.
	Attempts int
}

// Review is what the operator approves before a step runs: the review of
// its operation, which the approval is for (Request).
type Review struct {
	// Step is the step that is reviewed.
	Step Step
	// Root, CSR, Sign or CRL is the review of the operation of the step;
	// Bundle the one of a bundle, which needs no approval.
	Root   *ops.RootReview
	CSR    *ops.CSRReview
	Sign   *ops.SignReview
	CRL    *ops.CRLReview
	Bundle *BundleReview
	// seq tells the last review of a step from an earlier one.
	seq int
}

// Request returns the request the approval of the review is for; nil for
// a bundle, in which no key signs.
func (r *Review) Request() ops.Signing {
	switch {
	case r == nil:
		return nil
	case r.Root != nil:
		return r.Root.Request
	case r.CSR != nil:
		return r.CSR.Request
	case r.Sign != nil:
		return r.Sign.Request
	case r.CRL != nil:
		return r.CRL.Request
	}
	return nil
}

// Digest returns the digest of the request the approval is for.
func (r *Review) Digest() string {
	if req := r.Request(); req != nil {
		return ops.Digest(req)
	}
	return ""
}

// Result is what a run of a step made and what its checks found.
type Result struct {
	// Step is the step after the run.
	Step Step
	// Finish is what the step made, when its checks passed.
	Finish evidence.StepFinish
	// Checks are the checks after the step, as they were recorded.
	Checks []evidence.Check
	// Files are the files the step wrote, in the folder of the session.
	Files []string
	// LeftOver are the keys the step created and no result has.
	LeftOver []evidence.Key
}

// stepState is a step and what a session knows about it.
type stepState struct {
	Step
	entry entry
	// reviews counts the reviews of the step.
	reviews int
}

// core is what the two types of session share. A session does one thing
// at a time: every method holds the lock.
type core struct {
	mu sync.Mutex

	typ       evidence.SessionType
	ev        *evidence.Session
	plan      *Plan
	report    *Report
	providers Providers
	guard     *guard
	runner    *ops.Runner
	clock     func() time.Time
	steps     []*stepState
	// running is the step that runs.
	running string
	// used are the approvals that were given to a step: each is for one
	// run.
	used  []ops.Approval
	ended bool
	// fault, when it is set, fails a step at a point: a test of what a
	// failure there leaves.
	fault func(point string) error
	// expect is the rehearsal of the plan; nil when it was not rehearsed.
	expect *Expect
	// tool is the program.
	tool evidence.Tool
	// inputDigests are the digests of the manifests of the input sessions
	// as they were recorded, by their folders, and takenDigests the
	// digests of the files taken from them, by their names, as their
	// manifests have them.
	inputDigests map[string]string
	takenDigests map[string]string
	// plainKeys are the keys in plain of issuers, which a signing session
	// reads from the folders of their sessions and does not copy: by
	// their name in OutFolder.
	plainKeys map[string]issuerKeyFile
	// preflight is a preflight that passed: no step runs before.
	preflight bool
	// rehearsing is a session of a rehearsal.
	rehearsing bool
}

// The points a test fails a step at (Options.Fault): the approval is
// recorded, the step starts, its operation runs, its files are written, its
// checks are made, and it is finished.
const (
	PointApproval = "approval"
	PointStart    = "start"
	PointRun      = "run"
	PointFiles    = "files"
	PointChecks   = "checks"
	PointFinish   = "finish"
)

// KindsOf returns the kinds of the entries a session of a type runs: the
// roots and the requests in a request session, the signings, the bundles
// and the CRLs in a signing session. A screen offers these only.
func KindsOf(typ evidence.SessionType) []string {
	return kindsOf(typ)
}

// kindsOf returns the kinds of the steps of a session type.
func kindsOf(typ evidence.SessionType) []string {
	if typ == evidence.SessionRequest {
		return []string{kindRoot, kindRequest}
	}
	return []string{kindSigning, kindBundle, kindCRL}
}

// checkOptions reports options a session of a type is not opened or
// resumed with.
func checkOptions(opts Options, typ evidence.SessionType) error {
	r := opts.Report
	switch {
	case r == nil || r.Plan == nil:
		return errors.Wrap(ErrPlanBlocked, "the plan was not read")
	case opts.rehearsing && r.BlocksRehearsal(),
		!opts.rehearsing && r.BlocksSession():
		return errors.Wrapf(ErrPlanBlocked, "the check of %s has an error", r.Path)
	case len(r.Files) == 0:
		return errors.Wrapf(ErrPlanBlocked, "the files of %s were not all read", r.Path)
	case opts.Providers == nil:
		return errors.New("a session has the providers of its plan")
	case typ == evidence.SessionRequest && len(opts.Inputs) > 0:
		return errors.New("a request session takes nothing from another session")
	}
	return nil
}

// open checks the options and creates the evidence of a session.
func open(opts Options, typ evidence.SessionType) (*core, error) {
	if err := checkOptions(opts, typ); err != nil {
		return nil, err
	}
	r := opts.Report
	steps, err := chooseSteps(r.Plan, typ, opts.Steps)
	if err != nil {
		return nil, err
	}
	var expect *Expect
	if opts.Rehearsal != nil {
		if expect, err = parseExpect(opts.Rehearsal, r); err != nil {
			return nil, err
		}
	}
	c := newCore(opts, typ, steps, expect)
	ids := make([]string, len(steps))
	for i, st := range steps {
		ids[i] = st.ID
	}
	c.ev, err = evidence.Create(evidence.Options{
		Folder:    opts.Folder,
		Type:      typ,
		Name:      r.Plan.Name,
		Steps:     ids,
		Plan:      r.Files,
		Rehearsal: opts.Rehearsal,
		Tool:      opts.Tool,
		Host:      opts.Host,
		Redactor:  opts.Redactor,
		Clock:     c.clock,
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// newCore returns the core of a session, without its evidence.
func newCore(opts Options, typ evidence.SessionType, steps []*stepState, expect *Expect) *core {
	r := opts.Report
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	c := &core{
		typ:        typ,
		plan:       r.Plan,
		report:     r,
		providers:  opts.Providers,
		clock:      clock,
		steps:      steps,
		expect:     expect,
		rehearsing: opts.rehearsing,
		tool:       opts.Tool,
		fault:      opts.Fault,
		// a rehearsal has no operator to answer
		preflight: opts.rehearsing,
	}
	c.guard = &guard{
		providers: opts.Providers,
		creates:   typ == evidence.SessionRequest,
		made:      c.keyMade,
	}
	c.runner = ops.New(c.guard, ops.Options{
		Now:     clock,
		Offline: !r.Plan.Options.Network,
	})
	return c
}

// chooseSteps returns the steps of a session: the entries of its kinds
// that ids names, or all of them, in the order of the plan.
func chooseSteps(p *Plan, typ evidence.SessionType, ids []string) ([]*stepState, error) {
	kinds := kindsOf(typ)
	var steps []*stepState
	for _, e := range p.entries() {
		if !slices.Contains(kinds, e.kind) || len(ids) > 0 && !slices.Contains(ids, e.id) {
			continue
		}
		steps = append(steps, &stepState{
			Step: Step{
				ID:    e.id,
				Kind:  e.kind,
				State: evidence.StepNotStarted,
			},
			entry: e,
		})
	}
	for _, id := range ids {
		if !slices.ContainsFunc(steps, func(st *stepState) bool { return st.ID == id }) {
			return nil, errors.Errorf("a %s session has no step %q: it runs %s", typ, id, strings.Join(kinds, " and "))
		}
	}
	if len(steps) == 0 {
		return nil, errors.Errorf("the plan has no step for a %s session", typ)
	}
	return steps, nil
}

// Dir returns the folder of the session.
func (c *core) Dir() string {
	return c.ev.Dir()
}

// Log returns what takes the log of xlog during the session
// (evidence.Session.Log), and Streams the files the file descriptors 1 and
// 2 are pointed at: the program points them there while the session is
// open.
func (c *core) Log() io.Writer {
	return c.ev.Log()
}

// Streams returns the files of the standard streams of the session
// (evidence.Session.Streams).
func (c *core) Streams() (stdout, stderr *os.File) {
	return c.ev.Streams()
}

// Steps returns the steps of the session, in their order.
func (c *core) Steps() []Step {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := make([]Step, len(c.steps))
	for i, st := range c.steps {
		list[i] = st.Step
	}
	return list
}

// Current returns the step to review and run next: the first one that is
// not done. It is false when every step is done.
func (c *core) Current() (Step, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if st := c.current(); st != nil {
		return st.Step, true
	}
	return Step{}, false
}

// current is Current. The caller holds the lock.
func (c *core) current() *stepState {
	for _, st := range c.steps {
		if st.State != evidence.StepDone {
			return st
		}
	}
	return nil
}

// reviewing returns the step to review, and counts the review.
func (c *core) reviewing() (*stepState, int, error) {
	if c.ended {
		return nil, 0, errors.WithStack(ErrEnded)
	}
	if !c.preflight {
		return nil, 0, errors.WithStack(ErrPreflight)
	}
	st := c.current()
	if st == nil {
		return nil, 0, errors.Wrap(ErrStepOrder, "every step is done")
	}
	st.reviews++
	return st, st.reviews, nil
}

// begin returns the step a review is of, when the review is the last one
// of the step to run.
func (c *core) begin(review *Review) (*stepState, error) {
	if c.ended {
		return nil, errors.WithStack(ErrEnded)
	}
	st := c.current()
	switch {
	case review == nil:
		return nil, errors.Wrap(ErrStepOrder, "no review")
	case st == nil:
		return nil, errors.Wrap(ErrStepOrder, "every step is done")
	case review.Step.ID != st.ID:
		return nil, errors.Wrapf(ErrStepOrder, "the review is of %q, and %q runs first", review.Step.ID, st.ID)
	case review.seq != st.reviews:
		return nil, errors.Wrapf(ErrStepOrder, "the step %q was reviewed again since", st.ID)
	}
	return st, nil
}

// approve records the approval of a review, when it is the approval of its
// request, and the start of the step. Nothing is recorded without it.
func (c *core) approve(st *stepState, review *Review, key evidence.Key, a ops.Approval) error {
	req := review.Request()
	if req == nil {
		return errors.Wrap(ops.ErrNotApproved, "the step has no request to approve")
	}
	if err := a.Check(req); err != nil {
		return err
	}
	if slices.Contains(c.used, a) {
		return errors.Wrapf(ops.ErrNotApproved, "%s: the approval was given to a run of the step already", req.Operation())
	}
	c.used = append(c.used, a)
	if err := c.at(PointApproval); err != nil {
		return err
	}
	err := c.ev.Record(st.ID, evidence.Approval{
		Operation: req.Operation(),
		Key:       key,
		Request:   review.Digest(),
	})
	if err != nil {
		return err
	}
	return c.start(st, req.Operation(), req, inputsOf(req))
}

// start records the start of a step.
func (c *core) start(st *stepState, operation string, req any, inputs map[string]string) error {
	if err := c.at(PointStart); err != nil {
		return err
	}
	err := c.ev.Record(st.ID, evidence.StepStart{
		Kind:      st.Kind,
		Operation: operation,
		Request:   req,
		Inputs:    c.fileInfos(inputs),
	})
	if err != nil {
		return err
	}
	st.Attempts++
	st.State = evidence.StepFailed
	// a run that started is reviewed again before it runs again
	st.reviews++
	c.running = st.ID
	return nil
}

// inputsOf returns the digests of the files a request reads.
func inputsOf(req ops.Signing) map[string]string {
	switch r := req.(type) {
	case *ops.CreateCSRRequest:
		return r.Inputs
	case *ops.CreateRootRequest:
		return r.Inputs
	case *ops.SignCSRRequest:
		return r.Inputs
	case *ops.SignCRLRequest:
		return r.Inputs
	}
	return nil
}

// fileInfos describes the files a step reads, by their path in the folder
// of the session when they are in it.
func (c *core) fileInfos(digests map[string]string) []evidence.FileInfo {
	var list []evidence.FileInfo
	for name, digest := range digests {
		info := evidence.FileInfo{
			Path:   c.rel(name),
			SHA256: digest,
		}
		if stat, err := os.Stat(name); err == nil {
			info.Size = stat.Size()
		}
		list = append(list, info)
	}
	slices.SortFunc(list, func(a, b evidence.FileInfo) int {
		return strings.Compare(a.Path, b.Path)
	})
	return list
}

// rel returns the path of a file in the folder of the session, with "/";
// a file outside it keeps its path.
func (c *core) rel(name string) string {
	rel, err := filepath.Rel(c.ev.Dir(), name)
	if err != nil || !filepath.IsLocal(rel) {
		return name
	}
	return filepath.ToSlash(rel)
}

// at fails a step at a point, in a test.
func (c *core) at(point string) error {
	if c.fault == nil {
		return nil
	}
	return c.fault(point)
}

// keyMade records a key a request session created, as soon as the provider
// returned it. It is called while a step runs, by the goroutine of Run.
func (c *core) keyMade(_ context.Context, key *madeKey) error {
	key.step = c.running
	return c.ev.Record(c.running, evidence.KeyCreated{
		Key: key.key,
	})
}

// addFile records a file an operation wrote; nothing for a file that was
// not written.
func (c *core) addFile(st *stepState, res *Result, name string, plainKey bool) error {
	if name == "" {
		return nil
	}
	if err := c.at(PointFiles); err != nil {
		return err
	}
	rel := c.rel(name)
	var err error
	if plainKey {
		err = c.ev.AddPlainKey(st.ID, rel)
	} else {
		err = c.ev.AddFile(st.ID, rel)
	}
	if err != nil {
		return err
	}
	res.Files = append(res.Files, rel)
	return nil
}

// checks records the checks of a step; the error is ErrCheck when one
// failed.
func (c *core) checks(st *stepState, res *Result, list []evidence.Check) error {
	if err := c.at(PointChecks); err != nil {
		return err
	}
	var failed []string
	for _, check := range list {
		if err := c.ev.Record(st.ID, check); err != nil {
			return err
		}
		res.Checks = append(res.Checks, check)
		if check.Result != evidence.CheckPassed {
			failed = append(failed, check.Name+": "+check.Details)
		}
	}
	if len(failed) > 0 {
		return errors.Wrapf(ErrCheck, "%s", strings.Join(failed, "; "))
	}
	return nil
}

// finish records that a step is done.
func (c *core) finish(st *stepState, res *Result, f evidence.StepFinish) error {
	if err := c.at(PointFinish); err != nil {
		return err
	}
	if err := c.ev.Record(st.ID, f); err != nil {
		return err
	}
	st.State = evidence.StepDone
	c.running = ""
	res.Finish = f
	res.Step = st.Step
	return nil
}

// fail records that a step failed, with the keys it left over, and returns
// the error with what could not be recorded.
func (c *core) fail(st *stepState, res *Result, cause error) error {
	c.running = ""
	st.State = evidence.StepFailed
	res.Step = st.Step
	res.LeftOver = c.leftOverOf(st.ID)
	err := c.ev.Record(st.ID, evidence.StepFail{
		Error:    cause.Error(),
		LeftOver: res.LeftOver,
	})
	if err != nil {
		return errors.Join(cause, errors.WithMessage(err, "the failure was not recorded"))
	}
	return cause
}

// leftOverOf returns the keys a step created that no result has and that
// were not destroyed; of every step when step is empty.
func (c *core) leftOverOf(step string) []evidence.Key {
	var list []evidence.Key
	for _, key := range c.guard.created() {
		if key.leftOver() && (step == "" || key.step == step) {
			list = append(list, key.key)
		}
	}
	return list
}

// LeftOver returns the keys the session created that no result has and
// that were not destroyed.
func (c *core) LeftOver() []evidence.Key {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.leftOverOf("")
}

// Ended returns how the session ended as its transcript has it: aborted
// or closed once that record is written, also when its seal failed after
// it; empty while it runs. A session that ended runs no step, and Abort or
// Close seals it again.
func (c *core) Ended() evidence.Outcome {
	return c.ev.Ended()
}

// Decide records a decision of the operator during the steps: the
// confirmation of a result, a review that is not approved, a word or a
// label that is refused, an abort or a close not made. step is the step it
// is about, or empty. prompt and answer are texts of the program, not
// what the operator typed, so that a secret typed in the wrong field is
// not recorded. A session that ended records nothing (ErrEnded).
func (c *core) Decide(step, prompt, answer string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended || c.ev.Ended() != "" {
		return errors.WithStack(ErrEnded)
	}
	return c.ev.Record(step, evidence.Decision{
		Prompt: prompt,
		Answer: answer,
	})
}

// Abort ends the session as aborted, with the reason the operator gave,
// and seals it. A left-over key is in the report.
func (c *core) Abort(reason string) (evidence.Seal, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return evidence.Seal{}, errors.WithStack(ErrEnded)
	}
	seal, err := c.ev.Abort(reason)
	if err == nil {
		c.ended = true
	}
	return seal, err
}

// seal records the checks at the close and closes the session.
func (c *core) seal(list []evidence.Check) (evidence.Seal, error) {
	var failed []string
	for _, check := range list {
		if err := c.ev.Record("", check); err != nil {
			return evidence.Seal{}, err
		}
		if check.Result != evidence.CheckPassed {
			failed = append(failed, check.Name+": "+check.Details)
		}
	}
	if len(failed) > 0 {
		return evidence.Seal{}, errors.Wrapf(ErrCheck, "%s", strings.Join(failed, "; "))
	}
	seal, err := c.ev.Close()
	if err == nil {
		c.ended = true
	}
	return seal, err
}

// closedAgain seals again, for Close, a session whose last record is
// written and whose seal failed after it: true when it ended. A session
// that was aborted so is ErrEnded; Abort seals it again.
func (c *core) closedAgain() (evidence.Seal, bool, error) {
	switch end := c.ev.Ended(); end {
	case "":
		return evidence.Seal{}, false, nil
	case evidence.OutcomeClosed:
	default:
		return evidence.Seal{}, true, errors.Wrapf(ErrEnded, "the session was %s", end)
	}
	seal, err := c.ev.Close()
	if err == nil {
		c.ended = true
	}
	return seal, true, err
}

// planFile returns the copy in the session of a file the plan names.
func (c *core) planFile(name string) (string, error) {
	rel := filepath.FromSlash(name)
	if filepath.IsAbs(rel) {
		var err error
		if rel, err = filepath.Rel(filepath.Dir(c.report.Path), rel); err != nil {
			return "", errors.WithMessagef(err, "the file %s of the plan", name)
		}
	}
	rel = filepath.Clean(rel)
	if !filepath.IsLocal(rel) {
		return "", errors.Errorf("the file %s is not in the folder of the plan", name)
	}
	return filepath.Join(c.ev.Path(evidence.PlanFolder), rel), nil
}

// output returns the prefix of the files of an entry in a folder of the
// session.
func (c *core) output(folder, id string) string {
	return c.ev.Path(path.Join(folder, c.plan.Output.Prefix+id))
}

// resolve returns the provider a plan names: ProviderDefault, a
// manufacturer, or a manufacturer and a model.
func (c *core) resolve(name string) (provider.Ref, error) {
	if name == ProviderDefault || name == "" {
		p, err := c.providers.Provider(provider.Ref{})
		if err != nil {
			return provider.Ref{}, err
		}
		return provider.Ref{
			Manufacturer: p.Manufacturer(),
			Model:        p.Model(),
		}, nil
	}
	manufacturer, model, exact := strings.Cut(name, providerSeparator)
	var found []provider.Ref
	for _, info := range c.providers.Providers() {
		if info.Ref.Manufacturer == manufacturer && (!exact || info.Ref.Model == model) {
			found = append(found, info.Ref)
		}
	}
	if len(found) != 1 {
		return provider.Ref{}, errors.Errorf("provider %q names %d providers of the session", name, len(found))
	}
	return found[0], nil
}

// readCert returns the first certificate of a file in PEM.
func readCert(name string) (*x509.Certificate, []*x509.Certificate, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, nil, errors.WithMessage(err, "read the certificate")
	}
	certs, err := parseCerts(data)
	if err != nil {
		return nil, nil, err
	}
	return certs[0], certs[1:], nil
}

// readRequest returns the certificate request of a file in PEM, with its
// signature checked.
func readRequest(name string) (*x509.CertificateRequest, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, errors.WithMessage(err, "read the request")
	}
	req, err := parseRequest(data)
	if err != nil {
		return nil, err
	}
	if err := req.CheckSignature(); err != nil {
		return nil, errors.WithMessage(err, "the request is not signed by its key")
	}
	return req, nil
}

// parseCerts returns the certificates of a text in PEM; at least one.
func parseCerts(data []byte) ([]*x509.Certificate, error) {
	certs, err := certutil.ParseChainFromPEM(data)
	if err != nil {
		return nil, errors.WithMessage(err, "parse the certificate")
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate in PEM")
	}
	return certs, nil
}

// parseRequest returns the certificate request of a text in PEM.
func parseRequest(data []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != pemRequest && block.Type != pemNewRequest {
		return nil, errors.New("no certificate request in PEM")
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, errors.WithMessage(err, "parse the certificate request")
	}
	return req, nil
}

// fingerprint returns the SHA-256 of DER, in hex.
func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// samePublic reports whether two public keys are one.
func samePublic(a, b crypto.PublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// passed returns a check that passed or failed with the error.
func passed(name string, err error, details string) evidence.Check {
	if err != nil {
		return evidence.Check{
			Name:    name,
			Result:  evidence.CheckFailed,
			Details: err.Error(),
		}
	}
	return evidence.Check{
		Name:    name,
		Result:  evidence.CheckPassed,
		Details: details,
	}
}

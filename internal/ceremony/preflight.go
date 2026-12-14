package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
)

// ErrPreflight is a step of a session whose preflight has not passed.
var ErrPreflight = errors.New("the preflight of the session has not passed")

// The roles of the people present at a session.
const (
	RoleOperator = "operator"
	RoleWitness  = "witness"
)

// tokenCount says how many tokens a provider has, as the check of the
// providers writes it: "1 token", "2 tokens".
func tokenCount(n int) string {
	if n == 1 {
		return "1 token"
	}
	return strconv.Itoa(n) + " tokens"
}

// ClockSkew is how far the time the operator confirmed may be from the
// clock of the session when the preflight runs: the time it takes to read
// it and to answer.
const ClockSkew = 5 * time.Minute

// The checks of a preflight (ceremony.md, section 6), in their order.
const (
	checkTool         = "tool"
	checkClock        = "clock"
	checkPlan         = "plan"
	checkSession      = "session"
	checkParticipants = "participants"
	checkModules      = "modules"
	checkProviders    = "providers"
	checkLabels       = "labels"
	checkInputs       = "inputs"
	checkRequests     = "requests"
	checkIssuers      = "issuers"
	checkNetwork      = "network"
)

// The questions of a preflight the operator answers (evidence.Decision).
const (
	promptClock        = "clock"
	promptWarnings     = "plan warnings"
	promptNotRehearsed = "not rehearsed"
	promptLabels       = "labels in use"
	promptRequest      = "request digest"
)

const (
	// maxParticipant is the longest name and role of a participant, in bytes.
	maxParticipant = 200
	// maxKeyPages is the most pages of keys a provider is asked for when
	// the keys with a planned label are looked for.
	maxKeyPages = 100
	// sessionMode is the mode of the folder of a session.
	sessionMode = 0o700
)

// Survey is what the operator is shown before the preflight and answers
// to. It records nothing.
type Survey struct {
	// Clock is the time of the session, in UTC: the operator compares it
	// with a clock of the room and confirms it (Answers.Clock). The
	// library dates the certificates by this clock.
	Clock time.Time
	// Warnings are the warnings of the check of the plan, which the
	// operator acknowledges (Answers.Warnings).
	Warnings pkiconf.Findings
	// Rehearsed reports a session that compares its results with a
	// rehearsal; the operator acknowledges one that does not
	// (Answers.NotRehearsed).
	Rehearsed bool
	// Modules are the PKCS#11 modules of the providers of the session, as
	// they were confirmed when the providers were loaded.
	Modules []provider.Module
	// Labels are the keys that have a label a step of a request session
	// gives, or its prefix: the operator acknowledges them
	// (Answers.Labels).
	Labels []LabelInUse
	// Requests are the requests from outside the plan a signing session
	// signs: the operator compares each digest with the one received with
	// the request (Answers.Requests).
	Requests []OutsideRequest
}

// LabelInUse is a key whose label a step of a request session gives too.
type LabelInUse struct {
	// Step is the step, and Planned the label it gives.
	Step    string
	Planned string
	// Provider, KeyID and Label are the key that has it.
	Provider string
	KeyID    string
	Label    string
}

// OutsideRequest is a request from outside the plan.
type OutsideRequest struct {
	// Step is the signing, File the path of the request in the plan, and
	// SHA256 the digest of the file.
	Step   string
	File   string
	SHA256 string
}

// Answers are what the operator answered to a Survey.
type Answers struct {
	// Participants are the people present: an operator, and the
	// witnesses.
	Participants []evidence.Participant
	// Clock is the time that was shown and that the operator confirmed.
	Clock time.Time
	// Warnings acknowledges the warnings of the check of the plan, and
	// NotRehearsed a session without a rehearsal.
	Warnings     bool
	NotRehearsed bool
	// Labels acknowledges the keys that have a planned label.
	Labels bool
	// Requests are the digests the operator compared with the ones
	// received with the requests from outside the plan, by
	// OutsideRequest.File.
	Requests map[string]string
}

// Preflight is the result of a preflight: its checks, as they were
// recorded.
type Preflight struct {
	Checks []evidence.Check
	// Passed reports a preflight whose checks all passed: the steps of
	// the session can run.
	Passed bool
}

// Survey returns what the operator is shown before the preflight. It asks
// the providers for the keys with a planned label, and reads the requests
// from outside the plan.
func (c *core) Survey(ctx context.Context) (*Survey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return nil, errors.WithStack(ErrEnded)
	}
	out := &Survey{
		Clock:     c.clock().UTC(),
		Warnings:  c.warnings(),
		Rehearsed: c.expect != nil,
	}
	for _, info := range c.providers.Providers() {
		if info.Module != nil {
			out.Modules = append(out.Modules, *info.Module)
		}
	}
	var err error
	switch c.typ {
	case evidence.SessionRequest:
		out.Labels, _, err = c.labelsInUse(ctx)
	case evidence.SessionSigning:
		out.Requests, err = c.outsideRequests()
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Preflight runs the checks of the preflight with the answers of the
// operator, and records them with the answers: the participants, the
// decisions, the modules and the providers. When every check passes, the
// steps of the session can run; until then, the preflight runs again with
// other answers, and each run is recorded.
func (c *core) Preflight(ctx context.Context, answers Answers) (*Preflight, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.ended:
		return nil, errors.WithStack(ErrEnded)
	case c.preflight:
		return nil, errors.Wrap(ErrStepOrder, "the preflight passed")
	}

	for _, p := range answers.Participants {
		if err := c.ev.Record("", p); err != nil {
			return nil, err
		}
	}
	checks := []evidence.Check{
		c.toolCheck(),
	}
	type run func(context.Context, Answers) (evidence.Check, error)
	runs := []run{
		c.clockCheck,
		c.planCheck,
		c.sessionCheck,
		c.participantsCheck,
		c.modulesCheck,
		c.providersCheck,
	}
	if c.typ == evidence.SessionRequest {
		runs = append(runs, c.labelsCheck)
	} else {
		runs = append(runs, c.inputsCheck, c.requestsCheck, c.issuersCheck)
	}
	runs = append(runs, c.networkCheck)
	for _, check := range runs {
		res, err := check(ctx, answers)
		if err != nil {
			return nil, err
		}
		checks = append(checks, res)
	}

	out := &Preflight{
		Checks: checks,
		Passed: !slices.ContainsFunc(checks, func(ch evidence.Check) bool { return ch.Result != evidence.CheckPassed }),
	}
	for _, ch := range checks {
		if err := c.ev.Record("", ch); err != nil {
			return nil, err
		}
	}
	c.preflight = out.Passed
	return out, nil
}

// decide records an answer of the operator.
func (c *core) decide(prompt, answer string) error {
	return c.ev.Record("", evidence.Decision{
		Prompt: prompt,
		Answer: answer,
	})
}

// toolCheck checks that the program is known: its version, the version
// of Go and the digest of its executable, which the manifest has with the
// settings of the build.
func (c *core) toolCheck() evidence.Check {
	t := c.tool
	if t.Version == "" || t.Go == "" || t.SHA256 == "" {
		return passed(checkTool, errors.New("the version of the program, of Go, or the digest of its executable is not known"), "")
	}
	return passed(checkTool, nil, fmt.Sprintf("%s, %s, sha256 %s", t.Version, t.Go, t.SHA256))
}

// clockCheck checks that the operator confirmed the time of the session,
// a short while ago.
func (c *core) clockCheck(_ context.Context, a Answers) (evidence.Check, error) {
	now := c.clock().UTC()
	if a.Clock.IsZero() {
		return passed(checkClock, errors.New("the operator did not confirm the time"), ""), nil
	}
	shown := a.Clock.UTC()
	if err := c.decide(promptClock, shown.Format(time.RFC3339)); err != nil {
		return evidence.Check{}, err
	}
	if skew := now.Sub(shown).Abs(); skew > ClockSkew {
		return passed(checkClock, errors.Errorf("the time that was confirmed, %s, is %s from the clock of the session, %s",
			shown.Format(time.RFC3339), skew.Round(time.Second), now.Format(time.RFC3339)), ""), nil
	}
	return passed(checkClock, nil, "confirmed "+shown.Format(time.RFC3339)), nil
}

// warnings returns the warnings of the check of the plan.
func (c *core) warnings() pkiconf.Findings {
	var out pkiconf.Findings
	for _, f := range c.report.Findings {
		if f.Severity == pkiconf.Warning {
			out = append(out, f)
		}
	}
	return out
}

// planCheck checks that the plan has no error, that its warnings are
// acknowledged, and that it has a rehearsal or that its absence is
// acknowledged.
func (c *core) planCheck(_ context.Context, a Answers) (evidence.Check, error) {
	var problems, details []string
	if c.report.BlocksSession() {
		problems = append(problems, "the check of the plan has an error")
	}
	warnings := c.warnings()
	switch {
	case len(warnings) == 0:
		details = append(details, "no warning")
	case a.Warnings:
		if err := c.decide(promptWarnings, fmt.Sprintf("acknowledged %d", len(warnings))); err != nil {
			return evidence.Check{}, err
		}
		details = append(details, fmt.Sprintf("%d warnings acknowledged", len(warnings)))
	default:
		problems = append(problems, fmt.Sprintf("%d warnings of the plan are not acknowledged", len(warnings)))
	}
	switch {
	case c.expect != nil:
		details = append(details, "rehearsed: plan digest "+c.expect.PlanDigest)
	case a.NotRehearsed:
		if err := c.decide(promptNotRehearsed, "acknowledged"); err != nil {
			return evidence.Check{}, err
		}
		details = append(details, "not rehearsed, acknowledged")
	default:
		problems = append(problems, "the plan was not rehearsed, and that is not acknowledged")
	}
	return checkOf(checkPlan, problems, details), nil
}

// checkOf is a check that fails with its problems, or passes with its
// details.
func checkOf(name string, problems, details []string) evidence.Check {
	var err error
	if len(problems) > 0 {
		err = errors.New(strings.Join(problems, "; "))
	}
	return passed(name, err, strings.Join(details, "; "))
}

// sessionCheck checks the folder of the session: a folder with the mode
// 0700, in which a file can be written.
func (c *core) sessionCheck(context.Context, Answers) (evidence.Check, error) {
	dir := c.ev.Dir()
	info, err := os.Lstat(dir)
	switch {
	case err != nil:
		return passed(checkSession, errors.WithMessage(err, "the folder of the session"), ""), nil
	case !info.IsDir():
		return passed(checkSession, errors.New("the folder of the session is not a folder"), ""), nil
	case info.Mode().Perm() != sessionMode:
		return passed(checkSession, errors.Errorf("the folder of the session has the mode %s, and %s is asked",
			info.Mode().Perm(), os.FileMode(sessionMode)), ""), nil
	}
	f, err := os.CreateTemp(dir, ".probe-")
	if err != nil {
		return passed(checkSession, errors.WithMessage(err, "a file cannot be written in the folder of the session"), ""), nil
	}
	name := f.Name()
	_ = f.Close()
	if err := os.Remove(name); err != nil {
		return passed(checkSession, errors.WithMessage(err, "a file cannot be removed from the folder of the session"), ""), nil
	}
	return passed(checkSession, nil, fmt.Sprintf("%s, mode %s, writable", filepath.Base(dir), info.Mode().Perm())), nil
}

// participantsCheck checks the people present: an operator at least, and
// each with a role and a name.
func (c *core) participantsCheck(_ context.Context, a Answers) (evidence.Check, error) {
	var problems, names []string
	operators := 0
	for i, p := range a.Participants {
		switch {
		case p.Role != RoleOperator && p.Role != RoleWitness:
			problems = append(problems, fmt.Sprintf("participant %d has the role %q, and is an %s or a %s", i+1, p.Role, RoleOperator, RoleWitness))
		case strings.TrimSpace(p.Name) == "":
			problems = append(problems, fmt.Sprintf("participant %d has no name", i+1))
		case len(p.Name) > maxParticipant:
			problems = append(problems, fmt.Sprintf("the name of participant %d is longer than %d bytes", i+1, maxParticipant))
		case strings.ContainsFunc(p.Name, unicode.IsControl):
			problems = append(problems, fmt.Sprintf("the name of participant %d has a control character", i+1))
		default:
			if p.Role == RoleOperator {
				operators++
			}
			names = append(names, p.Role+" "+p.Name)
		}
	}
	if operators == 0 {
		problems = append(problems, "no operator was entered")
	}
	return checkOf(checkParticipants, problems, names), nil
}

// modulesCheck records the PKCS#11 module of each provider, as it was
// confirmed when the provider was loaded, and checks that each has one
// that its owner alone can change.
func (c *core) modulesCheck(context.Context, Answers) (evidence.Check, error) {
	var problems, details []string
	for _, info := range c.providers.Providers() {
		if info.Type != cryptoprov.ProviderTypePKCS11 {
			continue
		}
		name := providerName(info.Ref)
		m := info.Module
		switch {
		case m == nil || m.SHA256 == "":
			problems = append(problems, name+": its module was not confirmed")
			continue
		case m.OthersCanWrite():
			problems = append(problems, fmt.Sprintf("%s: others than its owner can change the module %s", name, m.Resolved))
		}
		err := c.ev.Record("", evidence.ModuleConfirmed{
			Path:   m.Resolved,
			Owner:  m.Owner,
			Mode:   m.Mode.String(),
			SHA256: m.SHA256,
		})
		if err != nil {
			return evidence.Check{}, err
		}
		details = append(details, fmt.Sprintf("%s: %s, %s, %s, sha256 %s", name, m.Resolved, m.Owner, m.Mode, m.SHA256))
	}
	if len(details) == 0 && len(problems) == 0 {
		details = append(details, "no PKCS#11 module")
	}
	return checkOf(checkModules, problems, details), nil
}

// needed returns the providers the steps of the session need: the ones
// that create the keys of a request session, and the ones that keep the
// keys of the issuers of a signing session.
func (c *core) needed() ([]provider.Ref, []string) {
	var refs []provider.Ref
	var problems []string
	add := func(ref provider.Ref) {
		if !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	for _, st := range c.steps {
		var name string
		switch st.Kind {
		case kindRoot:
			name = c.plan.Roots[st.entry.index].Provider
		case kindRequest:
			r := c.plan.Requests[st.entry.index]
			if r.PlainKey {
				continue
			}
			name = r.Provider
		case kindSigning:
			_, key, err := c.issuerFilesOf(c.plan.Signings[st.entry.index].Issuer)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %s", st.ID, err.Error()))
				continue
			}
			ref, ok, err := keyReferenceProvider(key)
			switch {
			case err != nil:
				problems = append(problems, fmt.Sprintf("%s: %s", st.ID, err.Error()))
			case ok:
				add(ref)
			}
			continue
		default:
			continue
		}
		ref, err := c.resolve(name)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %s", st.ID, err.Error()))
			continue
		}
		add(ref)
	}
	return refs, problems
}

// keyReferenceProvider returns the provider the key reference in a file names; not
// ok for a key in plain.
func keyReferenceProvider(name string) (provider.Ref, bool, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return provider.Ref{}, false, errors.WithMessage(err, "read the key reference")
	}
	text := strings.TrimSpace(string(data))
	clear(data)
	if !strings.HasPrefix(text, keyURIPrefix) {
		return provider.Ref{}, false, nil
	}
	uri, err := cryptoprov.ParsePrivateKeyURI(text)
	if err != nil {
		return provider.Ref{}, false, errors.New("the key reference cannot be used")
	}
	return provider.Ref{
		Manufacturer: uri.Manufacturer(),
		Model:        uri.Model(),
	}, true, nil
}

// providersCheck checks that every provider the steps need is loaded, and
// records each with its tokens.
func (c *core) providersCheck(ctx context.Context, _ Answers) (evidence.Check, error) {
	refs, problems := c.needed()
	var details []string
	for _, ref := range refs {
		p, err := c.providers.Provider(ref)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %s", providerName(ref), err.Error()))
			continue
		}
		opened := evidence.ProviderOpened{
			Manufacturer: p.Manufacturer(),
			Model:        p.Model(),
			Type:         string(p.Type()),
		}
		if tokens, ok := p.(cryptoprov.TokenManager); ok {
			list, err := tokens.ListTokens(ctx)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: its tokens: %s", providerName(ref), err.Error()))
				continue
			}
			for _, t := range list {
				opened.Tokens = append(opened.Tokens, evidence.Token{
					Slot:   t.SlotID,
					Label:  t.Label,
					Serial: t.Serial,
				})
			}
		}
		if err := c.ev.Record("", opened); err != nil {
			return evidence.Check{}, err
		}
		details = append(details, providerName(ref)+": "+tokenCount(len(opened.Tokens)))
	}
	if len(refs) == 0 && len(problems) == 0 {
		details = append(details, "no step needs a provider")
	}
	return checkOf(checkProviders, problems, details), nil
}

// labelsInUse lists the keys that have the label a step of a request
// session gives, or, for a label that ends with ops.LabelSuffix, a label
// with its prefix. A provider with more than maxKeyPages pages of them is
// an error, and not a part of the list. The keys the session made itself,
// which a resumed session has, are not in it: their number is returned.
func (c *core) labelsInUse(ctx context.Context) ([]LabelInUse, int, error) {
	var out []LabelInUse
	// the keys this session made, before the program stopped and it was
	// resumed, have the labels of its steps: they are its own, not keys
	// that were there before. A key is its own by its provider, its ID and
	// its label, and each is left out once in the listing of a step:
	// another key with the same ID, which only a deliberate copy has, is
	// still listed. Two steps with labels that overlap list the same key,
	// and leave it out both times; it is counted once.
	own := slices.DeleteFunc(c.guard.created(), func(k *madeKey) bool { return k.id == "" || k.destroyed })
	skipped := make(map[*madeKey]bool)
	var listed map[*madeKey]bool
	isOwn := func(ref provider.Ref, id, label string) bool {
		i := slices.IndexFunc(own, func(k *madeKey) bool {
			return !listed[k] && k.ref == ref && k.id == id && k.key.Label == label
		})
		if i < 0 {
			return false
		}
		listed[own[i]] = true
		skipped[own[i]] = true
		return true
	}
	for _, st := range c.steps {
		listed = make(map[*madeKey]bool)
		var name, label string
		switch st.Kind {
		case kindRoot:
			r := c.plan.Roots[st.entry.index]
			name, label = r.Provider, r.KeyLabel
		case kindRequest:
			r := c.plan.Requests[st.entry.index]
			if r.PlainKey {
				continue
			}
			name, label = r.Provider, r.KeyLabel
		default:
			continue
		}
		// a provider that is not there is the check of the providers
		ref, err := c.resolve(name)
		if err != nil {
			continue
		}
		p, err := c.providers.Provider(ref)
		if err != nil {
			continue
		}
		keys, ok := p.(cryptoprov.KeyManager)
		if !ok {
			continue
		}
		filter := cryptoprov.KeyFilter{
			Label: label,
		}
		if prefix, ok := strings.CutSuffix(label, ops.LabelSuffix); ok {
			filter = cryptoprov.KeyFilter{
				LabelPrefix: prefix,
			}
		}
		req := &cryptoprov.ListKeysRequest{
			Filter: filter,
		}
		listed := false
		for range maxKeyPages {
			page, err := keys.ListKeys(ctx, req)
			if err != nil {
				return nil, 0, errors.WithMessagef(err, "the keys of %s", providerName(ref))
			}
			for _, k := range page.Keys {
				if isOwn(ref, k.ID, k.Label) {
					continue
				}
				out = append(out, LabelInUse{
					Step:     st.ID,
					Planned:  label,
					Provider: providerName(ref),
					KeyID:    k.ID,
					Label:    k.Label,
				})
			}
			if page.NextPageToken == "" {
				listed = true
				break
			}
			req.PageToken = page.NextPageToken
		}
		// a listing that is cut could hide a key with the label
		if !listed {
			return nil, 0, errors.Errorf("%s has more than %d pages of keys with the label %q: they cannot all be listed",
				providerName(ref), maxKeyPages, label)
		}
	}
	return out, len(skipped), nil
}

// labelsCheck lists the keys that have a planned label, and checks that
// the operator acknowledged them.
func (c *core) labelsCheck(ctx context.Context, a Answers) (evidence.Check, error) {
	list, own, err := c.labelsInUse(ctx)
	if err != nil {
		return passed(checkLabels, err, ""), nil
	}
	if len(list) == 0 {
		detail := "no key has a planned label"
		// a resumed session: its own keys have the labels of its steps
		switch own {
		case 0:
		case 1:
			detail = "no key has a planned label but the key this session made"
		default:
			detail = fmt.Sprintf("no key has a planned label but the %d keys this session made", own)
		}
		return passed(checkLabels, nil, detail), nil
	}
	var details []string
	for _, k := range list {
		details = append(details, fmt.Sprintf("%s: %s %q, id %s", k.Step, k.Provider, k.Label, k.KeyID))
	}
	if !a.Labels {
		return checkOf(checkLabels, []string{fmt.Sprintf("%s a planned label, and not acknowledged: %s",
			keysHave(len(list)), strings.Join(details, "; "))}, nil), nil
	}
	if err := c.decide(promptLabels, fmt.Sprintf("acknowledged %d", len(list))); err != nil {
		return evidence.Check{}, err
	}
	return checkOf(checkLabels, nil, details), nil
}

// inputsCheck checks each sealed session the signing session takes from:
// its manifest is the one recorded when the session opened, and the
// session verifies (evidence.Verify), with its links to the other inputs.
// The keys are not read back here: the check Issuers does that for the
// keys this session signs with.
func (c *core) inputsCheck(ctx context.Context, _ Answers) (evidence.Check, error) {
	var problems, details []string
	dirs := slices.Sorted(maps.Keys(c.inputDigests))
	for _, v := range evidence.Verify(ctx, evidence.VerifyOptions{
		Dirs:           dirs,
		ApprovalDigest: ApprovalDigest,
	}) {
		name := filepath.Base(v.Dir)
		recorded := c.inputDigests[v.Dir]
		if v.Seal.ManifestDigest != recorded {
			problems = append(problems, fmt.Sprintf("%s: the manifest has the digest %s, and %s was recorded",
				name, v.Seal.ManifestDigest, recorded))
			continue
		}
		for _, f := range v.Findings {
			problems = append(problems, fmt.Sprintf("%s: %s: %s", name, f.Check, f.Problem))
		}
		if v.OK() {
			details = append(details, fmt.Sprintf("%s: %s, manifest sha256 %s, head %s, verified",
				name, v.Type, v.Seal.ManifestDigest, v.Seal.TranscriptHead))
		}
	}
	if len(c.inputDigests) == 0 {
		details = append(details, "no input session")
	}
	return checkOf(checkInputs, problems, details), nil
}

// outsideRequests returns the requests from outside the plan the signing
// session signs, with their digests.
func (c *core) outsideRequests() ([]OutsideRequest, error) {
	var out []OutsideRequest
	for _, st := range c.steps {
		if st.Kind != kindSigning {
			continue
		}
		sg := c.plan.Signings[st.entry.index]
		if sg.CSR == "" {
			continue
		}
		name, err := c.planFile(sg.CSR)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, errors.WithMessagef(err, "read %s", sg.CSR)
		}
		out = append(out, OutsideRequest{
			Step:   st.ID,
			File:   sg.CSR,
			SHA256: hexDigest(data),
		})
	}
	return out, nil
}

// requestsCheck checks the request of each signing: it parses and its
// signature verifies, and its digest is the one of the manifest of its
// request session, or, for a request from outside the plan, the one the
// operator compared with the one received.
func (c *core) requestsCheck(_ context.Context, a Answers) (evidence.Check, error) {
	var problems, details []string
	var err error
	for _, st := range c.steps {
		if st.Kind != kindSigning {
			continue
		}
		sg := c.plan.Signings[st.entry.index]
		var name, want, from string
		if sg.CSR == "" {
			base := c.plan.Output.Prefix + sg.ID + ops.ExtRequest
			name = c.ev.Path(path.Join(evidence.InFolder, base))
			want, from = c.takenDigests[base], "the manifest of its session"
		} else {
			if name, err = c.planFile(sg.CSR); err != nil {
				problems = append(problems, fmt.Sprintf("%s: %s", st.ID, err.Error()))
				continue
			}
			want, from = a.Requests[sg.CSR], "the operator"
			if want != "" {
				if err := c.decide(promptRequest, sg.CSR+" sha256 "+want); err != nil {
					return evidence.Check{}, err
				}
			}
		}
		data, err := os.ReadFile(name)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %s", st.ID, err.Error()))
			continue
		}
		digest := hexDigest(data)
		csr, err := parseRequest(data)
		if err == nil {
			err = errors.WithMessage(csr.CheckSignature(), "the signature of the request")
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %s", st.ID, err.Error()))
			continue
		}
		switch {
		case want == "":
			problems = append(problems, fmt.Sprintf("%s: the digest %s was not confirmed by %s", st.ID, digest, from))
		case !strings.EqualFold(want, digest):
			problems = append(problems, fmt.Sprintf("%s: the request has the digest %s, and %s has %s", st.ID, digest, from, want))
		default:
			details = append(details, fmt.Sprintf("%s: sha256 %s, as %s has it", st.ID, digest, from))
		}
	}
	if len(details) == 0 && len(problems) == 0 {
		details = append(details, "no request is signed")
	}
	return checkOf(checkRequests, problems, details), nil
}

// issuersCheck checks the issuer of each signing that this session does
// not sign itself: its certificate parses, and its key reference leads to a
// key of a loaded provider with the public key of the certificate.
func (c *core) issuersCheck(ctx context.Context, _ Answers) (evidence.Check, error) {
	var problems, details []string
	done := map[string]bool{}
	for _, st := range c.steps {
		if st.Kind != kindSigning {
			continue
		}
		issuer := c.plan.Signings[st.entry.index].Issuer
		if !issuer.External() && c.signs(issuer.ID) {
			continue
		}
		certFile, keyFile, err := c.issuerFilesOf(issuer)
		if err == nil && done[certFile+"\x00"+keyFile] {
			continue
		}
		done[certFile+"\x00"+keyFile] = true
		if err == nil {
			err = c.issuerMatches(ctx, certFile, keyFile)
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("the issuer of %s: %s", st.ID, err.Error()))
			continue
		}
		details = append(details, fmt.Sprintf("the issuer of %s: the key is the key of the certificate", st.ID))
	}
	if len(details) == 0 && len(problems) == 0 {
		details = append(details, "every issuer is signed in this session")
	}
	return checkOf(checkIssuers, problems, details), nil
}

// signs reports a signing of this session.
func (c *core) signs(id string) bool {
	return slices.ContainsFunc(c.steps, func(st *stepState) bool { return st.ID == id && st.Kind == kindSigning })
}

// issuerFilesOf returns the certificate and the key reference of an
// issuer, as a signing session has them: in the plan for a CA from outside
// it, in the folder in for a CA of the plan.
func (c *core) issuerFilesOf(issuer Issuer) (string, string, error) {
	if issuer.External() {
		cert, err := c.planFile(issuer.Cert)
		if err != nil {
			return "", "", err
		}
		key, err := c.planFile(issuer.Key)
		return cert, key, err
	}
	prefix := c.output(evidence.InFolder, issuer.ID)
	key := prefix + ops.ExtKey
	if plain, ok := c.plainKeys[c.plan.Output.Prefix+issuer.ID+ops.ExtKey]; ok {
		key = plain.path
	}
	return prefix + ops.ExtCertificate, key, nil
}

// issuerMatches checks that the key a key file leads to is the key of a
// certificate.
func (c *core) issuerMatches(ctx context.Context, certFile, keyFile string) error {
	crt, _, err := readCert(certFile)
	if err != nil {
		return err
	}
	if err := c.checkPlainKey(keyFile); err != nil {
		return err
	}
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return errors.WithMessage(err, "read the key reference")
	}
	defer clear(data)
	text := bytes.TrimSpace(data)
	var signer crypto.Signer
	if bytes.HasPrefix(text, []byte(keyURIPrefix)) {
		uri, err := cryptoprov.ParsePrivateKeyURI(string(text))
		if err != nil {
			return errors.New("the key reference cannot be used")
		}
		p, err := c.guard.Provider(provider.Ref{
			Manufacturer: uri.Manufacturer(),
			Model:        uri.Model(),
		})
		if err != nil {
			return err
		}
		prv, err := p.GetKey(ctx, uri.ID())
		if err != nil {
			return errors.WithMessagef(err, "the key %q", uri.ID())
		}
		s, ok := prv.(crypto.Signer)
		if !ok {
			return errors.Errorf("the key %q does not sign", uri.ID())
		}
		signer = s
	} else {
		prv, err := cryptoprov.ParsePrivateKeyPEM(text)
		if err != nil {
			return errors.New("the file has neither a key reference nor a key in PEM")
		}
		s, ok := prv.(crypto.Signer)
		if !ok {
			return errors.New("the key does not sign")
		}
		signer = s
	}
	if !samePublic(crt.PublicKey, signer.Public()) {
		return errors.New("the key is not the key of the certificate")
	}
	return nil
}

// networkCheck checks that the operations of the session reach a network
// only when the plan allows it.
func (c *core) networkCheck(context.Context, Answers) (evidence.Check, error) {
	allowed := c.plan.Options.Network
	switch {
	case !allowed && !c.runner.Offline():
		return passed(checkNetwork, errors.New("the plan has no network, and the operations of the session would reach it"), ""), nil
	case allowed:
		return passed(checkNetwork, nil, "on: the plan allows the fetch operations"), nil
	}
	return passed(checkNetwork, nil, "off: no operation of the session fetches; a KMS is reached for its keys only"), nil
}

// keysHave counts keys for a sentence: "1 key has", "2 keys have".
func keysHave(n int) string {
	if n == 1 {
		return "1 key has"
	}
	return fmt.Sprintf("%d keys have", n)
}

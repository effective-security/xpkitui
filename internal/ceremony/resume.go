package ceremony

import (
	"context"
	"crypto"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/provider"
)

// stoppedError is the failure of a step that ran when the program stopped.
const stoppedError = "the program stopped while the step ran"

// Resumed is what the operator is shown when a session goes on after the
// program stopped.
type Resumed struct {
	// Last is the last record before the resume.
	Last evidence.Record
	// Interrupted is the step that ran when the program stopped. It is
	// failed now, and is reviewed and approved again to run again; empty
	// when no step ran.
	Interrupted string
	// Torn is the length of a record that was not written whole, and was
	// taken out of the transcript.
	Torn int64
}

// ResumeRequestSession opens again the folder of a request session that
// was not sealed when the program stopped (evidence.Resume), on the
// providers of its plan, which is the plan the session copied. The steps,
// the keys the session created and the left-over keys are what the
// transcript has; a step that started and has no end fails. The preflight
// runs again before a step. A session that cannot be resumed is left as
// it is.
func ResumeRequestSession(ctx context.Context, opts Options, dir string) (*RequestSession, *Resumed, error) {
	c, out, err := reopen(ctx, opts, evidence.SessionRequest, dir, nil)
	if err != nil {
		return nil, nil, err
	}
	s := &RequestSession{
		core: c,
	}
	if err := c.interrupted(out); err != nil {
		return nil, nil, err
	}
	return s, out, nil
}

// ResumeSigningSession is ResumeRequestSession for a signing session. Its
// inputs are the sealed sessions it took from, as it recorded them; a copy
// of their files that the program did not end is ended, and a copy that
// fails aborts the session.
func ResumeSigningSession(ctx context.Context, opts Options, dir string) (_ *SigningSession, _ *Resumed, err error) {
	if opts.Report == nil || opts.Report.Plan == nil {
		return nil, nil, errors.Wrap(ErrPlanBlocked, "the plan was not read")
	}
	inputs, err := readInputs(opts.Inputs, opts.Report.Plan.Name)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		for _, in := range inputs {
			_ = in.root.Close()
		}
	}()
	var written map[string]string
	c, out, err := reopen(ctx, opts, evidence.SessionSigning, dir, func(c *core, records []evidence.Record) error {
		var err error
		written, err = c.sameInputs(inputs, records)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	s := &SigningSession{
		core: c,
	}
	c.plainKeys = make(map[string]issuerKeyFile)
	files, err := takeFiles(s.plan, s.steps, inputs)
	if err == nil {
		err = s.takeInputs(files, written)
	}
	if err != nil {
		return nil, nil, c.giveUp(err)
	}
	if err := c.interrupted(out); err != nil {
		return nil, nil, err
	}
	return s, out, nil
}

// reopen checks the options and resumes the evidence of a session, with
// its steps and keys as its records have them; check is what else a type
// of session checks. A session that had its last record is sealed, and is
// ErrEnded.
func reopen(ctx context.Context, opts Options, typ evidence.SessionType, dir string,
	check func(c *core, records []evidence.Record) error,
) (*core, *Resumed, error) {
	if err := checkOptions(opts, typ); err != nil {
		return nil, nil, err
	}
	r := opts.Report
	var c *core
	out := &Resumed{}
	ev, rec, err := evidence.Resume(evidence.ResumeOptions{
		Dir:        dir,
		Type:       typ,
		Name:       r.Plan.Name,
		PlanDigest: r.Digest,
		Tool:       opts.Tool,
		Host:       opts.Host,
		Redactor:   opts.Redactor,
		Clock:      opts.Clock,
		Check: func(records []evidence.Record) error {
			var err error
			if c, err = rebuild(opts, typ, dir, records); err != nil {
				return err
			}
			if err := c.replay(ctx, records, out); err != nil {
				return err
			}
			if check != nil {
				return check(c, records)
			}
			return nil
		},
	})
	if err != nil {
		return nil, nil, err
	}
	if end := ev.Ended(); end != "" {
		var sealErr error
		if end == evidence.OutcomeClosed {
			_, sealErr = ev.Close()
		} else {
			_, sealErr = ev.Abort("")
		}
		if sealErr != nil {
			return nil, nil, errors.WithSecondaryError(
				errors.Wrapf(ErrNotSealed, "the session was %s before the program stopped, and its seal failed: %v", end, sealErr),
				sealErr)
		}
		return nil, nil, errors.Wrapf(ErrEnded, "the session was %s before the program stopped, and is sealed now", end)
	}
	c.ev = ev
	out.Last, out.Torn = rec.Last(), rec.Torn
	return c, out, nil
}

// rebuild returns the core of a resumed session: its steps, as its first
// record has them, and the rehearsal it copied.
func rebuild(opts Options, typ evidence.SessionType, dir string, records []evidence.Record) (*core, error) {
	var first struct {
		Steps []string `json:"steps"`
	}
	if err := json.Unmarshal(records[0].Data, &first); err != nil {
		return nil, errors.WithMessage(err, "read the steps of the session")
	}
	steps, err := chooseSteps(opts.Report.Plan, typ, first.Steps)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(steps))
	for i, st := range steps {
		ids[i] = st.ID
	}
	if !slices.Equal(ids, first.Steps) {
		return nil, errors.Errorf("the session runs %s, and the plan has them as %s",
			strings.Join(first.Steps, ", "), strings.Join(ids, ", "))
	}
	var expect *Expect
	data, err := os.ReadFile(filepath.Join(dir, evidence.PlanFolder, filepath.FromSlash(evidence.RehearsalFile)))
	switch {
	case err == nil:
		if expect, err = parseExpect(data, opts.Report); err != nil {
			return nil, err
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, errors.WithMessage(err, "read the rehearsal of the session")
	}
	return newCore(opts, typ, steps, expect), nil
}

// interrupted fails the step that ran when the program stopped, with the
// keys it left over.
func (c *core) interrupted(out *Resumed) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if out.Interrupted == "" {
		return nil
	}
	return c.ev.Record(out.Interrupted, evidence.StepFail{
		Error:    stoppedError,
		LeftOver: c.leftOverOf(out.Interrupted),
	})
}

// giveUp aborts a resumed session that cannot go on, with the reason.
func (c *core) giveUp(cause error) error {
	if _, err := c.ev.Abort("the session could not be resumed: " + cause.Error()); err != nil {
		return errors.Join(cause, err)
	}
	c.ended = true
	return cause
}

// replay reads the records of a session: how far each step came, the keys
// the session created, which results have and which were destroyed.
func (c *core) replay(ctx context.Context, records []evidence.Record, out *Resumed) error {
	byID := make(map[string]*stepState, len(c.steps))
	for _, st := range c.steps {
		byID[st.ID] = st
	}
	var keys []*madeKey
	for _, r := range records {
		st := byID[r.Step]
		if st == nil {
			continue
		}
		switch r.Type {
		case evidence.TypeStepStart:
			st.Attempts++
			st.State = evidence.StepFailed
			out.Interrupted = st.ID
		case evidence.TypeStepFail:
			st.State = evidence.StepFailed
			out.Interrupted = ""
		case evidence.TypeStepFinish:
			var f evidence.StepFinish
			if err := json.Unmarshal(r.Data, &f); err != nil {
				return errors.WithMessage(err, "read the end of a step")
			}
			st.State = evidence.StepDone
			out.Interrupted = ""
			if k := findKey(keys, f.Key); k != nil {
				k.result = true
			}
		case evidence.TypeKeyCreated:
			var k evidence.KeyCreated
			if err := json.Unmarshal(r.Data, &k); err != nil {
				return errors.WithMessage(err, "read a key of the session")
			}
			// a key in plain is in no provider: the guard has none
			if k.Provider != "" {
				keys = append(keys, &madeKey{
					ref:  refOf(k.Provider),
					id:   k.KeyID,
					key:  k.Key,
					step: r.Step,
				})
			}
		case evidence.TypeKeyDestroyed:
			var k evidence.KeyDestroyed
			if err := json.Unmarshal(r.Data, &k); err != nil {
				return errors.WithMessage(err, "read a destroyed key")
			}
			if found := findKey(keys, k.Key); found != nil {
				found.destroyed = true
			}
		}
	}
	for _, k := range keys {
		if k.result || k.destroyed || k.id == "" {
			continue
		}
		if err := c.readPublic(ctx, k); err != nil {
			return err
		}
	}
	c.guard.mu.Lock()
	c.guard.keys = keys
	c.guard.mu.Unlock()
	return nil
}

// readPublic reads the public key of a key the session created and no result
// has, which a step that runs again signs with: it is the key the
// transcript has. A key its provider does not have any more stays without
// it.
func (c *core) readPublic(ctx context.Context, k *madeKey) error {
	p, err := c.providers.Provider(k.ref)
	if err != nil {
		return nil
	}
	prv, err := p.GetKey(ctx, k.id)
	if err != nil {
		return nil
	}
	signer, ok := prv.(crypto.Signer)
	if !ok {
		return nil
	}
	pub := signer.Public()
	if k.key.SPKISHA256 != "" && spkiDigest(pub) != k.key.SPKISHA256 {
		return errors.Errorf("the key %q of %s is not the key the session created", k.id, k.key.Provider)
	}
	k.public = pub
	return nil
}

// findKey returns the key of a list that is the key of a record: the same
// provider and ID, or the same URI.
func findKey(keys []*madeKey, key evidence.Key) *madeKey {
	for _, k := range keys {
		if key.URI != "" && k.key.URI == key.URI ||
			key.KeyID != "" && k.key.Provider == key.Provider && k.key.KeyID == key.KeyID {
			return k
		}
	}
	return nil
}

// refOf returns the provider of a name providerName gave.
func refOf(name string) provider.Ref {
	manufacturer, model, _ := strings.Cut(name, "/")
	return provider.Ref{
		Manufacturer: manufacturer,
		Model:        model,
	}
}

// sameInputs checks that the sealed sessions a resumed signing session is
// given are the ones it recorded, with the same manifests, and returns the
// files it copied from them, with their digests, by their names in
// InFolder.
func (c *core) sameInputs(inputs []*input, records []evidence.Record) (map[string]string, error) {
	recorded := map[string]string{}
	written := map[string]string{}
	for _, r := range records {
		switch r.Type {
		case evidence.TypeInput:
			var in evidence.Input
			if err := json.Unmarshal(r.Data, &in); err != nil {
				return nil, errors.WithMessage(err, "read an input of the session")
			}
			recorded[in.Session] = in.ManifestSHA256
		case evidence.TypeFileWritten:
			var f evidence.FileInfo
			if err := json.Unmarshal(r.Data, &f); err != nil {
				return nil, errors.WithMessage(err, "read a file of the session")
			}
			if strings.HasPrefix(f.Path, evidence.InFolder+"/") {
				written[f.Path] = f.SHA256
			}
		}
	}
	if len(inputs) != len(recorded) {
		return nil, errors.Wrapf(ErrInput, "the session took from %d sessions, and %d are given", len(recorded), len(inputs))
	}
	c.inputDigests = make(map[string]string, len(inputs))
	for _, in := range inputs {
		if digest, ok := recorded[in.name]; !ok || digest != in.digest {
			return nil, errors.Wrapf(ErrInput, "the session did not take from %s as it is now", in.name)
		}
		c.inputDigests[in.dir] = in.digest
	}
	return written, nil
}

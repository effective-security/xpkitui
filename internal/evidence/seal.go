package evidence

import (
	"cmp"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/logcapture"
)

// Outcome is how a session ended.
type Outcome string

// The outcomes of a session.
const (
	OutcomeClosed  Outcome = "closed"
	OutcomeAborted Outcome = "aborted"
)

// Seal is what the witnesses keep of a session: without these two values
// the evidence only proves that it agrees with itself.
type Seal struct {
	// TranscriptHead is the digest of the last line of the transcript.
	TranscriptHead string
	// ManifestDigest is the SHA-256 of the manifest.
	ManifestDigest string
}

// Manifest is manifest.json.
type Manifest struct {
	Version int         `json:"version"`
	Name    string      `json:"name"`
	Type    SessionType `json:"type"`
	Result  Outcome     `json:"result"`
	// Reason is why the session was aborted.
	Reason       string        `json:"reason,omitempty"`
	Opened       string        `json:"opened"`
	Closed       string        `json:"closed"`
	Tool         Tool          `json:"tool"`
	Host         Host          `json:"host"`
	Participants []Participant `json:"participants"`
	PlanDigest   string        `json:"plan_digest"`
	// Inputs are the sealed sessions this one took its requests and
	// issuing certificates from.
	Inputs     []Input           `json:"inputs"`
	Transcript TranscriptSummary `json:"transcript"`
	Results    []Result          `json:"results"`
	// Files are the files of the session but the manifest and the report.
	Files []FileInfo `json:"files"`
}

// TranscriptSummary is the transcript as the manifest has it.
type TranscriptSummary struct {
	Records int    `json:"records"`
	Head    string `json:"head"`
}

// Result is what a step made.
type Result struct {
	Step     string    `json:"step"`
	Subject  string    `json:"subject,omitempty"`
	Serial   string    `json:"serial,omitempty"`
	NotAfter time.Time `json:"not_after,omitzero"`
	SHA256   string    `json:"sha256,omitempty"`
	KeyURI   string    `json:"key_uri,omitempty"`
}

// Close ends a session whose steps are all done, and seals it. A session
// with a step that is not done is ErrStepsLeft, and one with a file that
// is not as it was written ErrChanged: neither is ended by that.
//
// The file descriptors 1 and 2 are pointed elsewhere before (Streams). A
// call that fails later, while the manifest is written, is repeated.
func (s *Session) Close() (Seal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.end == "" {
		states := s.states()
		for _, st := range states {
			if st.Result != StepDone {
				return Seal{}, errors.Wrapf(ErrStepsLeft, "%s: %s", st.Step, st.Result)
			}
		}
		if err := s.unchanged(); err != nil {
			return Seal{}, err
		}
		if err := s.handOver(); err != nil {
			return Seal{}, err
		}
		if err := s.finish(OutcomeClosed, closed{Steps: states}); err != nil {
			return Seal{}, err
		}
	}
	return s.seal(OutcomeClosed)
}

// Abort ends a session that is given up, and seals it: what was done until
// then is evidence too. reason is what the operator says about it.
func (s *Session) Abort(reason string) (Seal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.end == "" {
		err := s.finish(OutcomeAborted, aborted{
			Reason: reason,
			Steps:  s.states(),
		})
		if err != nil {
			return Seal{}, err
		}
	}
	return s.seal(OutcomeAborted)
}

// finish writes the last record of the session.
func (s *Session) finish(outcome Outcome, last Entry) error {
	if err := s.bind("", outcome == OutcomeAborted); err != nil {
		return err
	}
	if err := s.add("", last); err != nil {
		return err
	}
	s.end = outcome
	s.closedAt = s.records[len(s.records)-1].time
	return nil
}

// seal writes what closes the folder of a session that ended: the streams
// without a secret, the report, and the manifest, whose file says that the
// session is sealed.
func (s *Session) seal(outcome Outcome) (Seal, error) {
	if s.sealed || s.end != outcome {
		return Seal{}, errors.Wrapf(ErrSealed, "the session was %s", s.end)
	}
	// nothing is written to a file any more once it has a digest
	s.closeFiles()
	for _, name := range []string{logcapture.StdoutFile, logcapture.StderrFile} {
		data, err := s.root.ReadFile(name)
		if err != nil {
			return Seal{}, errors.WithMessage(err, "read what the libraries wrote")
		}
		// A new file in any case: a descriptor that still writes to the
		// one there was does not write to the evidence.
		if err := s.replace(name, s.opts.Redactor.Redact(data)); err != nil {
			return Seal{}, err
		}
	}

	m, err := s.manifest()
	if err != nil {
		return Seal{}, err
	}
	strays, err := s.readStrays(m.Files)
	if err != nil {
		return Seal{}, err
	}
	content, err := marshal(m, "  ")
	if err != nil {
		return Seal{}, err
	}
	content = append(content, '\n')
	out := Seal{
		TranscriptHead: s.transcript.head,
		ManifestDigest: hexSum(content),
	}
	if err := s.replace(ReportFile, s.report(m, out, strays)); err != nil {
		return Seal{}, err
	}
	if err := s.replace(ManifestFile, content); err != nil {
		return Seal{}, err
	}
	s.sealed = true
	_ = s.root.Close()
	return out, nil
}

// manifest returns the manifest of a session that ended.
func (s *Session) manifest() (*Manifest, error) {
	files, err := s.files()
	if err != nil {
		return nil, err
	}
	m := &Manifest{
		Version:      Version,
		Name:         s.opts.Name,
		Type:         s.opts.Type,
		Result:       s.end,
		Opened:       s.openedAt.UTC().Format(time.RFC3339),
		Closed:       s.closedAt.UTC().Format(time.RFC3339),
		Tool:         s.opts.Tool,
		Host:         s.opts.Host,
		Participants: []Participant{},
		PlanDigest:   s.planDigest,
		Inputs:       []Input{},
		Transcript: TranscriptSummary{
			Records: s.transcript.next,
			Head:    s.transcript.head,
		},
		Results: []Result{},
		Files:   files,
	}
	for _, r := range s.records {
		switch e := r.data.(type) {
		case opened:
			// as the transcript has them, without a secret
			m.Tool, m.Host = e.Tool, e.Host
		case Participant:
			m.Participants = append(m.Participants, e)
		case Input:
			m.Inputs = append(m.Inputs, e)
		case aborted:
			m.Reason = e.Reason
		}
	}
	for _, step := range s.opts.Steps {
		if f, ok := s.finished(step); ok {
			m.Results = append(m.Results, Result{
				Step:     step,
				Subject:  f.Subject,
				Serial:   f.Serial,
				NotAfter: f.NotAfter,
				SHA256:   f.SHA256,
				KeyURI:   f.Key.URI,
			})
		}
	}
	return m, nil
}

// files returns every file of the folder but the manifest and the report,
// sorted by path. The folder has files and folders and nothing else: a
// link is an error.
func (s *Session) files() ([]FileInfo, error) {
	var list []FileInfo
	err := fs.WalkDir(s.root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return errors.WithMessage(err, "list the files of the session")
		case d.IsDir() || name == ManifestFile || name == ReportFile:
			return nil
		case !d.Type().IsRegular():
			return errors.Wrapf(ErrChanged, "%s is not a file", name)
		}
		info, err := s.describe(name)
		if err != nil {
			return err
		}
		list = append(list, info)
		return nil
	})
	slices.SortFunc(list, func(a, b FileInfo) int {
		return cmp.Compare(a.Path, b.Path)
	})
	return list, err
}

// unchanged reports a file that is not what the session wrote: a file of
// the plan, a result, the transcript.
func (s *Session) unchanged() error {
	files, err := s.files()
	if err != nil {
		return err
	}
	found := make(map[string]FileInfo, len(files))
	for _, f := range files {
		found[f.Path] = f
	}
	for _, f := range s.written() {
		if found[f.Path] != f.FileInfo {
			return errors.Wrapf(ErrChanged, "%s", f.Path)
		}
	}
	if list := s.strays(files); len(list) > 0 {
		return errors.Wrapf(ErrChanged, "%s is not a file of the session", list[0])
	}
	if found[TranscriptFile].SHA256 != s.transcript.digest() {
		return errors.Wrapf(ErrChanged, "%s", TranscriptFile)
	}

	var plan []File
	for _, f := range files {
		name, ok := cutFolder(f.Path, PlanFolder)
		if !ok || name == RehearsalFile {
			continue
		}
		data, err := s.root.ReadFile(filepath.FromSlash(f.Path))
		if err != nil {
			return errors.WithMessage(err, "read the plan of the session")
		}
		plan = append(plan, File{
			Path: name,
			Data: data,
		})
	}
	if Digest(plan) != s.planDigest {
		return errors.Wrapf(ErrChanged, "%s", PlanFolder)
	}
	return nil
}

// strays returns the files of the folder that the session neither wrote
// nor recorded, as one that AddFile refused. A file of the plan is not one:
// the plan digest covers them.
func (s *Session) strays(files []FileInfo) []string {
	written := s.written()
	var list []string
	for _, f := range files {
		if _, ok := cutFolder(f.Path, PlanFolder); ok {
			continue
		}
		switch f.Path {
		case TranscriptFile, logcapture.LogFile, logcapture.StdoutFile, logcapture.StderrFile:
			continue
		}
		if !slices.ContainsFunc(written, func(w fileWritten) bool { return w.Path == f.Path }) {
			list = append(list, f.Path)
		}
	}
	return list
}

// stray is a file of the folder that no record names.
type stray struct {
	path       string
	privateKey bool
}

// readStrays returns the strays of a folder that is sealed as it is.
func (s *Session) readStrays(files []FileInfo) ([]stray, error) {
	var list []stray
	for _, name := range s.strays(files) {
		data, err := s.root.ReadFile(filepath.FromSlash(name))
		if err != nil {
			return nil, errors.WithMessage(err, "read a file of the session")
		}
		list = append(list, stray{
			path:       name,
			privateKey: hasPrivateKey(data),
		})
	}
	return list, nil
}

// cutFolder returns the path of a file in a folder of the session.
func cutFolder(name, folder string) (string, bool) {
	return strings.CutPrefix(name, folder+"/")
}

// written returns the files that were recorded, each as it was recorded
// last, in the order of their first records.
func (s *Session) written() []fileWritten {
	var list []fileWritten
	for _, r := range s.records {
		f, ok := r.data.(fileWritten)
		if !ok {
			continue
		}
		at := slices.IndexFunc(list, func(known fileWritten) bool { return known.Path == f.Path })
		if at < 0 {
			list = append(list, f)
		} else {
			list[at] = f
		}
	}
	return list
}

// states returns how far each step of the session came.
func (s *Session) states() []StepResult {
	list := make([]StepResult, len(s.opts.Steps))
	for i, step := range s.opts.Steps {
		list[i] = StepResult{
			Step:   step,
			Result: StepNotStarted,
		}
		for _, r := range s.records {
			if r.step != step {
				continue
			}
			switch r.data.(type) {
			case StepStart, StepFail:
				list[i].Result = StepFailed
			case StepFinish:
				list[i].Result = StepDone
			}
		}
	}
	return list
}

// finished returns what a step made, when it is done.
func (s *Session) finished(step string) (StepFinish, bool) {
	var last StepFinish
	found := false
	for _, r := range s.records {
		if f, ok := r.data.(StepFinish); ok && r.step == step {
			last, found = f, true
		}
	}
	return last, found
}

// leftOver returns the keys the session created in a provider that no
// result has and the operator did not destroy.
func (s *Session) leftOver() []Key {
	var list []Key
	drop := func(key Key) {
		list = slices.DeleteFunc(list, key.same)
	}
	add := func(key Key) {
		if key.Provider != "" {
			drop(key)
			list = append(list, key)
		}
	}
	for _, r := range s.records {
		switch e := r.data.(type) {
		case KeyCreated:
			add(e.Key)
		case StepFail:
			for _, key := range e.LeftOver {
				add(key)
			}
		case StepFinish:
			drop(e.Key)
		case KeyDestroyed:
			drop(e.Key)
		}
	}
	return list
}

package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/logcapture"
)

var (
	// ErrBroken is the cause when the transcript of a session that is
	// resumed is not a chain of records this program writes.
	ErrBroken = errors.New("the transcript of the session is broken")
	// ErrOtherTool is the cause when a session is resumed by another
	// program than the one that opened it: its manifest names one.
	ErrOtherTool = errors.New("the session was opened by another program")
)

// ResumeOptions say what session is resumed.
type ResumeOptions struct {
	// Dir is the folder of the session: absolute.
	Dir string
	// Type, Name and PlanDigest are what the session has to be: of this
	// type, of the plan of this name, with this plan digest. An empty
	// one is not compared.
	Type       SessionType
	Name       string
	PlanDigest string
	// Tool and Host are the program and the machine that resume it. The
	// program is the one that opened the session.
	Tool Tool
	Host Host
	// Redactor has the secrets of the run.
	Redactor *logcapture.Redactor
	// Clock is the time, time.Now when it is nil.
	Clock func() time.Time
	// Check, when it is set, is given the records of a session that goes
	// on, once they are checked and before anything is written: its
	// error stops the resume, and the session stays as it is.
	Check func(records []Record) error
}

// Resumption is what the transcript of a resumed session had.
type Resumption struct {
	// Records are the records of the transcript before the resume, as
	// they were read.
	Records []Record
	// Torn is the length of the last line when it was not written whole:
	// it was taken out of the transcript, and session.resume has it.
	Torn int64
}

// Last returns the last record before the resume.
func (r *Resumption) Last() Record {
	return r.Records[len(r.Records)-1]
}

// Resume opens the folder of a session that was not sealed, when the
// program stopped: its transcript is read and its chain checked, the plan
// and the log are compared with what the transcript has, the records are
// given to opts.Check, and the files of the session are opened again. A
// session that has its last record is not resumed, and is sealed by Close
// or Abort as it ended (Ended); any other gets a session.resume record.
// When Resume fails, nothing of the folder was changed.
func Resume(opts ResumeOptions) (_ *Session, _ *Resumption, err error) {
	switch {
	case !filepath.IsAbs(opts.Dir):
		return nil, nil, errors.Errorf("the folder of the session %q is not an absolute path", opts.Dir)
	case opts.Redactor == nil:
		return nil, nil, errors.New("a session has a redactor")
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	root, err := os.OpenRoot(opts.Dir)
	if err != nil {
		return nil, nil, errors.WithMessage(err, "open the folder of the session")
	}
	s := &Session{
		dir:  opts.Dir,
		root: root,
	}
	defer func() {
		if err != nil {
			s.closeFiles()
			_ = root.Close()
		}
	}()
	info, err := root.Stat(".")
	if err != nil {
		return nil, nil, errors.WithMessage(err, "open the folder of the session")
	}
	if !onlyUser(info) {
		return nil, nil, errors.New("the folder of the session is not a folder of this user that only this user can write")
	}
	if _, err := root.Lstat(ManifestFile); err == nil {
		return nil, nil, errors.Wrapf(ErrSealed, "%s has its manifest", filepath.Base(opts.Dir))
	}

	data, err := readRegular(root, TranscriptFile)
	if err != nil {
		return nil, nil, errors.WithMessage(err, "read the transcript")
	}
	read, err := readTranscript(data)
	if err != nil {
		return nil, nil, err
	}
	first := read.entries[0].data.(opened)
	switch {
	case opts.Type != "" && first.Session != opts.Type:
		return nil, nil, errors.Errorf("the session is a %s session, and a %s session is resumed", first.Session, opts.Type)
	case opts.Name != "" && first.Name != opts.Name:
		return nil, nil, errors.Errorf("the session is of the plan %q, and this plan is %q", first.Name, opts.Name)
	case opts.PlanDigest != "" && first.PlanDigest != opts.PlanDigest:
		return nil, nil, errors.Wrapf(ErrChanged, "the session has the plan digest %s, and the plan is %s now", first.PlanDigest, opts.PlanDigest)
	}
	if opts.Tool.SHA256 != first.Tool.SHA256 {
		return nil, nil, errors.Wrapf(ErrOtherTool, "it was opened by %s (sha256 %s), and this is %s (sha256 %s)",
			first.Tool.Version, first.Tool.SHA256, opts.Tool.Version, opts.Tool.SHA256)
	}
	s.opts = Options{
		Folder:   filepath.Dir(opts.Dir),
		Type:     first.Session,
		Name:     first.Name,
		Steps:    first.Steps,
		Tool:     opts.Tool,
		Host:     opts.Host,
		Redactor: opts.Redactor,
		Clock:    opts.Clock,
	}
	s.planDigest = first.PlanDigest
	s.openedAt = read.entries[0].time
	s.records = read.entries
	if digest, err := s.planNow(); err != nil {
		return nil, nil, err
	} else if digest != s.planDigest {
		return nil, nil, errors.Wrapf(ErrChanged, "%s", PlanFolder)
	}
	if err := s.anchored(); err != nil {
		return nil, nil, err
	}
	last := read.entries[len(read.entries)-1]
	switch last.data.(type) {
	case closed:
		s.end, s.closedAt = OutcomeClosed, last.time
	case aborted:
		s.end, s.closedAt = OutcomeAborted, last.time
	default:
		if opts.Check != nil {
			if err := opts.Check(read.records); err != nil {
				return nil, nil, err
			}
		}
	}
	// nothing is written before here
	if err := s.reopenFiles(data[:read.size], read.head); err != nil {
		return nil, nil, err
	}
	out := &Resumption{
		Records: read.records,
		Torn:    int64(len(data)) - read.size,
	}
	if s.end != "" {
		return s, out, nil
	}
	err = s.add("", resumed{
		Version:    Version,
		Session:    s.opts.Type,
		Name:       s.opts.Name,
		Steps:      s.opts.Steps,
		Tool:       opts.Tool,
		Host:       opts.Host,
		PlanDigest: s.planDigest,
		Torn:       out.Torn,
	})
	if err != nil {
		return nil, nil, err
	}
	return s, out, nil
}

// Ended returns how a session ended; empty while it runs. A session that
// is resumed after its last record has it.
func (s *Session) Ended() Outcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.end
}

// transcriptRead is a transcript as it was read.
type transcriptRead struct {
	records []Record
	entries []entry
	// size is the length of the lines that were written whole, and head
	// the digest of the last of them.
	size int64
	head string
}

// readTranscript reads the records of a transcript and checks their chain.
// A last line without its line feed was not written whole, and is left
// out.
func readTranscript(data []byte) (*transcriptRead, error) {
	out := &transcriptRead{}
	if end := bytes.LastIndexByte(data, '\n'); end+1 < len(data) {
		data = data[:end+1]
	}
	out.size = int64(len(data))
	head := ""
	for line := range bytes.SplitSeq(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		if len(data) == 0 {
			break
		}
		seq := len(out.records)
		var r Record
		if err := strictJSON(line, &r); err != nil {
			return nil, errors.Wrapf(ErrBroken, "record %d: %s", seq, err.Error())
		}
		e, err := decodeEntry(r.Type, r.Data)
		if err != nil {
			return nil, errors.Wrapf(ErrBroken, "record %d: %s", seq, err.Error())
		}
		at, err := time.Parse(timeFormat, r.Time)
		if err != nil {
			return nil, errors.Wrapf(ErrBroken, "record %d: the time %q", seq, r.Time)
		}
		if seq == 0 {
			first, ok := e.(opened)
			if !ok || first.Version != Version {
				return nil, errors.Wrapf(ErrBroken, "the first record is not %s of version %d", TypeOpen, Version)
			}
			if first.Session != SessionRequest && first.Session != SessionSigning {
				return nil, errors.Wrapf(ErrBroken, "%q is not a type of a session", first.Session)
			}
			head = first.PlanDigest
		}
		switch {
		case r.Seq != seq:
			return nil, errors.Wrapf(ErrBroken, "record %d has the number %d", seq, r.Seq)
		case r.Prev != head:
			return nil, errors.Wrapf(ErrBroken, "record %d does not follow the one before it", seq)
		case seq > 0 && ended(out.entries[seq-1].data):
			return nil, errors.Wrapf(ErrBroken, "record %d follows the last record", seq)
		}
		head = hexSum(line)
		out.records = append(out.records, r)
		out.entries = append(out.entries, entry{
			time: at,
			step: r.Step,
			data: e,
		})
	}
	if len(out.records) == 0 {
		return nil, errors.Wrap(ErrBroken, "the transcript has no record")
	}
	out.head = head
	return out, nil
}

// ended reports the last record of a session.
func ended(e Entry) bool {
	switch e.(type) {
	case closed, aborted:
		return true
	}
	return false
}

// strictJSON decodes one JSON value that has no field v does not know.
func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("more than one value")
	}
	return nil
}

// decodeEntry returns the data of a record as the entry of its type.
func decodeEntry(t RecordType, data []byte) (Entry, error) {
	switch t {
	case TypeOpen:
		return decodeAs[opened](data)
	case TypeResume:
		return decodeAs[resumed](data)
	case TypeParticipant:
		return decodeAs[Participant](data)
	case TypeCheck:
		return decodeAs[Check](data)
	case TypeModule:
		return decodeAs[ModuleConfirmed](data)
	case TypeProvider:
		return decodeAs[ProviderOpened](data)
	case TypeInput:
		return decodeAs[Input](data)
	case TypeDecision:
		return decodeAs[Decision](data)
	case TypeApproval:
		return decodeAs[Approval](data)
	case TypeStepStart:
		return decodeAs[StepStart](data)
	case TypeKeyCreated:
		return decodeAs[KeyCreated](data)
	case TypeFileWritten:
		return decodeAs[fileWritten](data)
	case TypeStepFinish:
		return decodeAs[StepFinish](data)
	case TypeStepFail:
		return decodeAs[StepFail](data)
	case TypeKeyDestroyed:
		return decodeAs[KeyDestroyed](data)
	case TypeAnchor:
		return decodeAs[anchor](data)
	case TypeClose:
		return decodeAs[closed](data)
	case TypeAbort:
		return decodeAs[aborted](data)
	}
	return nil, errors.Errorf("%q is not a type of a record", t)
}

// decodeAs decodes the data of a record as an entry of type T.
func decodeAs[T Entry](data []byte) (Entry, error) {
	var v T
	if err := strictJSON(data, &v); err != nil {
		return nil, err
	}
	return v, nil
}

// planNow returns the digest of the plan in the folder of the session.
func (s *Session) planNow() (string, error) {
	files, err := s.files()
	if err != nil {
		return "", err
	}
	var plan []File
	for _, f := range files {
		name, ok := cutFolder(f.Path, PlanFolder)
		if !ok || name == RehearsalFile {
			continue
		}
		data, err := s.root.ReadFile(filepath.FromSlash(f.Path))
		if err != nil {
			return "", errors.WithMessage(err, "read the plan of the session")
		}
		plan = append(plan, File{
			Path: name,
			Data: data,
		})
	}
	return Digest(plan), nil
}

// reopenFiles opens the files that are written while the session runs,
// to add to them: the transcript after written, its lines that were
// written whole, the last of which has the digest head.
func (s *Session) reopenFiles(written []byte, head string) error {
	size := int64(len(written))
	var log, records *os.File
	for _, f := range []struct {
		name string
		file **os.File
	}{
		{logcapture.LogFile, &log},
		{logcapture.StdoutFile, &s.stdout},
		{logcapture.StderrFile, &s.stderr},
		{TranscriptFile, &records},
	} {
		opened, err := s.root.OpenFile(f.name, os.O_WRONLY|os.O_APPEND, fileMode)
		if err != nil {
			return errors.WithMessage(err, "open a file of the session")
		}
		*f.file = opened
		switch f.name {
		case logcapture.LogFile:
			s.sink = &sink{file: log}
			s.log = logcapture.NewCapture(s.sink, s.opts.Redactor, 0)
		case TranscriptFile:
			// a part of a record is not a record
			if err := records.Truncate(size); err != nil {
				_ = records.Close()
				return errors.WithMessage(err, "take the part of a record out of the transcript")
			}
			if err := records.Sync(); err != nil {
				_ = records.Close()
				return errors.WithMessage(err, "write the transcript")
			}
			s.transcript = &transcript{
				file: records,
				head: head,
				next: len(s.records),
				size: size,
				sum:  sha256.New(),
			}
			_, _ = s.transcript.sum.Write(written)
		}
	}
	return nil
}

// anchored checks that the log of the session begins with what its last
// anchor has.
func (s *Session) anchored() error {
	var last *anchor
	for _, r := range s.records {
		if a, ok := r.data.(anchor); ok {
			last = &a
		}
	}
	if last == nil {
		return nil
	}
	return s.anchoredAt(last)
}

// anchoredAt checks that the log of the session begins with what an
// anchor has.
func (s *Session) anchoredAt(a *anchor) error {
	if a.File != logcapture.LogFile {
		// an anchor binds the log, and no other file
		return errors.Wrapf(ErrChanged, "an anchor is of %q, and not of %s", a.File, logcapture.LogFile)
	}
	f, err := s.root.Open(filepath.FromSlash(a.File))
	if err != nil {
		return errors.WithMessage(err, "read the log of the session")
	}
	defer func() { _ = f.Close() }()
	sum := sha256.New()
	n, err := io.Copy(sum, io.LimitReader(f, a.Length))
	if err != nil {
		return errors.Wrapf(err, "read %s", a.File)
	}
	if n != a.Length || hex.EncodeToString(sum.Sum(nil)) != a.SHA256 {
		return errors.Wrapf(ErrChanged, "%s is not what its anchor of %d bytes has", a.File, a.Length)
	}
	return nil
}

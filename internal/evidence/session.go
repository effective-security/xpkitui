package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/logcapture"
)

// Version is the version of the format of the evidence this program
// writes.
const Version = 1

// The files and folders of a session.
const (
	// PlanFolder has the files of the plan, and RehearsalFile in it what
	// the rehearsal of the plan made. RehearsalFile is not in the plan
	// digest.
	PlanFolder    = "plan"
	RehearsalFile = "rehearsal/expect.json"
	// OutFolder has the results, and InFolder what a signing session took
	// from other sessions.
	OutFolder = "out"
	InFolder  = "in"

	TranscriptFile = "transcript.jsonl"
	ManifestFile   = "manifest.json"
	ReportFile     = "REPORT.md"
	// HandoverFile says, in the results of a signing session, where the
	// keys of the CAs are.
	HandoverFile = OutFolder + "/HANDOVER.md"
)

const (
	dirMode  fs.FileMode = 0o700
	fileMode fs.FileMode = 0o600

	// folderTime is the time in the name of a folder.
	folderTime = "20060102T150405Z"

	// newSuffix ends the name of a file that is about to take the place
	// of another.
	newSuffix = ".new"
)

var (
	// ErrSealed is the cause when a session that ended is given
	// something.
	ErrSealed = errors.New("the session is closed")
	// ErrStepsLeft is the cause when a session is closed before each of
	// its steps is done.
	ErrStepsLeft = errors.New("a step of the session is not done")
	// ErrChanged is the cause when a session is closed and a file of it
	// is not what the session wrote.
	ErrChanged = errors.New("a file of the session was changed")
	// ErrPrivateKey is the cause when a file with a private key is given
	// to a session.
	ErrPrivateKey = errors.New("the file has a private key")
)

// SessionType is the type of a session.
type SessionType string

// The types of a session (ceremony.md, section 2).
const (
	SessionRequest SessionType = "request"
	SessionSigning SessionType = "signing"
)

// maxName is the longest name of a session.
const maxName = 64

// namePattern is what the name of a session is made of: it is a part of
// the name of a folder.
var namePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Options say what session is created.
type Options struct {
	// Folder is the folder the folder of the session is made in. It is
	// absolute and exists.
	Folder string
	// Type is the type of the session, and Name the name of its plan.
	Type SessionType
	Name string
	// Steps are the IDs of the entries of the plan the session runs, in
	// their order.
	Steps []string
	// Plan are the files of the plan, without a PIN: the Files of a
	// ceremony.Report.
	Plan []File
	// Rehearsal is what the rehearsal of the plan made (expect.json); nil
	// for a plan that was not rehearsed.
	Rehearsal []byte
	// Tool and Host are the program and the machine (ReadTool, ReadHost).
	Tool Tool
	Host Host
	// Redactor has the secrets of the run. Whoever reads one adds it
	// before anything else is done with it.
	Redactor *logcapture.Redactor
	// Clock is the time, time.Now when it is nil.
	Clock func() time.Time
}

// Validate reports what keeps a session from being created, as far as it
// is known without the disk.
func (o Options) Validate() error {
	switch {
	case !filepath.IsAbs(o.Folder):
		return errors.Errorf("the folder of the sessions %q is not an absolute path", o.Folder)
	case o.Type != SessionRequest && o.Type != SessionSigning:
		return errors.Errorf("%q is not a type of a session", o.Type)
	case len(o.Name) > maxName || !namePattern.MatchString(o.Name):
		return errors.Errorf("%q is not a name of a session: it has letters, digits, _ and -, at most %d", o.Name, maxName)
	case len(o.Steps) == 0:
		return errors.New("a session has at least one step")
	case len(o.Plan) == 0:
		return errors.New("a session has a plan")
	case o.Redactor == nil:
		return errors.New("a session has a redactor")
	}
	for i, step := range o.Steps {
		if step == "" || slices.Contains(o.Steps[:i], step) {
			return errors.Errorf("the step %q has no ID, or is there twice", step)
		}
	}
	for _, f := range o.Plan {
		if f.Path != path.Clean(f.Path) || !filepath.IsLocal(filepath.FromSlash(f.Path)) {
			return errors.Errorf("%q is not a path in the folder of a plan", f.Path)
		}
	}
	return nil
}

// Session is the evidence of a ceremony session that is not sealed yet. It
// is safe for use by several goroutines.
type Session struct {
	opts Options
	dir  string
	// root is the folder: nothing is written outside it.
	root *os.Root

	log            *logcapture.Capture
	sink           *sink
	stdout, stderr *os.File

	mu         sync.Mutex
	transcript *transcript
	planDigest string
	openedAt   time.Time
	// records are the entries of the transcript, as they were written.
	records []entry
	// end is how the session ended, and empty until its last record is
	// written; sealed says that the manifest is written too.
	end      Outcome
	closedAt time.Time
	sealed   bool
}

// entry is a record as the manifest and the report use it.
type entry struct {
	time time.Time
	step string
	data Entry
}

// Create makes the folder of a new session, <type>-<time>-<name>, with the
// files of the plan and the first record of its transcript. When it fails,
// what it made is removed.
func Create(opts Options) (_ *Session, err error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	opts.Steps = slices.Clone(opts.Steps)
	now := opts.Clock()
	name := string(opts.Type) + "-" + now.UTC().Format(folderTime) + "-" + opts.Name
	s := &Session{
		opts:       opts,
		dir:        filepath.Join(opts.Folder, name),
		planDigest: Digest(opts.Plan),
		openedAt:   now,
	}
	parent, err := os.OpenRoot(opts.Folder)
	if err != nil {
		return nil, errors.WithMessage(err, "open the folder of the sessions")
	}
	defer func() { _ = parent.Close() }()
	if err := parent.Mkdir(name, dirMode); err != nil {
		return nil, errors.WithMessage(err, "create the folder of the session")
	}
	defer func() {
		if err != nil {
			s.remove(parent, name)
		}
	}()
	if s.root, err = openMade(parent, name); err != nil {
		return nil, err
	}

	for _, f := range opts.Plan {
		if err := s.create(path.Join(PlanFolder, f.Path), f.Data); err != nil {
			return nil, err
		}
	}
	if opts.Rehearsal != nil {
		if err := s.create(path.Join(PlanFolder, RehearsalFile), opts.Rehearsal); err != nil {
			return nil, err
		}
	}
	if err := s.root.Mkdir(OutFolder, dirMode); err != nil {
		return nil, errors.WithMessage(err, "create the folder of the results")
	}
	if err := s.openFiles(); err != nil {
		return nil, err
	}
	if err := s.syncFolder("."); err != nil {
		return nil, err
	}
	err = s.add("", opened{
		Version:    Version,
		Session:    opts.Type,
		Name:       opts.Name,
		Steps:      opts.Steps,
		Tool:       opts.Tool,
		Host:       opts.Host,
		PlanDigest: s.planDigest,
	})
	if err != nil {
		return nil, err
	}
	// opened when its first record says, as a resumed session reads it
	s.openedAt = s.records[0].time
	return s, nil
}

// openMade opens the folder Create has just made. Another can be put at
// its name before it is opened by whoever can write the folder of the
// sessions: the folder that is opened has to be one that only this user
// can write, and empty, as the one that was made.
func openMade(parent *os.Root, name string) (*os.Root, error) {
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, errors.WithMessage(err, "open the folder of the session")
	}
	err = made(root)
	if err != nil {
		_ = root.Close()
		return nil, errors.Wrapf(err, "open the folder of the session %s", name)
	}
	return root, nil
}

// made reports a folder that is not one Create has just made.
func made(root *os.Root) error {
	info, err := root.Stat(".")
	if err != nil {
		return err
	}
	if !onlyUser(info) {
		return errors.New("it is not a folder of this user that only this user can write")
	}
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	names, err := f.Readdirnames(1)
	if len(names) > 0 {
		return errors.New("it is not empty")
	}
	if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// openFiles creates the files that are written while the session runs.
func (s *Session) openFiles() error {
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
		created, err := s.root.OpenFile(f.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, fileMode)
		if err != nil {
			return errors.WithMessage(err, "create a file of the session")
		}
		*f.file = created
		switch f.name {
		case logcapture.LogFile:
			s.sink = &sink{file: log}
			s.log = logcapture.NewCapture(s.sink, s.opts.Redactor, 0)
		case TranscriptFile:
			s.transcript = newTranscript(records, s.planDigest)
		}
	}
	return nil
}

// remove removes a session that was not created: its folder, name in
// parent, when it is empty then.
func (s *Session) remove(parent *os.Root, name string) {
	s.closeFiles()
	if s.root != nil {
		if list, err := fs.ReadDir(s.root.FS(), "."); err == nil {
			for _, f := range list {
				_ = s.root.RemoveAll(f.Name())
			}
		}
		_ = s.root.Close()
	}
	_ = parent.Remove(name)
}

// closeFiles closes the files that are written while a session runs.
func (s *Session) closeFiles() {
	if s.sink != nil {
		s.sink.close()
	}
	for _, f := range []*os.File{s.stdout, s.stderr} {
		if f != nil {
			_ = f.Close()
		}
	}
	if s.transcript != nil {
		_ = s.transcript.file.Close()
	}
}

// Dir returns the folder of the session.
func (s *Session) Dir() string {
	return s.dir
}

// Path returns the path on this machine of a file of the session, as
// "out/root.pem": for an operation that writes the file itself, which
// AddFile then records.
func (s *Session) Path(name string) string {
	return filepath.Join(s.dir, filepath.FromSlash(name))
}

// PlanDigest returns the digest of the plan of the session.
func (s *Session) PlanDigest() string {
	return s.planDigest
}

// Log returns what takes the log of xlog during the session, a line of
// JSON for each record. The secrets in a line are replaced before it is
// in the file.
func (s *Session) Log() io.Writer {
	return s.log
}

// Streams returns the files the file descriptors 1 and 2 are pointed at
// during the session (logcapture.Redirect). They are pointed elsewhere
// before the session is closed: what comes later is not in the evidence.
func (s *Session) Streams() (stdout, stderr *os.File) {
	return s.stdout, s.stderr
}

// Record adds a record about a step, or, with an empty step, about the
// session. It is on the disk when Record returns.
func (s *Session) Record(step string, e Entry) error {
	if err := isValue(e); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.end != "" {
		return errors.Wrapf(ErrSealed, "record %s", e.recordType())
	}
	switch e.recordType() {
	case TypeStepStart, TypeStepFinish, TypeStepFail:
		if err := s.bind(step, e.recordType() == TypeStepFail); err != nil {
			return err
		}
	}
	return s.add(step, e)
}

// add writes a record. The caller holds the lock.
func (s *Session) add(step string, e Entry) error {
	e, err := redacted(e, s.opts.Redactor)
	if err != nil {
		return err
	}
	now := s.opts.Clock()
	if err := s.transcript.append(now, step, e); err != nil {
		return err
	}
	s.records = append(s.records, entry{
		time: now,
		step: step,
		data: e,
	})
	return nil
}

// bind is anchor, for a record that follows it. Without a log a step does
// not begin and does not succeed. That it failed, and that the session is
// given up, is recorded all the same (failing): the log is a check that
// failed then. The caller holds the lock.
func (s *Session) bind(step string, failing bool) error {
	err := s.anchor(step)
	if err == nil || !failing {
		return err
	}
	return s.add(step, Check{
		Name:    "log",
		Result:  CheckFailed,
		Details: err.Error(),
	})
}

// anchor records the digest of the log as it is now. The caller holds the
// lock.
func (s *Session) anchor(step string) error {
	// a log that is not written is not the log of the session
	if err := s.log.Err(); err != nil {
		return err
	}
	if err := s.sink.sync(); err != nil {
		return err
	}
	info, err := s.describe(logcapture.LogFile)
	if err != nil {
		return err
	}
	return s.add(step, anchor{
		File:   info.Path,
		Length: info.Size,
		SHA256: info.SHA256,
	})
}

// WriteFile creates a file in OutFolder or InFolder and records it. A file
// that is there is not replaced, and one with a private key is
// ErrPrivateKey.
func (s *Session) WriteFile(step, name string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.takes(name); err != nil {
		return err
	}
	return s.writeFile(step, name, data)
}

// writeFile is WriteFile for a name that is taken. The caller holds the
// lock.
func (s *Session) writeFile(step, name string, data []byte) error {
	if hasPrivateKey(data) {
		return errors.Wrapf(ErrPrivateKey, "%s", name)
	}
	if err := s.create(name, data); err != nil {
		return err
	}
	err := s.add(step, fileWritten{
		FileInfo: FileInfo{
			Path:   name,
			Size:   int64(len(data)),
			SHA256: hexSum(data),
		},
	})
	if err != nil {
		// it is written when it is recorded
		_ = s.root.Remove(filepath.FromSlash(name))
	}
	return err
}

// AddFile records a file that an operation wrote to OutFolder or InFolder
// (Path). A file with a private key is ErrPrivateKey, and stays where the
// operation wrote it.
func (s *Session) AddFile(step, name string) error {
	return s.addFile(step, name, false)
}

// AddPlainKey is AddFile for a private key the plan asks for in plain.
func (s *Session) AddPlainKey(step, name string) error {
	return s.addFile(step, name, true)
}

func (s *Session) addFile(step, name string, plainKey bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.takes(name); err != nil {
		return err
	}
	at := filepath.FromSlash(name)
	stat, err := s.root.Lstat(at)
	if err != nil {
		return errors.WithMessage(err, "read a file of the session")
	}
	if !stat.Mode().IsRegular() {
		return errors.Errorf("%s is not a file", name)
	}
	data, err := s.root.ReadFile(at)
	if err != nil {
		return errors.WithMessage(err, "read a file of the session")
	}
	private := hasPrivateKey(data)
	if private && !plainKey {
		return errors.Wrapf(ErrPrivateKey, "%s", name)
	}
	if err := s.root.Chmod(at, fileMode); err != nil {
		return errors.WithMessage(err, "protect a file of the session")
	}
	if err := s.syncFolder(path.Dir(name)); err != nil {
		return err
	}
	return s.add(step, fileWritten{
		FileInfo: FileInfo{
			Path:   name,
			Size:   int64(len(data)),
			SHA256: hexSum(data),
		},
		PrivateKey: private,
	})
}

// takes reports a file the session does not take: it ended, the path is
// not one of a result or of an input, or the session writes the file
// itself (HandoverFile).
func (s *Session) takes(name string) error {
	if s.end != "" {
		return errors.Wrapf(ErrSealed, "%s", name)
	}
	folder, _, _ := strings.Cut(name, "/")
	if name != path.Clean(name) || !filepath.IsLocal(filepath.FromSlash(name)) ||
		name == folder || folder != OutFolder && folder != InFolder {
		return errors.Errorf("%q is not a path in %s or %s", name, OutFolder, InFolder)
	}
	if name == HandoverFile {
		return errors.Errorf("%s is written by the session", name)
	}
	return nil
}

// hasPrivateKey reports a file with a private key in plain.
func hasPrivateKey(data []byte) bool {
	return filekind.DescribeContent(data, true).Kind == filekind.PlainKey
}

// create writes a new file of the session, with the folders it is in. It
// is on the disk when create returns. A file that is there is not
// replaced, and one that is not written whole is removed.
func (s *Session) create(name string, data []byte) error {
	at := filepath.FromSlash(name)
	folder := path.Dir(name)
	if err := s.root.MkdirAll(filepath.FromSlash(folder), dirMode); err != nil {
		return errors.WithMessage(err, "create a folder of the session")
	}
	f, err := s.root.OpenFile(at, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return errors.WithMessage(err, "create a file of the session")
	}
	if err := fill(f, data); err != nil {
		_ = s.root.Remove(at)
		return err
	}
	return s.syncFolder(folder)
}

// replace writes a file of the session in the place of the one that is
// there: a reader sees the one or the other, whole.
func (s *Session) replace(name string, data []byte) error {
	next := name + newSuffix
	f, err := s.root.OpenFile(next, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, fileMode)
	if err != nil {
		return errors.WithMessage(err, "create a file of the session")
	}
	err = fill(f, data)
	if err == nil {
		err = errors.WithMessage(s.root.Rename(next, name), "write a file of the session")
	}
	if err != nil {
		_ = s.root.Remove(next)
		return err
	}
	return s.syncFolder(".")
}

// fill writes a file and closes it.
func fill(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return errors.WithMessage(err, "write a file of the session")
}

// syncFolder makes the names of the files in a folder of the session last:
// a file that is synced has a name on the disk only with its folder. A
// file system that does this for no folder is not an error.
func (s *Session) syncFolder(name string) error {
	f, err := s.root.Open(filepath.FromSlash(name))
	if err != nil {
		return errors.WithMessage(err, "open a folder of the session")
	}
	defer func() { _ = f.Close() }()
	if err := f.Sync(); err != nil && !errors.Is(err, errors.ErrUnsupported) && !errors.Is(err, syscall.EINVAL) {
		return errors.WithMessage(err, "write a folder of the session")
	}
	return nil
}

// describe returns the size and the digest of a file of the session.
func (s *Session) describe(name string) (FileInfo, error) {
	f, err := s.root.Open(filepath.FromSlash(name))
	if err != nil {
		return FileInfo{}, errors.WithMessage(err, "read a file of the session")
	}
	defer func() { _ = f.Close() }()
	sum := sha256.New()
	size, err := io.Copy(sum, f)
	if err != nil {
		return FileInfo{}, errors.Wrapf(err, "read %s", name)
	}
	return FileInfo{
		Path:   name,
		Size:   size,
		SHA256: hex.EncodeToString(sum.Sum(nil)),
	}, nil
}

// sink is the file of the log. After close it takes lines and drops them:
// a library may log when the session is sealed already.
type sink struct {
	mu   sync.Mutex
	file *os.File
}

// Write implements io.Writer.
func (s *sink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return len(p), nil
	}
	return s.file.Write(p)
}

func (s *sink) sync() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	return errors.WithMessage(s.file.Sync(), "write the log")
}

func (s *sink) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
}

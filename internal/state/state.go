package state

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/cockroachdb/errors"
	"go.yaml.in/yaml/v3"
)

// Version is the version of the state file format.
const Version = 1

// MaxRecent is the number of files remembered for a kind.
const MaxRecent = 10

// FileName is the name of the state file in the directory of the program.
const FileName = "state.yaml"

// Kind is the kind of a remembered file or folder.
type Kind string

// The kinds of files and folders that are remembered.
const (
	KindCrypto      Kind = "crypto"      // crypto or token configuration
	KindCAConfig    Kind = "ca_config"   // authority configuration
	KindCSRProfile  Kind = "csr_profile" // CSR profile
	KindPlan        Kind = "plan"        // ceremony plan
	KindSession     Kind = "session"     // ceremony session directory
	KindCertificate Kind = "certificate" // certificate or chain
	KindRequest     Kind = "request"     // certificate request
	KindCRL         Kind = "crl"
	KindOCSP        Kind = "ocsp"
	KindOutput      Kind = "output" // output folder
	KindFolder      Kind = "folder" // folder that was looked at
)

var kinds = []Kind{
	KindCrypto, KindCAConfig, KindCSRProfile, KindPlan, KindSession,
	KindCertificate, KindRequest, KindCRL, KindOCSP, KindOutput, KindFolder,
}

// Kinds returns the kinds of files and folders that are remembered.
func Kinds() []Kind {
	return slices.Clone(kinds)
}

// Choice names a form field whose last value is remembered. Only fields that
// are choices are named here; a field that holds a secret has no name and
// cannot be stored.
type Choice string

// The form fields whose last value is remembered.
const (
	ChoiceProfile  Choice = "profile"   // certificate profile
	ChoiceKeyAlgo  Choice = "key_algo"  // key algorithm
	ChoiceKeySize  Choice = "key_size"  // key size or parameter set
	ChoiceKeyUsage Choice = "key_usage" // key purpose
	ChoiceToken    Choice = "token"     // token label
)

var choices = []Choice{ChoiceProfile, ChoiceKeyAlgo, ChoiceKeySize, ChoiceKeyUsage, ChoiceToken}

// Settings are the settings of the About workspace.
type Settings struct {
	// LogLevel is the level of the xpki log, by its name in xlog: error,
	// warning, info or debug. A name that is not one is the default.
	LogLevel string `yaml:"log_level,omitempty"`
	// ASCII draws borders with ASCII characters.
	ASCII bool `yaml:"ascii,omitempty"`
	// HTTPTimeout is the timeout of a fetch in seconds; zero is the default.
	HTTPTimeout int `yaml:"http_timeout,omitempty"`
	// Proxy is the proxy of a fetch.
	Proxy string `yaml:"proxy,omitempty"`
}

// file is the content of the state file.
type file struct {
	Version  int               `yaml:"version"`
	Selected map[Kind]string   `yaml:"selected,omitempty"`
	Recent   map[Kind][]string `yaml:"recent,omitempty"`
	Folders  map[Kind]string   `yaml:"folders,omitempty"`
	Choices  map[Choice]string `yaml:"choices,omitempty"`
	Settings Settings          `yaml:"settings,omitempty"`
}

// empty reports whether nothing is remembered.
func (f *file) empty() bool {
	return len(f.Selected) == 0 && len(f.Recent) == 0 && len(f.Folders) == 0 &&
		len(f.Choices) == 0 && f.Settings == Settings{}
}

// Store is the remembered state and the file it is kept in. A Store is
// always usable: one that could not be loaded is empty, and one that cannot
// be saved keeps its content for the run. Its methods may be called from
// more than one goroutine.
type Store struct {
	mu   sync.Mutex
	path string
	data file
}

// DefaultPath returns the location of the state file: xpkitui/state.yaml
// under the configuration directory of the user.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", errors.WithMessage(err, "no configuration directory")
	}
	return filepath.Join(dir, "xpkitui", FileName), nil
}

// New returns an empty Store that saves to path. An empty path gives a Store
// that remembers for the run only.
func New(path string) *Store {
	return &Store{path: path, data: file{Version: Version}}
}

// Load reads the state file at path. A file that does not exist gives an
// empty Store and no error. A file that cannot be read or is not a state
// file of this version gives an empty Store and the error, so that the
// caller can report it and go on.
func Load(path string) (*Store, error) {
	s := New(path)
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return s, errors.WithMessage(err, "read state")
	}
	data, err := decode(raw)
	if err != nil {
		return s, errors.WithMessagef(err, "state file %s", path)
	}
	s.data = data
	return s, nil
}

func decode(raw []byte) (file, error) {
	var data file
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&data); err != nil && !errors.Is(err, io.EOF) {
		return file{}, errors.WithStack(err)
	}
	if data.Version != Version {
		return file{}, errors.Errorf("unsupported version %d", data.Version)
	}
	for kind := range data.Selected {
		if !slices.Contains(kinds, kind) {
			return file{}, errors.Errorf("unknown kind %q", kind)
		}
	}
	for kind := range data.Recent {
		if !slices.Contains(kinds, kind) {
			return file{}, errors.Errorf("unknown kind %q", kind)
		}
	}
	for kind := range data.Folders {
		if !slices.Contains(kinds, kind) {
			return file{}, errors.Errorf("unknown kind %q", kind)
		}
	}
	for choice := range data.Choices {
		if !slices.Contains(choices, choice) {
			return file{}, errors.Errorf("unknown choice %q", choice)
		}
	}
	return data, nil
}

// Path returns the location of the state file, or "" when the state is kept
// for the run only.
func (s *Store) Path() string {
	return s.path
}

// Select makes path the file in use of its kind, and remembers it as used.
func (s *Store) Select(kind Kind, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.Selected == nil {
		s.data.Selected = make(map[Kind]string)
	}
	s.data.Selected[kind] = path
	s.use(kind, path)
}

// Deselect leaves the kind without a file in use. The file stays in the
// list of the files used last.
func (s *Store) Deselect(kind Kind) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data.Selected, kind)
}

// Selected returns the file in use of the kind, or "".
func (s *Store) Selected(kind Kind) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.Selected[kind]
}

// Use remembers path as the file of its kind that was used last, and its
// folder as the one to browse next, without making it the file in use.
func (s *Store) Use(kind Kind, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.use(kind, path)
}

func (s *Store) use(kind Kind, path string) {
	if path == "" {
		return
	}
	if s.data.Recent == nil {
		s.data.Recent = make(map[Kind][]string)
	}
	recent := slices.DeleteFunc(s.data.Recent[kind], func(p string) bool { return p == path })
	recent = slices.Insert(recent, 0, path)
	if len(recent) > MaxRecent {
		recent = recent[:MaxRecent]
	}
	s.data.Recent[kind] = recent

	if s.data.Folders == nil {
		s.data.Folders = make(map[Kind]string)
	}
	s.data.Folders[kind] = filepath.Dir(path)
}

// Recent returns the files of the kind that were used last, the most recent
// first.
func (s *Store) Recent(kind Kind) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.data.Recent[kind])
}

// SetFolder remembers the folder the browser was in for the kind.
func (s *Store) SetFolder(kind Kind, dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.Folders == nil {
		s.data.Folders = make(map[Kind]string)
	}
	s.data.Folders[kind] = dir
}

// Folder returns the folder to browse for the kind, or "".
func (s *Store) Folder(kind Kind) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.Folders[kind]
}

// SetChoice remembers the last value of a form field.
func (s *Store) SetChoice(choice Choice, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.Choices == nil {
		s.data.Choices = make(map[Choice]string)
	}
	s.data.Choices[choice] = value
}

// Choice returns the last value of a form field, or "".
func (s *Store) Choice(choice Choice) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.Choices[choice]
}

// Settings returns the settings.
func (s *Store) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.Settings
}

// SetSettings replaces the settings.
func (s *Store) SetSettings(settings Settings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Settings = settings
}

// Save makes the state file say what the Store remembers now. It writes
// to a temporary file in the same directory, which then takes the place of
// the old one; the directory is created with mode 0700 and the file with
// mode 0600. When nothing is remembered, the file is deleted and none is
// written. A Store without a path saves nothing.
//
// Save writes what the Store has when it runs, not what it had when the
// save was asked for. So a caller changes the Store first and saves after,
// and several saves that run in another order than they were asked for
// still leave the last state in the file.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return nil
	}
	if s.data.empty() {
		return s.remove()
	}
	raw, err := yaml.Marshal(&s.data)
	if err != nil {
		return errors.WithMessage(err, "encode state")
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.WithMessage(err, "create state directory")
	}
	tmp, err := os.CreateTemp(dir, FileName+".*")
	if err != nil {
		return errors.WithMessage(err, "create state file")
	}
	// CreateTemp gives mode 0600
	_, err = tmp.Write(raw)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), s.path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return errors.WithMessage(err, "write state")
	}
	return nil
}

// Clear forgets everything that is remembered, the settings included. It
// touches no file: the next Save deletes the state file.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data = file{Version: Version}
}

// Forget forgets everything that is remembered and deletes the state file:
// Clear and Save in one step.
func (s *Store) Forget() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data = file{Version: Version}
	if s.path == "" {
		return nil
	}
	return s.remove()
}

// remove deletes the state file. A file that is not there is no error.
// The caller holds the lock.
func (s *Store) remove() error {
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.WithMessage(err, "delete state")
	}
	return nil
}

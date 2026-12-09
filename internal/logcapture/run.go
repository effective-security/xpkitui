package logcapture

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/cockroachdb/errors"
)

// KeepRuns is the number of runs whose files are kept.
const KeepRuns = 10

// The files of a run.
const (
	// LogFile has the log of xlog, one JSON object per line.
	LogFile = "xpki.log"
	// StdoutFile has what was written to file descriptor 1.
	StdoutFile = "stdout.log"
	// StderrFile has what was written to file descriptor 2.
	StderrFile = "stderr.log"
)

const (
	runTimeFormat = "20060102T150405Z"
	dirMode       = 0o700
	fileMode      = 0o600
)

// runName matches the name of the directory of a run.
var runName = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9]+$`)

// Run has the files of one run of the program.
type Run struct {
	// Dir is the directory of the files.
	Dir string
	// Log, Stdout and Stderr are open for appending.
	Log    *os.File
	Stdout *os.File
	Stderr *os.File
}

// DefaultBase returns the directory under which each run has its
// directory: xpkitui/logs in the cache directory of the user.
func DefaultBase() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", errors.WithMessage(err, "find the cache directory")
	}
	return filepath.Join(dir, "xpkitui", "logs"), nil
}

// OpenRun creates the directory of a run under base, named after the time
// and the process, and the three files in it. The directory has mode 0700
// and the files 0600.
func OpenRun(base string, now time.Time, pid int) (*Run, error) {
	if err := os.MkdirAll(base, dirMode); err != nil {
		return nil, errors.Wrapf(err, "create %s", base)
	}
	run := &Run{Dir: filepath.Join(base, now.UTC().Format(runTimeFormat)+"-"+strconv.Itoa(pid))}
	if err := os.Mkdir(run.Dir, dirMode); err != nil {
		return nil, errors.Wrapf(err, "create %s", run.Dir)
	}
	for name, file := range map[string]**os.File{
		LogFile:    &run.Log,
		StdoutFile: &run.Stdout,
		StderrFile: &run.Stderr,
	} {
		path := filepath.Join(run.Dir, name)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, fileMode)
		if err != nil {
			_ = run.Close()
			return nil, errors.Wrapf(err, "create %s", path)
		}
		*file = f
	}
	return run, nil
}

// Close closes the files of the run.
func (r *Run) Close() error {
	var first error
	for _, f := range []*os.File{r.Log, r.Stdout, r.Stderr} {
		if f == nil {
			continue
		}
		if err := f.Close(); err != nil && first == nil {
			first = errors.WithMessage(err, "close a log file")
		}
	}
	return first
}

// Prune removes the directories of the oldest runs under base, so that
// keep remain. It removes nothing that does not have the name of a run.
func Prune(base string, keep int) error {
	list, err := os.ReadDir(base)
	if err != nil {
		return errors.Wrapf(err, "list %s", base)
	}
	var runs []string
	for _, e := range list {
		if e.IsDir() && runName.MatchString(e.Name()) {
			runs = append(runs, e.Name())
		}
	}
	// the name starts with the time, so the order of the names is the
	// order of the runs
	slices.Sort(runs)
	for i := 0; i < len(runs)-keep; i++ {
		path := filepath.Join(base, runs[i])
		if err := os.RemoveAll(path); err != nil {
			return errors.Wrapf(err, "remove %s", path)
		}
	}
	return nil
}

package pkiconf

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/cockroachdb/errors"
)

const (
	// FileMode is the mode of a configuration the package writes: a token
	// configuration may name the file of a PIN, and none of the files is
	// for others.
	FileMode fs.FileMode = 0o600

	// BackupSuffix ends the name of the copy that is kept of a file the
	// package replaces.
	BackupSuffix = ".bak"
)

// ErrFileExists is the cause when a file that is to be created is there
// already, and the request does not say to replace it.
var ErrFileExists = errors.New("file exists")

// rename puts a file in the place of another. A test fails it.
var rename = os.Rename

// writeFile writes data to path with FileMode, through a file next to it:
// a reader never sees a part of the content, and the result has the mode
// whatever a file before it had.
//
// Without replace the file is created and never replaced: one that is
// there, or appears meanwhile, fails the call with ErrFileExists. With
// replace a file that is there is kept as path + BackupSuffix, for nobody
// the new file is not for.
func writeFile(path string, data []byte, replace bool) error {
	return writeFileMode(path, data, replace, FileMode)
}

// writeFileMode is writeFile with the mode the file gets. A call that
// fails leaves what was there.
func writeFileMode(path string, data []byte, replace bool, mode fs.FileMode) error {
	s, err := stage(path, data, replace, mode)
	if err != nil {
		return err
	}
	if err := s.commit(); err != nil {
		return s.abandon(err)
	}
	s.finish()
	return nil
}

// staged is a file that is written and not in its place yet: stage writes
// the content to a file next to the place, and commit puts it there. What
// a commit changed, rollback changes back, until finish. So several files
// are written as one: all are staged, then committed, and the first commit
// that fails takes the ones before it back.
type staged struct {
	path    string
	tmp     string
	replace bool
	mode    fs.FileMode
	// info is the file that was written, and held keeps it open until
	// rollback or finish. A file system gives the number of a file that
	// is removed to the next one it creates (ext4 does), and info would
	// then say that another file in the place is the one that was
	// written. The number of a file that is open is not given away.
	info fs.FileInfo
	held *os.File
	// undo takes back what commit did, a step for each, in their order.
	undo []func() error
	// aside is where the backup of an earlier replacement is until finish.
	aside string
}

// stage writes data to a file next to path, with mode. Nothing that is
// there is changed.
func stage(path string, data []byte, replace bool, mode fs.FileMode) (_ *staged, err error) {
	// a temporary file is created with mode 0600
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return nil, errors.Wrapf(err, "create a file next to %s", path)
	}
	s := &staged{
		path:    path,
		tmp:     f.Name(),
		replace: replace,
		mode:    mode,
	}
	defer func() {
		if err != nil {
			_ = os.Remove(s.tmp)
		}
	}()

	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		s.info, err = f.Stat()
	}
	if err == nil {
		err = s.hold()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		s.release()
		return nil, errors.Wrapf(err, "write %s", s.tmp)
	}
	return s, nil
}

// hold opens the file that was written, to read, while it is still open
// to write: from the stat of stage to release it is one file.
func (s *staged) hold() error {
	held, err := os.Open(s.tmp)
	if err != nil {
		return errors.WithStack(err)
	}
	stat, err := held.Stat()
	if err == nil && !os.SameFile(s.info, stat) {
		err = errors.New("another file has its name")
	}
	if err != nil {
		_ = held.Close()
		return errors.WithStack(err)
	}
	s.held = held
	return nil
}

// release ends hold.
func (s *staged) release() {
	if s.held != nil {
		_ = s.held.Close()
		s.held = nil
	}
}

// commit puts the file in its place. After one that fails, rollback takes
// back what it did by then.
func (s *staged) commit() error {
	if !s.replace {
		// a link is made only when the name is free
		if err := os.Link(s.tmp, s.path); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return errors.Wrapf(ErrFileExists, "%s", s.path)
			}
			return errors.Wrapf(err, "create %s", s.path)
		}
		s.undo = append(s.undo, s.removePlaced)
		_ = os.Remove(s.tmp)
		return nil
	}

	old, err := os.Lstat(s.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		old = nil
	case err != nil:
		return errors.Wrapf(err, "look at %s", s.path)
	default:
		if err := s.keep(old); err != nil {
			return err
		}
	}
	if err := rename(s.tmp, s.path); err != nil {
		return errors.Wrapf(err, "replace %s", s.path)
	}
	if old == nil {
		s.undo = append(s.undo, s.removePlaced)
		return nil
	}
	s.undo = append(s.undo, func() error {
		// the file that was there has its name again
		return os.Rename(s.path+BackupSuffix, s.path)
	})
	return nil
}

// keep gives the file that is replaced its second name, path +
// BackupSuffix, under which it stays. The name is for nobody the new file
// is not for: a configuration that was readable by others may have a PIN,
// and the copy of it would be readable too, next to a file that says it
// is not. So the file loses the permissions the new one does not have
// before it gets the name, and it is not replaced when it can not lose
// them. What a symbolic link leads to is not a file of this package and
// stays as it is.
func (s *staged) keep(old fs.FileInfo) error {
	backup := s.path + BackupSuffix
	perm := old.Mode().Perm()
	if old.Mode().IsRegular() && perm&^s.mode != 0 {
		if err := os.Chmod(s.path, perm&s.mode); err != nil {
			return errors.Wrapf(err, "protect %s, which is kept as %s", s.path, backup)
		}
		s.undo = append(s.undo, func() error {
			return os.Chmod(s.path, perm)
		})
	}

	// the backup of an earlier replacement is in the way: it is put aside,
	// so that it can come back
	if _, err := os.Lstat(backup); err == nil {
		f, err := os.CreateTemp(filepath.Dir(backup), "."+filepath.Base(backup)+".*")
		if err != nil {
			return errors.Wrapf(err, "create a file next to %s", backup)
		}
		aside := f.Name()
		_ = f.Close()
		if err := os.Rename(backup, aside); err != nil {
			_ = os.Remove(aside)
			return errors.Wrapf(err, "make room for %s", backup)
		}
		s.aside = aside
		s.undo = append(s.undo, func() error {
			s.aside = ""
			return os.Rename(aside, backup)
		})
	}

	if err := os.Link(s.path, backup); err != nil {
		return errors.Wrapf(err, "keep %s as %s", s.path, backup)
	}
	s.undo = append(s.undo, func() error {
		return remove(backup)
	})
	// what has the name is looked at: it is what stays
	kept, err := os.Lstat(backup)
	if err != nil {
		return errors.Wrapf(err, "look at %s", backup)
	}
	if kept.Mode().IsRegular() && kept.Mode().Perm()&^s.mode != 0 {
		return errors.Errorf("%s would be kept as %s with mode %s, and the new file has %s",
			s.path, backup, kept.Mode().Perm(), s.mode)
	}
	return nil
}

// removePlaced removes the file from its place when the file there is the
// one that was written; another one is left. The file that was written is
// open (held), so no other file has its number.
func (s *staged) removePlaced() error {
	now, err := os.Lstat(s.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return errors.WithStack(err)
	case !os.SameFile(s.info, now):
		return nil
	}
	return remove(s.path)
}

// rollback takes back what commit did, and removes the file that was
// staged. After it the place has what it had before stage; the error says
// what could not be put back.
func (s *staged) rollback() error {
	var failed error
	for _, undo := range slices.Backward(s.undo) {
		if err := undo(); err != nil && failed == nil {
			failed = err
		}
	}
	s.undo = nil
	_ = os.Remove(s.tmp)
	s.release()
	return errors.WithStack(failed)
}

// abandon is rollback for a file that is given up for cause: it returns
// the cause, and with it what could not be put back.
func (s *staged) abandon(cause error) error {
	if err := s.rollback(); err != nil {
		return errors.Wrapf(cause, "%s is not as it was (%s)", s.path, err)
	}
	return cause
}

// finish ends a commit that stays: the backup of an earlier replacement
// is removed, and rollback has nothing to take back any more.
func (s *staged) finish() {
	s.undo = nil
	s.release()
	if s.aside != "" {
		_ = os.Remove(s.aside)
		s.aside = ""
	}
}

// remove removes a file; one that is not there is no error.
func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.WithStack(err)
	}
	return nil
}

// sameFile reports whether two paths name one file: they are the same
// path, or two names of a file that exists.
func sameFile(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	first, err := os.Stat(a)
	if err != nil {
		return false
	}
	second, err := os.Stat(b)
	return err == nil && os.SameFile(first, second)
}

// moduleFolders are the folders PKCS#11 modules are usually in, the most
// specific first.
var moduleFolders = []string{
	"/usr/lib/softhsm",
	"/usr/lib/x86_64-linux-gnu/softhsm",
	"/usr/lib/aarch64-linux-gnu/softhsm",
	"/usr/lib64/softhsm",
	"/usr/lib64/pkcs11",
	"/usr/local/lib/softhsm",
	"/opt/homebrew/lib/softhsm",
	"/usr/lib/x86_64-linux-gnu",
	"/usr/lib/aarch64-linux-gnu",
	"/usr/lib64",
	"/usr/local/lib",
	"/usr/lib",
}

// ModuleFolder returns the folder to look for a PKCS#11 module in first:
// the first of the usual ones that is there, or nothing.
func ModuleFolder() string {
	return firstFolder(moduleFolders)
}

func firstFolder(folders []string) string {
	for _, dir := range folders {
		if stat, err := os.Stat(dir); err == nil && stat.IsDir() {
			return dir
		}
	}
	return ""
}

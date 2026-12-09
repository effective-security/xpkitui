package ops

import (
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cockroachdb/errors"
)

// secretMode is the mode of a file that holds a key or the reference to
// one.
const secretMode fs.FileMode = 0o600

// ErrOutputExists is the cause when an output file is there already and
// the request does not say to replace it.
var ErrOutputExists = errors.New("output file exists")

// checkOutput reports what would keep path from being written, before
// something is made that the file is for: path is a folder, its folder is
// not there, or the file exists and force is not set.
func checkOutput(path string, force bool) error {
	stat, err := os.Lstat(path)
	switch {
	case err == nil && stat.IsDir():
		return errors.Errorf("output %s is a folder", path)
	case err == nil && !force:
		return errors.Wrapf(ErrOutputExists, "%s", path)
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return errors.Wrapf(err, "output %s", path)
	}

	dir := filepath.Dir(path)
	stat, err = os.Stat(dir)
	if err != nil {
		return errors.Wrapf(err, "folder of output %s", path)
	}
	if !stat.IsDir() {
		return errors.Errorf("folder of output %s is not a folder", path)
	}
	return nil
}

// writeSecret writes data to path with mode 0600. Without force the file is
// created and never replaced: a file that appeared meanwhile fails the call
// with ErrOutputExists. With force the data goes to a new file that is
// renamed over path, so the result has mode 0600 whatever the file before
// had, and a reader never sees a part of it.
func writeSecret(path string, data []byte, force bool) (err error) {
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, secretMode)
		if err != nil {
			if errors.Is(err, fs.ErrExist) {
				return errors.Wrapf(ErrOutputExists, "%s", path)
			}
			return errors.Wrapf(err, "create %s", path)
		}
		return finish(f, data, path)
	}

	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return errors.Wrapf(err, "create a file next to %s", path)
	}
	tmp := f.Name()
	if err := finish(f, data, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return errors.Wrapf(err, "replace %s", path)
	}
	return nil
}

// finish writes data to f, which is at name, and closes it. A file that
// could not be written is removed.
func finish(f *os.File, data []byte, name string) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(name)
		return errors.Wrapf(err, "write %s", name)
	}
	return nil
}

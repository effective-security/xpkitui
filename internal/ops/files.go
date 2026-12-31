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

// ErrOutputIsInput is the cause when a file an operation would write is a
// file it reads, or a file the signature that follows it reads. Force does
// not allow it: the file would be replaced by what is made with it.
var ErrOutputIsInput = errors.New("an output file would replace an input file")

// What the files an operation reads are, for the operator.
const (
	roleCSRProfile = "the CSR profile"
	roleCAConfig   = "the CA configuration"
	roleCACert     = "the certificate of the CA"
	roleCAKey      = "the key of the CA"
	roleRequest    = "the certificate request"
	roleChain      = "a certificate of the chain"
	roleLastCRL    = "the last CRL of the CA"
	roleRevoked    = "a certificate that is revoked"
)

// source is a file an operation reads, and what the file is.
type source struct {
	path string
	role string
}

// sameFile reports whether two paths name one file: they are the same
// path, or two names of a file that exists, as a link or another spelling
// of its path makes them.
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

// keepSources reports an output file that is one of the files that are
// read. With Force a file that exists is replaced, and one of these would
// be replaced by what is made with it: the key of a CA by the key of a
// request the CA was going to sign. It is an error whatever Force says.
func keepSources(outputs []string, sources ...source) error {
	for _, out := range outputs {
		for _, src := range sources {
			if src.path != "" && sameFile(out, src.path) {
				return errors.Wrapf(ErrOutputIsInput, "%s is %s", out, src.role)
			}
		}
	}
	return nil
}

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

// probe reports a folder in which no file can be made, before something is
// made that a file there is for: a key, or a signature. It makes a file in
// the folder and removes it.
func probe(dir string) error {
	f, err := os.CreateTemp(dir, ".xpkitui-*")
	if err != nil {
		return errors.Wrapf(err, "no file can be written to the folder %s", dir)
	}
	name := f.Name()
	_ = f.Close()
	if err := os.Remove(name); err != nil {
		return errors.Wrapf(err, "remove %s", name)
	}
	return nil
}

// publicMode is the mode of a file with a certificate or a request:
// neither is a secret.
const publicMode fs.FileMode = 0o644

// writeSecret writes data to path with mode 0600: a key, or the reference
// to one.
func writeSecret(path string, data []byte, force bool) error {
	return writeFile(path, data, secretMode, force)
}

// writePublic writes data to path with mode 0644: a certificate or a
// request.
func writePublic(path string, data []byte, force bool) error {
	return writeFile(path, data, publicMode, force)
}

// writeFile writes data to path with the given mode. Without force the
// file is created and never replaced: a file that appeared meanwhile fails
// the call with ErrOutputExists. With force the data goes to a new file
// that is renamed over path, so the result has the mode whatever the file
// before had, and a reader never sees a part of it.
func writeFile(path string, data []byte, mode fs.FileMode, force bool) error {
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			if errors.Is(err, fs.ErrExist) {
				return errors.Wrapf(ErrOutputExists, "%s", path)
			}
			return errors.Wrapf(err, "create %s", path)
		}
		return finish(f, data, path, mode)
	}

	// a temporary file is created with mode 0600
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return errors.Wrapf(err, "create a file next to %s", path)
	}
	tmp := f.Name()
	if err := finish(f, data, tmp, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return errors.Wrapf(err, "replace %s", path)
	}
	return nil
}

// finish writes data to f, which is at name, gives it the mode and closes
// it. The mode is set on the file and not left to the mask of the process.
// A file that could not be written is removed.
func finish(f *os.File, data []byte, name string, mode fs.FileMode) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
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

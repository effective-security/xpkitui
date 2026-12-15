package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
)

// othersWrite are the permission bits that let somebody who is not the
// owner of a file change it.
const othersWrite fs.FileMode = 0o022

// Module describes the file of a PKCS#11 module: what the operator is shown
// before the module, which runs in this process, is loaded.
type Module struct {
	// Path is the path of the token configuration; it is absolute.
	Path string
	// Resolved is the file Path leads to through symbolic links. It is
	// Path when there is no link.
	Resolved string
	// Owner is the name of the user that owns the file; empty when the
	// system does not tell.
	Owner string
	// UID is the numeric ID of the owner; empty on a system without one.
	UID string
	// Mode is the type and permission bits of the file.
	Mode fs.FileMode
	// Size is the size of the file in bytes.
	Size int64
	// SHA256 is the digest of the content, in lower-case hex.
	SHA256 string
}

// OthersCanWrite reports whether the group of the file or everybody may
// change it: such a module can be replaced by somebody who is not its
// owner.
func (m Module) OthersCanWrite() bool {
	return m.Mode.Perm()&othersWrite != 0
}

const (
	// linuxOS is the system whose /proc names the open files of a process.
	linuxOS = "linux"
	// openFiles is the folder of /proc with a name for every open file of
	// this process: the name leads to the file that is open, whatever its
	// path leads to by now.
	openFiles = "/proc/self/fd"
	// copyFolder is the pattern of the folder a module is copied to where
	// an open file has no name. os.MkdirTemp makes it for the user alone.
	copyFolder = "xpkitui-module-*"
	// copyMode is the mode of the copy of a module: nobody writes it.
	copyMode fs.FileMode = 0o500
)

// heldModule is the file of a PKCS#11 module, held open. What is read
// from it is one file: a path can lead to another file a moment later (a
// file that is renamed over it, a symbolic link that is changed), the
// open file does not.
type heldModule struct {
	Module
	file *os.File
	// info is the file when it was read.
	info fs.FileInfo
}

// holdModule opens the file of the module at path and describes it. The
// owner, the mode and the digest are of the one open file, which the
// caller releases.
func holdModule(path string) (_ *heldModule, err error) {
	if !filepath.IsAbs(path) {
		return nil, errors.Wrapf(ErrModulePath, "%q", path)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, errors.Wrapf(err, "find PKCS#11 module %s", path)
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, errors.Wrapf(err, "open PKCS#11 module %s", path)
	}
	defer func() {
		if err != nil {
			_ = f.Close()
		}
	}()

	stat, err := f.Stat()
	if err != nil {
		return nil, errors.Wrapf(err, "describe PKCS#11 module %s", path)
	}
	if !stat.Mode().IsRegular() {
		return nil, errors.Errorf("PKCS#11 module %s is not a regular file", path)
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, f); err != nil {
		return nil, errors.Wrapf(err, "read PKCS#11 module %s", path)
	}

	uid, owner := ownerOf(stat)
	return &heldModule{
		Module: Module{
			Path:     path,
			Resolved: resolved,
			Owner:    owner,
			UID:      uid,
			Mode:     stat.Mode(),
			Size:     stat.Size(),
			SHA256:   hex.EncodeToString(digest.Sum(nil)),
		},
		file: f,
		info: stat,
	}, nil
}

// release closes the file.
func (h *heldModule) release() {
	_ = h.file.Close()
}

// read reads the open file from its start into w and returns the digest
// of what was read.
func (h *heldModule) read(w io.Writer) (string, error) {
	if _, err := h.file.Seek(0, io.SeekStart); err != nil {
		return "", errors.Wrapf(err, "read PKCS#11 module %s", h.Path)
	}
	digest := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, digest), h.file); err != nil {
		return "", errors.Wrapf(err, "read PKCS#11 module %s", h.Path)
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// unchanged reads the open file again: it has the size, the time of its
// last change and the content it was described with, or the error is
// ErrModuleChanged. A file somebody wrote into while it was loaded may
// have run as what was written.
func (h *heldModule) unchanged() error {
	stat, err := h.file.Stat()
	if err != nil {
		return errors.Wrapf(err, "describe PKCS#11 module %s", h.Path)
	}
	if stat.Size() != h.info.Size() || !stat.ModTime().Equal(h.info.ModTime()) {
		return errors.Wrapf(ErrModuleChanged, "%s was written while it was loaded", h.Path)
	}
	digest, err := h.read(io.Discard)
	if err != nil {
		return err
	}
	if digest != h.SHA256 {
		return errors.Wrapf(ErrModuleChanged, "%s was written while it was loaded", h.Path)
	}
	return nil
}

// loadPath returns the path under which the loader of the system gets the
// file that is held, and no other: the path of the module is not used
// again, so nothing that happens to it between the check of the digest and
// the load changes what is loaded. done is called when the module was
// loaded.
//
// On Linux the path is the name of the open file. Elsewhere it is a copy
// of the file in a folder of the user, which is read from the open file
// and has its digest.
func (h *heldModule) loadPath() (path string, done func(), err error) {
	if runtime.GOOS == linuxOS {
		if name, ok := h.openName(); ok {
			return name, func() {}, nil
		}
	}
	return h.privateCopy()
}

// openName returns the name of the open file in /proc, when the system
// has one that leads to the file.
func (h *heldModule) openName() (string, bool) {
	name := filepath.Join(openFiles, strconv.FormatUint(uint64(h.file.Fd()), 10))
	stat, err := os.Stat(name)
	if err != nil || !os.SameFile(stat, h.info) {
		return "", false
	}
	return name, true
}

// privateCopy copies the open file into a new folder nobody but the user
// can enter, under the name of the module, and returns the copy. The copy
// has the digest the file was described with (ErrModuleChanged). done
// removes the folder.
func (h *heldModule) privateCopy() (path string, done func(), err error) {
	dir, err := os.MkdirTemp("", copyFolder)
	if err != nil {
		return "", nil, errors.WithMessagef(err, "copy PKCS#11 module %s", h.Path)
	}
	remove := func() { _ = os.RemoveAll(dir) }
	defer func() {
		if err != nil {
			remove()
		}
	}()

	path = filepath.Join(dir, filepath.Base(h.Resolved))
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, copyMode)
	if err != nil {
		return "", nil, errors.WithMessagef(err, "copy PKCS#11 module %s", h.Path)
	}
	digest, err := h.read(out)
	if cerr := out.Close(); err == nil && cerr != nil {
		err = errors.WithMessagef(cerr, "copy PKCS#11 module %s", h.Path)
	}
	if err != nil {
		return "", nil, err
	}
	if digest != h.SHA256 {
		return "", nil, errors.Wrapf(ErrModuleChanged, "%s", h.Path)
	}
	return path, remove, nil
}

// describeModule reads the file of the module at path. The owner, the mode
// and the digest are of one open file.
func describeModule(path string) (*Module, error) {
	held, err := holdModule(path)
	if err != nil {
		return nil, err
	}
	defer held.release()
	return &held.Module, nil
}

// DescribeModule reads the file of the PKCS#11 module at path, which has to
// be absolute: what the operator is shown before the module is loaded.
func DescribeModule(path string) (*Module, error) {
	return describeModule(path)
}

// ModuleTokens returns the tokens of a PKCS#11 module, for an operator who
// chooses the token of a new configuration. The module is loaded for the
// call, so module is the description the operator confirmed, and what is
// loaded is the file with that digest and no other (ErrModuleChanged):
// the file is opened, read and loaded through the one open file
// (heldModule.loadPath), not by its path a second time, so a file or a
// link that is put in its place after the check is not what runs. A file
// that is written into while it is loaded is found afterwards, and its
// tokens are not returned. No token is selected, no session is opened and
// no PIN is asked for (crypto11.ListModuleTokens). A build without the
// PKCS#11 provider fails with cryptoprov.ErrProviderExcluded.
//
// It runs when no session is opened or closed. ctx is checked before the
// module is loaded; a call of the module that has started is not
// interrupted.
func (m *Manager) ModuleTokens(ctx context.Context, module Module) ([]cryptoprov.TokenInfo, error) {
	m.gate.Lock()
	defer m.gate.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, errors.WithStack(err)
	}
	// the file is read again, and stays open: it is what is loaded next
	held, err := holdModule(module.Path)
	if err != nil {
		return nil, err
	}
	defer held.release()
	if held.SHA256 != module.SHA256 {
		return nil, errors.Wrapf(ErrModuleChanged, "%s", module.Path)
	}
	path, done, err := held.loadPath()
	if err != nil {
		return nil, err
	}
	defer done()

	logger.KV(xlog.INFO,
		"status", "listing_tokens",
		"module", module.Path,
	)
	tokens, err := withModuleConfig(module.Path, func() ([]cryptoprov.TokenInfo, error) {
		return m.listTokens(ctx, path)
	})
	// the module has run: what it answered counts only when the file is
	// still what was read
	if cerr := held.unchanged(); cerr != nil {
		return nil, cerr
	}
	if err != nil {
		return nil, errors.WithMessagef(err, "list the tokens of PKCS#11 module %s", module.Path)
	}
	return tokens, nil
}

const softHSMEnv = "SOFTHSM2_CONF"

// SoftHSM reads the process environment during initialization. Serialize
// module initialization across managers, including the wizard's token list.
var moduleInit sync.Mutex

// withModuleConfig uses the private token store installed by make hsmconfig
// only for its own module. Never infer a store from an arbitrary picked file.
func withModuleConfig[T any](path string, load func() (T, error)) (out T, err error) {
	moduleInit.Lock()
	defer moduleInit.Unlock()
	if _, set := os.LookupEnv(softHSMEnv); set {
		return load()
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return load()
	}
	dir := filepath.Join(home, ".xpkitui", "softhsm2pqc")
	if path != filepath.Join(dir, "lib", "softhsm", "libsofthsm2.so") {
		return load()
	}
	conf := filepath.Join(dir, "softhsm2.conf")
	if info, statErr := os.Stat(conf); statErr != nil || !info.Mode().IsRegular() {
		return load()
	}
	if err := os.Setenv(softHSMEnv, conf); err != nil {
		return out, errors.WithMessage(err, "select development SoftHSM store")
	}
	defer func() {
		if restore := os.Unsetenv(softHSMEnv); restore != nil {
			err = errors.CombineErrors(err, errors.WithMessage(restore, "restore SoftHSM environment"))
		}
	}()
	return load()
}

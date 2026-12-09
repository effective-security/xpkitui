package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cockroachdb/errors"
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

// describeModule reads the file of the module at path. The owner, the mode
// and the digest are of one open file.
func describeModule(path string) (*Module, error) {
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
	defer func() { _ = f.Close() }()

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
	return &Module{
		Path:     path,
		Resolved: resolved,
		Owner:    owner,
		UID:      uid,
		Mode:     stat.Mode(),
		Size:     stat.Size(),
		SHA256:   hex.EncodeToString(digest.Sum(nil)),
	}, nil
}

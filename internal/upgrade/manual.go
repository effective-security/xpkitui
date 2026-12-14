package upgrade

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/cockroachdb/errors"
)

// Manual is a refusal of an upgrade that leaves the install to the
// operator, with what to install and where: a folder of the executable
// that cannot be written (ErrNotWritable), a release older than the build
// (ErrOlder), or a build without a version (ErrNotRelease). Err is the
// reason, which errors.Is finds.
type Manual struct {
	// Release is the tag of the release to install, and Archive its archive
	// for the platform.
	Release string
	Archive string
	// Path is the executable it would replace.
	Path string
	// From and Checksums are the files of an upgrade without a network,
	// the archive and the checksum file; empty for an upgrade from GitHub.
	From      string
	Checksums string
	// Err is the reason of the refusal.
	Err error
}

// Error returns the reason.
func (m *Manual) Error() string {
	return m.Err.Error()
}

// Binary returns the path of the binary in the archive, once it is
// unpacked: the one Upgrade takes (extract).
func (m *Manual) Binary() string {
	return strings.TrimSuffix(m.Archive, archiveSuffix) + "/" + binaryName
}

// Unwrap returns the reason, for errors.Is and errors.As.
func (m *Manual) Unwrap() error {
	return m.Err
}

// manual returns err as a Manual for the release tag when it is a reason to
// leave the install to the operator, and err itself otherwise.
func (in *Installer) manual(err error, tag string) error {
	if !errors.Is(err, ErrOlder) && !errors.Is(err, ErrNotRelease) && !errors.Is(err, ErrNotWritable) {
		return err
	}
	return &Manual{
		Release: tag,
		Archive: ArchiveName(tag, in.Platform),
		Path:    in.Path,
		Err:     err,
	}
}

// writable checks that the upgrade can write in the folder of the
// executable, where it writes the archive, the binary and the link, and
// renames, before anything is downloaded or copied: a file is created
// there and removed. A folder in which it cannot is ErrNotWritable. It
// probes the folder, not the executable: one that cannot be renamed over
// in a folder that can be written (immutable, or of another user in a
// folder with the sticky bit) fails at the rename, and is left as it was.
func (in *Installer) writable() error {
	dir := filepath.Dir(in.Path)
	f, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		if errors.Is(err, os.ErrPermission) || readOnly(err) {
			// the reason of the system, without the name of the probe
			cause := err
			var pe *fs.PathError
			if errors.As(err, &pe) {
				cause = pe.Err
			}
			return errors.Wrapf(ErrNotWritable, "%s (%v)", dir, cause)
		}
		return errors.WithMessage(err, "write next to the executable")
	}
	_ = f.Close()
	if err := os.Remove(f.Name()); err != nil {
		return errors.WithMessage(err, "write next to the executable")
	}
	return nil
}

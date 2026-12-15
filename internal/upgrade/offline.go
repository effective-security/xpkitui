package upgrade

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/release"
)

// What a file of an upgrade without a network is, in its errors.
const (
	msgReadChecksums = "read the checksum file"
	msgReadSignature = "read the signature"
	msgReadFrom      = "read the archive"
)

// InstallFrom installs a release from files brought on removable media,
// for a machine without a network (DESIGN.md, section 13): the archive at
// archive, the checksum file at checksums and its signature next to it
// (checksums+release.SignatureSuffix). The verification is the one of
// Upgrade, the signature with the key and a trusted comment that names a
// release, but the release is the one the files name, which must be newer
// than build, and not the latest: that an older one, also signed, is not
// brought is the part of the operator. The archive must be the one of
// that release for the platform, by its name and its digest. It is copied
// next to the executable before its digest is checked, so that what was
// checked is what is installed. A file that is not a regular one, as a
// FIFO, is refused without waiting for it.
func (in *Installer) InstallFrom(ctx context.Context, build, archive, checksums string) (*Result, error) {
	running, err := os.Stat(in.Path)
	if err != nil {
		return nil, errors.WithMessage(err, "read the executable")
	}
	sumsText, err := readSmall(checksums, msgReadChecksums)
	if err != nil {
		return nil, err
	}
	signature, err := readSmall(checksums+release.SignatureSuffix, msgReadSignature)
	if err != nil {
		return nil, err
	}
	sums, tag, err := in.verifyRelease(sumsText, signature)
	if err != nil {
		return nil, err
	}
	in.report("The checksum file is of " + tag + ", signed by the key of the releases; this is " + build + ".")
	if err := newer(build, tag); err != nil {
		return nil, offlineManual(in.manual(err, tag), archive, checksums)
	}
	if err := in.ready(); err != nil {
		return nil, err
	}
	if err := in.writable(); err != nil {
		return nil, offlineManual(in.manual(err, tag), archive, checksums)
	}
	name := ArchiveName(tag, in.Platform)
	if base := filepath.Base(archive); base != name {
		return nil, errors.Wrapf(ErrWrongArchive, "%q, not %s", base, name)
	}
	if !slices.Contains(sums.Names(), name) {
		// before a copy of the archive: it would be refused after it
		return nil, errors.Wrapf(ErrNoArchive, "the checksum file of %s has no %q", tag, name)
	}

	copied, err := in.temp()
	if err != nil {
		return nil, err
	}
	defer remove(copied)
	in.report("Copying " + name + ".")
	if err := copyFile(ctx, archive, copied); err != nil {
		return nil, err
	}
	old, err := in.install(ctx, sums, copied, name, tag, running)
	if err != nil {
		return nil, err
	}
	return &Result{
		From: build,
		To:   tag,
		Path: in.Path,
		Old:  old,
	}, nil
}

// verifyRelease checks the signature of the checksum file with the key,
// and returns the release its trusted comment names: "xpkitui <tag>",
// and nothing else, as a candidate has more.
func (in *Installer) verifyRelease(checksums, signature []byte) (release.Checksums, string, error) {
	sums, comment, err := release.VerifyWith(in.Key, checksums, signature)
	if err != nil {
		return release.Checksums{}, "", err
	}
	tag, ok := strings.CutPrefix(comment, commentPrefix)
	if !ok {
		return release.Checksums{}, "", errors.Wrapf(ErrWrongRelease, "the trusted comment %q names no release", comment)
	}
	if _, err := ReleaseVersion(tag); err != nil {
		return release.Checksums{}, "", errors.Wrapf(ErrWrongRelease, "the trusted comment %q names no release", comment)
	}
	return sums, tag, nil
}

// openRegular opens the file at path to read it, and refuses one that is
// not a regular file: a FIFO is opened without waiting for a writer
// (openFlags), and refused.
func openRegular(path, what string) (*os.File, error) {
	f, err := os.OpenFile(path, openFlags, 0)
	if err != nil {
		return nil, errors.WithMessage(err, what)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, errors.Wrapf(err, "%s %q", what, path)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.Newf("%s: %q is not a file", what, path)
	}
	return f, nil
}

// readSmall reads a checksum file or a signature, maxSmall bytes at most.
func readSmall(path, what string) ([]byte, error) {
	f, err := openRegular(path, what)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSmall+1))
	if err != nil {
		return nil, errors.Wrapf(err, "%s %q", what, path)
	}
	if len(data) > maxSmall {
		return nil, errors.Wrapf(ErrTooLarge, "%q has more than %d bytes", path, maxSmall)
	}
	return data, nil
}

// copyFile copies the regular file at path to w, maxArchive bytes at most.
// ctx stops it between two reads.
func copyFile(ctx context.Context, path string, w io.Writer) error {
	f, err := openRegular(path, msgReadFrom)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	n, err := io.Copy(w, io.LimitReader(readerWithContext{ctx: ctx, r: f}, maxArchive+1))
	switch {
	case err != nil:
		return errors.Wrapf(err, "copy %q", path)
	case n > maxArchive:
		return errors.Wrapf(ErrTooLarge, "%q has more than %d bytes", path, maxArchive)
	}
	return nil
}

// readerWithContext reads from r until ctx ends.
type readerWithContext struct {
	ctx context.Context
	r   io.Reader
}

func (r readerWithContext) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// offlineManual adds the files of an upgrade without a network to a
// Manual, whose steps take them in place of a download.
func offlineManual(err error, archive, checksums string) error {
	var m *Manual
	if errors.As(err, &m) {
		m.From, m.Checksums = archive, checksums
	}
	return err
}

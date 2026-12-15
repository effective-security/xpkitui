package upgrade

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/release"
)

// The names of the files of a release (Documentation/release.md).
const (
	// binaryName is the name of the binary in an archive.
	binaryName    = "xpkitui"
	archivePrefix = binaryName + "_"
	archiveSuffix = ".tar.gz"
	// OldSuffix is added to the name of the executable an upgrade
	// replaced, which is kept.
	OldSuffix = ".old"
	// commentPrefix comes before the version in the trusted comment of the
	// signature of a release.
	commentPrefix = binaryName + " "
	// tempPattern names the files an upgrade writes next to the
	// executable before the rename; they are removed when it fails.
	tempPattern = ".xpkitui-upgrade-*"
	// versionFlag makes the new binary print its version.
	versionFlag = "--version"
)

// The errors of the steps that read or write a file.
const (
	msgFindExecutable = "find the executable"
	msgReadArchive    = "read the archive"
	msgWriteBinary    = "write the new binary"
	msgNotTarGz       = "not a tar.gz"
	msgReplace        = "replace the executable"
)

// runTimeout ends the run of the new binary that prints its version.
const runTimeout = 30 * time.Second

// maxOutput is what is kept of the output of the new binary.
const maxOutput = 4 << 10

// The tries of a run of the new binary that the system refuses as busy:
// a fork of another goroutine may hold the file open for writing until it
// runs its own program (golang/go#22315), as the tests in parallel do.
const (
	busyTries = 10
	busyPause = 50 * time.Millisecond
)

// The sizes of the files of a release that are read at most.
const (
	maxSmall   = 1 << 20   // checksums.txt and its signature
	maxArchive = 256 << 20 // an archive
	maxBinary  = 512 << 20 // the binary in it
)

var (
	// ErrUpToDate is a build that is the release to install, the latest
	// one or the one the files of an upgrade without a network name:
	// there is nothing to install.
	ErrUpToDate = errors.New("this build is the release")
	// ErrOlder is a release to install, the latest one or the one the
	// files of an upgrade without a network name, that is older than the
	// build: an upgrade does not go back.
	ErrOlder = errors.New("the release is older than this build")
	// ErrNoArchive is a release without the archive of the platform, or
	// without its checksum file or signature.
	ErrNoArchive = errors.New("not in the release")
	// ErrWrongRelease is a checksum file signed for another version: an
	// older one, also signed, or a candidate.
	ErrWrongRelease = errors.New("the signature is of another release")
	// ErrNotWritable is a folder of the executable in which the upgrade
	// cannot write: an executable installed by a package manager, or by
	// another user. The upgrade is left to the operator (Manual).
	ErrNotWritable = errors.New("the folder of the executable cannot be written")
	// ErrWrongArchive is an archive of an offline upgrade that is not the
	// one of the release of its checksum file for the platform.
	ErrWrongArchive = errors.New("not the archive of the release for this machine")
	// ErrNoBinary is an archive without the binary of a release.
	ErrNoBinary = errors.New("the archive has no binary of xpkitui")
	// ErrDoesNotRun is a new binary that does not run on this machine, or
	// does not report the version of its release: a library it needs is
	// missing or too old.
	ErrDoesNotRun = errors.New("the new binary does not run here")
	// ErrReplaced is an executable that another upgrade replaced while
	// this one ran.
	ErrReplaced = errors.New("the executable was replaced while the upgrade ran: run it again")
	// ErrHalfway is an executable that was moved to its name with
	// OldSuffix for the rename, and could not be moved back after the
	// rename failed: the error names where it is.
	ErrHalfway = errors.New("the executable was moved and not moved back")
)

// Platform names the archive of the machine the program runs on:
// "linux_amd64".
func Platform() string {
	return runtime.GOOS + "_" + runtime.GOARCH
}

// ArchiveName is the name of the archive of a version for a platform.
func ArchiveName(version, platform string) string {
	return archivePrefix + version + "_" + platform + archiveSuffix
}

// Installer replaces an executable with the binary of a release, after
// the signature of the checksum file and the digest of the archive were
// verified. Until the rename the executable is not touched: a download
// that is cut, a digest or a signature that does not verify, leave it as
// it was, and the files it wrote next to it are removed.
type Installer struct {
	// Path is the executable that is replaced, its links resolved: the
	// new binary is written next to it and renamed over it.
	Path string
	// Platform names the archive of the machine: Platform().
	Platform string
	// Key verifies the signature of the checksum file: the key of the
	// releases compiled into the program (release.Key). A test gives
	// its own.
	Key release.PublicKey
	// Report is told what the upgrade does, one line at a time: the
	// release and the files it downloads. Nil says nothing.
	Report func(line string)
	// Ready is asked whether the upgrade may go on: when the release is
	// known to be newer, before anything is downloaded or copied, and
	// again under the lock of the folder just before the rename, so that
	// what it checks (the ceremony sessions of the executable) has not
	// changed meanwhile. Its error stops the upgrade. Nil lets it go on.
	Ready func() error
}

// Result is what an upgrade did.
type Result struct {
	// From and To are the versions before and after.
	From string
	To   string
	// Path is the executable, and Old the previous one, kept next to it:
	// path+OldSuffix, or the name of the link of the upgrade in the rare
	// case that it could not be given that name after the rename.
	Path string
	Old  string
}

// NewInstaller returns the installer of the running executable, with the
// key of the releases.
func NewInstaller() (*Installer, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, errors.WithMessage(err, msgFindExecutable)
	}
	if path, err = filepath.EvalSymlinks(path); err != nil {
		return nil, errors.WithMessage(err, msgFindExecutable)
	}
	key, err := release.Key()
	if err != nil {
		return nil, err
	}
	return &Installer{
		Path:     path,
		Platform: Platform(),
		Key:      key,
	}, nil
}

// ready asks Ready whether the upgrade may go on.
func (in *Installer) ready() error {
	if in.Ready == nil {
		return nil
	}
	return in.Ready()
}

// report tells a line, when the installer has someone to tell.
func (in *Installer) report(line string) {
	if in.Report != nil {
		in.Report(line)
	}
}

// Upgrade installs the latest release in place of build, the version of
// the running program, when it is newer: it downloads the checksum file
// and its signature and verifies them, then downloads the archive of the
// platform, verifies its digest, and replaces the executable. A release
// that is the build is ErrUpToDate, an older one ErrOlder, and a build
// without a version ErrNotRelease: nothing is downloaded then; the last
// two are a Manual, as a folder of the executable that cannot be written
// (ErrNotWritable), which is found before a download.
func (in *Installer) Upgrade(ctx context.Context, c *Client, build string) (*Result, error) {
	defer c.http.CloseIdleConnections()
	// the executable that runs: another upgrade may replace it meanwhile
	running, err := os.Stat(in.Path)
	if err != nil {
		return nil, errors.WithMessage(err, "read the executable")
	}
	rel, err := c.Latest(ctx)
	if err != nil {
		return nil, err
	}
	if err := newer(build, rel.Version); err != nil {
		return nil, in.manual(err, rel.Version)
	}
	if err := in.ready(); err != nil {
		return nil, err
	}
	if err := in.writable(); err != nil {
		return nil, in.manual(err, rel.Version)
	}

	name := ArchiveName(rel.Version, in.Platform)
	var assets [3]Asset
	for i, want := range []string{release.ChecksumsFile, release.SignatureFile, name} {
		a, ok := rel.Asset(want)
		if !ok {
			return nil, errors.Wrapf(ErrNoArchive, "%s has no %q", rel.Version, want)
		}
		assets[i] = a
	}
	in.report("The latest release is " + rel.Version + "; this is " + build + ".")
	var checksums, signature bytes.Buffer
	if err := c.download(ctx, assets[0], &checksums, maxSmall); err != nil {
		return nil, err
	}
	if err := c.download(ctx, assets[1], &signature, maxSmall); err != nil {
		return nil, err
	}
	sums, err := in.verify(checksums.Bytes(), signature.Bytes(), rel.Version)
	if err != nil {
		return nil, err
	}
	in.report("The checksum file of " + rel.Version + " is signed by the key of the releases.")

	archive, err := in.temp()
	if err != nil {
		return nil, err
	}
	defer remove(archive)
	in.report("Downloading " + name + ".")
	if err := c.download(ctx, assets[2], archive, maxArchive); err != nil {
		return nil, err
	}
	old, err := in.install(ctx, sums, archive, name, rel.Version, running)
	if err != nil {
		return nil, err
	}
	return &Result{
		From: build,
		To:   rel.Version,
		Path: in.Path,
		Old:  old,
	}, nil
}

// newer returns nil when the release tag is newer than build, the version
// of the running program, and ErrUpToDate, ErrOlder or ErrNotRelease
// otherwise.
func newer(build, tag string) error {
	order, err := Compare(build, tag)
	switch {
	case err != nil:
		return errors.WithMessagef(err, "this build cannot be compared with the release %s", tag)
	case order == 0:
		return errors.Wrapf(ErrUpToDate, "%s", tag)
	case order > 0:
		return errors.Wrapf(ErrOlder, "%s, this is %s", tag, build)
	}
	return nil
}

// verify checks the signature of the checksum file with the key, and
// that its trusted comment names version: an older checksum file, also
// signed, names another.
func (in *Installer) verify(checksums, signature []byte, version string) (release.Checksums, error) {
	sums, comment, err := release.VerifyWith(in.Key, checksums, signature)
	if err != nil {
		return release.Checksums{}, err
	}
	if comment != commentPrefix+version {
		return release.Checksums{}, errors.Wrapf(ErrWrongRelease, "the trusted comment is %q, not %q", comment, commentPrefix+version)
	}
	return sums, nil
}

// temp creates a file next to the executable, for the archive or the
// new binary: the rename is in one folder.
func (in *Installer) temp() (*os.File, error) {
	f, err := os.CreateTemp(filepath.Dir(in.Path), tempPattern)
	if err != nil {
		return nil, errors.WithMessage(err, "write next to the executable")
	}
	return f, nil
}

// remove closes and removes a file the upgrade wrote. After the rename
// the name of the new binary is gone, and nothing is removed.
func remove(f *os.File) {
	_ = f.Close()
	_ = os.Remove(f.Name())
}

// install checks the digest of the archive, which the checksum file names
// as name, takes the binary out of it into a file next to the executable,
// with the mode of the executable, checks that it runs and reports
// version, and renames it over the executable. It returns the path of the
// previous executable.
func (in *Installer) install(ctx context.Context, sums release.Checksums, archive *os.File, name, version string, running fs.FileInfo) (string, error) {
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return "", errors.WithMessage(err, msgReadArchive)
	}
	if err := sums.Check(name, archive); err != nil {
		return "", err
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return "", errors.WithMessage(err, msgReadArchive)
	}
	binary, err := in.temp()
	if err != nil {
		return "", err
	}
	defer remove(binary)
	// the folder of the archive, as make release names it
	want := strings.TrimSuffix(name, archiveSuffix) + "/" + binaryName
	if err := extract(archive, want, binary); err != nil {
		return "", errors.WithMessagef(err, "the archive of %s", version)
	}
	if err := finish(binary, running.Mode().Perm()); err != nil {
		return "", err
	}
	in.report("Checking that the new binary runs here.")
	if err := runs(ctx, binary.Name(), version); err != nil {
		return "", err
	}
	// one upgrade of the folder at a time, and only of the executable
	// that ran: one that waited does not put an older release, or its
	// copy of the previous one, over another upgrade
	unlock, err := lockDir(filepath.Dir(in.Path))
	if err != nil {
		return "", err
	}
	defer unlock()
	now, err := os.Stat(in.Path)
	if err != nil {
		return "", errors.WithMessage(err, "read the executable")
	}
	if !os.SameFile(running, now) {
		return "", errors.WithStack(ErrReplaced)
	}
	if err := in.ready(); err != nil {
		return "", err
	}
	return replace(in.Path, binary.Name())
}

// finish gives the new binary the mode of the executable and writes it to
// the disk before the rename. It is closed: a file open for writing is not
// run.
func finish(f *os.File, mode fs.FileMode) error {
	if err := f.Chmod(mode); err != nil {
		return errors.WithMessage(err, "the mode of the new binary")
	}
	if err := f.Sync(); err != nil {
		return errors.WithMessage(err, msgWriteBinary)
	}
	return errors.WithMessage(f.Close(), msgWriteBinary)
}

// runs runs the new binary with --version, as make release checks a
// build, and requires the version of its release: a binary that needs a
// newer C library than the machine has does not start, and it would not
// replace the one that does. It has no environment, so it reads no
// setting of the operator.
func runs(ctx context.Context, path, version string) error {
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	var out, errOut capped
	for try := 1; ; try++ {
		out.Reset()
		errOut.Reset()
		cmd := exec.CommandContext(ctx, path, versionFlag)
		cmd.Env = []string{}
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			// stopped, or the time is up: not a binary that does not run
			return errors.WithMessage(ctx.Err(), "run the new binary")
		}
		if errors.Is(err, syscall.ETXTBSY) && try < busyTries {
			select {
			case <-ctx.Done():
				return errors.WithStack(ctx.Err())
			case <-time.After(busyPause):
			}
			continue
		}
		return errors.Wrapf(ErrDoesNotRun, "%v: %q", err, firstLine(errOut.String()))
	}
	if got := strings.TrimSpace(out.String()); got != version {
		return errors.Wrapf(ErrDoesNotRun, "it reports %q, not %s", firstLine(got), version)
	}
	return nil
}

// capped keeps the first maxOutput bytes written to it.
type capped struct {
	bytes.Buffer
}

func (c *capped) Write(p []byte) (int, error) {
	if room := maxOutput - c.Len(); room > 0 {
		_, _ = c.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// firstLine is the first line of an output.
func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}

// extract copies the regular file want of a tar.gz to w, at most
// maxBinary bytes.
func extract(r io.Reader, want string, w io.Writer) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return errors.WithMessage(err, msgNotTarGz)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return errors.Wrapf(ErrNoBinary, "no %q", want)
		}
		if err != nil {
			return errors.WithMessage(err, msgNotTarGz)
		}
		if strings.TrimPrefix(h.Name, "./") != want {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return errors.Wrapf(ErrNoBinary, "%q is not a file", want)
		}
		if h.Size > maxBinary {
			return errors.Wrapf(ErrTooLarge, "%q has %d bytes", want, h.Size)
		}
		n, err := io.Copy(w, io.LimitReader(tr, h.Size))
		if err != nil {
			return errors.WithMessage(err, "read the binary")
		}
		if n != h.Size {
			return errors.Newf("the binary has %d bytes of %d", n, h.Size)
		}
		return nil
	}
}

// replace renames fresh over path and keeps the previous file as
// path+OldSuffix. The previous file is linked to a name of its own first,
// so that path is never missing, and the link is renamed to its name
// after the rename of fresh: an earlier previous file is replaced only
// then. Where the file system has no links, the file is renamed to its
// name, and renamed back when the rename of fresh fails.
func replace(path, fresh string) (string, error) {
	dir := filepath.Dir(path)
	old := path + OldSuffix
	keep, err := link(path, dir)
	if noLinks(err) {
		return replaceWithoutLink(path, fresh, old)
	}
	if err != nil {
		return "", errors.WithMessage(err, "keep the executable")
	}
	if err := os.Rename(fresh, path); err != nil {
		_ = os.Remove(keep)
		return "", errors.WithMessage(err, msgReplace)
	}
	defer syncDir(dir)
	if err := os.Rename(keep, old); err != nil {
		// the upgrade is done: the previous one keeps the name of its link
		return keep, nil
	}
	return old, nil
}

// replaceWithoutLink is replace on a file system without links: there is
// a moment without the executable, and an earlier previous file is
// replaced before the rename.
func replaceWithoutLink(path, fresh, old string) (string, error) {
	if err := os.Rename(path, old); err != nil {
		return "", errors.WithMessage(err, "keep the executable")
	}
	defer syncDir(filepath.Dir(path))
	if err := os.Rename(fresh, path); err != nil {
		if back := os.Rename(old, path); back != nil {
			return "", errors.Wrapf(ErrHalfway, "it is %s (%v; %v)", old, err, back)
		}
		return "", errors.WithMessage(err, msgReplace)
	}
	return old, nil
}

// link makes a link to path in dir, under a name an upgrade writes.
func link(path, dir string) (string, error) {
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", errors.WithMessage(err, "name the link")
	}
	name := filepath.Join(dir, strings.Replace(tempPattern, "*", "old-"+hex.EncodeToString(random[:]), 1))
	if err := os.Link(path, name); err != nil {
		return "", errors.WithStack(err)
	}
	return name, nil
}

// noLinks reports an error of a file system that makes no links.
func noLinks(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EXDEV) ||
		errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOSYS)
}

// syncDir writes the entries of a folder to the disk, where the system
// can: the renames survive a power loss. A folder that cannot be synced
// still has them.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

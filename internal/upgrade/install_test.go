package upgrade

import (
	"archive/tar"
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/cockroachdb/errors"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/release"
	"github.com/effective-security/xpkitui/internal/upgrade/upgradetest"
)

// The versions and the platform of the tests.
const (
	oldVersion = "v0.1.33"
	newVersion = "v0.1.40"
	platform   = "linux_amd64"
)

var (
	oldBinary = upgradetest.Binary(oldVersion)
	newBinary = upgradetest.Binary(newVersion)
)

// executable writes the running program of a test: the old binary in a
// folder of its own, with the mode of an executable.
func executable(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "xpkitui")
	require.NoError(t, os.WriteFile(path, oldBinary, 0o755))
	return path
}

// installer returns the installer of path, with the key of s.
func installer(path string, s *upgradetest.Signer) *Installer {
	return &Installer{
		Path:     path,
		Platform: platform,
		Key:      s.Key,
	}
}

// serve starts a GitHub with the latest release tag and its files.
func serve(t *testing.T, tag string, files upgradetest.Files) (*upgradetest.Server, *Client) {
	t.Helper()
	srv := upgradetest.NewServer(t, upgradetest.Options{Tag: tag, Files: files})
	return srv, NewClient(ClientOptions{API: srv.URL})
}

// assertUntouched checks that the executable is the old binary, and that
// the upgrade left nothing next to it.
func assertUntouched(t *testing.T, path string) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, oldBinary, got, "the old binary is in place")
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	assert.Equal(t, []string{"xpkitui"}, names, "nothing is left next to it")
}

func TestUpgrade(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, s, newVersion, newBinary, platform, "darwin_arm64")
	srv, c := serve(t, newVersion, files)
	path := executable(t)
	in := installer(path, s)
	var lines []string
	in.Report = func(line string) { lines = append(lines, line) }

	res, err := in.Upgrade(context.Background(), c, oldVersion)
	require.NoError(t, err)
	assert.Equal(t, &Result{From: oldVersion, To: newVersion, Path: path, Old: path + OldSuffix}, res)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, newBinary, got)
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), "the mode of the executable")
	old, err := os.ReadFile(path + OldSuffix)
	require.NoError(t, err)
	assert.Equal(t, oldBinary, old, "the previous one is kept")
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	assert.Len(t, entries, 2, "the executable and the previous one, nothing else")
	assert.EqualValues(t, 3, srv.Downloads.Load(), "the checksum file, its signature and one archive")
	assert.Equal(t, []string{
		"The latest release is v0.1.40; this is v0.1.33.",
		"The checksum file of v0.1.40 is signed by the key of the releases.",
		"Downloading xpkitui_v0.1.40_linux_amd64.tar.gz.",
		"Checking that the new binary runs here.",
	}, lines)

	// a second upgrade replaces the previous one that was kept
	newer := upgradetest.Release(t, s, "v0.1.41", upgradetest.Binary("v0.1.41"), platform)
	_, c = serve(t, "v0.1.41", newer)
	_, err = in.Upgrade(context.Background(), c, newVersion)
	require.NoError(t, err)
	old, err = os.ReadFile(path + OldSuffix)
	require.NoError(t, err)
	assert.Equal(t, newBinary, old)
}

func TestUpgradeNothingToDo(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, s, newVersion, newBinary, platform)
	srv, c := serve(t, newVersion, files)
	path := executable(t)
	in := installer(path, s)

	_, err := in.Upgrade(context.Background(), c, newVersion)
	assert.ErrorIs(t, err, ErrUpToDate)
	_, err = in.Upgrade(context.Background(), c, "v0.1.41")
	assert.ErrorIs(t, err, ErrOlder, "an upgrade does not go back")
	_, err = in.Upgrade(context.Background(), c, "devel")
	assert.ErrorIs(t, err, ErrNotRelease)
	assert.Zero(t, srv.Downloads.Load(), "nothing is downloaded")
	assertUntouched(t, path)
}

// TestUpgradeRefused checks that every file that does not verify, and a
// download that is cut, leave the old binary and nothing next to it.
func TestUpgradeRefused(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	other := upgradetest.NewSigner(t)
	archive := upgradetest.ArchiveName(newVersion, platform)
	good := func() upgradetest.Files {
		return upgradetest.Release(t, s, newVersion, newBinary, platform)
	}
	resign := func(f upgradetest.Files, signer *upgradetest.Signer, comment string) upgradetest.Files {
		f[release.ChecksumsFile] = upgradetest.Checksums(map[string][]byte{archive: f[archive]})
		f[release.SignatureFile] = signer.Sign(f[release.ChecksumsFile], comment)
		return f
	}
	cases := []struct {
		name  string
		files func() upgradetest.Files
		cut   string
		sizes map[string]int64
		want  error
		text  string
	}{
		{
			name: "tampered archive",
			files: func() upgradetest.Files {
				f := good()
				tampered := append([]byte(nil), f[archive]...)
				tampered[len(tampered)/2] ^= 1
				f[archive] = tampered
				return f
			},
			want: release.ErrDigest,
		},
		{
			name: "tampered checksum file",
			files: func() upgradetest.Files {
				f := good()
				// the digest of another archive, the signature of the
				// first one
				f[release.ChecksumsFile] = upgradetest.Checksums(map[string][]byte{archive: []byte("other")})
				return f
			},
			want: release.ErrBadSignature,
		},
		{
			name:  "signed with another key",
			files: func() upgradetest.Files { return resign(good(), other, "xpkitui "+newVersion) },
			want:  release.ErrOtherKey,
		},
		{
			name:  "an older checksum file, also signed",
			files: func() upgradetest.Files { return resign(good(), s, "xpkitui v0.1.39") },
			want:  ErrWrongRelease,
			text:  `the trusted comment is "xpkitui v0.1.39", not "xpkitui v0.1.40"`,
		},
		{
			name:  "a candidate",
			files: func() upgradetest.Files { return resign(good(), s, "xpkitui v0.1.40 candidate, not a release") },
			want:  ErrWrongRelease,
		},
		{
			name: "no signature",
			files: func() upgradetest.Files {
				f := good()
				delete(f, release.SignatureFile)
				return f
			},
			want: ErrNoArchive,
		},
		{
			name: "no archive of the platform",
			files: func() upgradetest.Files {
				return upgradetest.Release(t, s, newVersion, newBinary, "darwin_arm64")
			},
			want: ErrNoArchive,
			text: `"xpkitui_v0.1.40_linux_amd64.tar.gz"`,
		},
		{
			name:  "a download that is cut",
			files: good,
			cut:   archive,
		},
		{
			name:  "a checksum file that is cut",
			files: good,
			cut:   release.ChecksumsFile,
		},
		{
			name:  "an archive too large",
			files: good,
			sizes: map[string]int64{archive: maxArchive + 1},
			want:  ErrTooLarge,
		},
		{
			name: "no binary in the archive",
			files: func() upgradetest.Files {
				f := good()
				f[archive] = upgradetest.Archive(t, upgradetest.Entry{Name: "xpkitui_v0.1.40_linux_amd64/README.md", Content: []byte("x")})
				return resign(f, s, "xpkitui "+newVersion)
			},
			want: ErrNoBinary,
		},
		{
			name: "the binary is a link",
			files: func() upgradetest.Files {
				f := good()
				f[archive] = upgradetest.Archive(t, upgradetest.Entry{
					Name: "xpkitui_v0.1.40_linux_amd64/xpkitui",
					Type: tar.TypeSymlink,
					Link: "/bin/sh",
				})
				return resign(f, s, "xpkitui "+newVersion)
			},
			want: ErrNoBinary,
		},
		{
			name: "a binary that reports another version",
			files: func() upgradetest.Files {
				return upgradetest.Release(t, s, newVersion, upgradetest.Binary("v0.1.39"), platform)
			},
			want: ErrDoesNotRun,
			text: `it reports "v0.1.39", not v0.1.40`,
		},
		{
			name: "a binary that does not run here",
			files: func() upgradetest.Files {
				return upgradetest.Release(t, s, newVersion, []byte("#!/bin/sh\necho 'libc.so.6: version GLIBC_2.99 not found' >&2\nexit 1\n"), platform)
			},
			want: ErrDoesNotRun,
			text: "GLIBC_2.99",
		},
		{
			name: "not a tar.gz",
			files: func() upgradetest.Files {
				f := good()
				f[archive] = []byte("not an archive")
				return resign(f, s, "xpkitui "+newVersion)
			},
			text: "not a tar.gz",
		},
	}
	for _, cs := range cases {
		srv := upgradetest.NewServer(t, upgradetest.Options{
			Tag:   newVersion,
			Files: cs.files(),
			Cut:   cs.cut,
			Sizes: cs.sizes,
		})
		path := executable(t)
		_, err := installer(path, s).Upgrade(context.Background(), NewClient(ClientOptions{API: srv.URL}), oldVersion)
		require.Error(t, err, cs.name)
		if cs.want != nil {
			assert.ErrorIs(t, err, cs.want, cs.name)
		}
		assert.Contains(t, err.Error(), cs.text, cs.name)
		assertUntouched(t, path)
	}
}

// TestUpgradeMirror downloads the files of the release from another host,
// to which the first one redirects, as GitHub does.
func TestUpgradeMirror(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	srv := upgradetest.NewServer(t, upgradetest.Options{
		Tag:    newVersion,
		Files:  upgradetest.Release(t, s, newVersion, newBinary, platform),
		Mirror: true,
	})
	path := executable(t)
	_, err := installer(path, s).Upgrade(context.Background(), NewClient(ClientOptions{API: srv.URL}), oldVersion)
	require.NoError(t, err)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, newBinary, got)
}

// TestUpgradeStopped stops an upgrade while the archive comes, as ctrl+c
// does: the old binary stays, and nothing is left next to it.
func TestUpgradeStopped(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	stalled := make(chan struct{})
	srv := upgradetest.NewServer(t, upgradetest.Options{
		Tag:     newVersion,
		Files:   upgradetest.Release(t, s, newVersion, newBinary, platform),
		Mirror:  true,
		Stall:   upgradetest.ArchiveName(newVersion, platform),
		Stalled: stalled,
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-stalled
		cancel()
	}()
	path := executable(t)
	_, err := installer(path, s).Upgrade(ctx, NewClient(ClientOptions{API: srv.URL}), oldVersion)
	assert.ErrorIs(t, err, context.Canceled)
	assertUntouched(t, path)
}

// TestUpgradeCancelled checks that a cancelled upgrade, ctrl+c before
// the download, leaves the old binary.
func TestUpgradeCancelled(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	_, c := serve(t, newVersion, upgradetest.Release(t, s, newVersion, newBinary, platform))
	path := executable(t)
	ctx, cancel := context.WithCancel(context.Background())
	in := installer(path, s)
	in.Report = func(line string) {
		if line == "Downloading xpkitui_v0.1.40_linux_amd64.tar.gz." {
			cancel()
		}
	}
	_, err := in.Upgrade(ctx, c, oldVersion)
	assert.ErrorIs(t, err, context.Canceled)
	assertUntouched(t, path)
}

func TestDownloadAddress(t *testing.T) {
	t.Parallel()
	c := NewClient(ClientOptions{API: "https://api.github.com"})
	for _, address := range []string{"http://objects.example/x", "file:///etc/passwd", "ftp://x/y", "/relative", "::"} {
		err := c.download(context.Background(), Asset{Name: "x", URL: address}, nil, maxSmall)
		assert.ErrorContains(t, err, "not an address of HTTPS", address)
	}
}

func TestReplace(t *testing.T) {
	t.Parallel()
	path := executable(t)
	dir := filepath.Dir(path)
	// the new binary is gone: the executable stays, and nothing else
	_, err := replace(path, filepath.Join(dir, "gone"))
	require.Error(t, err)
	assertUntouched(t, path)

	// an earlier previous one is replaced only after the rename
	require.NoError(t, os.WriteFile(path+OldSuffix, []byte("earlier"), 0o755))
	_, err = replace(path, filepath.Join(dir, "gone"))
	require.Error(t, err)
	earlier, err := os.ReadFile(path + OldSuffix)
	require.NoError(t, err)
	assert.Equal(t, "earlier", string(earlier), "a failed upgrade keeps it")
	require.NoError(t, os.Remove(path+OldSuffix))

	// an earlier previous one that cannot be replaced, a folder with a
	// file: the upgrade is done, and the previous one keeps the name of
	// its link
	require.NoError(t, os.Mkdir(path+OldSuffix, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(path+OldSuffix, "x"), nil, 0o600))
	fresh := filepath.Join(dir, "fresh")
	require.NoError(t, os.WriteFile(fresh, newBinary, 0o755))
	old, err := replace(path, fresh)
	require.NoError(t, err)
	assert.Equal(t, dir, filepath.Dir(old))
	assert.Contains(t, filepath.Base(old), ".xpkitui-upgrade-old-")
	got, err := os.ReadFile(old)
	require.NoError(t, err)
	assert.Equal(t, oldBinary, got, "the previous one is still there")
	got, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, newBinary, got)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 3, "the executable, the folder and the previous one")
}

// TestUpgradeReplacedMeanwhile checks that an upgrade does not replace an
// executable that another upgrade replaced while it ran: it would put
// its release over a newer one, and its previous one over the other's.
func TestUpgradeReplacedMeanwhile(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	_, c := serve(t, newVersion, upgradetest.Release(t, s, newVersion, newBinary, platform))
	path := executable(t)
	other := upgradetest.Binary("v0.1.41")
	in := installer(path, s)
	in.Report = func(line string) {
		if line == "Checking that the new binary runs here." {
			// the other upgrade renames its binary over the executable
			fresh := filepath.Join(t.TempDir(), "other")
			require.NoError(t, os.WriteFile(fresh, other, 0o755))
			moved := filepath.Join(filepath.Dir(path), "other")
			require.NoError(t, os.Rename(fresh, moved))
			require.NoError(t, os.Rename(moved, path))
		}
	}
	_, err := in.Upgrade(context.Background(), c, oldVersion)
	assert.ErrorIs(t, err, ErrReplaced)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, other, got, "the other upgrade stays")
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	assert.Len(t, entries, 1, "nothing is left next to it")
}

// TestRunsStopped checks that a run of the new binary that was stopped is
// a stop, not a binary that does not run.
func TestRunsStopped(t *testing.T) {
	t.Parallel()
	path := executable(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := runs(ctx, path, oldVersion)
	assert.ErrorIs(t, err, context.Canceled)
	assert.NotErrorIs(t, err, ErrDoesNotRun)
	assert.NoError(t, runs(context.Background(), path, oldVersion))
}

func TestReplaceWithoutLink(t *testing.T) {
	t.Parallel()
	path := executable(t)
	dir := filepath.Dir(path)
	fresh := filepath.Join(dir, "fresh")
	require.NoError(t, os.WriteFile(fresh, newBinary, 0o755))
	old, err := replaceWithoutLink(path, fresh, path+OldSuffix)
	require.NoError(t, err)
	assert.Equal(t, path+OldSuffix, old)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, newBinary, got)
	got, err = os.ReadFile(old)
	require.NoError(t, err)
	assert.Equal(t, oldBinary, got)

	// the rename of the new binary fails: the executable is moved back
	path = executable(t)
	_, err = replaceWithoutLink(path, filepath.Join(filepath.Dir(path), "gone"), path+OldSuffix)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrHalfway)
	assertUntouched(t, path)

	// the executable cannot be given the name of the previous one: nothing
	// is moved (that it cannot be moved back, ErrHalfway, needs a failure
	// of the file system between two renames, which a test does not make)
	path = executable(t)
	other := filepath.Join(t.TempDir(), "elsewhere", "xpkitui.old")
	_, err = replaceWithoutLink(path, filepath.Join(filepath.Dir(path), "gone"), other)
	require.Error(t, err, "no folder to move it to")
	assert.NotErrorIs(t, err, ErrHalfway, "nothing was moved")
	assert.True(t, noLinks(syscall.EXDEV))
	assert.True(t, noLinks(errors.WithStack(&os.LinkError{Op: "link", Err: syscall.EPERM})))
	assert.False(t, noLinks(syscall.EEXIST))
	assert.False(t, noLinks(nil))
}

func TestNewInstaller(t *testing.T) {
	t.Parallel()
	in, err := NewInstaller()
	require.NoError(t, err)
	exe, err := os.Executable()
	require.NoError(t, err)
	exe, err = filepath.EvalSymlinks(exe)
	require.NoError(t, err)
	assert.Equal(t, exe, in.Path, "the test binary, its links resolved")
	assert.Equal(t, Platform(), in.Platform)
	key, err := release.Key()
	require.NoError(t, err)
	assert.Equal(t, key.ID(), in.Key.ID(), "the key of the releases")
	assert.Equal(t, "xpkitui_v0.1.40_linux_amd64.tar.gz", ArchiveName("v0.1.40", "linux_amd64"))
}

// TestUpgradeManual checks the refusals that leave the install to the
// operator: they name the release, its archive and the executable, and
// nothing is downloaded.
func TestUpgradeManual(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, s, newVersion, newBinary, platform)
	srv, c := serve(t, newVersion, files)
	path := executable(t)
	in := installer(path, s)
	for build, want := range map[string]error{
		"v0.1.41": ErrOlder,
		"devel":   ErrNotRelease,
	} {
		_, err := in.Upgrade(context.Background(), c, build)
		var m *Manual
		require.ErrorAs(t, err, &m, build)
		assert.ErrorIs(t, err, want, build)
		assert.Equal(t, newVersion, m.Release)
		assert.Equal(t, upgradetest.ArchiveName(newVersion, platform), m.Archive)
		assert.Equal(t, "xpkitui_v0.1.40_linux_amd64/xpkitui", m.Binary())
		assert.Equal(t, path, m.Path)
	}
	// the build itself is no refusal
	_, err := in.Upgrade(context.Background(), c, newVersion)
	var m *Manual
	assert.False(t, errors.As(err, &m))
	assert.Zero(t, srv.Downloads.Load(), "nothing is downloaded")
	assertUntouched(t, path)
}

// TestUpgradeReady checks that Ready is asked before anything is
// downloaded, and again just before the rename: its error stops the
// upgrade and leaves the executable and nothing next to it.
func TestUpgradeReady(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, s, newVersion, newBinary, platform)
	refused := errors.New("a session is open")
	for _, refuse := range []int{1, 2} {
		srv, c := serve(t, newVersion, files)
		path := executable(t)
		in := installer(path, s)
		asked := 0
		in.Ready = func() error {
			asked++
			if asked == refuse {
				return refused
			}
			return nil
		}
		_, err := in.Upgrade(context.Background(), c, oldVersion)
		assert.ErrorIs(t, err, refused, refuse)
		assert.Equal(t, refuse, asked)
		if refuse == 1 {
			assert.Zero(t, srv.Downloads.Load(), "nothing is downloaded")
		}
		assertUntouched(t, path)
	}

	// asked twice when the upgrade is done; not when there is nothing to do
	_, c := serve(t, newVersion, files)
	path := executable(t)
	in := installer(path, s)
	asked := 0
	in.Ready = func() error {
		asked++
		return nil
	}
	_, err := in.Upgrade(context.Background(), c, newVersion)
	assert.ErrorIs(t, err, ErrUpToDate)
	assert.Zero(t, asked)
	_, err = in.Upgrade(context.Background(), c, oldVersion)
	require.NoError(t, err)
	assert.Equal(t, 2, asked)
}

package upgrade

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/release"
	"github.com/effective-security/xpkitui/internal/upgrade/upgradetest"
)

// media writes the files of a release to a folder, as they are brought
// on removable media, and returns the folder.
func media(t *testing.T, files upgradetest.Files) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), content, 0o600))
	}
	return dir
}

func TestInstall(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	dir := media(t, upgradetest.Release(t, s, newVersion, newBinary, platform, "darwin_arm64"))
	archive := filepath.Join(dir, upgradetest.ArchiveName(newVersion, platform))
	path := executable(t)
	in := installer(path, s)
	var lines []string
	in.Report = func(line string) { lines = append(lines, line) }

	res, err := in.InstallFrom(context.Background(), oldVersion, archive, filepath.Join(dir, release.ChecksumsFile))
	require.NoError(t, err)
	assert.Equal(t, &Result{From: oldVersion, To: newVersion, Path: path, Old: path + OldSuffix}, res)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, newBinary, got)
	old, err := os.ReadFile(path + OldSuffix)
	require.NoError(t, err)
	assert.Equal(t, oldBinary, old)
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	assert.Len(t, entries, 2, "the executable and the previous one, nothing else")
	assert.Equal(t, []string{
		"The checksum file is of v0.1.40, signed by the key of the releases; this is v0.1.33.",
		"Copying xpkitui_v0.1.40_linux_amd64.tar.gz.",
		"Checking that the new binary runs here.",
	}, lines)
	_, err = os.Stat(archive)
	assert.NoError(t, err, "the files of the media stay")
}

// TestInstallRefused checks that the verification of an upgrade without
// a network is the one of Upgrade: every file that does not verify leaves
// the old binary and nothing next to it.
func TestInstallRefused(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	other := upgradetest.NewSigner(t)
	archive := upgradetest.ArchiveName(newVersion, platform)
	good := func() upgradetest.Files {
		return upgradetest.Release(t, s, newVersion, newBinary, platform)
	}
	resign := func(f upgradetest.Files, signer *upgradetest.Signer, comment string) upgradetest.Files {
		f[release.SignatureFile] = signer.Sign(f[release.ChecksumsFile], comment)
		return f
	}
	cases := []struct {
		name    string
		files   func() upgradetest.Files
		build   string
		archive string
		want    error
		text    string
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
			name:  "a candidate",
			files: func() upgradetest.Files { return resign(good(), s, "xpkitui v0.1.40 candidate, not a release") },
			want:  ErrWrongRelease,
			text:  "names no release",
		},
		{
			name:  "a comment of another program",
			files: func() upgradetest.Files { return resign(good(), s, "other v0.1.40") },
			want:  ErrWrongRelease,
		},
		{
			name:  "the checksum file of an older release, also signed",
			files: func() upgradetest.Files { return resign(good(), s, "xpkitui v0.1.39") },
			want:  ErrOlder,
			build: newVersion,
		},
		{
			name: "the archive of another release, signed for it",
			files: func() upgradetest.Files {
				f := upgradetest.Release(t, s, "v0.1.41", upgradetest.Binary("v0.1.41"), platform)
				// the archive of v0.1.40 among the files of v0.1.41
				f[archive] = good()[archive]
				return f
			},
			archive: archive,
			want:    ErrWrongArchive,
			text:    `"xpkitui_v0.1.40_linux_amd64.tar.gz", not xpkitui_v0.1.41_linux_amd64.tar.gz`,
		},
		{
			name: "the archive of another platform",
			files: func() upgradetest.Files {
				return upgradetest.Release(t, s, newVersion, newBinary, platform, "darwin_arm64")
			},
			archive: upgradetest.ArchiveName(newVersion, "darwin_arm64"),
			want:    ErrWrongArchive,
		},
		{
			name: "no signature",
			files: func() upgradetest.Files {
				f := good()
				delete(f, release.SignatureFile)
				return f
			},
			want: fs.ErrNotExist,
			text: "read the signature",
		},
		{
			name: "no archive",
			files: func() upgradetest.Files {
				f := good()
				delete(f, archive)
				return f
			},
			want: fs.ErrNotExist,
			text: "read the archive",
		},
		{
			name: "a release signed without the archive of the platform",
			files: func() upgradetest.Files {
				f := upgradetest.Release(t, s, newVersion, newBinary, "darwin_arm64")
				f[archive] = good()[archive]
				return f
			},
			want: ErrNoArchive,
			text: "the checksum file of v0.1.40 has no",
		},
		{
			name:  "the latest release",
			files: good,
			build: newVersion,
			want:  ErrUpToDate,
		},
		{
			name:  "a build without a version",
			files: good,
			build: "devel",
			want:  ErrNotRelease,
		},
		{
			name: "a binary that does not run here",
			files: func() upgradetest.Files {
				return upgradetest.Release(t, s, newVersion, []byte("#!/bin/sh\nexit 1\n"), platform)
			},
			want: ErrDoesNotRun,
		},
	}
	for _, cs := range cases {
		dir := media(t, cs.files())
		path := executable(t)
		name := archive
		if cs.archive != "" {
			name = cs.archive
		}
		build := oldVersion
		if cs.build != "" {
			build = cs.build
		}
		_, err := installer(path, s).InstallFrom(context.Background(), build, filepath.Join(dir, name), filepath.Join(dir, release.ChecksumsFile))
		require.Error(t, err, cs.name)
		assert.ErrorIs(t, err, cs.want, cs.name)
		assert.Contains(t, err.Error(), cs.text, cs.name)
		assertUntouched(t, path)
	}
}

func TestInstallFiles(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, s, newVersion, newBinary, platform)
	archive := upgradetest.ArchiveName(newVersion, platform)

	// a checksum file too large to be one
	dir := media(t, files)
	sums := filepath.Join(dir, release.ChecksumsFile)
	require.NoError(t, os.WriteFile(sums, make([]byte, maxSmall+1), 0o600))
	path := executable(t)
	_, err := installer(path, s).InstallFrom(context.Background(), oldVersion, filepath.Join(dir, archive), sums)
	assert.ErrorIs(t, err, ErrTooLarge)
	assertUntouched(t, path)

	// an archive that is a folder
	dir = media(t, upgradetest.Files{
		release.ChecksumsFile: files[release.ChecksumsFile],
		release.SignatureFile: files[release.SignatureFile],
	})
	require.NoError(t, os.Mkdir(filepath.Join(dir, archive), 0o700))
	_, err = installer(path, s).InstallFrom(context.Background(), oldVersion, filepath.Join(dir, archive), filepath.Join(dir, release.ChecksumsFile))
	assert.ErrorContains(t, err, "is not a file")
	assertUntouched(t, path)

	// stopped before the copy
	dir = media(t, files)
	ctx, cancel := context.WithCancel(context.Background())
	in := installer(path, s)
	in.Report = func(line string) {
		if line == "Copying "+archive+"." {
			cancel()
		}
	}
	_, err = in.InstallFrom(ctx, oldVersion, filepath.Join(dir, archive), filepath.Join(dir, release.ChecksumsFile))
	assert.ErrorIs(t, err, context.Canceled)
	assertUntouched(t, path)

	// an archive given by a link of another name: the name of the link is
	// the one checked, and the file it names is the one copied
	dir = media(t, files)
	stored := filepath.Join(dir, "stored.tar.gz")
	require.NoError(t, os.Rename(filepath.Join(dir, archive), stored))
	links := t.TempDir()
	require.NoError(t, os.Symlink(stored, filepath.Join(links, archive)))
	res, err := installer(path, s).InstallFrom(context.Background(), oldVersion, filepath.Join(links, archive), filepath.Join(dir, release.ChecksumsFile))
	require.NoError(t, err)
	assert.Equal(t, newVersion, res.To)
}

// TestCopyStopped checks that a copy stops between two reads when its
// context ends.
func TestCopyStopped(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "archive")
	require.NoError(t, os.WriteFile(path, make([]byte, 1<<20), 0o600))
	ctx, cancel := context.WithCancel(context.Background())
	w := &cancelWriter{cancel: cancel}
	err := copyFile(ctx, path, w)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Positive(t, w.n)
	assert.Less(t, w.n, 1<<20, "the copy stopped after the read that was written")
}

// cancelWriter ends a context at its first write.
type cancelWriter struct {
	cancel context.CancelFunc
	n      int
}

func (w *cancelWriter) Write(p []byte) (int, error) {
	w.cancel()
	w.n += len(p)
	return len(p), nil
}

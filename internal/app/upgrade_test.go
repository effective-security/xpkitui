package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/release"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/upgrade"
	"github.com/effective-security/xpkitui/internal/upgrade/upgradetest"
)

// runUpgradeOf runs xpkitui upgrade as build, on the executable path,
// with the key of s and the GitHub of api.
func runUpgradeOf(t *testing.T, api, build, path string, s *upgradetest.Signer, args ...string) result {
	t.Helper()
	return runUpgradeIn(t, filepath.Join(t.TempDir(), state.FileName), api, build, path, s, args...)
}

// runUpgradeIn is runUpgradeOf with the state file at statePath.
func runUpgradeIn(t *testing.T, statePath, api, build, path string, s *upgradetest.Signer, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	res := result{}
	res.code = run(config{
		args:   append([]string{"xpkitui", "upgrade"}, args...),
		out:    &out,
		errOut: &errOut,
		open: func() (terminal, error) {
			res.opened++
			return terminal{}, nil
		},
		harden:    func() error { return nil },
		statePath: statePath,
		logBase:   t.TempDir(),
		api:       api,
		build:     build,
		installer: func() (*upgrade.Installer, error) {
			return &upgrade.Installer{
				Path:     path,
				Platform: upgrade.Platform(),
				Key:      s.Key,
			}, nil
		},
	})
	res.out, res.errOut = out.String(), errOut.String()
	return res
}

func TestUpgradeCommand(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, s, "v0.1.40", upgradetest.Binary("v0.1.40"), upgrade.Platform())
	srv := upgradetest.NewServer(t, upgradetest.Options{Tag: "v0.1.40", Files: files})
	path := filepath.Join(t.TempDir(), "xpkitui")
	require.NoError(t, os.WriteFile(path, []byte("the old one"), 0o755))

	res := runUpgradeOf(t, srv.URL, "v0.1.33", path, s)
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Empty(t, res.errOut)
	assert.Zero(t, res.opened, "the terminal is not used")
	archive := upgradetest.ArchiveName("v0.1.40", upgrade.Platform())
	assert.Equal(t, "The latest release is v0.1.40; this is v0.1.33.\n"+
		"The checksum file of v0.1.40 is signed by the key of the releases.\n"+
		"Downloading "+archive+".\n"+
		"Checking that the new binary runs here.\n"+
		"xpkitui v0.1.33 was upgraded to v0.1.40: "+path+"\n"+
		"The previous executable is "+path+".old; to go back, rename it to "+path+".\n"+
		"Start xpkitui again to use v0.1.40.\n", res.out)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, upgradetest.Binary("v0.1.40"), got)

	// the same again: nothing to do
	res = runUpgradeOf(t, srv.URL, "v0.1.40", path, s)
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Equal(t, "This is the latest release, v0.1.40: there is nothing to upgrade.\n", res.out)
}

func TestUpgradeCommandRefused(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, s, "v0.1.40", upgradetest.Binary("v0.1.40"), upgrade.Platform())
	// a checksum file of the release, signed with the key of another
	files[release.SignatureFile] = upgradetest.NewSigner(t).Sign(files[release.ChecksumsFile], "xpkitui v0.1.40")
	srv := upgradetest.NewServer(t, upgradetest.Options{Tag: "v0.1.40", Files: files})
	path := filepath.Join(t.TempDir(), "xpkitui")
	require.NoError(t, os.WriteFile(path, []byte("the old one"), 0o755))

	res := runUpgradeOf(t, srv.URL, "v0.1.33", path, s)
	assert.Equal(t, exitError, res.code)
	assert.Contains(t, res.errOut, "xpkitui: upgrade: checksums.txt: the key ")
	assert.Contains(t, res.errOut, "signed with another key\nThe executable was not changed.\n")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "the old one", string(got))
	_, err = os.Stat(path + upgrade.OldSuffix)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestUpgradeCommandOffline(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	dir := t.TempDir()
	for name, content := range upgradetest.Release(t, s, "v0.1.40", upgradetest.Binary("v0.1.40"), upgrade.Platform()) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), content, 0o600))
	}
	archive := upgradetest.ArchiveName("v0.1.40", upgrade.Platform())
	path := filepath.Join(t.TempDir(), "xpkitui")
	require.NoError(t, os.WriteFile(path, []byte("the old one"), 0o755))

	// no network: the API fails the test when it is asked; a state file
	// that cannot be read, which is read for the sessions, is a notice
	broken := filepath.Join(t.TempDir(), state.FileName)
	require.NoError(t, os.WriteFile(broken, []byte("{not yaml"), 0o600))
	files := []string{"--from", filepath.Join(dir, archive), "--checksums", filepath.Join(dir, release.ChecksumsFile)}
	res := runUpgradeIn(t, broken, noAPI(t), "v0.1.33", path, s, files...)
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Contains(t, res.errOut, "xpkitui: The remembered state was not loaded: ")
	assert.Contains(t, res.errOut, "\nxpkitui: the ceremony sessions were not looked at.\n")
	assert.Equal(t, "The checksum file is of v0.1.40, signed by the key of the releases; this is v0.1.33.\n"+
		"Copying "+archive+".\n"+
		"Checking that the new binary runs here.\n"+
		"xpkitui v0.1.33 was upgraded to v0.1.40: "+path+"\n"+
		"The previous executable is "+path+".old; to go back, rename it to "+path+".\n"+
		"Start xpkitui again to use v0.1.40.\n", res.out)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, upgradetest.Binary("v0.1.40"), got)

	// the release of the files is the build
	res = runUpgradeOf(t, noAPI(t), "v0.1.40", path, s, files...)
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Equal(t, "The checksum file is of v0.1.40, signed by the key of the releases; this is v0.1.40.\n"+
		"This is v0.1.40, the release of the files: there is nothing to upgrade.\n", res.out)

	// the two flags go together
	for _, args := range [][]string{
		{"--from", filepath.Join(dir, archive)},
		{"--checksums", filepath.Join(dir, release.ChecksumsFile)},
	} {
		res = runUpgradeOf(t, noAPI(t), "v0.1.33", path, s, args...)
		assert.NotEqual(t, exitOK, res.code, args)
		assert.Contains(t, res.errOut, "--from and --checksums must be used together", args)
	}

	// a file that is not there
	res = runUpgradeOf(t, noAPI(t), "v0.1.33", path, s,
		"--from", filepath.Join(dir, archive), "--checksums", filepath.Join(dir, "gone\x1b[2J.txt"))
	assert.Equal(t, exitError, res.code)
	assert.Contains(t, res.errOut, "no such file or directory\nThe executable was not changed.\n")
	assert.NotContains(t, res.errOut, "\x1b", "a path comes out escaped")
}

// newSession creates a ceremony session in folder, opened by the
// executable of the digest, which is not sealed until the test aborts it;
// the test aborts it at its end otherwise.
func newSession(t *testing.T, folder, name, digest string) *evidence.Session {
	t.Helper()
	s, err := evidence.Create(evidence.Options{
		Folder: folder,
		Type:   evidence.SessionRequest,
		Name:   name,
		Steps:  []string{"root"},
		Plan: []evidence.File{
			{
				Path: "ceremony.yaml",
				Data: []byte("version: 1\n"),
			},
		},
		Tool: evidence.Tool{
			Version: "v0.1.33",
			SHA256:  digest,
		},
		Redactor: &logcapture.Redactor{},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = s.Abort("the end of the test") })
	return s
}

// oldOne is the executable the tests of the refusals replace, and
// oldDigest its digest, which the sessions it opened record.
const oldOne = "the old one"

func oldDigest() string {
	sum := sha256.Sum256([]byte(oldOne))
	return hex.EncodeToString(sum[:])
}

// TestUpgradeSessionOpen checks that the upgrade is refused while a
// ceremony session that the executable opened is not sealed, before
// anything is downloaded: the session of the state file, a recent one, or
// one in the folder of the sessions. A session of another executable,
// which this one cannot resume, is named and is no refusal; nor is an
// open session when there is nothing to upgrade.
func TestUpgradeSessionOpen(t *testing.T) {
	t.Parallel()
	signer := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, signer, "v0.1.40", upgradetest.Binary("v0.1.40"), upgrade.Platform())
	srv := upgradetest.NewServer(t, upgradetest.Options{Tag: "v0.1.40", Files: files})
	media := t.TempDir()
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(media, name), content, 0o600))
	}
	offline := []string{
		"--from", filepath.Join(media, upgradetest.ArchiveName("v0.1.40", upgrade.Platform())),
		"--checksums", filepath.Join(media, release.ChecksumsFile),
	}
	cases := []struct {
		name   string
		record func(store *state.Store, s *evidence.Session)
	}{
		{
			// a folder with an escape sequence in its name
			name: "sessions\x1b[2J",
			record: func(store *state.Store, s *evidence.Session) {
				store.SetFolder(state.KindSession, filepath.Dir(s.Dir()))
			},
		},
		{
			name: "selected",
			record: func(store *state.Store, s *evidence.Session) {
				store.Select(state.KindSession, s.Dir())
			},
		},
		{
			name: "recent",
			record: func(store *state.Store, s *evidence.Session) {
				store.Use(state.KindSession, s.Dir())
				store.Deselect(state.KindSession)
			},
		},
	}
	for _, cs := range cases {
		path := filepath.Join(t.TempDir(), "xpkitui")
		require.NoError(t, os.WriteFile(path, []byte(oldOne), 0o755))
		folder := filepath.Join(t.TempDir(), cs.name)
		require.NoError(t, os.Mkdir(folder, 0o700))
		sealed := newSession(t, folder, "sealed", oldDigest())
		_, err := sealed.Abort("sealed before the upgrade")
		require.NoError(t, err)
		open := newSession(t, folder, "open", oldDigest())

		statePath := filepath.Join(t.TempDir(), state.FileName)
		store := state.New(statePath)
		cs.record(store, open)
		require.NoError(t, store.Save())

		for _, args := range [][]string{nil, offline} {
			res := runUpgradeIn(t, statePath, srv.URL, "v0.1.33", path, signer, args...)
			assert.Equal(t, exitError, res.code, cs.name)
			assert.NotContains(t, res.out, "Downloading", cs.name)
			assert.NotContains(t, res.out, "Copying", cs.name)
			assert.Contains(t, res.errOut, "xpkitui: upgrade: a ceremony session is not sealed: ", cs.name)
			assert.Contains(t, res.errOut, filepath.Base(open.Dir()), cs.name)
			assert.NotContains(t, res.errOut, filepath.Base(sealed.Dir()), "a sealed session is no refusal")
			assert.NotContains(t, res.errOut, "\x1b", "a path comes out escaped")
			assert.Contains(t, res.errOut, "Resume it in the Ceremony workspace (7) and close or abort it, "+
				"then run xpkitui upgrade again.\nThe executable was not changed.\n", cs.name)
		}
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, oldOne, string(got), cs.name)

		// nothing to upgrade is no refusal
		for _, args := range [][]string{nil, offline} {
			res := runUpgradeIn(t, statePath, srv.URL, "v0.1.40", path, signer, args...)
			assert.Equal(t, exitOK, res.code, res.errOut)
			assert.Contains(t, res.out, "there is nothing to upgrade.\n", cs.name)
		}

		// sealed, the session is no refusal
		_, err = open.Abort("sealed before the upgrade")
		require.NoError(t, err)
		res := runUpgradeIn(t, statePath, noAPI(t), "v0.1.33", path, signer, offline...)
		assert.Equal(t, exitOK, res.code, res.errOut)
	}

	// a session of another executable is named, and the upgrade runs
	path := filepath.Join(t.TempDir(), "xpkitui")
	require.NoError(t, os.WriteFile(path, []byte(oldOne), 0o755))
	folder := t.TempDir()
	other := newSession(t, folder, "other", "an-other-digest")
	statePath := filepath.Join(t.TempDir(), state.FileName)
	store := state.New(statePath)
	store.SetFolder(state.KindSession, folder)
	require.NoError(t, store.Save())
	res := runUpgradeIn(t, statePath, noAPI(t), "v0.1.33", path, signer, offline...)
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Equal(t, "xpkitui: a ceremony session opened by another executable is not sealed, which this one cannot resume: "+
		other.Dir()+"\n", res.errOut)
}

// TestUpgradeCommandManual checks that a refusal that leaves the install
// to the operator prints how: the release, its archive, the key, the
// trusted comment, the checks and the executable; from GitHub, or from
// the files of an upgrade without a network.
func TestUpgradeCommandManual(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no archive of a release for this system")
	}
	signer := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, signer, "v0.1.40", upgradetest.Binary("v0.1.40"), upgrade.Platform())
	srv := upgradetest.NewServer(t, upgradetest.Options{Tag: "v0.1.40", Files: files})
	path := filepath.Join(t.TempDir(), "xpkitui")
	require.NoError(t, os.WriteFile(path, []byte(oldOne), 0o755))
	archive := upgradetest.ArchiveName("v0.1.40", upgrade.Platform())
	sha := "sha256sum"
	if runtime.GOOS == "darwin" {
		sha = "shasum -a 256"
	}
	checks := func(sums string) string {
		return "  2. minisign -Vm " + sums + " -P " + signer.Key.String() + "\n" +
			"     The trusted comment it prints must be: xpkitui v0.1.40\n" +
			"     " + sha + " --ignore-missing -c " + sums + "\n" +
			"  3. tar xzf " + archive + "\n" +
			"  4. Put " + strings.TrimSuffix(archive, ".tar.gz") + "/xpkitui in place of " + path + ".\n"
	}
	steps := "  1. Download " + archive + ", checksums.txt and checksums.txt.minisig from https://github.com/effective-security/xpkitui/releases/tag/v0.1.40\n" +
		checks("checksums.txt")

	res := runUpgradeOf(t, srv.URL, "v0.1.41", path, signer)
	assert.Equal(t, exitError, res.code)
	assert.Equal(t, "xpkitui: upgrade: v0.1.40, this is v0.1.41: the release is older than this build\n"+
		"The executable was not changed.\n"+
		"An upgrade does not go back to an older release. To install v0.1.40 in place of this build, do it by hand:\n"+
		steps, res.errOut)

	res = runUpgradeOf(t, srv.URL, "devel", path, signer)
	assert.Equal(t, exitError, res.code)
	assert.Contains(t, res.errOut, "This build has no version of a release: no release can be compared with it. "+
		"To install v0.1.40 in its place, do it by hand:\n"+steps)

	// from the files of an upgrade without a network, of a hostile name
	media := filepath.Join(t.TempDir(), "media\x1b[2J")
	require.NoError(t, os.Mkdir(media, 0o700))
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(media, name), content, 0o600))
	}
	res = runUpgradeOf(t, noAPI(t), "v0.1.41", path, signer,
		"--from", filepath.Join(media, archive), "--checksums", filepath.Join(media, "checksums.txt"))
	assert.Equal(t, exitError, res.code)
	assert.Contains(t, res.errOut, "do it by hand:\n  1. Go to "+filepath.Dir(media)+"/media\\x1b[2J, with "+archive+
		" and checksums.txt.minisig in it.\n"+checks("checksums.txt"))

	if os.Geteuid() != 0 {
		dir := filepath.Dir(path)
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		res = runUpgradeOf(t, srv.URL, "v0.1.33", path, signer)
		assert.Equal(t, exitError, res.code)
		assert.Contains(t, res.errOut, "xpkitui: upgrade: "+dir+" (permission denied): the folder of the executable cannot be written\n")
		assert.Contains(t, res.errOut, "The executable was not changed.\n"+
			"To install v0.1.40 by hand, as a user who can write in "+dir+":\n"+steps)
	}
	// an archive that is not next to the checksum file is copied there
	elsewhere := filepath.Join(t.TempDir(), archive)
	require.NoError(t, os.WriteFile(elsewhere, files[archive], 0o600))
	res = runUpgradeOf(t, noAPI(t), "v0.1.41", path, signer,
		"--from", elsewhere, "--checksums", filepath.Join(media, "checksums.txt"))
	assert.Equal(t, exitError, res.code)
	assert.Contains(t, res.errOut, "do it by hand:\n  1. Copy "+elsewhere+" to "+filepath.Dir(media)+"/media\\x1b[2J as "+archive+
		", next to checksums.txt and checksums.txt.minisig, and go to "+filepath.Dir(media)+"/media\\x1b[2J.\n"+checks("checksums.txt"))

	assert.Zero(t, srv.Downloads.Load(), "nothing is downloaded")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, oldOne, string(got))
}

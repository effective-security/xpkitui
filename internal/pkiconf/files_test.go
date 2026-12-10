package pkiconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// withPIN is a token configuration with a PIN in it, as an operator may
// have written one by hand.
const withPIN = `{"Manufacturer": "old", "Pin": "1234"}`

// mode returns the permissions of a file, of a link itself.
func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	stat, err := os.Lstat(path)
	require.NoError(t, err)
	return stat.Mode().Perm()
}

// content returns what a file has.
func content(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}

// hidden returns the files of a folder that a write makes next to its
// file and removes: none is left by a call that returned.
func hidden(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	return names
}

// TestBackupIsNotForOthers replaces a configuration others could read: the
// copy that is kept of it has no permission the new file does not have,
// and has the content that was replaced.
func TestBackupIsNotForOthers(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	path := write(t, dir, "token.json", withPIN, 0o644)
	require.NoError(t, writeFile(path, []byte("{}"), true))
	assert.Equal(t, withPIN, content(t, path+BackupSuffix))
	assert.Equal(t, FileMode, mode(t, path+BackupSuffix), "the PIN that others could read is kept for the owner")
	assert.Equal(t, FileMode, mode(t, path))
	assert.Equal(t, "{}", content(t, path))

	// the backup of an earlier replacement is replaced
	require.NoError(t, os.Chmod(path, 0o664))
	require.NoError(t, writeFile(path, []byte(`{"n": 2}`), true))
	assert.Equal(t, "{}", content(t, path+BackupSuffix))
	assert.Equal(t, FileMode, mode(t, path+BackupSuffix))
	assert.Empty(t, hidden(t, dir))

	// a file with less than the mode of a configuration keeps what it has
	closed := write(t, dir, "closed.json", withPIN, 0o400)
	require.NoError(t, writeFile(closed, []byte("{}"), true))
	assert.Equal(t, os.FileMode(0o400), mode(t, closed+BackupSuffix))
	assert.Equal(t, withPIN, content(t, closed+BackupSuffix))

	// a file that keeps its mode, as a profile that is edited: the copy
	// has the mode too, and never more than the new file
	profile := write(t, dir, "profile.yaml", "a: 1\n", 0o644)
	require.NoError(t, writeFileMode(profile, []byte("a: 2\n"), true, 0o644))
	assert.Equal(t, os.FileMode(0o644), mode(t, profile+BackupSuffix))
	assert.Equal(t, os.FileMode(0o644), mode(t, profile))
	require.NoError(t, os.Chmod(profile, 0o666))
	require.NoError(t, writeFileMode(profile, []byte("a: 3\n"), true, 0o640))
	assert.Equal(t, os.FileMode(0o640), mode(t, profile+BackupSuffix))
	assert.Equal(t, "a: 2\n", content(t, profile+BackupSuffix))

	// what a symbolic link leads to is not a file of the package: it is
	// as it was, and the place of the link has the new file
	target := write(t, dir, "target.json", withPIN, 0o644)
	link := filepath.Join(dir, "link.json")
	require.NoError(t, os.Symlink(target, link))
	require.NoError(t, writeFile(link, []byte("{}"), true))
	assert.Equal(t, withPIN, content(t, target))
	assert.Equal(t, os.FileMode(0o644), mode(t, target))
	assert.Equal(t, withPIN, content(t, link+BackupSuffix))
	assert.Equal(t, "{}", content(t, link))
	assert.Equal(t, FileMode, mode(t, link))
	assert.Empty(t, hidden(t, dir))
}

// TestBackupOfAPlan is the same for the save of the wizard, which is how
// a configuration with a PIN is replaced.
func TestBackupOfAPlan(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := write(t, dir, "token.json", withPIN, 0o644)
	plan, err := PlanConfig(&NewConfigRequest{
		Token:  TokenSpec{Type: cryptoprov.ProviderTypeInMemory},
		Format: JSON,
		Folder: dir,
		Name:   "token",
		Force:  true,
	}, Options{})
	require.NoError(t, err)
	written, err := plan.Save()
	require.NoError(t, err)
	assert.Equal(t, []string{path}, written)
	assert.Equal(t, withPIN, content(t, path+BackupSuffix))
	assert.Equal(t, FileMode, mode(t, path+BackupSuffix))
	assert.Equal(t, FileMode, mode(t, path))
}

// TestBackupThatCanNotBeKept shows that a file is not replaced when no
// copy of it can be kept: it is as it was, with its mode.
func TestBackupThatCanNotBeKept(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := write(t, dir, "token.json", withPIN, 0o644)

	// a folder is in the place of the backup
	require.NoError(t, os.Mkdir(path+BackupSuffix, 0o700))
	write(t, path+BackupSuffix, "kept", "x", 0o600)
	err := writeFile(path, []byte("{}"), true)
	require.ErrorContains(t, err, "make room for")
	assert.Equal(t, withPIN, content(t, path))
	assert.Equal(t, os.FileMode(0o644), mode(t, path), "a file that is not replaced has its mode")
	assert.Equal(t, "x", content(t, filepath.Join(path+BackupSuffix, "kept")))
	assert.Empty(t, hidden(t, dir))

	// the same in a plan: nothing is written
	plan, err := PlanConfig(&NewConfigRequest{
		Token:  TokenSpec{Type: cryptoprov.ProviderTypeInMemory},
		Format: JSON,
		Folder: dir,
		Name:   "token",
		Force:  true,
	}, Options{})
	require.NoError(t, err)
	written, err := plan.Save()
	require.ErrorContains(t, err, "make room for")
	assert.Empty(t, written)
	assert.Equal(t, withPIN, content(t, path))
	assert.Equal(t, os.FileMode(0o644), mode(t, path))
	assert.Empty(t, hidden(t, dir))
}

// TestStagedFile commits a file and takes it back.
func TestStagedFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// a file that is created is removed
	fresh := filepath.Join(dir, "fresh.yaml")
	s, err := stage(fresh, []byte("new"), false, FileMode)
	require.NoError(t, err)
	_, err = os.Stat(fresh)
	require.ErrorIs(t, err, os.ErrNotExist, "a staged file is not in its place")
	require.NoError(t, s.commit())
	assert.Equal(t, "new", content(t, fresh))
	require.NoError(t, s.rollback())
	_, err = os.Stat(fresh)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Empty(t, hidden(t, dir))

	// so is one that replaces nothing
	s, err = stage(fresh, []byte("new"), true, FileMode)
	require.NoError(t, err)
	require.NoError(t, s.commit())
	require.NoError(t, s.rollback())
	_, err = os.Stat(fresh)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = os.Stat(fresh + BackupSuffix)
	require.ErrorIs(t, err, os.ErrNotExist)

	// Another file that took the place meanwhile is left. A file system
	// may give it the number of the file that was removed (ext4 does, the
	// tmpfs of a temporary folder does not): the staged file is open
	// until it is taken back, so its number is not given away.
	s, err = stage(fresh, []byte("new"), false, FileMode)
	require.NoError(t, err)
	require.NoError(t, s.commit())
	require.NotNil(t, s.held)
	require.NoError(t, os.Remove(fresh))
	write(t, dir, "fresh.yaml", "of another", 0o600)
	other, err := os.Lstat(fresh)
	require.NoError(t, err)
	assert.False(t, os.SameFile(s.info, other), "the file of another has the number of the one that was removed")
	require.NoError(t, s.rollback())
	assert.Equal(t, "of another", content(t, fresh))
	assert.Nil(t, s.held, "a file that is taken back is closed")

	// a file that is replaced has its content, its mode and the backup of
	// an earlier replacement again
	path := write(t, dir, "a.yaml", "one", 0o644)
	write(t, dir, "a.yaml"+BackupSuffix, "zero", 0o600)
	s, err = stage(path, []byte("two"), true, FileMode)
	require.NoError(t, err)
	require.NoError(t, s.commit())
	assert.Equal(t, "two", content(t, path))
	assert.Equal(t, "one", content(t, path+BackupSuffix))
	require.NoError(t, s.rollback())
	assert.Equal(t, "one", content(t, path))
	assert.Equal(t, os.FileMode(0o644), mode(t, path))
	assert.Equal(t, "zero", content(t, path+BackupSuffix))
	assert.Empty(t, hidden(t, dir))

	// after finish nothing is taken back
	s, err = stage(path, []byte("two"), true, FileMode)
	require.NoError(t, err)
	require.NoError(t, s.commit())
	s.finish()
	assert.Nil(t, s.held, "a file that stays is closed")
	require.NoError(t, s.rollback())
	assert.Equal(t, "two", content(t, path))
	assert.Equal(t, "one", content(t, path+BackupSuffix))
	assert.Empty(t, hidden(t, dir))

	// a file that is created where one is: nothing to take back
	s, err = stage(path, []byte("three"), false, FileMode)
	require.NoError(t, err)
	err = s.commit()
	require.ErrorIs(t, err, ErrFileExists)
	require.ErrorIs(t, s.abandon(err), ErrFileExists)
	assert.Equal(t, "two", content(t, path))
	assert.Empty(t, hidden(t, dir))
}

// TestSaveIsAllOrNothing fails the second file of a plan when it is put
// in its place: the first one, which was in its place by then, is taken
// back, so that no crypto configuration is left that does not name the
// token configuration next to it. The test does not run in parallel with
// the others: it fails the rename of the package.
func TestSaveIsAllOrNothing(t *testing.T) {
	const original = "default: first.yaml\n"
	failed := errors.New("no space left on device")
	failing := ""
	rename = func(from, to string) error {
		if to == failing {
			return failed
		}
		return os.Rename(from, to)
	}
	defer func() { rename = os.Rename }()

	plan := func(dir string, force bool) *ConfigPlan {
		write(t, dir, "first.yaml", "manufacturer: inmem\nmodel: first\n", 0o600)
		p, err := PlanConfig(&NewConfigRequest{
			Token:  TokenSpec{Type: cryptoprov.ProviderTypeInMemory},
			Format: JSON,
			Folder: dir,
			Name:   "token",
			Crypto: filepath.Join(dir, "crypto.yaml"),
			Force:  force,
		}, Options{})
		require.NoError(t, err)
		require.Len(t, p.Files, 2)
		require.Empty(t, p.Report.Findings, text(p.Report.Findings))
		return p
	}

	// a token configuration that is new
	dir := t.TempDir()
	crypto := write(t, dir, "crypto.yaml", original, 0o644)
	write(t, dir, "crypto.yaml"+BackupSuffix, "older\n", 0o600)
	token := filepath.Join(dir, "token.json")
	p := plan(dir, false)

	failing = crypto
	written, err := p.Save()
	require.ErrorIs(t, err, failed)
	assert.Empty(t, written)
	_, err = os.Stat(token)
	require.ErrorIs(t, err, os.ErrNotExist, "the token configuration that was created is removed")
	assert.Equal(t, original, content(t, crypto))
	assert.Equal(t, os.FileMode(0o644), mode(t, crypto))
	assert.Equal(t, "older\n", content(t, crypto+BackupSuffix))
	assert.Empty(t, hidden(t, dir))

	// the plan is still good: nothing changed
	failing = ""
	written, err = p.Save()
	require.NoError(t, err)
	assert.Equal(t, []string{token, crypto}, written)
	assert.Equal(t, original, content(t, crypto+BackupSuffix))
	assert.Equal(t, FileMode, mode(t, crypto+BackupSuffix))
	assert.Empty(t, hidden(t, dir))

	// a token configuration that is replaced
	dir = t.TempDir()
	crypto = write(t, dir, "crypto.yaml", original, 0o600)
	token = write(t, dir, "token.json", withPIN, 0o644)
	p = plan(dir, true)

	failing = crypto
	written, err = p.Save()
	require.ErrorIs(t, err, failed)
	assert.Empty(t, written)
	assert.Equal(t, withPIN, content(t, token))
	assert.Equal(t, os.FileMode(0o644), mode(t, token))
	_, err = os.Stat(token + BackupSuffix)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Equal(t, original, content(t, crypto))
	_, err = os.Stat(crypto + BackupSuffix)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Empty(t, hidden(t, dir))

	// the first file fails: the second was never in its place
	failing = token
	_, err = p.Save()
	require.ErrorIs(t, err, failed)
	assert.Equal(t, withPIN, content(t, token))
	assert.Equal(t, original, content(t, crypto))
	assert.Empty(t, hidden(t, dir))
}

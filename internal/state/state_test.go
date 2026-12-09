package state

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultPath(t *testing.T) {
	// every variable a system finds the directory with: macOS looks at
	// HOME only, and would name the folder of the user that runs the test
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("AppData", dir)
	configDir, err := os.UserConfigDir()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(configDir, dir), "%s is not under %s", configDir, dir)

	path, err := DefaultPath()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(configDir, "xpkitui", "state.yaml"), path)

	// no configuration directory
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	t.Setenv("AppData", "")
	if _, err := os.UserConfigDir(); err != nil {
		_, err = DefaultPath()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no configuration directory")
	}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "sub", FileName)

	s, err := Load(path)
	require.NoError(t, err, "a missing file is an empty state")
	assert.Equal(t, path, s.Path())
	assert.Empty(t, s.Selected(KindCrypto))
	assert.Empty(t, s.Recent(KindCrypto))

	s.Select(KindCrypto, "/etc/pki/crypto.yaml")
	s.Select(KindCAConfig, "/etc/pki/ca-config.yaml")
	s.Use(KindCertificate, "/tmp/out/root.pem")
	s.SetFolder(KindOutput, "/tmp/out")
	s.SetChoice(ChoiceProfile, "ROOT")
	s.SetSettings(Settings{LogLevel: "debug", ASCII: true, HTTPTimeout: 5, Proxy: "proxy:3128"})
	require.NoError(t, s.Save())

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	info, err = os.Stat(filepath.Dir(path))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	s, err = Load(path)
	require.NoError(t, err)
	assert.Equal(t, "/etc/pki/crypto.yaml", s.Selected(KindCrypto))
	assert.Equal(t, "/etc/pki/ca-config.yaml", s.Selected(KindCAConfig))
	assert.Equal(t, []string{"/etc/pki/crypto.yaml"}, s.Recent(KindCrypto))
	assert.Equal(t, "/etc/pki", s.Folder(KindCrypto))
	assert.Empty(t, s.Selected(KindCertificate), "a used file is not the file in use")
	assert.Equal(t, []string{"/tmp/out/root.pem"}, s.Recent(KindCertificate))
	assert.Equal(t, "/tmp/out", s.Folder(KindOutput))
	assert.Equal(t, "ROOT", s.Choice(ChoiceProfile))
	assert.Equal(t, Settings{LogLevel: "debug", ASCII: true, HTTPTimeout: 5, Proxy: "proxy:3128"}, s.Settings())

	// a second save replaces the file and leaves no temporary file
	s.Deselect(KindCAConfig)
	require.NoError(t, s.Save())
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	s, err = Load(path)
	require.NoError(t, err)
	assert.Empty(t, s.Selected(KindCAConfig))
	assert.Equal(t, []string{"/etc/pki/ca-config.yaml"}, s.Recent(KindCAConfig))
}

func TestRecent(t *testing.T) {
	t.Parallel()
	s := New("")
	for i := range MaxRecent + 3 {
		s.Use(KindCSRProfile, fmt.Sprintf("/p/%d.yaml", i))
	}
	recent := s.Recent(KindCSRProfile)
	require.Len(t, recent, MaxRecent)
	assert.Equal(t, "/p/12.yaml", recent[0], "the most recent is first")
	assert.Equal(t, "/p/3.yaml", recent[MaxRecent-1])

	// a file used again moves to the front and is listed once
	s.Use(KindCSRProfile, "/p/5.yaml")
	recent = s.Recent(KindCSRProfile)
	require.Len(t, recent, MaxRecent)
	assert.Equal(t, "/p/5.yaml", recent[0])
	assert.Equal(t, "/p/12.yaml", recent[1])

	// the returned list is a copy
	recent[0] = "changed"
	assert.Equal(t, "/p/5.yaml", s.Recent(KindCSRProfile)[0])

	s.Use(KindCSRProfile, "")
	assert.Equal(t, "/p/5.yaml", s.Recent(KindCSRProfile)[0], "an empty path is not remembered")
}

func TestLoadErrors(t *testing.T) {
	t.Parallel()
	tcases := []struct {
		name    string
		content string
		exp     string
	}{
		{"not yaml", "version: [", "state file"},
		{"other version", "version: 2\n", "unsupported version 2"},
		{"unknown field", "version: 1\npin: 1234\n", "field pin not found"},
		{"unknown selected kind", "version: 1\nselected:\n  pin: 1234\n", `unknown kind "pin"`},
		{"unknown recent kind", "version: 1\nrecent:\n  pin: [a]\n", `unknown kind "pin"`},
		{"unknown folder kind", "version: 1\nfolders:\n  pin: /a\n", `unknown kind "pin"`},
		{"unknown choice", "version: 1\nchoices:\n  pin: 1234\n", `unknown choice "pin"`},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), FileName)
			require.NoError(t, os.WriteFile(path, []byte(tc.content), 0o600))

			s, err := Load(path)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.exp)
			// the store is empty and usable
			require.NotNil(t, s)
			assert.Empty(t, s.Selected(KindCrypto))
			s.Select(KindCrypto, "/a/b.yaml")
			require.NoError(t, s.Save())
			s, err = Load(path)
			require.NoError(t, err)
			assert.Equal(t, "/a/b.yaml", s.Selected(KindCrypto))
		})
	}

	t.Run("unreadable", func(t *testing.T) {
		t.Parallel()
		// a directory in the place of the file
		path := t.TempDir()
		s, err := Load(path)
		require.Error(t, err)
		require.NotNil(t, s)
	})

	t.Run("empty file", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), FileName)
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		_, err := Load(path)
		require.Error(t, err, "an empty file has no version")
	})
}

func TestSaveErrors(t *testing.T) {
	t.Parallel()

	t.Run("no path", func(t *testing.T) {
		t.Parallel()
		s, err := Load("")
		require.NoError(t, err)
		s.Select(KindPlan, "/plans/ceremony.yaml")
		require.NoError(t, s.Save())
		require.NoError(t, s.Forget())
		assert.Empty(t, s.Selected(KindPlan))
	})

	t.Run("directory is a file", func(t *testing.T) {
		t.Parallel()
		blocker := filepath.Join(t.TempDir(), "blocker")
		require.NoError(t, os.WriteFile(blocker, nil, 0o600))
		s := New(filepath.Join(blocker, FileName))
		s.Select(KindPlan, "/plans/ceremony.yaml")
		require.Error(t, s.Save())
		// the state of the run is kept
		assert.Equal(t, "/plans/ceremony.yaml", s.Selected(KindPlan))
	})

	t.Run("directory is read-only", func(t *testing.T) {
		t.Parallel()
		if os.Geteuid() == 0 {
			t.Skip("root writes to a read-only directory")
		}
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o500))
		s := New(filepath.Join(dir, FileName))
		s.Select(KindPlan, "/plans/ceremony.yaml")
		err := s.Save()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "create state file")
	})

	t.Run("target is a directory", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target := filepath.Join(dir, FileName)
		require.NoError(t, os.Mkdir(target, 0o700))
		s := New(target)
		s.Select(KindPlan, "/plans/ceremony.yaml")
		err := s.Save()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "write state")
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Len(t, entries, 1, "the temporary file is removed")
	})
}

// TestSaveNothing checks that a Store that remembers nothing leaves no
// file, and that saves which run in another order than the changes were
// made leave the last state.
func TestSaveNothing(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "sub", FileName)
	s := New(path)
	require.NoError(t, s.Save(), "nothing to save, and no file to delete")
	_, err := os.Stat(filepath.Dir(path))
	require.ErrorIs(t, err, os.ErrNotExist, "no directory is made for nothing")

	s.SetSettings(Settings{ASCII: true})
	require.NoError(t, s.Save())
	_, err = os.Stat(path)
	require.NoError(t, err)

	// the setting is taken back: nothing is left to remember
	s.SetSettings(Settings{})
	require.NoError(t, s.Save())
	_, err = os.Stat(path)
	require.ErrorIs(t, err, os.ErrNotExist)

	// Clear touches no file; the save after it deletes the file
	s.Select(KindCrypto, "/a/crypto.yaml")
	s.SetFolder(KindCrypto, "/a")
	s.SetChoice(ChoiceKeyAlgo, "ML-DSA")
	require.NoError(t, s.Save())
	s.Clear()
	assert.Empty(t, s.Selected(KindCrypto))
	assert.Empty(t, s.Folder(KindCrypto))
	assert.Empty(t, s.Choice(ChoiceKeyAlgo))
	_, err = os.Stat(path)
	require.NoError(t, err)
	// the save that was asked for before the Clear runs after it: it
	// writes what the Store has now
	require.NoError(t, s.Save())
	_, err = os.Stat(path)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, s.Save(), "deleting twice is not an error")

	// what is remembered after it is saved again
	s.Use(KindPlan, "/plans/ceremony.yaml")
	require.NoError(t, s.Save())
	loaded, err := Load(path)
	require.NoError(t, err)
	assert.Equal(t, []string{"/plans/ceremony.yaml"}, loaded.Recent(KindPlan))

	// a file that cannot be deleted
	dir := filepath.Join(t.TempDir(), FileName)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o700))
	err = New(dir).Save()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "delete state")
}

func TestForget(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), FileName)
	s := New(path)
	s.Select(KindCrypto, "/a/crypto.yaml")
	s.SetChoice(ChoiceKeyAlgo, "ML-DSA")
	require.NoError(t, s.Save())

	require.NoError(t, s.Forget())
	assert.Empty(t, s.Selected(KindCrypto))
	assert.Empty(t, s.Recent(KindCrypto))
	assert.Empty(t, s.Choice(ChoiceKeyAlgo))
	_, err := os.Stat(path)
	require.ErrorIs(t, err, os.ErrNotExist)

	require.NoError(t, s.Forget(), "forgetting twice is not an error")

	// a file that cannot be removed
	dir := filepath.Join(t.TempDir(), FileName)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o700))
	require.Error(t, New(dir).Forget())
}

func TestKinds(t *testing.T) {
	t.Parallel()
	all := Kinds()
	assert.Contains(t, all, KindCrypto)
	all[0] = "changed"
	assert.NotEqual(t, Kind("changed"), Kinds()[0])
}

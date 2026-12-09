package logcapture

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenRun(t *testing.T) {
	t.Parallel()
	base := filepath.Join(t.TempDir(), "xpkitui", "logs")
	now := time.Date(2026, 12, 8, 17, 3, 55, 0, time.FixedZone("PST", -8*3600))

	run, err := OpenRun(base, now, 4242)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(base, "20261209T010355Z-4242"), run.Dir, "the name has the time in UTC")

	stat, err := os.Stat(run.Dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), stat.Mode().Perm())
	for _, name := range []string{LogFile, StdoutFile, StderrFile} {
		stat, err := os.Stat(filepath.Join(run.Dir, name))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), stat.Mode().Perm(), name)
	}

	_, err = run.Log.WriteString("a line\n")
	require.NoError(t, err)
	require.NoError(t, run.Close())
	content, err := os.ReadFile(filepath.Join(run.Dir, LogFile))
	require.NoError(t, err)
	assert.Equal(t, "a line\n", string(content))
	require.Error(t, run.Close(), "the files are closed")

	// the directory of a run is never used twice
	_, err = OpenRun(base, now, 4242)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "20261209T010355Z-4242")
}

func TestOpenRunErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))

	_, err := OpenRun(filepath.Join(blocker, "logs"), time.Now(), 1)
	require.Error(t, err)

	// a file of the run that is there already
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	base := filepath.Join(dir, "logs")
	run, err := OpenRun(base, now, 7)
	require.NoError(t, err)
	require.NoError(t, run.Close())
	require.NoError(t, os.Rename(run.Dir, filepath.Join(base, "kept")))
	require.NoError(t, os.Mkdir(run.Dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(run.Dir, 0o700) })
	if os.Geteuid() != 0 {
		require.NoError(t, os.Remove(run.Dir))
		require.NoError(t, os.Chmod(base, 0o500))
		t.Cleanup(func() { _ = os.Chmod(base, 0o700) })
		_, err = OpenRun(base, now, 7)
		require.Error(t, err, "the directory cannot be created")
	}

	assert.NoError(t, (&Run{}).Close(), "a run without files")
}

func TestOpenRunFileError(t *testing.T) {
	t.Parallel()
	// the directory of the run cannot take a file: the open fails as a
	// whole and leaves no open file
	base := t.TempDir()
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	name := filepath.Join(base, "20261208T000000Z-9")
	// a link in place of the directory is not followed by Mkdir
	require.NoError(t, os.Symlink(filepath.Join(base, "nowhere"), name))
	_, err := OpenRun(base, now, 9)
	require.Error(t, err)
}

func TestPrune(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	var runs []string
	for day := 1; day <= 12; day++ {
		run, err := OpenRun(base, time.Date(2026, 11, day, 10, 0, 0, 0, time.UTC), 100-day)
		require.NoError(t, err)
		require.NoError(t, run.Close())
		runs = append(runs, filepath.Base(run.Dir))
	}
	// what is not the directory of a run stays
	require.NoError(t, os.Mkdir(filepath.Join(base, "keep-me"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(base, "20200101T000000Z-1"), []byte("a file with the name of a run"), 0o600))

	require.NoError(t, Prune(base, KeepRuns))
	list, err := os.ReadDir(base)
	require.NoError(t, err)
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	want := append([]string{"20200101T000000Z-1"}, runs[2:]...)
	want = append(want, "keep-me")
	assert.Equal(t, want, names, "the two oldest runs are gone")

	require.NoError(t, Prune(base, KeepRuns), "nothing to remove")
	require.NoError(t, Prune(base, 100))
	require.Error(t, Prune(filepath.Join(base, "missing"), KeepRuns))
}

func TestDefaultBase(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", cache)
	base, err := DefaultBase()
	require.NoError(t, err)
	userCache, err := os.UserCacheDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(userCache, "xpkitui", "logs"), base)

	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", "")
	if _, err := os.UserCacheDir(); err != nil {
		_, err = DefaultBase()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "find the cache directory")
	}
}

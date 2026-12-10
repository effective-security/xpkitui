package provider

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHeldModule reads a module through the file that is held open: the
// name of the open file, and the copy that stands in for it where a system
// has no such name.
func TestHeldModule(t *testing.T) {
	t.Parallel()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	path := filepath.Join(dir, moduleName)
	require.NoError(t, os.WriteFile(path, []byte(moduleBody), 0o600))

	held, err := holdModule(path)
	require.NoError(t, err)
	defer held.release()
	described, err := describeModule(path)
	require.NoError(t, err)
	assert.Equal(t, *described, held.Module)
	require.NoError(t, held.unchanged())

	// the path leads to another file from here on
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.WriteFile(path, []byte("another module"), 0o600))

	if runtime.GOOS == linuxOS {
		name, ok := held.openName()
		require.True(t, ok)
		data, err := os.ReadFile(name)
		require.NoError(t, err)
		assert.Equal(t, moduleBody, string(data))
		load, done, err := held.loadPath()
		require.NoError(t, err)
		assert.Equal(t, name, load, "nothing is copied where the open file has a name")
		done()
	}

	// the copy: the file that is held, for the user alone, under the name
	// of the module
	copied, done, err := held.privateCopy()
	require.NoError(t, err)
	assert.Equal(t, moduleName, filepath.Base(copied))
	data, err := os.ReadFile(copied)
	require.NoError(t, err)
	assert.Equal(t, moduleBody, string(data))
	stat, err := os.Stat(copied)
	require.NoError(t, err)
	assert.Equal(t, copyMode, stat.Mode().Perm())
	folder, err := os.Stat(filepath.Dir(copied))
	require.NoError(t, err)
	assert.Zero(t, folder.Mode().Perm()&0o077, "nobody else enters the folder of the copy")
	done()
	_, err = os.Stat(filepath.Dir(copied))
	require.ErrorIs(t, err, os.ErrNotExist, "the copy is removed after the load")
	require.NoError(t, held.unchanged(), "reading the file does not change it")

	// a file that is written into after it was described is not copied.
	// Its name is of this run, so that the copies of no other are counted
	name := filepath.Base(dir) + "-written.so"
	written := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(written, []byte(moduleBody), 0o600))
	changed, err := holdModule(written)
	require.NoError(t, err)
	defer changed.release()
	require.NoError(t, os.WriteFile(written, []byte("another module"), 0o600))
	_, _, err = changed.privateCopy()
	require.ErrorIs(t, err, ErrModuleChanged)
	require.ErrorIs(t, changed.unchanged(), ErrModuleChanged)
	entries, err := filepath.Glob(filepath.Join(os.TempDir(), copyFolder, name))
	require.NoError(t, err)
	assert.Empty(t, entries, "a copy that is refused is removed")

	// what is no file of a module
	_, err = holdModule(moduleName)
	require.ErrorIs(t, err, ErrModulePath)
	_, err = holdModule(dir)
	require.ErrorContains(t, err, "not a regular file")
}

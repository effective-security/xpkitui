//go:build unix

package testenv

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lockWait is how long a lock that is held keeps another from being taken
// in the test: long enough for a lock that is free to be taken.
const lockWait = 200 * time.Millisecond

// TestLockFile checks that a second lock of the file waits for the first,
// in one process as across processes, and is taken when the first is
// given back.
func TestLockFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), softHSMLockName)
	unlock, err := lockFile(path)
	require.NoError(t, err)

	taken := make(chan func())
	go func() {
		second, err := lockFile(path)
		assert.NoError(t, err)
		taken <- second
	}()
	select {
	case <-taken:
		t.Fatal("the second lock was taken while the first was held")
	case <-time.After(lockWait):
	}
	unlock()
	select {
	case second := <-taken:
		second()
	case <-time.After(10 * time.Second):
		t.Fatal("the second lock was not taken when the first was given back")
	}

	_, err = lockFile(filepath.Join(t.TempDir(), "missing", softHSMLockName))
	require.Error(t, err)
}

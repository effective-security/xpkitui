//go:build linux || darwin

package filekind

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSpecialFile checks that a pipe is not opened: reading one would wait
// for a writer that never comes.
func TestSpecialFile(t *testing.T) {
	t.Parallel()
	fifo := filepath.Join(t.TempDir(), "pipe")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))

	done := make(chan Info, 1)
	go func() { done <- Describe(fifo) }()
	select {
	case info := <-done:
		assert.Equal(t, Info{Summary: "not a regular file"}, info)
	case <-time.After(5 * time.Second):
		t.Fatal("Describe waits on a pipe")
	}

	assert.Equal(t, Info{Summary: "not a regular file"}, Describe("/dev/null"))
}

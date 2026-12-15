//go:build unix

package evidence

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLookFIFO checks that a transcript that is a FIFO is refused at once:
// a read would wait for a writer that never comes.
func TestLookFIFO(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	dir := filepath.Join(folder, "request-fifo")
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, TranscriptFile), 0o600))

	_, err := Look(dir)
	assert.ErrorContains(t, err, "transcript.jsonl is not a file")
	list, broken, err := LookAll(folder)
	require.NoError(t, err)
	assert.Empty(t, list)
	assert.Contains(t, broken, dir)
}

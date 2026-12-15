package evidence

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLook reads a session as it goes on, when its last line is torn, and
// once it is aborted; LookAll lists the sessions of a folder and leaves out
// what is none.
func TestLook(t *testing.T) {
	t.Parallel()
	opts := options(t, "root", "l1_ca")
	s := create(t, opts)
	rootStep(t, s)

	g, err := Look(s.Dir())
	require.NoError(t, err)
	assert.Equal(t, SessionRequest, g.Type)
	assert.Equal(t, opts.Name, g.Name)
	assert.Equal(t, []string{"root", "l1_ca"}, g.Steps)
	assert.Equal(t, []string{"root"}, g.Done)
	assert.Equal(t, TypeStepFinish, g.Last.Type)
	assert.Empty(t, g.Ended)
	assert.False(t, g.Sealed)
	assert.False(t, g.Torn)
	assert.False(t, g.Opened.IsZero())
	assert.Equal(t, opts.Tool, g.Tool, "the program that opened it, which alone resumes it")

	// a line that was not written whole is not a record
	f, err := os.OpenFile(s.Path(TranscriptFile), os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = f.WriteString(`{"seq":`)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	g, err = Look(s.Dir())
	require.NoError(t, err)
	assert.True(t, g.Torn)
	assert.Equal(t, TypeStepFinish, g.Last.Type)

	// a broken chain is an error
	broken := filepath.Join(t.TempDir(), "broken")
	require.NoError(t, os.Mkdir(broken, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(broken, TranscriptFile), []byte("{}\n"), 0o600))
	_, err = Look(broken)
	require.ErrorIs(t, err, ErrBroken)

	other := create(t, options(t, "root"))
	_, err = other.Abort("the test is over")
	require.NoError(t, err)
	g, err = Look(other.Dir())
	require.NoError(t, err)
	assert.Equal(t, OutcomeAborted, g.Ended)
	assert.True(t, g.Sealed)

	// the folder of the sessions of the test
	folder := filepath.Dir(s.Dir())
	require.NoError(t, os.Mkdir(filepath.Join(folder, "not-a-session"), 0o700))
	list, errs, err := LookAll(folder)
	require.NoError(t, err)
	dirs := []string{}
	for _, g := range list {
		dirs = append(dirs, g.Dir)
	}
	assert.Contains(t, dirs, s.Dir())
	assert.NotContains(t, dirs, filepath.Join(folder, "not-a-session"))
	assert.Empty(t, errs)
	_, _, err = LookAll(filepath.Join(folder, "none"))
	require.Error(t, err)
}

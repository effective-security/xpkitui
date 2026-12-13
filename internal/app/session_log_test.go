package app

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTee writes a line to the file of the run and to the log of the
// session that is attached.
func TestTee(t *testing.T) {
	t.Parallel()
	var run, session bytes.Buffer
	tw := &tee{run: &run}
	_, err := tw.Write([]byte("one\n"))
	require.NoError(t, err)
	tw.set(&session)
	_, err = tw.Write([]byte("two\n"))
	require.NoError(t, err)
	tw.set(nil)
	_, err = tw.Write([]byte("three\n"))
	require.NoError(t, err)
	assert.Equal(t, "one\ntwo\nthree\n", run.String())
	assert.Equal(t, "two\n", session.String())

	// without a file of the run the session still gets its lines
	memory := &tee{}
	memory.set(&session)
	n, err := memory.Write([]byte("four\n"))
	require.NoError(t, err)
	assert.Equal(t, len("four\n"), n)
	assert.Equal(t, "two\nfour\n", session.String())
}

// TestAttachSessions attaches one session at a time: a second one detaches
// the first, a detach is done once, and close detaches what is attached.
// The streams are not redirected here (TestSessionLogStreams).
func TestAttachSessions(t *testing.T) {
	t.Parallel()
	var run, first, second bytes.Buffer
	s := &sessionLog{tee: &tee{run: &run}}
	write := func(text string) {
		_, err := s.tee.Write([]byte(text + "\n"))
		require.NoError(t, err)
	}

	detachFirst, err := s.attach(&first, nil, nil)
	require.NoError(t, err)
	write("a")
	detachSecond, err := s.attach(&second, nil, nil)
	require.NoError(t, err)
	write("b")
	// the first detach is late: the second session stays attached
	detachFirst()
	write("c")
	detachSecond()
	detachSecond()
	write("d")
	assert.Equal(t, "a\n", first.String())
	assert.Equal(t, "b\nc\n", second.String())
	assert.Nil(t, s.detach)

	_, err = s.attach(&first, nil, nil)
	require.NoError(t, err)
	s.close()
	write("e")
	assert.Equal(t, "a\n", first.String())
	assert.Equal(t, "a\nb\nc\nd\ne\n", run.String())
	s.close()

	// an operation that ends after the program attaches nothing
	detach, err := s.attach(&second, nil, nil)
	require.Error(t, err)
	write("f")
	detach()
	assert.Equal(t, "b\nc\n", second.String())
	assert.Nil(t, s.detach)
}

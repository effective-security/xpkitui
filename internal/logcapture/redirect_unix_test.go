//go:build linux || darwin

package logcapture

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// childEnv names the file the test binary redirects file descriptor 2 to,
// when it runs as the child of TestRedirectStderr.
const childEnv = "XPKITUI_LOGCAPTURE_CHILD"

func TestMain(m *testing.M) {
	if path := os.Getenv(childEnv); path != "" {
		os.Exit(child(path))
	}
	os.Exit(m.Run())
}

// child writes to file descriptor 2 in the three ways a process does,
// while the descriptor is redirected, and once more after the restore.
func child(path string) int {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 3
	}
	restore, err := Redirect(2, file)
	if err != nil {
		return 4
	}
	// as a library in C does
	if _, err := unix.Write(2, []byte("written to file descriptor 2\n")); err != nil {
		return 5
	}
	// as Go code does
	fmt.Fprintln(os.Stderr, "written to os.Stderr")
	// as the runtime does
	println("written by the runtime")
	if err := restore(); err != nil {
		return 6
	}
	if _, err := unix.Write(2, []byte("after the restore\n")); err != nil {
		return 7
	}
	return 0
}

// TestRedirectStderr runs the test binary again as a child that redirects
// its file descriptor 2: the test itself keeps its own.
func TestRedirectStderr(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), StderrFile)
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), childEnv+"="+path)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Run(), stderr.String())

	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "written to file descriptor 2\nwritten to os.Stderr\nwritten by the runtime\n", string(content))
	assert.Equal(t, "after the restore\n", stderr.String(), "nothing reached the stream while it was redirected")
}

func TestRedirect(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stream, err := os.Create(filepath.Join(dir, "stream"))
	require.NoError(t, err)
	defer func() { _ = stream.Close() }()
	file, err := os.Create(filepath.Join(dir, "file"))
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	fd := int(stream.Fd())

	write := func(text string) {
		t.Helper()
		_, err := unix.Write(fd, []byte(text))
		require.NoError(t, err)
	}
	read := func(name string) string {
		t.Helper()
		content, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		return string(content)
	}

	write("before\n")
	restore, err := Redirect(fd, file)
	require.NoError(t, err)
	write("redirected\n")
	require.NoError(t, restore())
	write("after\n")
	require.NoError(t, restore(), "a second restore does nothing")
	write("after the second restore\n")

	assert.Equal(t, "redirected\n", read("file"))
	assert.Equal(t, "before\nafter\nafter the second restore\n", read("stream"))
}

func TestRedirectErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file, err := os.Create(filepath.Join(dir, "file"))
	require.NoError(t, err)

	_, err = Redirect(-1, file)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "keep file descriptor -1")

	// a file that is closed cannot take the stream
	stream, err := os.Create(filepath.Join(dir, "stream"))
	require.NoError(t, err)
	defer func() { _ = stream.Close() }()
	require.NoError(t, file.Close())
	_, err = Redirect(int(stream.Fd()), file)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "redirect file descriptor")
	_, err = stream.WriteString("the stream is as it was\n")
	require.NoError(t, err)
}

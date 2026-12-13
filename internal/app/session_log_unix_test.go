//go:build linux || darwin

package app

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/effective-security/xlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/effective-security/xpkitui/internal/logcapture"
)

// The files of the session of the child, and what it writes.
const (
	sessionLogFile    = "session.log"
	sessionStdoutFile = "session.stdout"
	sessionStderrFile = "session.stderr"
	inSession         = "in the session"
	afterSession      = "after the session"
)

// sessionChild starts the log of a run with its streams redirected,
// attaches a session, and writes to the log and to both streams while the
// session is attached and after.
func sessionChild(dir string) int {
	log, notices := startLog(config{logBase: filepath.Join(dir, "logs"), redirect: true}, "info")
	if len(notices) > 0 {
		return 2
	}
	defer log.stop()
	var files []*os.File
	for _, name := range []string{sessionLogFile, sessionStdoutFile, sessionStderrFile} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err != nil {
			return 3
		}
		defer f.Close()
		files = append(files, f)
	}
	detach, err := log.sessions.attach(files[0], files[1], files[2])
	if err != nil {
		return 4
	}
	write := func(text string) {
		logger.KV(xlog.NOTICE, "status", text)
		fmt.Println(text)
		// as a library in C does
		_, _ = unix.Write(stderrFD, []byte(text+"\n"))
	}
	write(inSession)
	detach()
	// a second detach changes nothing
	detach()
	write(afterSession)
	return 0
}

// TestSessionLogStreams runs a child that attaches a session: what is
// logged and printed while it is attached is in the files of the session,
// and in the log of the run; what comes after is in the files of the run
// only.
func TestSessionLogStreams(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), childEnv+"="+dir, childSessionEnv+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), stderr.String())
	assert.Empty(t, stdout.String())
	assert.Empty(t, stderr.String())

	read := func(name string) string {
		data, err := os.ReadFile(name)
		require.NoError(t, err)
		return string(data)
	}
	run := runDir(t, filepath.Join(dir, "logs"))
	for _, name := range []string{sessionLogFile, sessionStdoutFile, sessionStderrFile} {
		text := read(filepath.Join(dir, name))
		assert.Contains(t, text, inSession, name)
		assert.NotContains(t, text, afterSession, name)
	}
	for _, name := range []string{logcapture.StdoutFile, logcapture.StderrFile} {
		text := read(filepath.Join(run, name))
		assert.NotContains(t, text, inSession, name)
		assert.Contains(t, text, afterSession, name)
	}
	log := read(filepath.Join(run, logcapture.LogFile))
	assert.Contains(t, log, inSession, "the log of the run has every line")
	assert.Contains(t, log, afterSession)
}

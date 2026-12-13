package app

import (
	"io"
	"os"
	"slices"
	"sync"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/logcapture"
)

// tee is what the capture of the log writes to: the file of the log of the
// run, and the log of the ceremony session that is open. A session's log
// gets every line from its opening on (ceremony.md, section 7, "The xpki
// log").
type tee struct {
	mu sync.Mutex
	// run is the file of the run; nil when the log is kept in memory only.
	run io.Writer
	// session is the log of the open session; nil when none is open.
	session io.Writer
}

// Write writes a line of the capture, redacted already, to both. The error
// is the one of the file of the run: the log of a session does not fail
// (evidence.Session.Log), and says so itself when it cannot be written.
func (t *tee) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session != nil {
		_, _ = t.session.Write(p)
	}
	if t.run == nil {
		return len(p), nil
	}
	return t.run.Write(p)
}

// set gives the log of a session; nil takes it away.
func (t *tee) set(session io.Writer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.session = session
}

// sessionLog points the log of the program and the standard streams at the
// files of a ceremony session while it is open, and back at the files of
// the run when it ends. One session is open at a time.
type sessionLog struct {
	mu  sync.Mutex
	tee *tee
	// redirect says that the standard streams are pointed at files in
	// this run; a test leaves them alone.
	redirect bool
	// gen is the number of the last attachment, and detach the function
	// that undoes it; nil when no session is attached.
	gen    int
	detach func()
	// closed says that the program ends: no session is attached after it.
	closed bool
}

// streams are the file descriptors that are pointed at the files of a
// session.
var streams = []int{stdoutFD, stderrFD}

// attach points the log at log and, when the run redirects its streams,
// file descriptors 1 and 2 at stdout and stderr. The session that was
// attached before is detached first. The function it returns undoes it,
// once; the error says what could not be pointed, and the rest is.
func (s *sessionLog) attach(log io.Writer, stdout, stderr *os.File) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		// an operation that ends after the program: the streams stay the
		// ones of the start
		return func() {}, errors.New("the program ends: the log is not pointed at the session")
	}
	if s.detach != nil {
		s.detach()
	}
	s.tee.set(log)
	var restores []func() error
	var errs []error
	if s.redirect {
		for i, file := range []*os.File{stdout, stderr} {
			if file == nil {
				continue
			}
			restore, err := logcapture.Redirect(streams[i], file)
			if err != nil {
				errs = append(errs, errors.WithMessage(err, "point the output of the libraries at the session"))
				continue
			}
			restores = append(restores, restore)
		}
	}
	var once sync.Once
	undo := func() {
		once.Do(func() {
			s.tee.set(nil)
			// the streams go back to the files of the run, in the other
			// order
			for _, restore := range slices.Backward(restores) {
				_ = restore()
			}
		})
	}
	s.gen++
	gen := s.gen
	s.detach = undo
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		undo()
		if s.gen == gen {
			s.detach = nil
		}
	}, errors.Join(errs...)
}

// close detaches the session that is attached, if one is.
func (s *sessionLog) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.detach != nil {
		s.detach()
		s.detach = nil
	}
}

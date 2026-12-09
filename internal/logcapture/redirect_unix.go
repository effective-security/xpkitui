//go:build linux || darwin

package logcapture

import (
	"os"
	"sync"

	"github.com/cockroachdb/errors"
	"golang.org/x/sys/unix"
)

// Redirect makes the file descriptor fd refer to the file to, and returns
// the function that makes it refer again to what it referred to before.
//
// It is for descriptors 1 and 2: what a library writes to them, from Go or
// from C, lands in the file and not on the screen. What is written goes to
// the file as it is, at once and without a copy in the program, so it is
// there after a crash too. It does not pass a Redactor.
func Redirect(fd int, to *os.File) (restore func() error, err error) {
	saved, err := unix.Dup(fd)
	if err != nil {
		return nil, errors.Wrapf(err, "keep file descriptor %d", fd)
	}
	// what the program starts does not get the copy
	unix.CloseOnExec(saved)
	if err := dup(int(to.Fd()), fd); err != nil {
		_ = unix.Close(saved)
		return nil, errors.Wrapf(err, "redirect file descriptor %d", fd)
	}

	var once sync.Once
	return func() error {
		var err error
		once.Do(func() {
			if e := dup(saved, fd); e != nil {
				err = errors.Wrapf(e, "restore file descriptor %d", fd)
			}
			_ = unix.Close(saved)
		})
		return err
	}, nil
}

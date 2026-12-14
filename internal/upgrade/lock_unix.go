//go:build unix

package upgrade

import (
	"os"
	"syscall"

	"github.com/cockroachdb/errors"
)

// lockDir takes the lock of a folder, which an upgrade of an executable in
// it holds while it replaces it, and returns the function that gives it
// back. It waits for an upgrade that holds it.
func lockDir(dir string) (func(), error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, errors.WithMessage(err, "lock the folder of the executable")
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
		_ = d.Close()
		return nil, errors.WithMessage(err, "lock the folder of the executable")
	}
	return func() {
		_ = syscall.Flock(int(d.Fd()), syscall.LOCK_UN)
		_ = d.Close()
	}, nil
}

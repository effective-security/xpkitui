//go:build linux || darwin

package app

import (
	"syscall"

	"github.com/cockroachdb/errors"
)

// disableCoreDumps sets the limit of the size of a core file to zero, for
// the process and what it starts. The memory of the program holds PINs
// while a provider is open: a crash must not write it to disk.
func disableCoreDumps() error {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return errors.WithMessage(err, "set the core file limit")
	}
	return nil
}

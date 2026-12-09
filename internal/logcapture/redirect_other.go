//go:build !linux && !darwin

package logcapture

import (
	"os"

	"github.com/cockroachdb/errors"
)

// ErrNotSupported says that a file descriptor cannot be redirected on this
// system.
var ErrNotSupported = errors.New("redirection of a file descriptor is not supported on this system")

// Redirect is not available on this system.
func Redirect(_ int, _ *os.File) (restore func() error, err error) {
	return nil, ErrNotSupported
}

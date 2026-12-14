//go:build unix

package upgrade

import (
	"syscall"

	"github.com/cockroachdb/errors"
)

// readOnly says that err is a file system mounted read-only.
func readOnly(err error) bool {
	return errors.Is(err, syscall.EROFS)
}

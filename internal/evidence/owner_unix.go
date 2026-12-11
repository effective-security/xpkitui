//go:build unix

package evidence

import (
	"io/fs"
	"os"
	"syscall"
)

// onlyUser reports a folder that is the user's of the process, and that
// nobody else can write or read.
func onlyUser(info fs.FileInfo) bool {
	sys, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(sys.Uid) == int64(os.Getuid()) && info.Mode().Perm()&^dirMode == 0
}

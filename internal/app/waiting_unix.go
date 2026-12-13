//go:build linux || darwin

package app

import "golang.org/x/sys/unix"

// waiting returns how many bytes the file has that were not read yet, and
// whether it could tell. It does not wait: the terminal answers from what
// it has.
func waiting(fd uintptr) (int, bool) {
	n, err := unix.IoctlGetInt(int(fd), unreadRequest)
	return n, err == nil
}

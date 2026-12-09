//go:build unix

package provider

import (
	"io/fs"
	"os/user"
	"strconv"
	"syscall"
)

// ownerOf returns the numeric ID and the name of the owner of a file. The
// name is empty when the system has no user with that ID.
func ownerOf(stat fs.FileInfo) (uid, name string) {
	sys, ok := stat.Sys().(*syscall.Stat_t)
	if !ok {
		return "", ""
	}
	uid = strconv.FormatUint(uint64(sys.Uid), 10)
	if u, err := user.LookupId(uid); err == nil {
		name = u.Username
	}
	return uid, name
}

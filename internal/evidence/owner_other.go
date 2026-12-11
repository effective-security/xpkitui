//go:build !unix

package evidence

import "io/fs"

// onlyUser reports true: on this system a file has no numeric owner, and
// its mode does not say who can read it.
func onlyUser(fs.FileInfo) bool {
	return true
}

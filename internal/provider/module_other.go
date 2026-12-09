//go:build !unix

package provider

import "io/fs"

// ownerOf returns nothing: this system has no numeric owner of a file.
func ownerOf(fs.FileInfo) (uid, name string) {
	return "", ""
}

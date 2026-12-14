//go:build !unix

package upgrade

import "os"

// lockDir takes no lock where the system has no flock: the check that the
// executable is the one that ran still holds.
func lockDir(string) (func(), error) {
	return func() {}, nil
}

// openFlags opens a file of an upgrade without a network.
const openFlags = os.O_RDONLY

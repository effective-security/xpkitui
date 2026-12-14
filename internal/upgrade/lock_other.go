//go:build !unix

package upgrade

// lockDir takes no lock where the system has no flock: the check that the
// executable is the one that ran still holds.
func lockDir(string) (func(), error) {
	return func() {}, nil
}

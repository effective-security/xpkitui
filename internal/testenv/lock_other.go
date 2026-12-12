//go:build !unix

package testenv

// lockFile takes no lock where the system has no flock: the tests that
// share the token may then run at once, as they did before the lock.
func lockFile(string) (func(), error) {
	return func() {}, nil
}

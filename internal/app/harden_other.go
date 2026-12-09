//go:build !linux && !darwin

package app

// disableCoreDumps does nothing on a system without a core file limit.
func disableCoreDumps() error {
	return nil
}

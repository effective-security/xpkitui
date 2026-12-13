//go:build !linux && !darwin

package app

// waiting cannot tell how many bytes the file has that were not read yet:
// a read holds nothing back.
func waiting(uintptr) (int, bool) {
	return 0, false
}

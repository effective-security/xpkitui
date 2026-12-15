//go:build !unix

package upgrade

// readOnly says that err is a file system mounted read-only: where there
// is no EROFS, a permission error says it.
func readOnly(error) bool {
	return false
}

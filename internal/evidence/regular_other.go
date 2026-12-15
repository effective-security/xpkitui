//go:build !unix

package evidence

import "os"

// openFlags opens a file of a session to read it.
const openFlags = os.O_RDONLY

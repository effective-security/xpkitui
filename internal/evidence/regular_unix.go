//go:build unix

package evidence

import (
	"os"
	"syscall"
)

// openFlags opens a file of a session to read it without waiting: a FIFO
// would wait for a writer before it is found not to be a file.
const openFlags = os.O_RDONLY | syscall.O_NONBLOCK

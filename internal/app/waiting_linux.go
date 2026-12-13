package app

import "golang.org/x/sys/unix"

// unreadRequest asks a terminal how many bytes it has that were not read
// (FIONREAD, which Linux names TIOCINQ for a terminal).
const unreadRequest = unix.TIOCINQ

package logcapture

import "golang.org/x/sys/unix"

// dup makes the descriptor to refer to what from refers to.
func dup(from, to int) error {
	return unix.Dup3(from, to, 0)
}

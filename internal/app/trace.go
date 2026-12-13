package app

import (
	"os"
	"strings"

	"github.com/cockroachdb/errors"
)

// traceEnv are the variables of the environment with which the libraries
// of the screen write what the program does to a file: TEA_TRACE names a
// file that gets every byte of input, the keys of a PIN among them, and
// every byte drawn; with TEA_DEBUG a panic is written to a file in the
// working folder. A secret is not written to a file (DESIGN.md, section
// 9), so the program removes them from its environment before the screen
// starts.
var traceEnv = []string{
	"TEA_TRACE",
	"TEA_DEBUG",
}

// dropTraceEnv removes traceEnv from an environment, which lookup reads
// and unset changes (os.LookupEnv and os.Unsetenv for the process), and
// returns the names of the ones that were set. The error is the first that
// a removal returned.
func dropTraceEnv(lookup func(string) (string, bool), unset func(string) error) ([]string, error) {
	var dropped []string
	var first error
	for _, name := range traceEnv {
		if _, ok := lookup(name); !ok {
			continue
		}
		dropped = append(dropped, name)
		if err := unset(name); err != nil && first == nil {
			first = errors.Wrapf(err, "unset %s", name)
		}
	}
	return dropped, first
}

// traceNotice is the notice of the start for the variables dropTraceEnv
// removed, or an empty string.
func traceNotice(dropped []string, err error) string {
	switch {
	case err != nil:
		return "A trace of what is typed may be written to a file: " + err.Error()
	case len(dropped) > 0:
		return strings.Join(dropped, " and ") + " not used: a trace would have what is typed"
	}
	return ""
}

// untraced is dropTraceEnv of the process, for Main.
func untraced() string {
	return traceNotice(dropTraceEnv(os.LookupEnv, os.Unsetenv))
}

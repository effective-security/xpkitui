// Package upgrade asks GitHub for the latest release of xpkitui, compares
// it with the version of the running program, and installs it in place
// of the executable after the signature of its checksum file and the
// digest of its archive are verified (DESIGN.md, section 13). It makes a
// request only when it is called: nothing in the program calls it at the
// start or in the background. It does not import Bubble Tea: the command
// line and the About workspace give it the network settings and show what
// it returns.
package upgrade

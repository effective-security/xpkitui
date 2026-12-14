// Package upgrade asks GitHub for the latest release of xpkitui and
// compares it with the version of the running program (DESIGN.md, section
// 13). It makes a request only when it is called: nothing in the program
// calls it at the start or in the background. It does not import Bubble
// Tea: the command line and the About workspace give it the network
// settings and show what it returns.
package upgrade

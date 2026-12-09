// Package state keeps what xpkitui remembers between runs: the files in use,
// the files and folders used last, the last choices of forms, and the
// settings. It stores paths and choices only: no PIN and no content of a
// file can be put into it, because the keys of everything it holds are
// fixed by this package.
package state

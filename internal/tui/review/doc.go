// Package review draws the review of an operation in which a key signs:
// what is signed, the key that signs, the files that are written and, for
// a certificate, the whole of it as the library signs it now. The Sign
// workspace and the steps of a ceremony session show it above the prompt
// in which the operator types the approval (DESIGN.md, section 5.6).
//
// The package decides nothing: every line is a value of the review that
// package ops returned, sanitized where it is drawn.
package review

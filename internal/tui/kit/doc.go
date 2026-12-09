// Package kit has the parts every screen of xpkitui is built from: the
// theme, the key map, the frame around a workspace, the file browser, the
// table, the line an approval is typed in, and Sanitize for text that
// comes from outside the program.
//
// The package has no knowledge of PKI. A screen turns values into strings
// and gives them to the kit to lay out. The Prompt is an example: it
// reports what was typed, and the package that owns the rule (ops, for the
// approval of a signature) says whether that is the word.
package kit

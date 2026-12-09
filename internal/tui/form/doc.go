// Package form builds the forms of the program from a declaration: pages
// of fields, their validation, options that depend on other fields, files
// and folders that are picked in the browser, and a review page before
// anything is done. It is the only package that imports huh.
//
// A form is not a value as the other models are: huh changes its fields in
// place, so a Model shares them with its copies. A screen keeps one Model
// and does not compare a copy from before an Update with one from after.
package form

// Package tuitest has the helpers of screen tests: keys as messages, a pump
// that runs the commands a model returns, and golden files.
//
// A screen is tested without a terminal: messages go into Update, and the
// text of View is compared with a file under testdata.
package tuitest

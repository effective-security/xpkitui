// Package tuitest has the helpers of screen tests: keys as messages, a pump
// that runs the commands a model returns, and golden files.
//
// A screen is tested without a terminal: messages go into Update, and the
// text of View is compared with a file under testdata.
//
// The pump has no clock. A command that waits for a time (a tick, the
// blink of a cursor) is known by the function that made it and is not
// run; every other command is run to its end, however long the machine
// takes for it. So what a test sees does not depend on how busy the
// machine is.
package tuitest

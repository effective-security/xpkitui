// Package logcapture keeps what the libraries report while the program
// runs: the log of xlog, and what is written to the standard streams.
//
// The screen is drawn on the controlling terminal, so nothing else may
// write to it. A Capture is the destination of the xlog formatter: it
// removes the registered secrets from a line, appends the line to the log
// file of the run and keeps the last lines in memory for the Logs
// workspace. Redirect points a file descriptor at a file, so that a
// library that prints, as some PKCS#11 modules do, writes to that file and
// not over the screen.
//
// The package does not import Bubble Tea. A screen waits for new lines
// with Capture.Next in a command.
package logcapture

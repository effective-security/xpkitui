// Package logs is the Logs workspace: the lines the libraries logged in
// this run, the newest last.
//
// The lines come from a logcapture.Capture, which has removed the
// registered secrets from them. The workspace waits for new lines in a
// command and keeps the last ones in the model; View reads nothing. Every
// part of a line is sanitized before it is drawn: a log line has text in it
// that came from a file, a token or a library.
package logs

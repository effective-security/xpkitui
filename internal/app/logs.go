package app

import (
	"io"
	"os"
	"strings"
	"time"

	"github.com/effective-security/xlog"
	"github.com/effective-security/xpkitui/internal/logcapture"
)

// logger is the log of the program itself. It has what was started and
// what went wrong, and never the content of a file or a secret.
var logger = xlog.NewPackageLogger("github.com/effective-security/xpkitui", "app")

// defaultLevel is the level of the log when none is remembered.
const defaultLevel = xlog.INFO

// The standard streams that are pointed at files while the screen is on.
const (
	stdoutFD = 1
	stderrFD = 2
)

// runLog is the capture of what is logged and printed during a run.
type runLog struct {
	// capture has the lines of the log.
	capture *logcapture.Capture
	// redactor removes from the log the secrets it is told about.
	redactor *logcapture.Redactor
	// dir is the directory with the files of the run, or empty when the
	// log is kept in memory only.
	dir string
	// level is the name of the level of the log at the start.
	level string
	// sessions points the log and the standard streams at the files of a
	// ceremony session while it is open.
	sessions *sessionLog
	// stop ends the capture: a session is detached, xlog and the standard
	// streams are what they were before, and the files are closed.
	stop func()
}

// startLog makes xlog write to a capture and, with cfg.redirect, points
// file descriptors 1 and 2 at files of the run. The program works without
// the files: the log is kept in memory then, and the reason is returned to
// be shown.
func startLog(cfg config, level string) (runLog, []string) {
	var notices []string
	log := runLog{redactor: &logcapture.Redactor{}}

	base, err := cfg.logBase, error(nil)
	if base == "" {
		base, err = logcapture.DefaultBase()
	}
	var run *logcapture.Run
	if err == nil {
		run, err = logcapture.OpenRun(base, time.Now(), os.Getpid())
	}
	var restores []func() error
	// out stays nil without a file: the capture then keeps the lines only
	var out io.Writer
	switch {
	case err != nil:
		notices = append(notices, "The log is kept in memory only: "+err.Error())
	default:
		out, log.dir = run.Log, run.Dir
		if err := logcapture.Prune(base, logcapture.KeepRuns); err != nil {
			notices = append(notices, "The logs of old runs were not removed: "+err.Error())
		}
		if cfg.redirect {
			for _, stream := range []struct {
				fd   int
				file *os.File
			}{{stdoutFD, run.Stdout}, {stderrFD, run.Stderr}} {
				restore, err := logcapture.Redirect(stream.fd, stream.file)
				if err != nil {
					notices = append(notices, "A library that prints can disturb the screen: "+err.Error())
					continue
				}
				restores = append(restores, restore)
			}
		}
	}

	// the capture writes to the file of the run, and to the log of a
	// session while one is open
	log.sessions = &sessionLog{
		tee:      &tee{run: out},
		redirect: cfg.redirect && len(restores) > 0,
	}
	log.capture = logcapture.NewCapture(log.sessions.tee, log.redactor, logcapture.DefaultLines)
	formatter := xlog.NewJSONFormatter(log.capture)
	remove := xlog.InstallFormatter(formatter)
	log.level = levelName(parseLevel(level))
	setLevel(log.level)

	log.stop = func() {
		// what follows is not in the evidence of a session
		log.sessions.close()
		// no call of xlog is in the formatter after this
		remove()
		formatter.Flush()
		for _, restore := range restores {
			_ = restore()
		}
		if run != nil {
			_ = run.Close()
		}
	}
	return log, notices
}

// logLevels are the levels of the log the operator chooses from in About,
// by their names in xlog, the most detailed last.
var logLevels = []string{
	levelName(xlog.ERROR),
	levelName(xlog.WARNING),
	levelName(xlog.INFO),
	levelName(xlog.DEBUG),
}

// levelName is the name of a level as it is remembered.
func levelName(level xlog.LogLevel) string {
	return strings.ToLower(level.String())
}

// setLevel sets the level of the log of every package by its name.
func setLevel(name string) {
	xlog.SetGlobalLogLevel(parseLevel(name))
}

// parseLevel returns the level of xlog for its remembered name, and the
// default level for a name that is not one.
func parseLevel(name string) xlog.LogLevel {
	level, err := xlog.ParseLevel(strings.ToUpper(strings.TrimSpace(name)))
	if err != nil {
		return defaultLevel
	}
	return level
}

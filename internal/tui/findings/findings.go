package findings

import (
	"path/filepath"
	"strconv"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

const (
	// None is what a check without findings says.
	None = "no findings"
	// Indent is what a finding is indented by, as a value of a screen is.
	Indent = 3
	// severityWidth is the column of the severity of a finding.
	severityWidth = 9
)

// Summary is the number of findings by severity, in the color of the
// worst.
func Summary(theme kit.Theme, list pkiconf.Findings) string {
	switch {
	case len(list) == 0:
		return theme.OK.Render(None)
	case list.HasErrors():
		return theme.Error.Render(list.Summary())
	case list.Count(pkiconf.Warning) > 0:
		return theme.Warn.Render(list.Summary())
	}
	return list.Summary()
}

// Place is the file of a finding and its line: "token.yaml:3". The folder
// is left out: a screen names the files of a check above its findings.
func Place(f pkiconf.Finding) string {
	if f.File == "" {
		return ""
	}
	name := filepath.Base(f.File)
	if f.Line > 0 {
		name += ":" + strconv.Itoa(f.Line)
	}
	return name
}

// Severity is the severity of a finding in its color.
func Severity(theme kit.Theme, s pkiconf.Severity) string {
	switch s {
	case pkiconf.Error:
		return theme.Error.Render(s.String())
	case pkiconf.Warning:
		return theme.Warn.Render(s.String())
	}
	return theme.Muted.Render(s.String())
}

// Lines draws findings: the severity, the place, what is wrong, and below
// it what to do. place says where a finding is; Place is the usual one.
// Everything but the severity comes from a file or an error and is
// sanitized; nothing of it is cut.
func Lines(theme kit.Theme, list pkiconf.Findings, width int, place func(pkiconf.Finding) string) []string {
	var lines []string
	for _, f := range list {
		lines = append(lines, Finding(theme, f, width, place)...)
	}
	return lines
}

// Finding draws one finding, as Lines does.
func Finding(theme kit.Theme, f pkiconf.Finding, width int, place func(pkiconf.Finding) string) []string {
	var lines []string
	indent := strings.Repeat(" ", Indent+severityWidth)
	room := max(width-len(indent)-1, 1)
	severity := f.Severity.String()
	pad := strings.Repeat(" ", max(severityWidth-len(severity), 1))
	text := f.Message
	if at := place(f); at != "" {
		text = at + "  " + text
	}
	head := strings.Repeat(" ", Indent) + Severity(theme, f.Severity) + pad
	for line := range strings.SplitSeq(ansi.Wrap(kit.SanitizeLine(text), room, ""), "\n") {
		lines = append(lines, head+line)
		head = indent
	}
	if f.Suggestion == "" {
		return lines
	}
	for line := range strings.SplitSeq(ansi.Wrap(kit.SanitizeLine(f.Suggestion), room, ""), "\n") {
		lines = append(lines, indent+theme.Muted.Render(line))
	}
	return lines
}

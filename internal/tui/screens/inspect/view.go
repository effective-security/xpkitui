package inspect

import (
	"path/filepath"
	"strconv"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The sizes of the screen.
const (
	// previewWidth is the narrowest body that has the preview next to
	// the folder.
	previewWidth = 100
	// nameWidth is the width of the column with the names of the values.
	nameWidth = 12
	// viewHead are the lines above a view without the lines of its
	// state: an empty one, the title, an empty one.
	viewHead = 3
	// maxState is the number of lines the state of a view has at most.
	maxState = 3
	// maxTree is the number of certificates of a tree that are shown at
	// once.
	maxTree = 5
	// waitLines are the lines that say what runs.
	waitLines = 2
	// resultHead are the lines above the text of a result.
	resultHead = 3
)

// The texts of the marks of a certificate in the tree.
const (
	markExpired    = "expired"
	markNotYet     = "not valid yet"
	markSelfSigned = "self-signed"
	noSubject      = "(no subject)"
)

// waiting is the number of lines at the end of the body that say what
// runs.
func (m Model) waiting() int {
	if m.busy != "" || m.reading {
		return waitLines
	}
	return 0
}

// treeLines is the number of lines the tree of a view has, with the empty
// one after it; none for a view of one certificate or of another kind.
func (m Model) treeLines() int {
	if len(m.branches) < 2 {
		return 0
	}
	return min(len(m.branches), maxTree) + 1
}

// viewHeight is the number of lines the text of a view has, with its
// status.
func (m Model) viewHeight() int {
	return max(m.height-viewHead-len(m.stateLines(m.width))-m.treeLines()-m.waiting(), 2)
}

// reportHeight is the number of lines the text of a result has, with its
// status.
func (m Model) reportHeight() int {
	return max(m.height-resultHead-m.waiting(), 2)
}

// View draws the workspace.
func (m Model) View(width, height int) string {
	var lines []string
	switch m.stage {
	case stageForm:
		return m.form.View()
	case stageBrowse:
		lines = strings.Split(m.browseView(width, height-m.waiting()), "\n")
	case stagePaste:
		lines = m.pasteView(width)
	case stageConfirm:
		lines = m.confirmView(width)
	case stageResult:
		lines = []string{"", " " + m.paint(m.outcome.mood, m.outcome.title), ""}
		lines = append(lines, strings.Split(m.report.View(), "\n")...)
	default:
		lines = m.viewLines(width)
	}
	switch {
	case m.busy != "":
		lines = append(lines, "", " "+m.theme.Progress(m.busy))
	case m.reading:
		lines = append(lines, "", " "+m.theme.Warn.Render("Reading.")+" "+m.theme.Key.Render("esc")+" goes back.")
	}
	return strings.Join(lines, "\n")
}

// browseView is the folder, and next to it on a wide screen the preview
// of the file under the cursor.
func (m Model) browseView(width, height int) string {
	if !m.started {
		lines := []string{"", " " + m.theme.Title.Render(title), ""}
		return strings.Join(append(lines, m.theme.HintLines("The folder is read when the workspace is shown.", width)...), "\n")
	}
	if width < previewWidth {
		return m.browser.View(width, height)
	}
	left := width * 11 / 20
	return m.theme.Beside(m.browser.View(left, height), m.previewView(width-left-1, height), left, width, height)
}

// previewView is the file under the cursor as its view shows it, for a
// pane of the given size.
func (m Model) previewView(width, height int) string {
	p := m.preview
	if p.path == "" {
		return "\n " + m.theme.Muted.Render("No file is selected.")
	}
	lines := []string{
		" " + m.theme.Title.Render("Preview") + " " + kit.FitPath(filepath.Base(p.path), max(width-10, 0)),
		" " + m.theme.Muted.Render(p.info.Kind),
		"",
	}
	room := max(width-2, 1)
	wrapped := func(text string) []string {
		var out []string
		for line := range strings.SplitSeq(ansi.Wrap(kit.Sanitize(text), room, ""), "\n") {
			out = append(out, " "+m.theme.Muted.Render(line))
		}
		return out
	}
	switch kind := filekind.Kind(p.info.ID); {
	case p.loading:
		lines = append(lines, " "+m.theme.Muted.Render("Reading the file..."))
	case p.problem != "":
		lines = append(lines, wrapped(p.problem)...)
	case kind == filekind.PlainKey || kind == filekind.KeyRef:
		lines = append(lines, wrapped("A key is not shown.")...)
	case len(p.lines) == 0:
		lines = append(lines, wrapped("Inspect shows a certificate or a chain, a certificate request, a CRL and an OCSP response. They have a * in the list.")...)
	}
	for _, line := range p.lines {
		if len(lines) >= height {
			break
		}
		// the text was sanitized when it was read
		lines = append(lines, " "+ansi.Truncate(line, room, kit.CutMark))
	}
	return strings.Join(lines, "\n")
}

// pasteView waits for a text.
func (m Model) pasteView(width int) []string {
	lines := []string{"", " " + m.theme.Title.Render("Paste"), ""}
	lines = append(lines, m.theme.HintLines("Paste the text of a certificate or a chain, a certificate request, a CRL or an OCSP response, in PEM. It is shown as a file of its kind.", width)...)
	lines = append(lines, "")
	lines = append(lines, m.theme.HintLines("A private key is not shown. What is pasted is not written anywhere, and is dropped when its view is left.", width)...)
	return append(lines, "", " "+m.theme.Key.Render("esc")+" goes back to the folder.")
}

// kindTitle names what a view shows.
func (m Model) kindTitle() string {
	switch r := m.result; {
	case r == nil:
		return title
	case r.Certs != nil && len(r.Certs.All) == 1:
		return "Certificate"
	case r.Certs != nil:
		return "Certificates"
	case r.Request != nil:
		return "Certificate request"
	case r.CRL != nil:
		return "CRL"
	}
	return "OCSP response"
}

// filterText says which certificates the filter of the view leaves; empty
// without a filter.
func (m Model) filterText() string {
	var parts []string
	if m.options.current {
		parts = append(parts, "not expired")
	}
	if m.options.within != "" {
		parts = append(parts, "not valid after "+kit.SanitizeLine(m.options.within)+" from now")
	}
	return strings.Join(parts, ", ")
}

// state says in one sentence what is known about what the view shows, and
// in which mood it is drawn.
func (m Model) state() (string, mood) {
	switch r := m.result; {
	case r == nil:
		return "", moodMuted

	case r.Certs != nil:
		text := count(len(r.Certs.All), "certificate", "certificates") + "."
		if filter := m.filterText(); filter != "" {
			text = strconv.Itoa(len(r.Certs.Certs)) + " of " + count(len(r.Certs.All), "certificate", "certificates") + " left by the filter: " + filter + "."
		}
		if m.options.extensions {
			text += " Every extension is shown."
		}
		// a tree says it on the line of the certificate
		if c, ok := m.selected(); ok && len(m.branches) == 1 {
			switch {
			case c.Expired:
				return text + " The certificate has EXPIRED.", moodWarn
			case c.NotYetValid:
				return text + " The certificate is NOT VALID YET.", moodWarn
			}
		}
		return text, moodMuted

	case r.Request != nil:
		if r.Request.SignatureError != "" {
			return "The signature is NOT the one of the key of the request: " + kit.SanitizeLine(r.Request.SignatureError), moodError
		}
		return "The signature of the request is the one of its key.", moodOK

	case r.CRL != nil:
		revoked := count(len(r.CRL.List.RevokedCertificateEntries), "revoked certificate", "revoked certificates")
		return revoked + ". The signature is not checked: this view has no issuer.", moodMuted
	}

	switch res := m.result.OCSP; {
	case res.Verified:
		return "Verified: signed by, or for, " + kit.SanitizeLine(res.Issuer) + ".", moodOK
	case res.Problem != "":
		return "NOT verified with " + kit.SanitizeLine(res.Issuer) + ": " + kit.SanitizeLine(res.Problem), moodError
	}
	return "Not verified: i picks the certificate of the issuer.", moodWarn
}

// stateLines draws the state of the view for a body of the given width.
func (m Model) stateLines(width int) []string {
	text, how := m.state()
	if text == "" || width <= 0 {
		return []string{""}
	}
	var lines []string
	for line := range strings.SplitSeq(ansi.Wrap(text, max(width-2, 1), ""), "\n") {
		if len(lines) == maxState {
			break
		}
		lines = append(lines, " "+m.paint(how, line))
	}
	return lines
}

// label is the line of a certificate in the tree: its subject, and what
// is to be known about it before it is read.
func label(c ops.Certificate) string {
	var marks []string
	switch {
	case c.Expired:
		marks = append(marks, markExpired)
	case c.NotYetValid:
		marks = append(marks, markNotYet)
	}
	if c.SelfSigned {
		marks = append(marks, markSelfSigned)
	}
	text := c.Subject
	if text == "" {
		text = noSubject
	}
	if len(marks) > 0 {
		text += "  [" + strings.Join(marks, ", ") + "]"
	}
	return text
}

// viewLines is a view: what it shows, the tree of a list of certificates,
// and the text.
func (m Model) viewLines(width int) []string {
	name := "pasted text"
	if m.input.Path != "" {
		name = m.input.Path
	}
	head := m.kindTitle()
	lines := []string{"", " " + m.theme.Title.Render(head) + "  " + kit.FitPath(name, max(width-len(head)-4, 0))}
	lines = append(lines, m.stateLines(width)...)
	lines = append(lines, "")
	if rows := m.treeLines(); rows > 0 {
		tree := kit.Tree{
			Theme:  m.theme,
			Cursor: m.cursor,
		}
		for _, b := range m.branches {
			tree.Nodes = append(tree.Nodes, kit.TreeNode{
				Label: label(m.result.Certs.Certs[b.Index]),
				Depth: b.Depth,
			})
		}
		lines = append(lines, strings.Split(tree.View(width, rows-1), "\n")...)
		lines = append(lines, "")
	}
	return append(lines, strings.Split(m.viewer.View(), "\n")...)
}

// confirmView shows the addresses a fetch asks, before it does.
func (m Model) confirmView(width int) []string {
	head := "Fetch the CRL?"
	if m.asked.ocsp {
		head = "Ask the OCSP responder?"
	}
	// a subject and an address are one line each, whatever they have in
	// them: a line feed does not start a row
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, kit.SanitizeLine(text), nameWidth, width)
	}
	lines := []string{"", " " + m.theme.Title.Render(head), ""}
	lines = append(lines, m.theme.HintLines("The program asks these addresses, which the certificate names, and no other.", width)...)
	lines = append(lines, "")
	for _, target := range m.asked.targets() {
		lines = append(lines, value("Certificate", target.Subject)...)
		lines = append(lines, value("Address", target.URL)...)
	}
	lines = append(lines, "")
	if m.asked.ocsp && m.asked.answers.CA != "" {
		lines = append(lines, value("Issuer", m.asked.answers.CA)...)
	}
	// the timeout of the settings, the default for none
	proxy, timeout := m.network()
	if proxy == "" {
		proxy = "the one of the environment, when it names one"
	}
	lines = append(lines, value("Proxy", proxy)...)
	lines = append(lines, value("Timeout", timeout.String()+" for a request")...)
	if !m.asked.ocsp && len(m.asked.crl.Certs) > 1 {
		lines = append(lines, "")
		hint := m.theme.Key.Render("a") + " asks for the CRL of every certificate of the view."
		if m.asked.crl.All {
			hint = "The CRL of every certificate of the view that names one is asked for. " + m.theme.Key.Render("a") + " asks for the one of this certificate only."
		}
		lines = append(lines, m.theme.HintLines(hint, width)...)
	}
	return lines
}

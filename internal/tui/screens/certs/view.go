package certs

import (
	"strconv"
	"strings"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/review"
)

// The sizes of the screen.
const (
	// nameWidth is the width of the column with the names of the values.
	nameWidth = review.NameWidth
	// pageHead and pageFoot are the lines above and under a text that
	// scrolls.
	pageHead = 3
	pageFoot = 2
	// busyLines are the lines that say what runs.
	busyLines = 2
)

// plainText says where a key in plain is.
const plainText = "a file, in plain: no token has the key"

// View draws the workspace.
func (m Model) View(width, height int) string {
	var lines []string
	switch m.stage {
	case stageForm:
		return m.form.View()
	case stageApprove:
		lines = m.approveView(width, height)
	case stageFailed, stageResult:
		lines = m.scrollView(width, height)
	default:
		lines = m.menuView(width)
	}
	if m.busy != "" {
		lines = append(lines, "", " "+m.theme.Warn.Render(m.busy+": in progress. esc cancels."))
	}
	return strings.Join(lines, "\n")
}

// menuView lists the actions.
func (m Model) menuView(width int) []string {
	lines := []string{"", " " + m.theme.Title.Render(title), ""}
	if len(m.infos) == 0 {
		lines = append(lines, " No provider is open.", "")
		return append(lines, m.theme.HintLines("Open a configuration in Providers: a request, a root and a signature are made with the keys of its tokens. m in Providers opens the provider in memory, whose keys are written in plain to their files, for a test.", width)...)
	}
	for i, e := range menu {
		mark, name := "   ", e.name
		if i == m.cursor {
			mark, name = " > ", m.theme.Title.Render(e.name)
		}
		lines = append(lines, mark+name)
	}
	lines = append(lines, "")
	lines = append(lines, m.theme.HintLines(menu[m.cursor].hint, width)...)
	lines = append(lines, "")
	names := make([]string, len(m.infos))
	for i, info := range m.infos {
		names[i] = storeName(info)
	}
	lines = append(lines, m.theme.ValueLines("Providers", strings.Join(names, ", "), nameWidth, width)...)
	return append(lines, "", " "+m.theme.Muted.Render("Every signature is approved by typing "+ops.ApprovalWord+"."))
}

// head is the title of a page.
func (m Model) head() string {
	switch m.stage {
	case stageFailed:
		if m.approved {
			return "The operation failed"
		}
		return "Nothing was created"
	case stageResult:
		switch {
		case m.made.root != nil:
			return "The root was created"
		case m.made.sign != nil:
			return "The certificate was signed"
		}
		return "The request was created"
	}
	switch {
	case m.pending.csr != nil:
		return "Approve: " + m.pending.csr.Request.Operation()
	case m.pending.root != nil:
		return "Approve: " + m.pending.root.Request.Operation()
	case m.pending.sign != nil:
		return "Approve: " + m.pending.sign.Request.Operation()
	}
	return menu[m.action].name
}

// lines are the lines of the text of a page, for a body of the given
// width: what is approved, what failed or what was made.
func (m Model) lines(width int) []string {
	switch m.stage {
	case stageApprove:
		return m.reviewLines(width)
	case stageFailed:
		return m.failedLines(width)
	case stageResult:
		return m.resultLines(width)
	}
	return nil
}

// promptLines is the number of lines the prompt has under a review.
func (m Model) promptLines(width int) int {
	if m.stage != stageApprove || m.busy != "" || m.pending.empty() {
		return 0
	}
	return len(m.prompt.View(m.theme, width))
}

// window is the number of lines of a text that a body of the given size
// shows.
func (m Model) window(width, height int) int {
	rest := height - pageHead - pageFoot - m.promptLines(width)
	if m.busy != "" {
		rest -= busyLines
	}
	return max(rest, 1)
}

// scrollView is a text that scrolls under its title, with what follows it.
func (m Model) scrollView(width, height int) []string {
	all := m.lines(width)
	shown, top := kit.Scroll(all, m.scroll, m.window(width, height))
	lines := []string{"", " " + m.theme.Title.Render(kit.SanitizeLine(m.head())), ""}
	lines = append(lines, shown...)
	foot := ""
	if len(shown) < len(all) {
		foot = "Lines " + strconv.Itoa(top+1) + " to " + strconv.Itoa(top+len(shown)) + " of " + strconv.Itoa(len(all)) + ". up and down scroll."
	}
	return append(lines, "", " "+m.theme.Muted.Render(foot))
}

// approveView is what is signed and by which key, with the prompt as its
// last element. While the files are read, it says so.
func (m Model) approveView(width, height int) []string {
	if m.pending.empty() {
		return []string{"", " " + m.theme.Title.Render(menu[m.action].name), ""}
	}
	lines := m.scrollView(width, height)
	if m.busy != "" {
		return lines
	}
	return append(lines, m.prompt.View(m.theme, width)...)
}

// section is the heading of a part of a page.
func (m Model) section(name string) string {
	return review.Section(m.theme, name)
}

// reviewLines is what the operator approves: what is signed, the key
// that signs, the files that are written, and for a certificate the whole
// of it as the library signs it now. The page may be longer than the
// screen: it scrolls, and the first lines say what matters most.
func (m Model) reviewLines(width int) []string {
	var lines []string
	switch p := m.pending; {
	case p.csr != nil:
		if m.follow != nil {
			lines = append(lines, m.theme.HintLines(firstText, width)...)
			lines = append(lines, "")
		}
		lines = append(lines, review.CSR(m.theme, p.csr, width)...)
	case p.root != nil:
		lines = append(lines, review.Root(m.theme, p.root, width)...)
	case p.sign != nil:
		if !m.made.empty() {
			lines = append(lines, m.theme.HintLines(secondText, width)...)
			lines = append(lines, "")
		}
		lines = append(lines, review.Sign(m.theme, p.sign, width)...)
	}
	return lines
}

// failedLines says why nothing was made. After the reading of the files
// nothing exists. After an operation that was approved, its reason says
// what may.
func (m Model) failedLines(width int) []string {
	head := "No key was created and nothing was signed."
	if m.approved {
		head = "The operation failed after it was approved. Its reason says what it may have left."
	}
	lines := []string{" " + m.theme.Error.Render(head)}
	lines = append(lines, m.theme.ValueLines("Reason", m.failure, nameWidth, width)...)
	return append(lines, "", " enter goes back to the form.")
}

// keyLines describes a key that was created.
func (m Model) keyLines(k ops.CreatedKey, width int) []string {
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, nameWidth, width)
	}
	lines := []string{m.section("The key")}
	if k.KeyID != "" {
		lines = append(lines, value("Key ID", k.KeyID)...)
	}
	lines = append(lines, value("Label", k.Label)...)
	if k.Plain {
		lines = append(lines, value("Kept in", plainText)...)
	} else {
		lines = append(lines, value("Kept in", review.ProviderName(k.Provider))...)
	}
	if k.URI != "" {
		lines = append(lines, value("URI", k.URI)...)
	}
	if k.File != "" {
		what := "the URI of the key"
		if k.Plain {
			what = "the private key, in plain"
		}
		lines = append(lines, value("Written", k.File)...)
		lines = append(lines, value("", what+"; only the owner of the file reads it")...)
	}
	return append(lines, "")
}

// certLines describes a certificate that was signed.
func (m Model) certLines(c ops.CertInfo, file string, width int) []string {
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, nameWidth, width)
	}
	lines := []string{m.section("The certificate")}
	lines = append(lines, value("Subject", c.Subject)...)
	lines = append(lines, value("Issuer", c.Issuer)...)
	lines = append(lines, value("Serial", c.Serial)...)
	lines = append(lines, value("Validity", review.Stamp(c.NotBefore)+" to "+review.Stamp(c.NotAfter))...)
	lines = append(lines, value("CA", review.CAText(c.CA, c.MaxPathLen))...)
	if len(c.Names) > 0 {
		lines = append(lines, value("Names", strings.Join(c.Names, ", "))...)
	}
	lines = append(lines, value("Key ID", c.SKID)...)
	if c.IKID != "" {
		lines = append(lines, value("CA key ID", c.IKID)...)
	}
	if file != "" {
		lines = append(lines, value("Written", file)...)
	}
	return append(lines, "")
}

// resultLines describes what was made.
func (m Model) resultLines(width int) []string {
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, nameWidth, width)
	}
	var lines []string
	if o := m.made; o.failure != "" {
		lines = append(lines, " "+m.theme.Error.Render("What is described here exists, and what followed failed."))
		lines = append(lines, value("Reason", o.failure)...)
		lines = append(lines, "")
	}
	if m.made.note != "" {
		lines = append(lines, review.Warnings(m.theme, []string{m.made.note}, width)...)
	}
	lines = append(lines, review.Warnings(m.theme, m.made.warnings, width)...)

	if r := m.made.root; r != nil {
		lines = append(lines, m.certLines(r.Certificate, r.CertificateFile, width)...)
		lines = append(lines, m.keyLines(r.Key, width)...)
		if r.RequestFile != "" {
			lines = append(lines, m.section("The request"))
			lines = append(lines, value("Written", r.RequestFile)...)
		}
		return lines
	}
	if r := m.made.sign; r != nil {
		lines = append(lines, m.certLines(r.Certificate, r.CertificateFile, width)...)
	}
	if r := m.made.csr; r != nil {
		lines = append(lines, m.keyLines(r.Key, width)...)
		lines = append(lines, m.section("The request"))
		lines = append(lines, value("Subject", r.Subject)...)
		if len(r.Names) > 0 {
			lines = append(lines, value("Names", strings.Join(r.Names, ", "))...)
		}
		if r.RequestDigest != "" {
			lines = append(lines, value("SHA-256", r.RequestDigest)...)
		}
		if r.RequestFile != "" {
			lines = append(lines, value("Written", r.RequestFile)...)
		}
	}
	return lines
}

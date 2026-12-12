package certs

import (
	"cmp"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// The sizes of the screen.
const (
	// nameWidth is the width of the column with the names of the values.
	nameWidth = 13
	// pageHead and pageFoot are the lines above and under a text that
	// scrolls.
	pageHead = 3
	pageFoot = 2
	// busyLines are the lines that say what runs.
	busyLines = 2
)

// The texts of a review: what the certificate on the page is, and what of
// it is not what will be signed.
const (
	// validityText follows the validity of a certificate that is not
	// signed yet.
	validityText = ", when signed in this minute"
	// noSubject stands for the subject of a certificate that has none.
	noSubject = "(none: the profile does not take the subject of the request)"
	// fullTitle is the title of the text of the certificate.
	fullTitle       = "The certificate in full"
	signPreviewText = "The certificate as the library signs it now. The library made it with the public key of " +
		"the CA and did not sign it: its serial number is its own, it has no signature, and its dates are of " +
		"this minute. Nothing else differs from what the key of the CA signs."
	rootPreviewText = "The certificate as the library signs it now. The library made it without a signature, " +
		"since the key of the root does not exist yet: its key, the identifiers of that key (SKID, IKID) and " +
		"its serial number are its own, and its dates are of this minute. Nothing else differs from the root " +
		"that is made."
)

// certIndent is the indent of the text of a certificate.
const certIndent = 3

// timeLayout is how a time of a certificate is shown, in UTC.
const timeLayout = "2006-01-02 15:04 MST"

// noLimit is the path length of a CA that has no limit.
const noLimit = -1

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
	return " " + m.theme.Title.Render(name)
}

// stamp is a time as it is shown.
func stamp(t time.Time) string {
	return t.UTC().Format(timeLayout)
}

// caText says what a certificate may sign.
func caText(ca bool, maxPathLen int) string {
	switch {
	case !ca:
		return "no"
	case maxPathLen == noLimit:
		return "yes, with CAs below it"
	case maxPathLen == 0:
		return "yes, with no CA below it"
	}
	return "yes, with " + strconv.Itoa(maxPathLen) + " CA below it"
}

// warningLines draws warnings.
func (m Model) warningLines(warnings []string, width int) []string {
	var lines []string
	for _, text := range warnings {
		for line := range strings.SplitSeq(ansi.Wrap(kit.SanitizeLine(text), max(width-2, 1), ""), "\n") {
			lines = append(lines, " "+m.theme.Warn.Render(line))
		}
	}
	if len(lines) > 0 {
		lines = append(lines, "")
	}
	return lines
}

// newKeyLines describes the key an operation creates.
func (m Model) newKeyLines(k ops.NewKey, width int) []string {
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, nameWidth, width)
	}
	lines := []string{m.section("The key that signs: a new key")}
	if k.Plain {
		lines = append(lines, value("Kept in", "a file, in plain: no token has the key")...)
	} else {
		lines = append(lines, value("Kept in", providerName(k.Provider))...)
	}
	if k.TokenSerial != "" {
		lines = append(lines, value("Token", k.Token+", serial number "+k.TokenSerial)...)
	}
	lines = append(lines, value("Label", k.Label)...)
	return append(lines, value("Type", k.Algo+" "+strconv.Itoa(k.Size))...)
}

// profileLine names the profile of a certificate.
func (m Model) profileLine(p ops.ProfileInfo, width int) []string {
	name := p.Name
	if p.Description != "" {
		name += ": " + p.Description
	}
	return m.theme.ValueLines("Profile", name, nameWidth, width)
}

// summaryLines says in a few lines what the certificate of a review is:
// its subject, its names, whether it is one of a CA, and its validity.
// They are read from that certificate; the whole of it is under the page
// (previewLines).
func (m Model) summaryLines(c ops.CertInfo, width int) []string {
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, nameWidth, width)
	}
	lines := value("Subject", cmp.Or(c.Subject, noSubject))
	if len(c.Names) > 0 {
		lines = append(lines, value("Names", strings.Join(c.Names, ", "))...)
	}
	lines = append(lines, value("CA", caText(c.CA, c.MaxPathLen))...)
	return append(lines, value("Validity", stamp(c.NotBefore)+" to "+stamp(c.NotAfter)+validityText)...)
}

// previewLines draws the certificate of a review as Inspect prints one,
// under the text that says what it is: the whole of it, on as many lines
// as it needs, since it is what is approved. Its fields come from files:
// every line is sanitized.
func (m Model) previewLines(p ops.CertPreview, what string, width int) []string {
	lines := []string{"", m.section(fullTitle)}
	lines = append(lines, m.theme.HintLines(what, width)...)
	lines = append(lines, "")
	indent := strings.Repeat(" ", certIndent)
	room := max(width-certIndent-1, 1)
	for line := range strings.SplitSeq(strings.TrimRight(p.Text, "\n"), "\n") {
		for part := range strings.SplitSeq(ansi.Hardwrap(kit.SanitizeLine(line), room, true), "\n") {
			lines = append(lines, indent+part)
		}
	}
	return lines
}

// extensionLines lists the extensions of a request that nothing else on
// the page describes:
// the identifier, the name of a known one, and the whole content in hex,
// on as many lines as it needs: what is approved is not cut.
func (m Model) extensionLines(name string, list []ops.Extension, width int) []string {
	var lines []string
	for _, ext := range list {
		text := "extension " + ext.OID
		if ext.Name != "" {
			text += " (" + ext.Name + ")"
		}
		if ext.Critical {
			text += ", critical"
		}
		lines = append(lines, m.theme.ValueLines(name, text+": "+ext.Value, nameWidth, width)...)
	}
	return lines
}

// fileLines lists the files that are written.
func (m Model) fileLines(files []string, width int) []string {
	lines := []string{"", m.section("Files that are written")}
	for _, path := range files {
		lines = append(lines, "   "+kit.FitPath(path, max(width-4, 1)))
	}
	return lines
}

// reviewLines is what the operator approves: what is signed, the key
// that signs, the files that are written, and for a certificate the whole
// of it as the library signs it now. The page may be longer than the
// screen: it scrolls, and the first lines say what matters most.
func (m Model) reviewLines(width int) []string {
	value := func(name, text string) []string {
		return m.theme.ValueLines(name, text, nameWidth, width)
	}
	var lines []string
	switch p := m.pending; {
	case p.csr != nil:
		r := p.csr
		if m.follow != nil {
			lines = append(lines, m.theme.HintLines(firstText, width)...)
			lines = append(lines, "")
		}
		lines = append(lines, m.section("What is signed: a certificate request"))
		lines = append(lines, value("Subject", r.Subject)...)
		lines = append(lines, value("Names", strings.Join(r.Names, ", "))...)
		lines = append(lines, m.extensionLines("Has", r.Extensions, width)...)
		lines = append(lines, value("Approval ID", r.Digest)...)
		lines = append(lines, "")
		lines = append(lines, m.newKeyLines(r.Key, width)...)
		lines = append(lines, m.fileLines(r.Writes, width)...)

	case p.root != nil:
		r := p.root
		lines = append(lines, m.warningLines(r.Warnings, width)...)
		lines = append(lines, m.section("What is signed: a request, and the certificate of the key itself"))
		lines = append(lines, m.summaryLines(r.Preview.Certificate, width)...)
		lines = append(lines, value("Issuer", r.Preview.Certificate.Issuer)...)
		lines = append(lines, m.profileLine(r.Profile, width)...)
		lines = append(lines, value("Approval ID", r.Digest)...)
		lines = append(lines, "")
		lines = append(lines, m.newKeyLines(r.Key, width)...)
		lines = append(lines, m.fileLines(r.Writes, width)...)
		lines = append(lines, m.previewLines(r.Preview, rootPreviewText, width)...)

	case p.sign != nil:
		r := p.sign
		if !m.made.empty() {
			lines = append(lines, m.theme.HintLines(secondText, width)...)
			lines = append(lines, "")
		}
		lines = append(lines, m.warningLines(r.Warnings, width)...)
		lines = append(lines, m.section("What is signed: a certificate"))
		lines = append(lines, m.summaryLines(r.Preview.Certificate, width)...)
		lines = append(lines, value("Public key", r.PublicKey)...)
		lines = append(lines, value("Request", "SHA-256 "+r.RequestDigest)...)
		lines = append(lines, m.profileLine(r.Profile, width)...)
		lines = append(lines, value("Approval ID", r.Digest)...)
		lines = append(lines, "")
		lines = append(lines, m.section("The key that signs"))
		if r.Key.Plain {
			lines = append(lines, value("Kept in", "a file, in plain: no token has the key")...)
		} else {
			lines = append(lines, value("Kept in", providerName(r.Key.Provider))...)
			lines = append(lines, value("Key ID", r.Key.ID)...)
			lines = append(lines, value("Label", r.Key.Label)...)
		}
		lines = append(lines, value("Key file", r.Key.File)...)
		lines = append(lines, value("CA", r.Issuer.Subject)...)
		lines = append(lines, value("CA key ID", r.Issuer.SKID)...)
		lines = append(lines, value("CA valid", stamp(r.Issuer.NotBefore)+" to "+stamp(r.Issuer.NotAfter))...)
		lines = append(lines, m.fileLines(r.Writes, width)...)
		lines = append(lines, m.previewLines(r.Preview, signPreviewText, width)...)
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
		lines = append(lines, value("Kept in", "a file, in plain: no token has the key")...)
	} else {
		lines = append(lines, value("Kept in", providerName(k.Provider))...)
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
	lines = append(lines, value("Validity", stamp(c.NotBefore)+" to "+stamp(c.NotAfter))...)
	lines = append(lines, value("CA", caText(c.CA, c.MaxPathLen))...)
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
		lines = append(lines, m.warningLines([]string{m.made.note}, width)...)
	}
	lines = append(lines, m.warningLines(m.made.warnings, width)...)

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

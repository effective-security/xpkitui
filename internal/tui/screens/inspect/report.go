package inspect

import (
	"strconv"
	"strings"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// mood is how a line that says a state is drawn. The state is in its
// words; the color only repeats it.
type mood int

const (
	moodMuted mood = iota
	moodOK
	moodWarn
	moodError
)

// paint draws a text in a mood.
func (m Model) paint(how mood, text string) string {
	switch how {
	case moodOK:
		return m.theme.OK.Render(text)
	case moodWarn:
		return m.theme.Warn.Render(text)
	case moodError:
		return m.theme.Error.Render(text)
	}
	return m.theme.Muted.Render(text)
}

// outcome is the head of the page with the result of a validation or a
// fetch.
type outcome struct {
	// title says what came of it, in the mood of the result.
	title string
	mood  mood
	// docs is what the result has to save, and named says that the one
	// document gets a name the operator can change.
	docs  []ops.Document
	named bool
}

// rowWidth is the width of the names in the text of a result.
const rowWidth = 13

// separator is between the answers of a result.
const separator = "------------------------------------------------------------"

// row writes a name and its value as one line of the text of a result. A
// value comes from a certificate, a file or a server: it stays on its
// line, so that a line feed in a subject does not make a row of its own.
func row(b *strings.Builder, name, value string) {
	b.WriteString(name + strings.Repeat(" ", max(rowWidth-len(name), 1)) + kit.SanitizeLine(value) + "\n")
}

// count is a number with what is counted: "1 certificate", "3 CRLs".
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// failure is the result of an operation that returned an error.
func failure(title string, err error) (outcome, string) {
	var b strings.Builder
	row(&b, "Reason", err.Error())
	return outcome{title: title, mood: moodError}, b.String()
}

// validation is the result of a validation: the chain, what was trusted,
// and what the revocation checks said.
func validation(r *ops.ValidateCertResult) (outcome, string) {
	head := outcome{
		title: "The chain is verified",
		mood:  moodOK,
		docs:  []ops.Document{r.Document},
		named: true,
	}
	switch {
	case r.Revoked:
		head.title, head.mood = "The chain is verified, and a certificate of it is REVOKED", moodError
	case r.Untrusted:
		head.title, head.mood = "The chain is verified, and is not trusted on every platform", moodWarn
	case len(r.Expiring) > 0:
		head.title, head.mood = "The chain is verified, and a certificate of it expires within 30 days", moodWarn
	}

	var b strings.Builder
	if len(r.Chain) > 0 {
		row(&b, "Certificate", r.Chain[0].Subject)
	}
	row(&b, "Trusted", r.Roots)
	row(&b, "Chain", count(len(r.Chain), "certificate", "certificates"))
	if r.Untrusted {
		row(&b, "Not trusted", strings.Join(r.Platforms, ", "))
	}
	if len(r.Expiring) > 0 {
		row(&b, "Expiring", "the certificates with the key identifiers "+strings.Join(r.Expiring, ", "))
	}
	if !r.Checked {
		row(&b, "Revocation", "not checked: no request was made")
	}
	for _, check := range r.Revocation {
		// what could not be asked is not a good status
		text := check.Status + ", by " + check.Method + ": " + check.Subject
		row(&b, "Revocation", text)
		if check.URL != "" {
			row(&b, "", check.URL)
		}
		if check.Err != "" {
			row(&b, "", check.Err)
		}
	}
	b.WriteString("\n" + r.Text)
	return head, b.String()
}

// lists is the result of fetching CRLs.
func lists(r *ops.FetchCRLResult) (outcome, string) {
	fetched, doubted := 0, false
	var b strings.Builder
	for i, c := range r.CRLs {
		if i > 0 {
			b.WriteString("\n" + separator + "\n\n")
		}
		row(&b, "Certificate", c.Target.Subject)
		row(&b, "Address", c.Target.URL)
		if c.List == nil {
			row(&b, "Failed", c.Err)
			continue
		}
		fetched++
		switch {
		case c.Problem != "":
			doubted = true
			row(&b, "Signature", "NOT the one of "+c.Issuer+": "+c.Problem)
		case c.Issuer != "":
			row(&b, "Signature", "the one of "+c.Issuer)
		default:
			row(&b, "Signature", "not checked: the view does not have the certificate of the issuer")
		}
		row(&b, "File", c.Document.Name)
		b.WriteString("\n" + c.Text)
	}
	head := outcome{
		title: count(fetched, "CRL was", "CRLs were") + " fetched",
		mood:  moodOK,
		docs:  r.Documents(),
	}
	switch {
	case doubted:
		head.title += ", and a signature is NOT the one of the issuer"
		head.mood = moodError
	case fetched < len(r.CRLs):
		head.title += " of " + strconv.Itoa(len(r.CRLs))
		head.mood = moodWarn
	}
	return head, b.String()
}

// answers is the result of asking the OCSP responders of a certificate.
func answers(r *ops.FetchOCSPResult) (outcome, string) {
	var b strings.Builder
	row(&b, "Certificate", r.Subject)
	row(&b, "Issuer", r.Issuer)
	good, revoked := false, false
	for _, res := range r.Responses {
		b.WriteString("\n" + separator + "\n\n")
		row(&b, "Address", res.Target.URL)
		if res.Err != "" {
			row(&b, "Failed", res.Err)
			continue
		}
		good = good || res.Status == ops.StatusGood
		revoked = revoked || res.Status == ops.StatusRevoked
		row(&b, "Status", res.Status)
		row(&b, "File", res.Document.Name)
		b.WriteString("\n" + res.Text)
	}
	head := outcome{
		title: "OCSP: the status of the certificate is unknown",
		mood:  moodWarn,
		docs:  r.Documents(),
	}
	switch {
	case revoked:
		head.title, head.mood = "OCSP: the certificate is REVOKED", moodError
	case good:
		head.title, head.mood = "OCSP: the certificate is good", moodOK
	}
	return head, b.String()
}

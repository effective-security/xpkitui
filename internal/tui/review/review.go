package review

import (
	"cmp"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// NameWidth is the width of the column with the names of the values.
const NameWidth = 13

// The texts of a review: what the certificate on the page is, and what of
// it is not what will be signed.
const (
	// validityText follows the validity of a certificate that is not
	// signed yet.
	validityText = ", when signed in this minute"
	// NoSubject stands for the subject of a certificate that has none.
	NoSubject = "(none: the profile does not take the subject of the request)"
	// fullTitle is the title of the text of the certificate.
	fullTitle       = "The certificate in full"
	signPreviewText = "The certificate as the library signs it now. The library made it with the public key of " +
		"the CA and did not sign it: its serial number is its own, it has no signature, and its dates are of " +
		"this minute. Nothing else differs from what the key of the CA signs."
	rootPreviewText = "The certificate as the library signs it now. The library made it without a signature, " +
		"since the key of the root does not exist yet: its key, the identifiers of that key (SKID, IKID) and " +
		"its serial number are its own, and its dates are of this minute. Nothing else differs from the root " +
		"that is made."
	// plainText says where a key in plain is.
	plainText = "a file, in plain: no token has the key"
)

// certIndent is the indent of the text of a certificate.
const certIndent = 3

// timeLayout is how a time of a certificate is shown, in UTC.
const timeLayout = "2006-01-02 15:04 MST"

// NoLimit is the path length of a CA that has no limit.
const NoLimit = -1

// Section is the heading of a part of a page.
func Section(theme kit.Theme, name string) string {
	return " " + theme.Title.Render(name)
}

// Stamp is a time as it is shown, in UTC.
func Stamp(t time.Time) string {
	return t.UTC().Format(timeLayout)
}

// CAText says what a certificate may sign.
func CAText(ca bool, maxPathLen int) string {
	switch {
	case !ca:
		return "no"
	case maxPathLen == NoLimit:
		return "yes, with CAs below it"
	case maxPathLen == 0:
		return "yes, with no CA below it"
	}
	return "yes, with " + strconv.Itoa(maxPathLen) + " CA below it"
}

// ProviderName names a provider: its manufacturer, and its model when it
// has one.
func ProviderName(ref provider.Ref) string {
	if ref.Model == "" {
		return ref.Manufacturer
	}
	return ref.Manufacturer + "/" + ref.Model
}

// Warnings draws warnings, wrapped, with an empty line after them.
func Warnings(theme kit.Theme, warnings []string, width int) []string {
	var lines []string
	for _, text := range warnings {
		for line := range strings.SplitSeq(ansi.Wrap(kit.SanitizeLine(text), max(width-2, 1), ""), "\n") {
			lines = append(lines, " "+theme.Warn.Render(line))
		}
	}
	if len(lines) > 0 {
		lines = append(lines, "")
	}
	return lines
}

// page draws the parts of a review for a body of a width.
type page struct {
	theme kit.Theme
	width int
}

// value is a name and its value, wrapped.
func (p page) value(name, text string) []string {
	return p.theme.ValueLines(name, text, NameWidth, p.width)
}

// newKey describes the key an operation creates.
func (p page) newKey(k ops.NewKey) []string {
	lines := []string{Section(p.theme, "The key that signs: a new key")}
	if k.Plain {
		lines = append(lines, p.value("Kept in", plainText)...)
	} else {
		lines = append(lines, p.value("Kept in", ProviderName(k.Provider))...)
	}
	if k.TokenSerial != "" {
		lines = append(lines, p.value("Token", k.Token+", serial number "+k.TokenSerial)...)
	}
	lines = append(lines, p.value("Label", k.Label)...)
	return append(lines, p.value("Type", k.Algo+" "+strconv.Itoa(k.Size))...)
}

// profile names the profile of a certificate.
func (p page) profile(info ops.ProfileInfo) []string {
	name := info.Name
	if info.Description != "" {
		name += ": " + info.Description
	}
	return p.value("Profile", name)
}

// summary says in a few lines what the certificate of a review is: its
// subject, its names, whether it is one of a CA, and its validity. They
// are read from that certificate; the whole of it is under the page
// (preview).
func (p page) summary(c ops.CertInfo) []string {
	lines := p.value("Subject", cmp.Or(c.Subject, NoSubject))
	if len(c.Names) > 0 {
		lines = append(lines, p.value("Names", strings.Join(c.Names, ", "))...)
	}
	lines = append(lines, p.value("CA", CAText(c.CA, c.MaxPathLen))...)
	return append(lines, p.value("Validity", Stamp(c.NotBefore)+" to "+Stamp(c.NotAfter)+validityText)...)
}

// preview draws the certificate of a review as Inspect prints one, under
// the text that says what it is: the whole of it, on as many lines as it
// needs, since it is what is approved. Its fields come from files: every
// line is sanitized.
func (p page) preview(c ops.CertPreview, what string) []string {
	lines := []string{"", Section(p.theme, fullTitle)}
	lines = append(lines, p.theme.HintLines(what, p.width)...)
	lines = append(lines, "")
	indent := strings.Repeat(" ", certIndent)
	room := max(p.width-certIndent-1, 1)
	for line := range strings.SplitSeq(strings.TrimRight(c.Text, "\n"), "\n") {
		for part := range strings.SplitSeq(ansi.Hardwrap(kit.SanitizeLine(line), room, true), "\n") {
			lines = append(lines, indent+part)
		}
	}
	return lines
}

// extensions lists the extensions of a request that nothing else on the
// page describes: the identifier, the name of a known one, and the whole
// content in hex, on as many lines as it needs: what is approved is not
// cut.
func (p page) extensions(name string, list []ops.Extension) []string {
	var lines []string
	for _, ext := range list {
		text := "extension " + ext.OID
		if ext.Name != "" {
			text += " (" + ext.Name + ")"
		}
		if ext.Critical {
			text += ", critical"
		}
		lines = append(lines, p.value(name, text+": "+ext.Value)...)
	}
	return lines
}

// files lists the files that are written.
func (p page) files(files []string) []string {
	lines := []string{"", Section(p.theme, "Files that are written")}
	for _, path := range files {
		lines = append(lines, "   "+kit.FitPath(path, max(p.width-4, 1)))
	}
	return lines
}

// CSR is what the operator approves before a new key signs its request:
// the request, the key that is created, and the files that are written.
func CSR(theme kit.Theme, r *ops.CSRReview, width int) []string {
	p := page{theme: theme, width: width}
	lines := []string{Section(theme, "What is signed: a certificate request")}
	lines = append(lines, p.value("Subject", r.Subject)...)
	lines = append(lines, p.value("Names", strings.Join(r.Names, ", "))...)
	lines = append(lines, p.extensions("Has", r.Extensions)...)
	lines = append(lines, p.value("Approval ID", r.Digest)...)
	lines = append(lines, "")
	lines = append(lines, p.newKey(r.Key)...)
	return append(lines, p.files(r.Writes)...)
}

// Root is what the operator approves before the new key of a root signs
// its request and its own certificate: the warnings, the certificate, the
// key, the files and the whole certificate as the library signs it now.
func Root(theme kit.Theme, r *ops.RootReview, width int) []string {
	p := page{theme: theme, width: width}
	lines := Warnings(theme, r.Warnings, width)
	lines = append(lines, Section(theme, "What is signed: a request, and the certificate of the key itself"))
	lines = append(lines, p.summary(r.Preview.Certificate)...)
	lines = append(lines, p.value("Issuer", r.Preview.Certificate.Issuer)...)
	lines = append(lines, p.profile(r.Profile)...)
	lines = append(lines, p.value("Approval ID", r.Digest)...)
	lines = append(lines, "")
	lines = append(lines, p.newKey(r.Key)...)
	lines = append(lines, p.files(r.Writes)...)
	return append(lines, p.preview(r.Preview, rootPreviewText)...)
}

// Sign is what the operator approves before the key of a CA signs a
// request: the warnings, the certificate, the key that signs and its CA,
// the files and the whole certificate as the library signs it now.
func Sign(theme kit.Theme, r *ops.SignReview, width int) []string {
	p := page{theme: theme, width: width}
	lines := Warnings(theme, r.Warnings, width)
	lines = append(lines, Section(theme, "What is signed: a certificate"))
	lines = append(lines, p.summary(r.Preview.Certificate)...)
	lines = append(lines, p.value("Public key", r.PublicKey)...)
	lines = append(lines, p.value("Request", "SHA-256 "+r.RequestDigest)...)
	lines = append(lines, p.profile(r.Profile)...)
	lines = append(lines, p.value("Approval ID", r.Digest)...)
	lines = append(lines, "")
	lines = append(lines, p.issuerKey(r.Key, r.Issuer)...)
	lines = append(lines, p.files(r.Writes)...)
	return append(lines, p.preview(r.Preview, signPreviewText)...)
}

// firstCRLText says what a CRL without a last one is.
const firstCRLText = "none: this is the first CRL of the CA. It revokes only what is listed below"

// CRL is what the operator approves before the key of a CA signs its next
// CRL: the warnings, the CRL, each certificate it revokes that the last one
// does not, the ones it keeps, the key that signs and its CA, and the file.
func CRL(theme kit.Theme, r *ops.CRLReview, width int) []string {
	p := page{theme: theme, width: width}
	lines := Warnings(theme, r.Warnings, width)
	lines = append(lines, Section(theme, "What is signed: a CRL"))
	lines = append(lines, p.value("Number", strconv.FormatInt(r.Request.Number, 10))...)
	lines = append(lines, p.value("Date", Stamp(r.ThisUpdate)+validityText)...)
	lines = append(lines, p.value("Next update", "by "+Stamp(r.NextUpdate))...)
	if r.Last == nil {
		lines = append(lines, p.value("Last CRL", firstCRLText)...)
	} else {
		lines = append(lines, p.value("Last CRL", "number "+r.Last.Number+" of "+Stamp(r.Last.ThisUpdate))...)
		lines = append(lines, p.value("", "SHA-256 "+r.LastDigest)...)
	}
	lines = append(lines, p.value("Approval ID", r.Digest)...)

	lines = append(lines, "", Section(theme, "Revoked with this CRL: "+strconv.Itoa(len(r.Revoked))))
	if len(r.Revoked) == 0 {
		text := "No certificate: the CRL renews the last one."
		if r.Last == nil {
			text = "No certificate: the CRL says that the CA has revoked none."
		}
		lines = append(lines, theme.HintLines(text, width)...)
	}
	lines = append(lines, p.revoked(r.Revoked)...)
	if r.Last != nil {
		lines = append(lines, "", Section(theme, "Kept from the last CRL: "+strconv.Itoa(len(r.Last.Entries))))
		lines = append(lines, p.revoked(r.Last.Entries)...)
	}
	lines = append(lines, "")
	lines = append(lines, p.issuerKey(r.Key, r.Issuer)...)
	return append(lines, p.files(r.Writes)...)
}

// revoked lists the entries of a CRL.
func (p page) revoked(list []ops.RevokedCert) []string {
	var lines []string
	for _, c := range list {
		lines = append(lines, p.value("Serial", c.Serial)...)
		if c.Subject != "" {
			lines = append(lines, p.value("Subject", c.Subject)...)
		}
		date := "from the date of the CRL"
		if !c.Date.IsZero() {
			date = "from " + Stamp(c.Date)
		}
		lines = append(lines, p.value("Reason", c.Reason+", "+date)...)
	}
	return lines
}

// issuerKey describes the key of a CA that signs, and its CA.
func (p page) issuerKey(key ops.IssuerKey, issuer ops.CertInfo) []string {
	lines := []string{Section(p.theme, "The key that signs")}
	if key.Plain {
		lines = append(lines, p.value("Kept in", plainText)...)
	} else {
		lines = append(lines, p.value("Kept in", ProviderName(key.Provider))...)
		lines = append(lines, p.value("Key ID", key.ID)...)
		lines = append(lines, p.value("Label", key.Label)...)
	}
	lines = append(lines, p.value("Key file", key.File)...)
	lines = append(lines, p.value("CA", issuer.Subject)...)
	lines = append(lines, p.value("CA SKID", issuer.SKID)...)
	return append(lines, p.value("CA valid", Stamp(issuer.NotBefore)+" to "+Stamp(issuer.NotAfter))...)
}

// Ask is what the prompt under the review of a request asks: the word,
// and what typing it does.
func Ask(req ops.Signing) string {
	const word = "Type " + ops.ApprovalWord
	switch r := req.(type) {
	case *ops.CreateCSRRequest:
		if r.KeyID != "" {
			// a step that ran signs again with the key it made
			return word + " to sign the request with the key that exists"
		}
		return word + " to create the key and sign the request with it"
	case *ops.CreateRootRequest:
		return word + " to create the key and sign its own certificate with it"
	}
	return word + " to sign with this key"
}

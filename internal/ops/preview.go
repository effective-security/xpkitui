package ops

import (
	"strings"

	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/x/print"

	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// previewFailed starts the error of a certificate the library does not
// sign: its reason follows.
const previewFailed = "the certificate was tried in memory, and the library does not sign it"

// CertPreview is the certificate of a review: what the library signs for
// the request, with the files as they are and at the time of the review.
// It was signed in the memory of the program, by a key that is made for it
// and is gone with the review (pkiconf.Preview): no key of a provider signs
// before the approval. It is shown, and never written.
type CertPreview struct {
	// Certificate describes the certificate.
	Certificate CertInfo
	// Text is the certificate as Inspect prints one, with every extension.
	Text string
	// PEM is the certificate.
	PEM []byte
}

// logPreview logs that a certificate was signed for a review. The library
// logs every certificate it signs, this one too: the line with the same
// serial number says that it is one of a review, signed by a key in the
// memory of the program and written nowhere.
func logPreview(c *pkiconf.PreviewCert, profile string) {
	logger.KV(xlog.NOTICE,
		"status", "previewed",
		"serial", c.Certificate.SerialNumber.String(),
		"profile", profile,
		"signed_by", "a key in memory, for the review",
		"written", false,
	)
}

// previewOf describes a certificate of a preview.
func previewOf(c *pkiconf.PreviewCert) CertPreview {
	var text strings.Builder
	print.Certificate(&text, c.Certificate, true)
	return CertPreview{
		Certificate: certInfo(c.Certificate),
		Text:        text.String(),
		PEM:         c.PEM,
	}
}

package ops

import (
	"crypto/x509"
	"encoding/pem"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/x/print"
)

// previewFailed starts the error of a certificate the library refuses at
// a review: its reason follows.
const previewFailed = "the library does not sign the certificate"

// CertPreview is the certificate of a review: what the library signs for
// the request, with the files as they are and at the time of the review.
// The library made it without a signature (authority.Issuer.Preview,
// authority.PreviewRoot): no key signs before the approval. It is shown,
// and never written.
type CertPreview struct {
	// Certificate describes the certificate.
	Certificate CertInfo
	// Text is the certificate as Inspect prints one, with every extension.
	Text string
	// PEM is the certificate, with an empty signature.
	PEM []byte
}

// previewOf describes the certificate of a review.
func previewOf(crt *x509.Certificate) CertPreview {
	var text strings.Builder
	print.Certificate(&text, crt, true)
	return CertPreview{
		Certificate: certInfo(crt),
		Text:        text.String(),
		PEM: pem.EncodeToMemory(&pem.Block{
			Type:  pemCertificate,
			Bytes: crt.Raw,
		}),
	}
}

// libraryPreview calls a preview of the library, which says what it
// would sign or why it refuses it. A panic of the library is an error.
func libraryPreview(preview func() (*x509.Certificate, error)) (crt *x509.Certificate, err error) {
	defer func() {
		if r := recover(); r != nil {
			crt, err = nil, errors.Errorf("the library fails: %v", r)
		}
	}()
	crt, err = preview()
	if err != nil {
		return nil, errors.WithMessage(err, previewFailed)
	}
	return crt, nil
}

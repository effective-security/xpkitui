package ops

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"slices"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// previewProfile returns a CSR profile of the development hierarchy as the
// lint of pkiconf reads it.
func previewProfile(t *testing.T, name string) *csr.CertificateRequest {
	t.Helper()
	report, err := pkiconf.LintCSRProfile(csrProfile(t, name), pkiconf.CSROptions{})
	require.NoError(t, err)
	require.False(t, report.Refused, report.Findings)
	return report.Request
}

// ownKeys are the extensions whose value is made of a key: of the key of
// the certificate, or of the key of its issuer.
var ownKeys = []string{
	oid.ExtensionSubjectKeyID.String(),
	oid.ExtensionAuthorityKeyID.String(),
}

// samePreview compares the certificate a preview made with the one ops
// signed: everything but the key, the serial number, the dates and the
// signature is the same, extension by extension.
func samePreview(t *testing.T, name string, signed, preview *x509.Certificate) {
	t.Helper()
	assert.Equal(t, signed.RawSubject, preview.RawSubject, "%s: subject", name)
	assert.Equal(t, signed.RawIssuer, preview.RawIssuer, "%s: issuer", name)
	assert.Equal(t, signed.Version, preview.Version, name)
	assert.Equal(t, signed.PublicKeyAlgorithm, preview.PublicKeyAlgorithm, name)
	assert.Equal(t, signed.SignatureAlgorithm, preview.SignatureAlgorithm, name)
	assert.Equal(t, signed.KeyUsage, preview.KeyUsage, name)
	assert.Equal(t, signed.ExtKeyUsage, preview.ExtKeyUsage, name)
	assert.Equal(t, signed.BasicConstraintsValid, preview.BasicConstraintsValid, name)
	assert.Equal(t, signed.IsCA, preview.IsCA, name)
	assert.Equal(t, signed.MaxPathLen, preview.MaxPathLen, name)
	assert.Equal(t, signed.MaxPathLenZero, preview.MaxPathLenZero, name)
	assert.Equal(t, signed.DNSNames, preview.DNSNames, name)
	assert.Equal(t, signed.IPAddresses, preview.IPAddresses, name)
	assert.Equal(t, signed.EmailAddresses, preview.EmailAddresses, name)
	assert.Equal(t, signed.URIs, preview.URIs, name)
	assert.Equal(t, signed.OCSPServer, preview.OCSPServer, name)
	assert.Equal(t, signed.CRLDistributionPoints, preview.CRLDistributionPoints, name)
	assert.Equal(t, signed.PolicyIdentifiers, preview.PolicyIdentifiers, name)

	// the length of the validity; the day it starts is the day of the run
	assert.InDelta(t, signed.NotAfter.Sub(signed.NotBefore).Seconds(), preview.NotAfter.Sub(preview.NotBefore).Seconds(),
		(2 * time.Minute).Seconds(), "%s: validity", name)

	// every extension, in its order, with its value, but for a value
	// that is made of a key
	require.Len(t, preview.Extensions, len(signed.Extensions), name)
	for i, want := range signed.Extensions {
		got := preview.Extensions[i]
		assert.Equal(t, want.Id.String(), got.Id.String(), "%s: extension %d", name, i)
		assert.Equal(t, want.Critical, got.Critical, "%s: extension %s", name, want.Id)
		if !slices.Contains(ownKeys, want.Id.String()) {
			assert.Equal(t, want.Value, got.Value, "%s: extension %s", name, want.Id)
		}
	}
	assert.NotEqual(t, signed.SerialNumber, preview.SerialNumber, name)
	assert.NotEqual(t, signed.RawSubjectPublicKeyInfo, preview.RawSubjectPublicKeyInfo, "%s: the key of the preview is its own", name)
}

// extensionIDs returns the extensions of a certificate.
func extensionIDs(list []pkix.Extension) []string {
	ids := make([]string, len(list))
	for i, ext := range list {
		ids[i] = ext.Id.String()
	}
	return ids
}

// TestPreviewIsTheCertificate is the acceptance check of the preview
// (PLAN.md, M4.4): the certificate pkiconf previews for a profile equals
// the certificate CreateRoot and SignCSR make with the same files, except
// for the key, the serial number and the dates. It runs along the
// development hierarchy of trustyca: a root, two CAs and a server.
func TestPreviewIsTheCertificate(t *testing.T) {
	t.Parallel()
	r, _ := memory(t)
	ctx := context.Background()
	dir := t.TempDir()

	// what ops makes, with the approval of every signature
	rootFiles := root(t, r, dir)
	l1Files, _ := issue(t, r, dir, "l1_ca", trustyL1, profileL1, rootFiles)
	l2Files, _ := issue(t, r, dir, "l2_ca", trustyL2, profileL2, l1Files)
	serverFiles, _ := issue(t, r, dir, "server", trustyServer, profileServer, l2Files)

	keys := keyCount(t, r)

	// what the preview makes of the same files
	ca, err := pkiconf.LintCAConfig(caConfig(t), pkiconf.CAOptions{})
	require.NoError(t, err)
	require.NotNil(t, ca.Config, ca.Findings)
	p := pkiconf.NewPreview()
	rootPreview, err := p.Root(ctx, pkiconf.PreviewRequest{
		Config:  ca.Config,
		Profile: profileRoot,
		Request: previewProfile(t, trustyRoot),
	})
	require.NoError(t, err)
	sign := func(issuer *pkiconf.PreviewCert, csrName, profile string) *pkiconf.PreviewCert {
		t.Helper()
		crt, err := p.Sign(ctx, issuer, pkiconf.PreviewRequest{
			Config:  ca.Config,
			Profile: profile,
			Request: previewProfile(t, csrName),
		})
		require.NoError(t, err)
		return crt
	}
	l1Preview := sign(rootPreview, trustyL1, profileL1)
	l2Preview := sign(l1Preview, trustyL2, profileL2)
	serverPreview := sign(l2Preview, trustyServer, profileServer)

	samePreview(t, "root", certificate(t, rootFiles+ExtCertificate), rootPreview.Certificate)
	samePreview(t, "l1", certificate(t, l1Files+ExtCertificate), l1Preview.Certificate)
	samePreview(t, "l2", certificate(t, l2Files+ExtCertificate), l2Preview.Certificate)
	samePreview(t, "server", certificate(t, serverFiles+ExtCertificate), serverPreview.Certificate)

	// the comparison is of something: the certificates have extensions
	assert.Subset(t, extensionIDs(serverPreview.Certificate.Extensions), []string{
		oid.ExtensionKeyUsage.String(),
		oid.ExtensionExtendedKeyUsage.String(),
		oid.ExtensionBasicConstraints.String(),
		oid.ExtensionSubjectAltName.String(),
		oid.ExtensionSubjectKeyID.String(),
		oid.ExtensionAuthorityKeyID.String(),
	})

	// a request that exists, as the review of a signature will have it
	// (M4.8): the certificate has the key of the request
	request := []byte(text(t, serverFiles+ExtRequest))
	again, err := p.Sign(ctx, l2Preview, pkiconf.PreviewRequest{
		Config:  ca.Config,
		Profile: profileServer,
		CSR:     request,
	})
	require.NoError(t, err)
	signed := certificate(t, serverFiles+ExtCertificate)
	assert.Equal(t, signed.RawSubjectPublicKeyInfo, again.Certificate.RawSubjectPublicKeyInfo)
	assert.Equal(t, signed.SubjectKeyId, again.Certificate.SubjectKeyId)
	assert.Equal(t, signed.RawSubject, again.Certificate.RawSubject)

	// nothing of the preview is among the files or the keys of the session
	assert.Len(t, files(t, dir), 12, "key, request and certificate of the four that ops made")
	assert.Equal(t, keys, keyCount(t, r))
}

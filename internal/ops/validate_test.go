package ops

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/effective-security/xpki/v2/x/print"
	"github.com/stretchr/testify/assert"

	"github.com/effective-security/xpkitui/internal/pkitest"
	"github.com/stretchr/testify/require"
)

func TestValidateCert(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	dir := t.TempDir()
	r := inspector()
	ctx := context.Background()
	leaf, ca, root := w.Leaf.Certificate, w.CA.Certificate, w.Root.Certificate
	roots := put(t, dir, "roots.pem", pkitest.PEM(w.Root))

	// the certificate with its CA in its file, and the root that is
	// trusted
	req := &ValidateCertRequest{
		Certs: []*x509.Certificate{leaf, ca},
		Root:  roots,
	}
	assert.False(t, req.Online())
	var result *ValidateCertResult
	printed(t,
		func() string {
			var b strings.Builder
			print.Certificates(&b, []*x509.Certificate{leaf, ca, root}, false)
			return b.String()
		},
		func() string {
			var err error
			result, err = r.ValidateCert(ctx, req)
			require.NoError(t, err)
			return result.Text
		})
	require.Len(t, result.Chain, 3)
	assert.Equal(t, []*x509.Certificate{leaf, ca, root}, []*x509.Certificate{result.Chain[0].Cert, result.Chain[1].Cert, result.Chain[2].Cert})
	assert.Equal(t, []int{1, 2, -1}, []int{result.Chain[0].Issuer, result.Chain[1].Issuer, result.Chain[2].Issuer})
	assert.Equal(t, roots, result.Roots)
	assert.False(t, result.Untrusted)
	assert.Empty(t, result.Expiring)
	assert.False(t, result.Checked)
	assert.Empty(t, result.Revocation)
	// the chain that is saved has no root
	assert.Equal(t, "chain.pem", result.Document.Name)
	saved, err := certutil.ParseChainFromPEM(result.Document.Data)
	require.NoError(t, err)
	assert.Equal(t, []*x509.Certificate{leaf, ca}, saved)
	// no request was made that was not asked for
	assert.Zero(t, w.Requests.Load())

	// the CA from a file of its own
	alone := &ValidateCertRequest{Certs: []*x509.Certificate{leaf}, Root: roots}
	_, err = r.ValidateCert(ctx, alone)
	require.ErrorIs(t, err, ErrNotVerified)
	require.ErrorContains(t, err, "CN=server.example.com")
	assert.Zero(t, w.Requests.Load())
	alone.CA = put(t, dir, "cas.pem", pkitest.PEM(w.CA))
	result, err = r.ValidateCert(ctx, alone)
	require.NoError(t, err)
	assert.Len(t, result.Chain, 3)

	// or from the address the certificate names, when that is asked for
	fetching := &ValidateCertRequest{Certs: []*x509.Certificate{leaf}, Root: roots, WithAIA: true}
	assert.True(t, fetching.Online())
	result, err = r.ValidateCert(ctx, fetching)
	require.NoError(t, err)
	assert.Len(t, result.Chain, 3)
	assert.EqualValues(t, 1, w.Requests.Load())

	// a root that is not trusted: the roots of the system do not have
	// the one of the test
	_, err = r.ValidateCert(ctx, &ValidateCertRequest{Certs: []*x509.Certificate{leaf, ca, root}})
	require.ErrorIs(t, err, ErrNotVerified)
	other := testca.NewEntity(testca.Subject(pkix.Name{CommonName: "Other Root"}), testca.Authority, testca.PrivateKey(pkitest.Key(t)))
	_, err = r.ValidateCert(ctx, &ValidateCertRequest{
		Certs: []*x509.Certificate{leaf, ca, root},
		Root:  put(t, dir, "other.pem", pkitest.PEM(other)),
	})
	require.ErrorIs(t, err, ErrNotVerified)

	// what cannot be a request, and files that are not there
	_, err = r.ValidateCert(ctx, &ValidateCertRequest{})
	require.EqualError(t, err, "a certificate is required")
	_, err = r.ValidateCert(ctx, &ValidateCertRequest{Certs: []*x509.Certificate{nil}})
	require.EqualError(t, err, "a certificate is required")
	_, err = r.ValidateCert(ctx, &ValidateCertRequest{Certs: req.Certs, Proxy: "nowhere"})
	require.ErrorContains(t, err, "the proxy is a URL")
	_, err = r.ValidateCert(ctx, &ValidateCertRequest{Certs: req.Certs, Timeout: -1})
	require.EqualError(t, err, "the timeout is not a time")
	_, err = r.ValidateCert(ctx, &ValidateCertRequest{Certs: req.Certs, Root: dir + "/none.pem"})
	require.ErrorContains(t, err, "the roots")
	_, err = r.ValidateCert(ctx, &ValidateCertRequest{Certs: req.Certs, Root: roots, CA: dir + "/none.pem"})
	require.ErrorContains(t, err, "the certificates of the CAs")
}

// With the revocation, every certificate of the chain but the root is
// asked about, by OCSP and by its CRL.
func TestValidateCertRevocation(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	r := inspector()
	ctx := context.Background()
	leaf, ca := w.Leaf.Certificate, w.CA.Certificate
	req := &ValidateCertRequest{
		Certs:      []*x509.Certificate{leaf, ca},
		Root:       put(t, t.TempDir(), "roots.pem", pkitest.PEM(w.Root)),
		Revocation: true,
	}
	assert.True(t, req.Online())

	result, err := r.ValidateCert(ctx, req)
	require.NoError(t, err)
	assert.True(t, result.Checked)
	assert.False(t, result.Revoked)
	assert.Equal(t, []RevocationCheck{
		{Subject: "CN=server.example.com", Method: MethodOCSP, URL: w.Server.URL + pkitest.OCSPPath, Status: StatusGood},
		{Subject: "CN=server.example.com", Method: MethodCRL, URL: w.Server.URL + pkitest.CRLPath, Status: StatusGood},
		// the CA names no place to ask
		{Subject: "O=Example, CN=Test CA", Method: MethodOCSP, Status: StatusUnknown, Err: "the certificate names no OCSP responder"},
		{Subject: "O=Example, CN=Test CA", Method: MethodCRL, Status: StatusUnknown, Err: "the certificate names no CRL distribution point"},
	}, result.Revocation)
	assert.EqualValues(t, 2, w.Requests.Load())

	// the certificate was revoked
	w.Revoked.Store(leaf.SerialNumber)
	result, err = r.ValidateCert(ctx, req)
	require.NoError(t, err)
	assert.True(t, result.Revoked)
	assert.Equal(t, StatusRevoked, result.Revocation[0].Status)
	assert.Equal(t, StatusRevoked, result.Revocation[1].Status)
	w.Revoked.Store(nil)

	// an address that is not asked, and one that does not answer: the
	// chain is verified, the status is not known
	odd := w.CA.Issue(
		testca.Subject(pkix.Name{CommonName: "odd"}),
		testca.PrivateKey(pkitest.Key(t)),
		testca.OCSPServer("ldap://dc/ocsp"),
		testca.CrlDpURL(w.Server.URL+"/none.crl"),
	).Certificate
	before := w.Requests.Load()
	result, err = r.ValidateCert(ctx, &ValidateCertRequest{
		Certs:      []*x509.Certificate{odd, ca},
		Root:       req.Root,
		Revocation: true,
	})
	require.NoError(t, err)
	assert.False(t, result.Revoked)
	assert.Equal(t, StatusUnknown, result.Revocation[0].Status)
	assert.Contains(t, result.Revocation[0].Err, "is not an address of HTTP or HTTPS")
	assert.Equal(t, StatusUnknown, result.Revocation[1].Status)
	assert.NotEmpty(t, result.Revocation[1].Err)
	assert.EqualValues(t, before+1, w.Requests.Load())
}

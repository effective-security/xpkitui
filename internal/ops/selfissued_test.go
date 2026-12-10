package ops

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"

	"github.com/effective-security/xpkitui/internal/pkitest"
)

// rolled returns a certificate for a new key of the root of the PKI, with
// the name of the root and the signature of its old key: what a key
// rollover makes. Its issuer name is its subject name, and it is not
// signed by itself. It names the CRL of the server of the PKI.
func rolled(t *testing.T, w *pkitest.World) *x509.Certificate {
	t.Helper()
	c := w.Root.Issue(
		testca.Subject(w.Root.Certificate.Subject),
		testca.Authority,
		testca.KeyUsage(x509.KeyUsageCertSign|x509.KeyUsageCRLSign),
		testca.PrivateKey(pkitest.Key(t)),
		testca.CrlDpURL(w.Server.URL+pkitest.CRLPath),
	).Certificate
	require.Equal(t, c.RawIssuer, c.RawSubject)
	require.NoError(t, c.CheckSignatureFrom(w.Root.Certificate))
	return c
}

// A certificate that has its own name as the issuer is signed by itself
// only when its key made the signature.
func TestSelfSigned(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	root, renewed := w.Root.Certificate, rolled(t, w)

	assert.True(t, selfSigned(root))
	assert.False(t, selfSigned(renewed), "the names are the same, the key is another")
	assert.False(t, selfSigned(w.CA.Certificate))
	assert.False(t, selfSigned(w.Leaf.Certificate))

	// a certificate that is not one of a CA and is signed by its own key
	alone := testca.NewEntity(
		testca.Subject(pkix.Name{CommonName: "alone"}),
		testca.PrivateKey(pkitest.Key(t)),
	).Certificate
	require.False(t, alone.IsCA)
	assert.True(t, selfSigned(alone))

	// a signature that cannot be checked: the names decide
	unknown := *root
	unknown.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	assert.True(t, selfSigned(&unknown))
	signed, checked := signedBy(&unknown, root)
	assert.False(t, signed)
	assert.False(t, checked)
	weak := *root
	weak.SignatureAlgorithm = x509.MD5WithRSA
	signed, checked = signedBy(&weak, root)
	assert.False(t, signed)
	assert.False(t, checked, "an algorithm the library refuses is not a wrong signature")

	// a signature that is checked, of the key and of another
	signed, checked = signedBy(w.CA.Certificate, root)
	assert.True(t, signed)
	assert.True(t, checked)
	signed, checked = signedBy(w.Leaf.Certificate, root)
	assert.False(t, signed)
	assert.True(t, checked)
}

// The certificate of a key rollover has its issuer in the tree, in a
// fetch and in the revocation checks of a validation.
func TestSelfIssuedHasAnIssuer(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	r := inspector()
	ctx := context.Background()
	root, renewed := w.Root.Certificate, rolled(t, w)

	// the tree: the root is signed by itself, the other one is below it
	result, err := r.CertInfo(ctx, &CertInfoRequest{
		In: Input{Text: string(testca.ToPEM(renewed)) + string(testca.ToPEM(root))},
	})
	require.NoError(t, err)
	require.Len(t, result.Certs, 2)
	assert.False(t, result.Certs[0].SelfSigned)
	assert.Equal(t, 1, result.Certs[0].Issuer)
	assert.True(t, result.Certs[1].SelfSigned)
	assert.Equal(t, -1, result.Certs[1].Issuer)
	assert.Equal(t, []Branch{{Index: 1, Depth: 0}, {Index: 0, Depth: 1}}, result.Tree())

	// the issuer of a fetch is the root, also when the list has the
	// certificate itself before it
	assert.Same(t, root, issuerOf(renewed, []*x509.Certificate{renewed, root}))
	assert.Nil(t, issuerOf(renewed, []*x509.Certificate{renewed}))
	assert.Same(t, root, issuerOf(root, nil))
	assert.True(t, (&FetchOCSPRequest{Cert: renewed, Chain: []*x509.Certificate{root}}).HasIssuer())
	assert.False(t, (&FetchOCSPRequest{Cert: renewed}).HasIssuer())

	// its CRL is the one the old key signs
	w.CRLSigner.Store(w.Root)
	fetched, err := r.FetchCRL(ctx, &FetchCRLRequest{Certs: []*x509.Certificate{renewed, root}})
	require.NoError(t, err)
	require.Len(t, fetched.CRLs, 1)
	assert.Equal(t, "O=Example, CN=Test Root", fetched.CRLs[0].Issuer)
	assert.Empty(t, fetched.CRLs[0].Problem)
	// without the root nothing is said about the signature
	fetched, err = r.FetchCRL(ctx, &FetchCRLRequest{Certs: []*x509.Certificate{renewed}})
	require.NoError(t, err)
	assert.Empty(t, fetched.CRLs[0].Issuer)
	assert.Empty(t, fetched.CRLs[0].Problem)

	// a validation asks about it, and not about the root
	client, err := httpClient("", 0)
	require.NoError(t, err)
	checks := checkRevocation(ctx, client, []*x509.Certificate{renewed, root})
	assert.Equal(t, []RevocationCheck{
		{Subject: "O=Example, CN=Test Root", Method: MethodOCSP, Status: StatusUnknown, Err: "the certificate names no OCSP responder"},
		{Subject: "O=Example, CN=Test Root", Method: MethodCRL, URL: w.Server.URL + pkitest.CRLPath, Status: StatusGood},
	}, checks)
	w.Revoked.Store(renewed.SerialNumber)
	checks = checkRevocation(ctx, client, []*x509.Certificate{renewed, root})
	require.Len(t, checks, 2)
	assert.Equal(t, StatusRevoked, checks[1].Status)
	assert.Empty(t, checkRevocation(ctx, client, []*x509.Certificate{root}))
	assert.Empty(t, checkRevocation(ctx, client, []*x509.Certificate{renewed}), "without its issuer nothing can be asked")
}

// A certificate with a SHA-1 signature, which the library does not take in
// a validation, still has its issuer in the tree: the signature is the one
// of the key.
func TestTreeOfOldSignatures(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	caKey, ok := w.CA.PrivateKey.(*ecdsa.PrivateKey)
	require.True(t, ok)
	template := &x509.Certificate{
		SerialNumber:       big.NewInt(1999),
		Subject:            pkix.Name{CommonName: "old.example.com"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(time.Hour),
		SignatureAlgorithm: x509.ECDSAWithSHA1,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, w.CA.Certificate, pkitest.Key(t).Public(), caKey)
	require.NoError(t, err)
	old, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	var weak x509.InsecureAlgorithmError
	require.True(t, errors.As(old.CheckSignatureFrom(w.CA.Certificate), &weak), "the library refuses the algorithm in a chain")

	list := []*x509.Certificate{old, w.CA.Certificate, w.Root.Certificate}
	assert.Equal(t, 1, issuerIndex(0, list))
	assert.Same(t, w.CA.Certificate, issuerOf(old, list[1:]))
	// and not below a certificate with the name of the CA and another key
	impostor := testca.NewEntity(
		testca.Subject(w.CA.Certificate.Subject),
		testca.Authority,
		testca.PrivateKey(pkitest.Key(t)),
	).Certificate
	assert.Equal(t, -1, issuerIndex(0, []*x509.Certificate{old, impostor}))
}

// A check that failed is not a good state, whatever number came with its
// error.
func TestStatusName(t *testing.T) {
	t.Parallel()
	failed := errors.New("the responder does not answer")
	assert.Equal(t, StatusGood, statusName(ocsp.Good, nil))
	assert.Equal(t, StatusRevoked, statusName(ocsp.Revoked, nil))
	assert.Equal(t, StatusUnknown, statusName(ocsp.Unknown, nil))
	for _, status := range []int{ocsp.Good, ocsp.Revoked, ocsp.Unknown, ocsp.ServerFailed, -1} {
		assert.Equal(t, StatusUnknown, statusName(status, failed), status)
	}
	// a number that is no state of a certificate
	assert.Equal(t, StatusUnknown, statusName(ocsp.ServerFailed, nil))
	assert.Equal(t, StatusUnknown, statusName(-1, nil))
}

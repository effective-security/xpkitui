package pkitest_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"

	"github.com/effective-security/xpkitui/internal/pkitest"
)

// get returns what the server of the world has at a path.
func get(ctx context.Context, t *testing.T, w *pkitest.World, path string) ([]byte, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.Server.URL+path, nil)
	require.NoError(t, err)
	client := w.Server.Client()
	client.Timeout = 30 * time.Second
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	return io.ReadAll(res.Body)
}

func TestWorld(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	ctx := context.Background()
	leaf, ca, root := w.Leaf.Certificate, w.CA.Certificate, w.Root.Certificate

	// the chain is one, and the certificate names the server
	require.NoError(t, leaf.CheckSignatureFrom(ca))
	require.NoError(t, ca.CheckSignatureFrom(root))
	require.NoError(t, root.CheckSignatureFrom(root))
	assert.Equal(t, []string{w.Server.URL + pkitest.CRLPath}, leaf.CRLDistributionPoints)
	assert.Equal(t, []string{w.Server.URL + pkitest.OCSPPath}, leaf.OCSPServer)
	assert.Equal(t, []string{w.Server.URL + pkitest.AIAPath}, leaf.IssuingCertificateURL)
	assert.Equal(t, pkitest.LeafName, leaf.Subject.CommonName)

	// the certificates as PEM, in their order
	var parsed []*x509.Certificate
	for rest := pkitest.PEM(w.Leaf, w.CA); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		parsed = append(parsed, c)
	}
	require.Len(t, parsed, 2)
	assert.True(t, parsed[0].Equal(leaf))
	assert.True(t, parsed[1].Equal(ca))

	// the server has the certificate of the CA, its CRL and its answers
	der, err := get(ctx, t, w, pkitest.AIAPath)
	require.NoError(t, err)
	assert.Equal(t, ca.Raw, der)

	der, err = get(ctx, t, w, pkitest.CRLPath)
	require.NoError(t, err)
	list, err := x509.ParseRevocationList(der)
	require.NoError(t, err)
	require.NoError(t, list.CheckSignatureFrom(ca))
	assert.Empty(t, list.RevokedCertificateEntries)

	der, err = get(ctx, t, w, pkitest.OCSPPath)
	require.NoError(t, err)
	answer, err := ocsp.ParseResponse(der, ca)
	require.NoError(t, err)
	assert.Equal(t, ocsp.Good, answer.Status)
	assert.Equal(t, leaf.SerialNumber, answer.SerialNumber)
	assert.EqualValues(t, 3, w.Requests.Load())

	// a certificate that was revoked
	w.Revoked.Store(leaf.SerialNumber)
	list, err = x509.ParseRevocationList(w.CRL(t))
	require.NoError(t, err)
	require.Len(t, list.RevokedCertificateEntries, 1)
	assert.Equal(t, leaf.SerialNumber, list.RevokedCertificateEntries[0].SerialNumber)
	answer, err = ocsp.ParseResponse(w.OCSP(t), ca)
	require.NoError(t, err)
	assert.Equal(t, ocsp.Revoked, answer.Status)
	// another serial number is in the CRL, and the certificate is good
	w.Revoked.Store(big.NewInt(1))
	answer, err = ocsp.ParseResponse(w.OCSP(t), ca)
	require.NoError(t, err)
	assert.Equal(t, ocsp.Good, answer.Status)

	// a CRL of another signer is not the one of the CA
	w.CRLSigner.Store(w.Root)
	list, err = x509.ParseRevocationList(w.CRL(t))
	require.NoError(t, err)
	require.Error(t, list.CheckSignatureFrom(ca))

	// a request, in DER and in PEM
	csr := pkitest.Request(t)
	request, err := x509.ParseCertificateRequest(csr)
	require.NoError(t, err)
	require.NoError(t, request.CheckSignature())
	block, _ := pem.Decode(pkitest.RequestPEM(csr))
	require.NotNil(t, block)
	assert.Equal(t, csr, block.Bytes)
}

// A server that is held does not answer until it is released; a client
// that gives up is let go.
func TestHold(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	release := w.Hold()

	ctx, cancel := context.WithCancel(context.Background())
	failed := make(chan error, 1)
	go func() {
		_, err := get(ctx, t, w, pkitest.AIAPath)
		failed <- err
	}()
	require.Eventually(t, func() bool { return w.Requests.Load() == 1 }, 30*time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, <-failed, context.Canceled)

	answered := make(chan []byte, 1)
	go func() {
		der, _ := get(context.Background(), t, w, pkitest.AIAPath)
		answered <- der
	}()
	require.Eventually(t, func() bool { return w.Requests.Load() == 2 }, 30*time.Second, time.Millisecond)
	select {
	case <-answered:
		require.Fail(t, "a held server answered")
	default:
	}
	release()
	assert.Equal(t, w.CA.Certificate.Raw, <-answered)
	// releasing again does nothing
	release()
	der, err := get(context.Background(), t, w, pkitest.AIAPath)
	require.NoError(t, err)
	assert.Equal(t, w.CA.Certificate.Raw, der)
}

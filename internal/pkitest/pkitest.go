package pkitest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

// The paths of the server of a World.
const (
	// CRLPath has the CRL of the CA.
	CRLPath = "/ca.crl"
	// OCSPPath is the OCSP responder of the CA.
	OCSPPath = "/ocsp"
	// AIAPath has the certificate of the CA.
	AIAPath = "/ca.cer"
)

// The names of the certificates of a World.
const (
	RootName = "Test Root"
	CAName   = "Test CA"
	LeafName = "server.example.com"
	// Organization is in the subject of the root and of the CA.
	Organization = "Example"
)

// crlNumber is the number of every CRL of a World.
const crlNumber = 7

// pemCertificate and pemRequest are the types of the PEM blocks.
const (
	pemCertificate = "CERTIFICATE"
	pemRequest     = "CERTIFICATE REQUEST"
)

// World is a root, a CA it signed and a certificate of that CA, with the
// server the certificate names.
type World struct {
	// Root, CA and Leaf are the three certificates, with their keys.
	Root, CA, Leaf *testca.Entity
	// Server has the CRL, the responder and the certificate of the CA.
	Server *httptest.Server
	// Requests counts the requests the server got.
	Requests atomic.Int32
	// Revoked is the serial number the CRL and the responder report as
	// revoked; none at the start.
	Revoked atomic.Pointer[big.Int]
	// CRLSigner signs the CRL: the CA, unless a test stores another.
	CRLSigner atomic.Pointer[testca.Entity]
	// Asked is the certificate the responder answers about: the leaf,
	// unless a test stores another.
	Asked atomic.Pointer[testca.Entity]

	// held is the channel the requests wait for, while there is one.
	held atomic.Pointer[chan struct{}]
}

// Key returns a new key for a certificate of a test.
func Key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

// New makes the certificates and starts the server, which is closed at
// the end of the test.
func New(t testing.TB) *World {
	t.Helper()
	w := &World{}
	mux := http.NewServeMux()
	w.Server = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.Requests.Add(1)
		if held := w.held.Load(); held != nil {
			select {
			case <-*held:
			case <-r.Context().Done():
				return
			}
		}
		mux.ServeHTTP(rw, r)
	}))
	t.Cleanup(w.Server.Close)

	authority := x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	w.Root = testca.NewEntity(
		testca.Subject(pkix.Name{CommonName: RootName, Organization: []string{Organization}}),
		testca.Authority,
		testca.KeyUsage(authority),
		testca.PrivateKey(Key(t)),
	)
	w.CA = w.Root.Issue(
		testca.Subject(pkix.Name{CommonName: CAName, Organization: []string{Organization}}),
		testca.Authority,
		testca.KeyUsage(authority),
		testca.PrivateKey(Key(t)),
	)
	w.Leaf = w.CA.Issue(
		testca.Subject(pkix.Name{CommonName: LeafName}),
		testca.DNSName(LeafName),
		testca.KeyUsage(x509.KeyUsageDigitalSignature),
		testca.ExtKeyUsage(x509.ExtKeyUsageServerAuth),
		testca.PrivateKey(Key(t)),
		testca.CrlDpURL(w.Server.URL+CRLPath),
		testca.OCSPServer(w.Server.URL+OCSPPath),
		testca.IssuingCertificateURL(w.Server.URL+AIAPath),
	)
	w.CRLSigner.Store(w.CA)
	w.Asked.Store(w.Leaf)

	mux.HandleFunc(CRLPath, func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write(w.CRL(t))
	})
	mux.HandleFunc(OCSPPath, func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write(w.OCSP(t))
	})
	mux.HandleFunc(AIAPath, func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write(w.CA.Certificate.Raw)
	})
	return w
}

// Hold makes every request to the server wait, as a server that does not
// answer, until the function it returns is called. A request whose client
// gives up ends without an answer.
func (w *World) Hold() (release func()) {
	held := make(chan struct{})
	w.held.Store(&held)
	return func() {
		if w.held.CompareAndSwap(&held, nil) {
			close(held)
		}
	}
}

// CRL returns the CRL of the CA, in DER: with the serial number of
// Revoked, signed by CRLSigner.
func (w *World) CRL(t testing.TB) []byte {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Minute)
	template := &x509.RevocationList{
		Number:     big.NewInt(crlNumber),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(24 * time.Hour),
	}
	if serial := w.Revoked.Load(); serial != nil {
		template.RevokedCertificateEntries = []x509.RevocationListEntry{{
			SerialNumber:   serial,
			RevocationTime: now.Add(-2 * time.Hour),
		}}
	}
	signer := w.CRLSigner.Load()
	der, err := x509.CreateRevocationList(rand.Reader, template, signer.Certificate, signer.PrivateKey)
	require.NoError(t, err)
	return der
}

// OCSP returns the answer of the CA about the certificate of Asked, in
// DER: good, or revoked when Revoked is its serial number.
func (w *World) OCSP(t testing.TB) []byte {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Minute)
	template := ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: w.Asked.Load().Certificate.SerialNumber,
		ThisUpdate:   now.Add(-time.Hour),
		NextUpdate:   now.Add(time.Hour),
	}
	if serial := w.Revoked.Load(); serial != nil && serial.Cmp(template.SerialNumber) == 0 {
		template.Status = ocsp.Revoked
		template.RevokedAt = now.Add(-2 * time.Hour)
	}
	der, err := ocsp.CreateResponse(w.CA.Certificate, w.CA.Certificate, template, w.CA.PrivateKey)
	require.NoError(t, err)
	return der
}

// PEM returns the certificates of entities as PEM, in their order.
func PEM(entities ...*testca.Entity) []byte {
	var out bytes.Buffer
	for _, e := range entities {
		_ = pem.Encode(&out, &pem.Block{Type: pemCertificate, Bytes: e.Certificate.Raw})
	}
	return out.Bytes()
}

// Request returns a certificate request with a key of its own, in DER.
func Request(t testing.TB) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "requested.example.com", Organization: []string{Organization}},
		DNSNames: []string{"requested.example.com", "www.example.com"},
	}, Key(t))
	require.NoError(t, err)
	return der
}

// RequestPEM returns a certificate request in DER as PEM.
func RequestPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: pemRequest, Bytes: der})
}

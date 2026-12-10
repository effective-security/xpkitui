package pkiconf

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The addresses of an issuer, with the two marks of its key identifier.
const (
	standInAIA  = "http://ca.example.com/:ISSUER_ID.crt"
	standInOCSP = "http://ocsp.example.com/${ISSUER_ID}"
	standInCRL  = "http://ca.example.com/ca.crl"
)

// keyProfile returns a CSR profile with a key of a kind.
func keyProfile(name, algo string, size int) *csr.CertificateRequest {
	return &csr.CertificateRequest{
		CommonName: name,
		Names: []csr.X509Name{{
			Country:      "US",
			Organization: "Example",
		}},
		KeyRequest: &csr.KeyRequest{
			A: algo,
			S: size,
		},
	}
}

// sameButSerial asserts that two certificates differ in nothing but the
// serial number and the signature: the names, the key, the algorithm and
// every extension in its order with its value are the same. The dates are
// those of two signatures, a moment apart.
func sameButSerial(t *testing.T, want, got *x509.Certificate) {
	t.Helper()
	assert.Equal(t, want.Version, got.Version)
	assert.Equal(t, want.RawSubject, got.RawSubject)
	assert.Equal(t, want.RawIssuer, got.RawIssuer)
	assert.Equal(t, want.RawSubjectPublicKeyInfo, got.RawSubjectPublicKeyInfo)
	assert.Equal(t, want.SignatureAlgorithm, got.SignatureAlgorithm)
	assert.Equal(t, want.Extensions, got.Extensions)
	assert.WithinDuration(t, want.NotBefore, got.NotBefore, time.Minute)
	assert.WithinDuration(t, want.NotAfter, got.NotAfter, time.Minute)
	assert.NotEqual(t, want.SerialNumber, got.SerialNumber)
	assert.NotEqual(t, want.Signature, got.Signature)
}

// TestStandIn signs one request twice, with the key of a CA and with a key
// that stands in for it, and compares the two certificates: they are the
// same but for the serial number and the signature.
func TestStandIn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := trustyConfig(t)
	kinds := []struct {
		algo string
		size int
		sig  x509.SignatureAlgorithm
	}{
		{csr.AlgoRSA, 2048, x509.SHA256WithRSA},
		{csr.AlgoECDSA, csr.CurveP384, x509.ECDSAWithSHA384},
		{csr.AlgoMLDSA, 65, x509.MLDSA65},
	}
	for _, kind := range kinds {
		t.Run(kind.algo, func(t *testing.T) {
			t.Parallel()
			// the keys of the CAs are in this preview, and in no other
			ceremony := NewPreview()
			root, err := ceremony.Root(ctx, PreviewRequest{
				Config:  cfg,
				Profile: "ROOT",
				Request: keyProfile("Root "+kind.algo, kind.algo, kind.size),
			})
			require.NoError(t, err)
			ca, err := ceremony.Sign(ctx, root, PreviewRequest{
				Config:  cfg,
				Profile: "L1_CA",
				Request: keyProfile("CA "+kind.algo, kind.algo, kind.size),
				AiaURL:  standInAIA,
			})
			require.NoError(t, err)
			leaf := PreviewRequest{
				Config:  cfg,
				Profile: "server",
				Request: keyProfile("leaf.example.com", csr.AlgoECDSA, csr.CurveP256),
				SAN:     []string{"leaf.example.com", "10.0.0.1"},
				AiaURL:  standInAIA,
				OcspURL: standInOCSP,
				CrlURL:  standInCRL,
			}
			signed, err := ceremony.Sign(ctx, ca, leaf)
			require.NoError(t, err)
			require.NotEmpty(t, signed.Certificate.AuthorityKeyId)
			require.NotEmpty(t, signed.Certificate.OCSPServer)

			for _, issuer := range []*PreviewCert{root, ca} {
				other := NewPreview()
				stand, err := other.StandIn(ctx, issuer.Certificate, x509.UnknownSignatureAlgorithm)
				require.NoError(t, err)
				require.True(t, stand.CanSign())
				assert.Empty(t, stand.Request)
				assert.Contains(t, string(stand.PEM), "-----BEGIN CERTIFICATE-----")

				// the certificate of the stand-in is the one of the CA
				// with another key
				assert.Equal(t, issuer.Certificate.RawSubject, stand.Certificate.RawSubject)
				assert.Equal(t, issuer.Certificate.RawIssuer, stand.Certificate.RawIssuer)
				assert.Equal(t, issuer.Certificate.Extensions, stand.Certificate.Extensions)
				assert.Equal(t, issuer.Certificate.SubjectKeyId, stand.Certificate.SubjectKeyId)
				assert.True(t, issuer.Certificate.NotBefore.Equal(stand.Certificate.NotBefore))
				assert.True(t, issuer.Certificate.NotAfter.Equal(stand.Certificate.NotAfter))
				assert.Equal(t, issuer.Certificate.PublicKeyAlgorithm, stand.Certificate.PublicKeyAlgorithm)
				assert.Equal(t, kind.sig, stand.Certificate.SignatureAlgorithm)
				require.NoError(t, stand.Certificate.CheckSignature(stand.Certificate.SignatureAlgorithm,
					stand.Certificate.RawTBSCertificate, stand.Certificate.Signature), "signed by its own key")
				assert.NotEqual(t, issuer.Certificate.RawSubjectPublicKeyInfo, stand.Certificate.RawSubjectPublicKeyInfo)
			}

			// the request that exists, signed by the key and by its stand-in
			other := NewPreview()
			stand, err := other.StandIn(ctx, ca.Certificate, x509.UnknownSignatureAlgorithm)
			require.NoError(t, err)
			again := leaf
			again.Request = nil
			again.CSR = signed.Request
			preview, err := other.Sign(ctx, stand, again)
			require.NoError(t, err)
			sameButSerial(t, signed.Certificate, preview.Certificate)
			assert.Equal(t, kind.sig, preview.Certificate.SignatureAlgorithm)
			assert.False(t, preview.CanSign(), "the key of the request is not known")
			require.NoError(t, preview.Certificate.CheckSignatureFrom(stand.Certificate))
			assert.Error(t, preview.Certificate.CheckSignatureFrom(ca.Certificate), "the key of the CA did not sign")

			// a CA below a root: the stand-in of the root
			standRoot, err := other.StandIn(ctx, root.Certificate, x509.UnknownSignatureAlgorithm)
			require.NoError(t, err)
			below, err := other.Sign(ctx, standRoot, PreviewRequest{
				Config:  cfg,
				Profile: "L1_CA",
				CSR:     ca.Request,
				AiaURL:  standInAIA,
			})
			require.NoError(t, err)
			sameButSerial(t, ca.Certificate, below.Certificate)
		})
	}
}

// selfSigned returns a certificate the standard library signs for a key
// with itself.
func selfSigned(t *testing.T, template *x509.Certificate, pub, prv any) *x509.Certificate {
	t.Helper()
	template.SerialNumber = big.NewInt(7)
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, prv)
	require.NoError(t, err)
	crt, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return crt
}

// TestStandInOfOtherKeys covers a key with an algorithm of its own, a
// certificate without a key identifier, and the keys nothing stands in for.
func TestStandInOfOtherKeys(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := trustyConfig(t)
	p := NewPreview()
	leaf, err := p.Root(ctx, PreviewRequest{
		Config:  cfg,
		Profile: "ROOT",
		Request: keyProfile("Any", csr.AlgoECDSA, csr.CurveP256),
	})
	require.NoError(t, err)
	server := PreviewRequest{
		Config:  cfg,
		Profile: "server",
		CSR:     leaf.Request,
		SAN:     []string{"leaf.example.com"},
	}

	t.Run("a key that signs with one algorithm", func(t *testing.T) {
		t.Parallel()
		root, err := p.Root(ctx, PreviewRequest{
			Config:  cfg,
			Profile: "ROOT",
			Request: keyProfile("RSA Root", csr.AlgoRSA, 2048),
		})
		require.NoError(t, err)
		// as the key of a KMS says it (csr.SignatureAlgorithmer)
		stand, err := p.StandIn(ctx, root.Certificate, x509.SHA384WithRSA)
		require.NoError(t, err)
		crt, err := p.Sign(ctx, stand, server)
		require.NoError(t, err)
		assert.Equal(t, x509.SHA384WithRSA, crt.Certificate.SignatureAlgorithm)
		require.NoError(t, crt.Certificate.CheckSignatureFrom(stand.Certificate))

		// the algorithm the library takes anyway
		stand, err = p.StandIn(ctx, root.Certificate, x509.SHA256WithRSA)
		require.NoError(t, err)
		crt, err = p.Sign(ctx, stand, server)
		require.NoError(t, err)
		assert.Equal(t, x509.SHA256WithRSA, crt.Certificate.SignatureAlgorithm)
	})

	t.Run("a certificate without a key identifier", func(t *testing.T) {
		t.Parallel()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		// not one of a CA: the standard library would give that one an
		// identifier
		bare := selfSigned(t, &x509.Certificate{
			Subject: pkix.Name{
				CommonName: "Bare",
			},
		}, key.Public(), key)
		require.Empty(t, bare.SubjectKeyId)

		stand, err := p.StandIn(ctx, bare, x509.UnknownSignatureAlgorithm)
		require.NoError(t, err)
		assert.Empty(t, stand.Certificate.SubjectKeyId, "none is made up")
		assert.Equal(t, bare.Extensions, stand.Certificate.Extensions)
		assert.Equal(t, bare.RawSubject, stand.Certificate.RawSubject)
		assert.False(t, stand.Certificate.IsCA)
	})

	t.Run("no stand-in", func(t *testing.T) {
		t.Parallel()
		_, err := p.StandIn(ctx, nil, x509.UnknownSignatureAlgorithm)
		require.ErrorIs(t, err, ErrPreviewRequest)

		pub, prv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		other := selfSigned(t, &x509.Certificate{
			Subject: pkix.Name{
				CommonName: "Ed25519",
			},
		}, pub, prv)
		_, err = p.StandIn(ctx, other, x509.UnknownSignatureAlgorithm)
		require.ErrorIs(t, err, ErrNoStandIn)

		weak, err := rsa.GenerateKey(rand.Reader, 1024)
		require.NoError(t, err)
		small := selfSigned(t, &x509.Certificate{
			Subject: pkix.Name{
				CommonName: "RSA 1024",
			},
		}, weak.Public(), weak)
		_, err = p.StandIn(ctx, small, x509.UnknownSignatureAlgorithm)
		require.ErrorIs(t, err, ErrNoStandIn)
		assert.Contains(t, err.Error(), "RSA 1024")

		// a key that has one algorithm does not sign with another
		pq, err := p.Root(ctx, PreviewRequest{
			Config:  cfg,
			Profile: "ROOT",
			Request: keyProfile("ML-DSA Root", csr.AlgoMLDSA, 65),
		})
		require.NoError(t, err)
		_, err = p.StandIn(ctx, pq.Certificate, x509.MLDSA87)
		require.ErrorIs(t, err, ErrNoStandIn)
		_, err = p.StandIn(ctx, pq.Certificate, x509.MLDSA65)
		require.NoError(t, err)

		stopped, cancel := context.WithCancel(ctx)
		cancel()
		_, err = p.StandIn(stopped, leaf.Certificate, x509.UnknownSignatureAlgorithm)
		require.ErrorIs(t, err, context.Canceled)
	})
}

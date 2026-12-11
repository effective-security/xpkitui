package ops

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/effective-security/xlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
)

// rulesConfig has profiles with rules about what they sign: the algorithm
// of the key and the names. The library checks them when it signs.
const rulesConfig = `profiles:
  root:
    expiry: 87600h
    usages:
      - cert sign
      - crl sign
    ca_constraint:
      is_ca: true
  rsa_root:
    description: a root with an RSA key
    expiry: 87600h
    usages:
      - cert sign
      - crl sign
    ca_constraint:
      is_ca: true
    allowed_key_algorithms:
      - rsa
  leaf:
    expiry: 1h
    usages:
      - signing
      - server auth
  rsa_leaf:
    description: signs RSA keys only
    expiry: 1h
    usages:
      - signing
    allowed_key_algorithms:
      - rsa
  named:
    description: signs the names of another domain
    expiry: 1h
    usages:
      - signing
    allowed_names: ^[a-z]+\.example\.org$
`

// The refusals of the library for rulesConfig.
const (
	refusedKey  = "public key algorithm ECDSA is not allowed by profile"
	refusedName = "CommonName does not match allowed list: leaf.example.com"
)

// counted is a provider whose keys count what they sign.
type counted struct {
	*hsm
	signed *atomic.Int32
}

// GetKey returns a key of the provider that counts its signatures.
func (c counted) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	key, err := c.hsm.GetKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	return countedKey{
		Signer: key.(crypto.Signer),
		signed: c.signed,
	}, nil
}

// countedKey is a key that counts its signatures.
type countedKey struct {
	crypto.Signer
	signed *atomic.Int32
}

// Sign counts and signs.
func (k countedKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	k.signed.Add(1)
	return k.Signer.Sign(rand, digest, opts)
}

// TestRulesOfAProfileAreFoundBeforeTheKey gives reviews a profile whose
// rule refuses what it is asked to sign. The library says so at the review,
// which asks it what it would sign, so the refusal comes before the
// approval, before the key of a root or of a request is made, and without
// a signature of the key of a CA.
func TestRulesOfAProfileAreFoundBeforeTheKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := counted{
		hsm:    newHSM(),
		signed: &atomic.Int32{},
	}
	r := live(one{p: h})
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	config := write("ca.yaml", rulesConfig)
	caProfile := write("ca_profile.yaml", reviewCA)
	leafProfile := write("leaf_profile.yaml", plainLeaf)
	root := func(profile, name string) *CreateRootRequest {
		return &CreateRootRequest{
			CSRProfile: caProfile,
			KeyLabel:   name,
			CAConfig:   config,
			Profile:    profile,
			Output:     filepath.Join(dir, name),
		}
	}

	// a root whose profile refuses the algorithm of its key
	_, err := r.ReviewRoot(ctx, root("rsa_root", "refused"))
	require.ErrorContains(t, err, previewFailed)
	require.ErrorContains(t, err, refusedKey+" rsa_root")
	assert.Zero(t, keyCount(t, r), "no key is made for a root the library does not sign")
	assert.Equal(t, []string{"ca.yaml", "ca_profile.yaml", "leaf_profile.yaml"}, files(t, dir))

	// the operation finds it too, for a request no review has seen
	in := reviewing()
	_, err = in.read(caProfile)
	require.NoError(t, err)
	_, err = in.config(config)
	require.NoError(t, err)
	direct := root("rsa_root", "unseen")
	direct.Provider = provider.Ref{
		Manufacturer: h.Manufacturer(),
		Model:        h.Model(),
	}
	direct.Token = "s1"
	direct.Label = "unseen"
	direct.Inputs = in.seen
	_, err = r.CreateRoot(ctx, direct, approved(t, direct))
	require.ErrorContains(t, err, refusedKey+" rsa_root")
	assert.Zero(t, keyCount(t, r), "the root is tried in memory before its key is made")
	assert.Len(t, files(t, dir), 3)

	// the CA of the rest: one key, which its review did not make
	review, err := r.ReviewRoot(ctx, root("root", "ca"))
	require.NoError(t, err)
	assert.Zero(t, keyCount(t, r))
	_, err = r.CreateRoot(ctx, review.Request, approved(t, review.Request))
	require.NoError(t, err)
	require.Equal(t, 1, keyCount(t, r))
	ca := filepath.Join(dir, "ca")
	made := len(files(t, dir))
	// the key of a root signs its request and its certificate
	h.signed.Store(0)

	request := func(name string) *CreateCSRRequest {
		return &CreateCSRRequest{
			CSRProfile: leafProfile,
			KeyLabel:   name,
			Output:     filepath.Join(dir, name),
		}
	}
	sign := func(profile, name string) *SignCSRRequest {
		return &SignCSRRequest{
			CSR:      filepath.Join(dir, name+ExtRequest),
			CACert:   ca + ExtCertificate,
			CAKey:    ca + ExtKey,
			CAConfig: config,
			Profile:  profile,
			Output:   filepath.Join(dir, name),
		}
	}

	// a certificate that is issued in a row: the rule is found before the
	// key of the request is made
	_, err = r.ReviewIssue(ctx, request("first"), sign("rsa_leaf", "first"))
	require.ErrorContains(t, err, previewFailed)
	require.ErrorContains(t, err, refusedKey+" rsa_leaf")
	_, err = r.ReviewIssue(ctx, request("first"), sign("named", "first"))
	require.ErrorContains(t, err, refusedName)
	assert.Equal(t, 1, keyCount(t, r), "no key is made for a request the CA does not sign")
	assert.Len(t, files(t, dir), made)
	assert.Zero(t, h.signed.Load(), "the key of the CA signs nothing at a review")

	// a request that exists
	first, err := r.ReviewIssue(ctx, request("leaf"), sign("leaf", "leaf"))
	require.NoError(t, err)
	assert.Equal(t, 1, keyCount(t, r))
	_, err = r.CreateCSR(ctx, first.Request, approved(t, first.Request))
	require.NoError(t, err)
	assert.Equal(t, 2, keyCount(t, r))
	// the key of the request signed the request
	h.signed.Store(0)

	for profile, refusal := range map[string]string{
		"rsa_leaf": refusedKey + " rsa_leaf",
		"named":    refusedName,
	} {
		_, err = r.ReviewSign(ctx, sign(profile, "leaf"))
		require.ErrorContains(t, err, previewFailed, profile)
		require.ErrorContains(t, err, refusal, profile)
	}
	assert.NoFileExists(t, filepath.Join(dir, "leaf"+ExtCertificate))

	second, err := r.ReviewSign(ctx, sign("leaf", "leaf"))
	require.NoError(t, err)
	assert.Zero(t, h.signed.Load(), "the certificate of a review is not signed")
	assert.Equal(t, 2, keyCount(t, r), "which is not a key of the provider")
	assert.NoFileExists(t, filepath.Join(dir, "leaf"+ExtCertificate))

	res, err := r.SignCSR(ctx, second.Request, approved(t, second.Request))
	require.NoError(t, err)
	assert.Equal(t, int32(1), h.signed.Load(), "the key of the CA signs once, after the approval")
	crt := certificate(t, res.CertificateFile)
	require.NoError(t, crt.CheckSignatureFrom(certificate(t, ca+ExtCertificate)))
	agrees(t, second, crt)
}

// TestCAOfAnyKey asks for a signature of a CA whose key is of a kind the
// library makes none of: the review needs the public key of the CA only,
// so its certificate is shown, and it is the one that is signed.
func TestCAOfAnyKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newReviewFiles(t)
	plain := f.request("plain", plainLeaf)

	// a CA of another program, with a key that is too small for the library
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "Old CA",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	req := f.sign(plain, "leaf", "old")
	req.CACert = f.write("old_ca.pem", string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	})))
	req.CAKey = f.write("old_ca.key", string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})))

	review, err := f.r.ReviewSign(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, "CN=Old CA", review.Preview.Certificate.Issuer)
	assert.NoFileExists(t, req.Output+ExtCertificate)
	res, err := f.r.SignCSR(ctx, review.Request, approved(t, review.Request))
	require.NoError(t, err)
	crt := certificate(t, res.CertificateFile)
	agrees(t, review, crt)
	ca, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.NoError(t, crt.CheckSignatureFrom(ca))
}

// locked is a buffer the formatter of the log writes to.
type locked struct {
	mu   sync.Mutex
	text bytes.Buffer
}

// Write adds what was logged.
func (l *locked) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

// String returns what was logged.
func (l *locked) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// TestReviewSignsNothing reads the log of a review and of its signature.
// The library logs every certificate it signs: there is no such line for a
// review, and one for the signature. The test does not run in parallel
// with the others: the formatter of xlog is one for the process.
func TestReviewSignsNothing(t *testing.T) {
	ctx := context.Background()
	f := newReviewFiles(t)
	plain := f.request("plain", plainLeaf)

	logged := func(run func()) string {
		out := &locked{}
		formatter := xlog.NewJSONFormatter(out)
		remove := xlog.InstallFormatter(formatter)
		run()
		remove()
		formatter.Flush()
		return out.String()
	}
	const signed = `"signed":"cert"`

	var (
		review *SignReview
		err    error
	)
	text := logged(func() {
		review, err = f.r.ReviewSign(ctx, f.sign(plain, "leaf", "logged"))
	})
	require.NoError(t, err)
	require.NotEmpty(t, review.Preview.Certificate.Serial)
	assert.NotContains(t, text, signed, "a review signs nothing")
	assert.NotContains(t, text, review.Preview.Certificate.Serial)

	var res *SignCSRResult
	text = logged(func() {
		res, err = f.r.SignCSR(ctx, review.Request, approved(t, review.Request))
	})
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(text, signed), text)
	assert.NotEqual(t, review.Preview.Certificate.Serial, res.Certificate.Serial)
	assert.NotContains(t, text, "PRIVATE KEY")
}

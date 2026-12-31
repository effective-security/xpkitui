package filekind

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures are the DER forms of the objects the tests recognize.
type fixtures struct {
	key     *ecdsa.PrivateKey
	root    []byte
	leaf    []byte
	request []byte
	crl     []byte
	ocsp    []byte
	keyDER  []byte
}

func newFixtures(t *testing.T) fixtures {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	notAfter := time.Date(2046, 12, 8, 0, 0, 0, 0, time.UTC)

	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA", Organization: []string{"example"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	root, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &key.PublicKey, key)
	require.NoError(t, err)
	rootCert, err := x509.ParseCertificate(root)
	require.NoError(t, err)

	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "leaf.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC),
	}
	leaf, err := x509.CreateCertificate(rand.Reader, leafTemplate, rootCert, &key.PublicKey, key)
	require.NoError(t, err)

	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "Issuing CA 1"},
	}, key)
	require.NoError(t, err)

	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(7),
		ThisUpdate: time.Now().Add(-time.Hour),
		NextUpdate: time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(2), RevocationTime: time.Now().Add(-time.Minute)},
			{SerialNumber: big.NewInt(3), RevocationTime: time.Now().Add(-time.Minute)},
		},
	}, rootCert, key)
	require.NoError(t, err)

	var resp ocspResponse
	resp.Response.Type = idPKIXOCSPBasic
	resp.Response.Response = []byte{0x30, 0x00}
	ocsp, err := asn1.Marshal(resp)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	return fixtures{key: key, root: root, leaf: leaf, request: request, crl: crl, ocsp: ocsp, keyDER: keyDER}
}

func pemOf(blockType string, ders ...[]byte) []byte {
	var out []byte
	for _, der := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})...)
	}
	return out
}

const (
	tokenYAML = `---
manufacturer: SoftHSM
model: SoftHSM v2
path: /usr/lib/softhsm/libsofthsm2.so
token_label: xpki_ceremony
pin: 4321-the-pin
`
	tokenJSON = `{
	"Manufacturer": "AWSKMS",
	"Model": "KMS",
	"Pin": "the-secret-of-the-json",
	"Attributes": "Region=us-west-2"
}`
	cryptoYAML = `default: /etc/pki/softhsm.yaml
providers:
  - /etc/pki/aws-kms.yaml
  - /etc/pki/gcp-kms.yaml
`
	caConfigYAML = `authority:
  issuers:
    - label: TrustyCA
      type: tls
      cert: /etc/pki/ca.pem
      key: /etc/pki/ca.key
profiles:
  server:
    expiry: 8760h
  ROOT:
    expiry: 87600h
  client:
    expiry: 8760h
`
	csrProfileYAML = `common_name: "[TEST] Trusty Root CA"
names:
  - c: US
    o: trusty.com
key:
  algo: ECDSA
  size: 384
`
	planYAML = `version: 1
name: trusty-root-2026
requests:
  - id: root
  - id: l1
signings:
  - id: root
    csr: root
    issuer: self
`
)

func TestDescribeContent(t *testing.T) {
	t.Parallel()
	fx := newFixtures(t)

	tcases := []struct {
		name    string
		data    []byte
		kind    Kind
		summary string
	}{
		{"token yaml", []byte(tokenYAML), Token, "SoftHSM SoftHSM v2"},
		{"token json", []byte(tokenJSON), Token, "AWSKMS KMS"},
		{"crypto", []byte(cryptoYAML), Crypto, "default softhsm.yaml, 2 providers"},
		{"crypto, default only", []byte("default: hsm.json\n"), Crypto, "default hsm.json"},
		{"crypto, one provider", []byte("providers: [a.yaml]\n"), Crypto, "1 provider"},
		{"ca config", []byte(caConfigYAML), CAConfig, "1 issuer, profiles: ROOT client server"},
		{"ca config, profiles only", []byte("profiles:\n  peer: {}\n"), CAConfig, "profiles: peer"},
		{"ca config, authority only", []byte("authority:\n  issuers: []\n"), CAConfig, "0 issuers"},
		{"csr profile", []byte(csrProfileYAML), CSRProfile, "CN=[TEST] Trusty Root CA, key ECDSA 384"},
		{"csr profile, json", []byte(`{"common_name": "ca", "key": {"algo": "RSA", "size": 4096}}`), CSRProfile, "CN=ca, key RSA 4096"},
		{"csr profile without a common name", []byte("names: [{o: x}]\nkey: {algo: ML-DSA, size: 65}\n"), CSRProfile, "key ML-DSA 65"},
		{"plan", []byte(planYAML), Plan, "trusty-root-2026, 2 requests, 1 signing"},
		// a plan of the template "root" has a root and nothing else
		{"plan, a root only", []byte("version: 1\nname: r\nroots:\n  - id: root\n"), Plan, "r, 1 root"},
		{"plan, all kinds", []byte("version: 1\nname: t\nroots: [{id: root}]\nrequests: [{id: l1}]\nsignings: [{id: l1}]\nbundles: [{id: b}]\n"), Plan, "t, 1 root, 1 request, 1 signing, 1 bundle"},
		{"plan, CRLs only", []byte("version: 1\nname: t\ncrls: [{id: c1}, {id: c2}]\n"), Plan, "t, 2 CRLs"},

		{"certificate pem", pemOf("CERTIFICATE", fx.root), Certificate, "CN=Test Root CA,O=example, CA, expires 2046-12-08"},
		{"certificate der", fx.root, Certificate, "CN=Test Root CA,O=example, CA, expires 2046-12-08"},
		{"chain", pemOf("CERTIFICATE", fx.leaf, fx.root), Certificate, "CN=leaf.example.com, expires 2027-06-01 (+1 more)"},
		{"certificate with text before", append([]byte("subject=leaf\n"), pemOf("CERTIFICATE", fx.leaf)...), Certificate, "CN=leaf.example.com, expires 2027-06-01"},
		{"request pem", pemOf("CERTIFICATE REQUEST", fx.request), Request, "CN=Issuing CA 1, ECDSA key"},
		{"request pem, old header", pemOf("NEW CERTIFICATE REQUEST", fx.request), Request, "CN=Issuing CA 1, ECDSA key"},
		{"request der", fx.request, Request, "CN=Issuing CA 1, ECDSA key"},
		{"crl pem", pemOf("X509 CRL", fx.crl), CRL, "CN=Test Root CA,O=example, 2 revoked, next update 2027-01-31"},
		{"crl der", fx.crl, CRL, "CN=Test Root CA,O=example, 2 revoked, next update 2027-01-31"},
		{"ocsp der", fx.ocsp, OCSP, "response status: successful"},
		{"ocsp pem", pemOf("OCSP RESPONSE", fx.ocsp), OCSP, "response status: successful"},

		{"key reference", []byte("pkcs11:manufacturer=SoftHSM;model=v2;id=1234?pin-value=4321\n"), KeyRef, "key kept by a provider"},
		{"plain key", pemOf("PRIVATE KEY", fx.keyDER), PlainKey, "private key in plain"},
		{"plain key, ec", pemOf("EC PRIVATE KEY", fx.keyDER), PlainKey, "private key in plain"},
		{"key and certificate", append(pemOf("PRIVATE KEY", fx.keyDER), pemOf("CERTIFICATE", fx.leaf)...), PlainKey, "private key in plain"},

		{"certificate pem, damaged", pemOf("CERTIFICATE", fx.root[:40]), Certificate, "not parsed: "},
		{"request pem, damaged", pemOf("CERTIFICATE REQUEST", []byte{1, 2}), Request, "not parsed: "},
		{"crl pem, damaged", pemOf("X509 CRL", []byte{1, 2}), CRL, "not parsed: "},
		{"ocsp pem, damaged", pemOf("OCSP RESPONSE", []byte{1, 2}), OCSP, "not parsed"},
		{"pem cut off", []byte("-----BEGIN CERTIFICATE-----\nMIIB"), Certificate, "invalid PEM"},
		{"pem of another type", pemOf("PUBLIC KEY", []byte{1}), Unknown, "PEM PUBLIC KEY"},
		{"pem header without end", []byte("-----BEGIN \n"), Unknown, "invalid PEM"},
		{"pem cut off, after text", []byte("notes\n-----BEGIN X509 CRL-----\nMIIB"), CRL, "invalid PEM"},
		{"pem inside json", []byte(`{"issuers": ["-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"]}`), Unknown, ""},
		{"pem inside yaml", []byte("cert: \"-----BEGIN CERTIFICATE-----\"\nname: x\n"), Unknown, ""},

		{"empty", nil, Unknown, "empty"},
		{"spaces", []byte(" \n\t\n"), Unknown, "empty"},
		{"text", []byte("just some notes\n"), Unknown, ""},
		{"yaml list", []byte("- a\n- b\n"), Unknown, ""},
		{"yaml of something else", []byte("name: x\nvalue: 1\n"), Unknown, ""},
		{"broken yaml", []byte("a: [1, 2\n"), Unknown, ""},
		{"broken json", []byte(`{"Manufacturer": `), Unknown, ""},
		{"binary", []byte{0x00, 0x01, 0xff, 0xfe}, Unknown, "binary file"},
		{"binary that starts as der", []byte{0x30, 0x82, 0xff, 0xff, 0x01}, Unknown, "binary file"},
		{"text that starts with the der tag", []byte("0123456789\n"), Unknown, ""},
		{"ocsp with another type", marshal(t, func(r *ocspResponse) { r.Response.Type = asn1.ObjectIdentifier{1, 2, 3} }), Unknown, "binary file"},
		{"ocsp with an unknown status", marshal(t, func(r *ocspResponse) { r.Status = 4 }), Unknown, "binary file"},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			info := DescribeContent(tc.data, true)
			assert.Equal(t, tc.kind, info.Kind)
			if strings.HasSuffix(tc.summary, ": ") {
				assert.True(t, strings.HasPrefix(info.Summary, tc.summary), info.Summary)
			} else {
				assert.Equal(t, tc.summary, info.Summary)
			}
		})
	}
}

// marshal returns an OCSP response of the fixtures with a change. The high
// tag of the explicit field keeps the result from being text.
func marshal(t *testing.T, change func(*ocspResponse)) []byte {
	t.Helper()
	var resp ocspResponse
	resp.Response.Type = idPKIXOCSPBasic
	resp.Response.Response = []byte{0x30, 0x00}
	change(&resp)
	der, err := asn1.Marshal(resp)
	require.NoError(t, err)
	return der
}

// TestNoSecretInSummary checks that a summary shows no PIN and no URI of a
// key.
func TestNoSecretInSummary(t *testing.T) {
	t.Parallel()
	for _, data := range []string{
		tokenYAML,
		tokenJSON,
		"pkcs11:manufacturer=SoftHSM;id=1234?pin-value=4321-the-pin",
		"manufacturer: 4321\npin: 4321-the-pin\nmodel:\n  pin: the-secret-of-the-json\n",
	} {
		info := DescribeContent([]byte(data), true)
		assert.NotContains(t, info.Summary, "the-pin")
		assert.NotContains(t, info.Summary, "the-secret")
		assert.NotContains(t, info.Summary, "pkcs11:")
	}
}

func TestPartOfAFile(t *testing.T) {
	t.Parallel()
	fx := newFixtures(t)

	// a CRL of many megabytes: only its beginning was read
	part := pemOf("X509 CRL", fx.crl)[:60]
	assert.Equal(t, Info{Kind: CRL, Summary: "large file"}, DescribeContent(part, false))

	// a bundle whose first certificate is complete
	bundle := pemOf("CERTIFICATE", fx.leaf, fx.root)
	info := DescribeContent(bundle[:len(bundle)-30], false)
	assert.Equal(t, Certificate, info.Kind)
	assert.Equal(t, "CN=leaf.example.com, expires 2027-06-01 (large file)", info.Summary)

	assert.Equal(t, Info{Summary: "large binary file"}, DescribeContent(fx.crl, false))
	assert.Equal(t, Info{Summary: "large text file"}, DescribeContent([]byte(cryptoYAML), false))
	assert.Equal(t, Info{Summary: "binary file"}, DescribeContent([]byte{0, 1, 2}, false))
}

func TestDescribe(t *testing.T) {
	t.Parallel()
	fx := newFixtures(t)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}

	// the name of a file says nothing
	assert.Equal(t, Certificate, Describe(write("notes.txt", pemOf("CERTIFICATE", fx.root))).Kind)
	assert.Equal(t, Token, Describe(write("root.pem", []byte(tokenYAML))).Kind)

	assert.Equal(t, Info{Summary: "empty"}, Describe(write("empty.pem", nil)))
	assert.Equal(t, Info{Summary: "not readable"}, Describe(filepath.Join(dir, "missing.pem")))
	assert.Equal(t, Info{Kind: Folder}, Describe(dir))

	write("request-20261208-root/manifest.json", []byte("{}"))
	assert.Equal(t, Info{Kind: Session}, Describe(filepath.Join(dir, "request-20261208-root")))
	write("signing-open/transcript.jsonl", []byte("{}\n"))
	assert.Equal(t, Info{Kind: Session}, Describe(filepath.Join(dir, "signing-open")))
	// a folder named as the file of a session does not make one
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "other", "manifest.json"), 0o700))
	assert.Equal(t, Info{Kind: Folder}, Describe(filepath.Join(dir, "other")))

	// a link is followed
	link := filepath.Join(dir, "link.pem")
	require.NoError(t, os.Symlink(filepath.Join(dir, "notes.txt"), link))
	assert.Equal(t, Certificate, Describe(link).Kind)

	// a file larger than what is read is recognized by its beginning
	large := append(pemOf("X509 CRL", fx.crl)[:40], make([]byte, MaxRead)...)
	assert.Equal(t, Info{Kind: CRL, Summary: "large file"}, Describe(write("large.crl", large)))
	// a file of exactly the limit is read whole
	exact := append(pemOf("CERTIFICATE", fx.leaf), []byte(strings.Repeat("\n", MaxRead))...)[:MaxRead]
	assert.Equal(t, "CN=leaf.example.com, expires 2027-06-01", Describe(write("exact.pem", exact)).Summary)

	if os.Geteuid() != 0 {
		secret := write("secret.pem", pemOf("CERTIFICATE", fx.root))
		require.NoError(t, os.Chmod(secret, 0))
		assert.Equal(t, Info{Summary: "not readable"}, Describe(secret))
	}
}

func TestKindNames(t *testing.T) {
	t.Parallel()
	for _, kind := range []Kind{Folder, Session, Token, Crypto, CAConfig, CSRProfile, Plan, Certificate, Request, CRL, OCSP, KeyRef, PlainKey} {
		assert.NotEmpty(t, kind.String(), kind)
	}
	assert.Empty(t, Unknown.String())
	assert.Empty(t, Kind("nokind").String())
}

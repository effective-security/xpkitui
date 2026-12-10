package ops

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/effective-security/xpki/v2/x/print"
	"github.com/stretchr/testify/assert"

	"github.com/effective-security/xpkitui/internal/pkitest"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"

	"github.com/effective-security/xpkitui/internal/filekind"
)

// put writes a file of a test and returns its path.
func put(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

// inspector returns a runner without providers, as Inspect needs none.
func inspector() *Runner {
	return New(nil, Options{})
}

// printed checks that got is what render prints. The text of x/print has
// the time that is left to an expiry, in minutes: it is rendered before
// and after the operation, and got is one of the two.
func printed(t *testing.T, render func() string, operation func() string) {
	t.Helper()
	before := render()
	got := operation()
	after := render()
	require.NotEmpty(t, got)
	if got != before {
		assert.Equal(t, after, got)
	}
}

func TestInput(t *testing.T) {
	t.Parallel()
	require.EqualError(t, Input{}.Validate(), "a file or pasted text is required")
	require.EqualError(t, Input{Path: "a", Text: "b"}.Validate(), "a file and pasted text are given: one of them is expected")
	require.NoError(t, Input{Path: "a"}.Validate())
	require.NoError(t, Input{Text: "b"}.Validate())
	assert.Equal(t, "/x/a.pem", Input{Path: "/x/a.pem"}.Name())
	assert.Equal(t, "pasted text", Input{Text: "b"}.Name())

	_, err := Input{Text: "12345"}.read(4)
	require.ErrorIs(t, err, ErrTooLarge)
	data, err := Input{Text: "1234"}.read(4)
	require.NoError(t, err)
	assert.Equal(t, "1234", string(data))
}

// The text of a certificate view is what x/print gives for the parsed
// certificates, for a file, for one certificate in DER and for pasted text.
func TestCertInfo(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	dir := t.TempDir()
	r := inspector()
	ctx := context.Background()
	chain := []*x509.Certificate{w.Leaf.Certificate, w.CA.Certificate, w.Root.Certificate}
	file := put(t, dir, "chain.pem", pkitest.PEM(w.Leaf, w.CA, w.Root))

	var result *CertInfoResult
	printed(t,
		func() string {
			var b strings.Builder
			print.Certificates(&b, chain, false)
			return b.String()
		},
		func() string {
			var err error
			result, err = r.CertInfo(ctx, &CertInfoRequest{In: Input{Path: file}})
			require.NoError(t, err)
			return result.Text
		})
	require.Len(t, result.Certs, 3)
	assert.Equal(t, chain, result.All)
	assert.Equal(t, chain, result.X509())
	assert.NotContains(t, result.Text, "Extensions:")

	// each certificate has its own text, its issuer and its state
	for i, c := range result.Certs {
		assert.Equal(t, chain[i], c.Cert)
		assert.Contains(t, c.Text, "Subject: "+certutil.NameToString(&chain[i].Subject))
		assert.False(t, c.Expired)
		assert.False(t, c.NotYetValid)
	}
	assert.Equal(t, []int{1, 2, -1}, []int{result.Certs[0].Issuer, result.Certs[1].Issuer, result.Certs[2].Issuer})
	assert.Equal(t, []bool{false, false, true}, []bool{result.Certs[0].SelfSigned, result.Certs[1].SelfSigned, result.Certs[2].SelfSigned})
	// the tree has the root first
	assert.Equal(t, []Branch{{Index: 2, Depth: 0}, {Index: 1, Depth: 1}, {Index: 0, Depth: 2}}, result.Tree())

	// what is saved is the list in PEM, with comments
	assert.Equal(t, "chain.pem", result.Document.Name)
	assert.Contains(t, string(result.Document.Data), "#   Subject: CN=server.example.com")
	saved, err := certutil.ParseChainFromPEM(result.Document.Data)
	require.NoError(t, err)
	assert.Equal(t, chain, saved)

	// every extension, when it is asked for
	withExtensions, err := r.CertInfo(ctx, &CertInfoRequest{In: Input{Path: file}, Extensions: true})
	require.NoError(t, err)
	assert.Contains(t, withExtensions.Text, "Extensions:")
	assert.Contains(t, withExtensions.Certs[0].Text, "Extensions:")

	// one certificate in DER
	der, err := r.CertInfo(ctx, &CertInfoRequest{In: Input{Path: put(t, dir, "leaf.cer", w.Leaf.Certificate.Raw)}})
	require.NoError(t, err)
	require.Len(t, der.Certs, 1)
	assert.Equal(t, w.Leaf.Certificate, der.Certs[0].Cert)
	assert.Equal(t, -1, der.Certs[0].Issuer)
	assert.Equal(t, "leaf.pem", der.Document.Name)

	// pasted text
	pasted, err := r.CertInfo(ctx, &CertInfoRequest{In: Input{Text: string(pkitest.PEM(w.CA))}})
	require.NoError(t, err)
	require.Len(t, pasted.Certs, 1)
	assert.Equal(t, "certificates.pem", pasted.Document.Name)

	// what is not a certificate
	_, err = r.CertInfo(ctx, &CertInfoRequest{})
	require.EqualError(t, err, "a file or pasted text is required")
	_, err = r.CertInfo(ctx, &CertInfoRequest{In: Input{Path: file}, NotAfter: "soon"})
	require.EqualError(t, err, `the time to the expiry is a duration such as 720h: "soon" is not one`)
	_, err = r.CertInfo(ctx, &CertInfoRequest{In: Input{Path: filepath.Join(dir, "none.pem")}})
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = r.CertInfo(ctx, &CertInfoRequest{In: Input{Text: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"}})
	require.EqualError(t, err, "the input has no certificate")
	_, err = r.CertInfo(ctx, &CertInfoRequest{In: Input{Text: "nothing of the kind"}})
	require.ErrorContains(t, err, "unable to parse the certificates")
	_, err = r.CertInfo(ctx, &CertInfoRequest{In: Input{Path: dir}})
	require.ErrorContains(t, err, "is not a file")
}

// The filters of cert info: --no-expired and --not-after.
func TestCertInfoFilters(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, time.December, 9, 12, 0, 0, 0, time.UTC)
	made := func(cn string, notAfter time.Time) *testca.Entity {
		return testca.NewEntity(
			testca.Subject(pkix.Name{CommonName: cn}),
			testca.PrivateKey(pkitest.Key(t)),
			testca.NotBefore(now.Add(-48*time.Hour)),
			testca.NotAfter(notAfter),
		)
	}
	expired := made("expired", now.Add(-time.Hour))
	soon := made("soon", now.Add(10*24*time.Hour))
	later := made("later", now.Add(400*24*time.Hour))
	future := testca.NewEntity(
		testca.Subject(pkix.Name{CommonName: "future"}),
		testca.PrivateKey(pkitest.Key(t)),
		testca.NotBefore(now.Add(time.Hour)),
		testca.NotAfter(now.Add(400*24*time.Hour)),
	)
	in := Input{Text: string(pkitest.PEM(expired, soon, later, future))}
	r := New(nil, Options{Now: func() time.Time { return now }})
	names := func(req CertInfoRequest) []string {
		req.In = in
		result, err := r.CertInfo(context.Background(), &req)
		require.NoError(t, err)
		assert.Len(t, result.All, 4, "the filters leave the certificates of the input")
		var out []string
		for _, c := range result.Certs {
			out = append(out, c.Cert.Subject.CommonName)
		}
		return out
	}

	assert.Equal(t, []string{"expired", "soon", "later", "future"}, names(CertInfoRequest{}))
	assert.Equal(t, []string{"soon", "later", "future"}, names(CertInfoRequest{NoExpired: true}))
	assert.Equal(t, []string{"expired", "soon"}, names(CertInfoRequest{NotAfter: "720h"}))
	assert.Equal(t, []string{"soon"}, names(CertInfoRequest{NotAfter: "720h", NoExpired: true}))
	assert.Empty(t, names(CertInfoRequest{NotAfter: "1h", NoExpired: true}))

	// where the clock is in the validity of each
	result, err := r.CertInfo(context.Background(), &CertInfoRequest{In: in})
	require.NoError(t, err)
	assert.True(t, result.Certs[0].Expired)
	assert.False(t, result.Certs[1].Expired)
	assert.True(t, result.Certs[3].NotYetValid)
	assert.False(t, result.Certs[2].NotYetValid)
}

// The tree of certificates that are not one chain.
func TestCertificateTree(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	other := testca.NewEntity(testca.Subject(pkix.Name{CommonName: "Other Root"}), testca.Authority, testca.PrivateKey(pkitest.Key(t)))
	second := w.CA.Issue(testca.Subject(pkix.Name{CommonName: "second"}), testca.PrivateKey(pkitest.Key(t)))
	// a certificate with the name of the CA and another key: the name is
	// its issuer's, the signature is not
	impostor := testca.NewEntity(
		testca.Subject(w.CA.Certificate.Subject),
		testca.Authority,
		testca.PrivateKey(pkitest.Key(t)),
	)

	result, err := inspector().CertInfo(context.Background(), &CertInfoRequest{
		In: Input{Text: string(pkitest.PEM(w.Leaf, impostor, other, w.CA, second, w.Root))},
	})
	require.NoError(t, err)
	issuers := make([]int, len(result.Certs))
	for i, c := range result.Certs {
		issuers[i] = c.Issuer
	}
	// the key decides between two certificates with the name of the issuer
	assert.Equal(t, []int{3, -1, -1, 5, 3, -1}, issuers)
	assert.Equal(t, []Branch{
		{Index: 1, Depth: 0},
		{Index: 2, Depth: 0},
		{Index: 5, Depth: 0},
		{Index: 3, Depth: 1},
		{Index: 0, Depth: 2},
		{Index: 4, Depth: 2},
	}, result.Tree())

	// a certificate with the name of the issuer and another key is not
	// the issuer, also when the one that signed is not there
	result, err = inspector().CertInfo(context.Background(), &CertInfoRequest{
		In: Input{Text: string(pkitest.PEM(w.Leaf, impostor))},
	})
	require.NoError(t, err)
	assert.Equal(t, -1, result.Certs[0].Issuer)
	assert.Equal(t, []Branch{{Index: 0, Depth: 0}, {Index: 1, Depth: 0}}, result.Tree())

	// certificates that name each other as issuer are listed all the same
	circle := tree([]Certificate{{Issuer: 1}, {Issuer: 0}, {Issuer: -1}})
	assert.Equal(t, []Branch{{Index: 2, Depth: 0}, {Index: 0, Depth: 0}, {Index: 1, Depth: 1}}, circle)
}

func TestCSRInfo(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	r := inspector()
	ctx := context.Background()
	der := pkitest.Request(t)
	parsed, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	var want strings.Builder
	print.CertificateRequest(&want, parsed)
	asPEM := pem.EncodeToMemory(&pem.Block{Type: pemRequest, Bytes: der})

	for name, in := range map[string]Input{
		"PEM file": {Path: put(t, dir, "req.csr", asPEM)},
		"DER file": {Path: put(t, dir, "req.der", der)},
		"pasted":   {Text: "some words first\n" + string(asPEM)},
		"new":      {Text: string(pem.EncodeToMemory(&pem.Block{Type: pemNewRequest, Bytes: der}))},
	} {
		result, err := r.CSRInfo(ctx, &CSRInfoRequest{In: in})
		require.NoError(t, err, name)
		assert.Equal(t, want.String(), result.Text, name)
		assert.Equal(t, "requested.example.com", result.Request.Subject.CommonName, name)
		assert.Empty(t, result.SignatureError, name)
	}
	assert.Contains(t, want.String(), "Subject: O=Example, CN=requested.example.com")
	assert.Contains(t, want.String(), "  - www.example.com")

	// a request that was changed after it was signed is shown, and said
	changed := bytes.Replace(der, []byte("requested"), []byte("requestee"), 1)
	result, err := r.CSRInfo(ctx, &CSRInfoRequest{In: Input{Text: string(pem.EncodeToMemory(&pem.Block{Type: pemRequest, Bytes: changed}))}})
	require.NoError(t, err)
	assert.Contains(t, result.Text, "requestee.example.com")
	assert.NotEmpty(t, result.SignatureError)

	_, err = r.CSRInfo(ctx, &CSRInfoRequest{})
	require.EqualError(t, err, "a file or pasted text is required")
	_, err = r.CSRInfo(ctx, &CSRInfoRequest{In: Input{Text: string(pkitest.PEM(pkitest.New(t).Root))}})
	require.EqualError(t, err, "the PEM text has no certificate request")
	_, err = r.CSRInfo(ctx, &CSRInfoRequest{In: Input{Text: "not a request"}})
	require.ErrorContains(t, err, "unable to parse the certificate request")
	_, err = r.CSRInfo(ctx, &CSRInfoRequest{In: Input{Path: filepath.Join(dir, "none")}})
	require.ErrorContains(t, err, "unable to load the certificate request")
}

func TestCRLInfo(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	w.Revoked.Store(big.NewInt(4711))
	dir := t.TempDir()
	r := inspector()
	ctx := context.Background()
	der := w.CRL(t)
	parsed, err := x509.ParseRevocationList(der)
	require.NoError(t, err)

	for name, in := range map[string]Input{
		"DER file": {Path: put(t, dir, "ca.crl", der)},
		"PEM file": {Path: put(t, dir, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: pemCRL, Bytes: der}))},
		"pasted":   {Text: string(pem.EncodeToMemory(&pem.Block{Type: pemCRL, Bytes: der}))},
	} {
		var result *CRLInfoResult
		printed(t,
			func() string {
				var b strings.Builder
				print.CertificateList(&b, parsed)
				return b.String()
			},
			func() string {
				var err error
				result, err = r.CRLInfo(ctx, &CRLInfoRequest{In: in})
				require.NoError(t, err, name)
				return result.Text
			})
		assert.Contains(t, result.Text, "Issuer: CN=Test CA,O=Example", name)
		assert.Contains(t, result.Text, "  - 4711 | ", name)
		require.Len(t, result.List.RevokedCertificateEntries, 1, name)
	}

	_, err = r.CRLInfo(ctx, &CRLInfoRequest{})
	require.EqualError(t, err, "a file or pasted text is required")
	_, err = r.CRLInfo(ctx, &CRLInfoRequest{In: Input{Text: string(pkitest.PEM(w.Root))}})
	require.EqualError(t, err, "the PEM text has no CRL")
	_, err = r.CRLInfo(ctx, &CRLInfoRequest{In: Input{Path: put(t, dir, "leaf.cer", w.Leaf.Certificate.Raw)}})
	require.ErrorContains(t, err, "unable to parse the CRL")
	_, err = r.CRLInfo(ctx, &CRLInfoRequest{In: Input{Path: filepath.Join(dir, "none")}})
	require.ErrorContains(t, err, "unable to load the CRL")
}

func TestOCSPInfo(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	dir := t.TempDir()
	r := inspector()
	ctx := context.Background()
	der := w.OCSP(t)
	file := put(t, dir, "leaf.ocsp", der)
	parsed, err := ocsp.ParseResponse(der, nil)
	require.NoError(t, err)

	// without an issuer nothing is checked, and the view says so
	var result *OCSPInfoResult
	printed(t,
		func() string {
			var b strings.Builder
			print.OCSPResponse(&b, parsed, true)
			return b.String()
		},
		func() string {
			var err error
			result, err = r.OCSPInfo(ctx, &OCSPInfoRequest{In: Input{Path: file}})
			require.NoError(t, err)
			return result.Text
		})
	assert.Contains(t, result.Text, "Status: good")
	assert.False(t, result.Verified)
	assert.Empty(t, result.Issuer)
	assert.Empty(t, result.Problem)
	assert.Equal(t, w.Leaf.Certificate.SerialNumber, result.Response.SerialNumber)

	// with the issuer the response is verified
	issuer := put(t, dir, "ca.pem", pkitest.PEM(w.CA, w.Root))
	result, err = r.OCSPInfo(ctx, &OCSPInfoRequest{In: Input{Path: file}, Issuer: issuer})
	require.NoError(t, err)
	assert.True(t, result.Verified)
	assert.Equal(t, "O=Example, CN=Test CA", result.Issuer)
	assert.Empty(t, result.Problem)

	// in PEM, pasted
	result, err = r.OCSPInfo(ctx, &OCSPInfoRequest{
		In:     Input{Text: string(pem.EncodeToMemory(&pem.Block{Type: pemOCSP, Bytes: der}))},
		Issuer: issuer,
	})
	require.NoError(t, err)
	assert.True(t, result.Verified)

	// with another certificate the response is shown, and what is wrong
	wrong := put(t, dir, "root.pem", pkitest.PEM(w.Root))
	result, err = r.OCSPInfo(ctx, &OCSPInfoRequest{In: Input{Path: file}, Issuer: wrong})
	require.NoError(t, err)
	assert.False(t, result.Verified)
	assert.NotEmpty(t, result.Problem)
	assert.Equal(t, "O=Example, CN=Test Root", result.Issuer)
	assert.Contains(t, result.Text, "Status: good")

	_, err = r.OCSPInfo(ctx, &OCSPInfoRequest{})
	require.EqualError(t, err, "a file or pasted text is required")
	_, err = r.OCSPInfo(ctx, &OCSPInfoRequest{In: Input{Path: file}, Issuer: filepath.Join(dir, "none.pem")})
	require.ErrorContains(t, err, "the certificate of the issuer")
	_, err = r.OCSPInfo(ctx, &OCSPInfoRequest{In: Input{Path: file}, Issuer: put(t, dir, "empty.pem", []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"))})
	require.ErrorContains(t, err, "has no certificate")
	_, err = r.OCSPInfo(ctx, &OCSPInfoRequest{In: Input{Text: string(pkitest.PEM(w.Root))}})
	require.EqualError(t, err, "the PEM text has no OCSP response")
	_, err = r.OCSPInfo(ctx, &OCSPInfoRequest{In: Input{Path: wrong}, Issuer: issuer})
	require.ErrorContains(t, err, "the PEM text has no OCSP response")
	_, err = r.OCSPInfo(ctx, &OCSPInfoRequest{In: Input{Path: put(t, dir, "leaf.cer", w.Leaf.Certificate.Raw)}})
	require.ErrorContains(t, err, "unable to parse the OCSP response")
	_, err = r.OCSPInfo(ctx, &OCSPInfoRequest{In: Input{Path: put(t, dir, "leaf2.cer", w.Leaf.Certificate.Raw)}, Issuer: issuer})
	require.ErrorContains(t, err, "unable to parse the OCSP response")
	_, err = r.OCSPInfo(ctx, &OCSPInfoRequest{In: Input{Path: filepath.Join(dir, "none")}})
	require.ErrorContains(t, err, "unable to load the OCSP response")
}

// Inspect finds out what an input is and gives the view of its kind; a
// key and a configuration are not shown.
func TestInspect(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	dir := t.TempDir()
	r := inspector()
	ctx := context.Background()
	csr := pkitest.Request(t)

	for name, tc := range map[string]struct {
		in   Input
		kind filekind.Kind
		text string
	}{
		"certificates":   {Input{Path: put(t, dir, "chain.pem", pkitest.PEM(w.Leaf, w.CA))}, filekind.Certificate, "Subject: CN=server.example.com"},
		"certificate":    {Input{Path: put(t, dir, "leaf.cer", w.Leaf.Certificate.Raw)}, filekind.Certificate, "Subject: CN=server.example.com"},
		"pasted":         {Input{Text: string(pkitest.PEM(w.Root))}, filekind.Certificate, "Subject: O=Example, CN=Test Root"},
		"request":        {Input{Path: put(t, dir, "req.csr", pem.EncodeToMemory(&pem.Block{Type: pemRequest, Bytes: csr}))}, filekind.Request, "Subject: O=Example, CN=requested.example.com"},
		"request in DER": {Input{Path: put(t, dir, "req.der", csr)}, filekind.Request, "Subject: O=Example, CN=requested.example.com"},
		"CRL":            {Input{Path: put(t, dir, "ca.crl", w.CRL(t))}, filekind.CRL, "Issuer: CN=Test CA,O=Example"},
		"OCSP":           {Input{Path: put(t, dir, "leaf.ocsp", w.OCSP(t))}, filekind.OCSP, "Status: good"},
	} {
		result, err := r.Inspect(ctx, &InspectRequest{In: tc.in})
		require.NoError(t, err, name)
		assert.Equal(t, tc.kind, result.Kind, name)
		assert.Contains(t, result.Text(), tc.text, name)
		set := 0
		for _, is := range []bool{result.Certs != nil, result.Request != nil, result.CRL != nil, result.OCSP != nil} {
			if is {
				set++
			}
		}
		assert.Equal(t, 1, set, name)
	}
	assert.Empty(t, (&InspectResult{}).Text())

	// the options of the views
	result, err := r.Inspect(ctx, &InspectRequest{In: Input{Text: string(pkitest.PEM(w.Leaf))}, Extensions: true})
	require.NoError(t, err)
	assert.Contains(t, result.Text(), "Extensions:")
	result, err = r.Inspect(ctx, &InspectRequest{In: Input{Text: string(pkitest.PEM(w.Leaf))}, NotAfter: "1h"})
	require.NoError(t, err)
	assert.Empty(t, result.Certs.Certs)
	assert.Len(t, result.Certs.All, 1)
	result, err = r.Inspect(ctx, &InspectRequest{
		In:     Input{Path: filepath.Join(dir, "leaf.ocsp")},
		Issuer: put(t, dir, "ca.pem", pkitest.PEM(w.CA)),
	})
	require.NoError(t, err)
	assert.True(t, result.OCSP.Verified)

	// a key is never shown, and nothing of it is in the error
	keyPEM, err := testca.GenerateECDSAKeyInPEM(rand.Reader, elliptic.P256())
	require.NoError(t, err)
	_, err = r.Inspect(ctx, &InspectRequest{In: Input{Path: put(t, dir, "ca.key", keyPEM)}})
	require.ErrorIs(t, err, ErrNotInspected)
	require.ErrorContains(t, err, "ca.key is plain key")
	body := strings.Split(string(keyPEM), "\n")[1]
	assert.NotContains(t, err.Error(), body)
	_, err = r.Inspect(ctx, &InspectRequest{In: Input{Text: string(keyPEM)}})
	require.ErrorIs(t, err, ErrNotInspected)
	assert.NotContains(t, err.Error(), body)

	_, err = r.Inspect(ctx, &InspectRequest{In: Input{Text: "pkcs11:token=a;id=%01?pin-value=1234"}})
	require.ErrorIs(t, err, ErrNotInspected)
	assert.NotContains(t, err.Error(), "1234")
	_, err = r.Inspect(ctx, &InspectRequest{In: Input{Path: put(t, dir, "token.yaml", []byte("manufacturer: SoftHSM\nmodel: v2\n"))}})
	require.ErrorIs(t, err, ErrNotInspected)
	require.ErrorContains(t, err, "is token config")
	_, err = r.Inspect(ctx, &InspectRequest{In: Input{Text: "just words"}})
	require.EqualError(t, err, "pasted text is not recognized: not a certificate, a certificate request, a CRL or an OCSP response")

	// a preview reads no large file
	_, err = r.Inspect(ctx, &InspectRequest{In: Input{Path: filepath.Join(dir, "chain.pem")}, Limit: 100})
	require.ErrorIs(t, err, ErrTooLarge)
	_, err = r.Inspect(ctx, &InspectRequest{In: Input{Path: filepath.Join(dir, "chain.pem")}, Limit: -1})
	require.EqualError(t, err, "the limit of the input is not a size")
	_, err = r.Inspect(ctx, &InspectRequest{})
	require.EqualError(t, err, "a file or pasted text is required")
	_, err = r.Inspect(ctx, &InspectRequest{In: Input{Text: "x"}, NotAfter: "x"})
	require.ErrorContains(t, err, "is a duration")
	_, err = r.Inspect(ctx, &InspectRequest{In: Input{Path: filepath.Join(dir, "none")}})
	require.ErrorIs(t, err, os.ErrNotExist)
	// a file that has the header of a certificate and not its content
	_, err = r.Inspect(ctx, &InspectRequest{In: Input{Text: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}})
	require.ErrorContains(t, err, "unable to parse the certificates")
}

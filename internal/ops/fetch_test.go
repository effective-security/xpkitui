package ops

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"

	"github.com/effective-security/xpkitui/internal/pkitest"
	"github.com/stretchr/testify/require"
)

// patient is longer than a test waits for anything: a request that ends
// before it was ended by something else.
const patient = 30 * time.Second

func TestParseProxy(t *testing.T) {
	t.Parallel()
	u, err := ParseProxy("")
	require.NoError(t, err)
	assert.Nil(t, u)
	for _, ok := range []string{"http://proxy:3128", "https://proxy.example.com", "socks5://127.0.0.1:1080", "http://user@proxy:3128"} {
		u, err := ParseProxy(ok)
		require.NoError(t, err, ok)
		assert.NotEmpty(t, u.Host, ok)
		require.NoError(t, CheckProxy(ok), ok)
	}
	for _, bad := range []string{"proxy", "proxy:3128", "ftp://proxy", "http://", "dc1"} {
		require.ErrorContains(t, CheckProxy(bad), "the proxy is a URL such as http://host:3128", bad)
	}
	// an address that is not a URL is not quoted: it may have a password
	err = CheckProxy("http://user:sec ret@%zz")
	require.EqualError(t, err, "the proxy is not a URL")
	// a password is not a setting, and the error does not repeat it
	err = CheckProxy("http://user:secret@proxy:3128")
	require.ErrorIs(t, err, ErrProxyPassword)
	assert.NotContains(t, err.Error(), "secret")

	_, err = httpClient("", -time.Second)
	require.EqualError(t, err, "the timeout is not a time")
	_, err = httpClient("nowhere", 0)
	require.ErrorContains(t, err, "the proxy is a URL")
	client, err := httpClient("", 0)
	require.NoError(t, err)
	assert.Equal(t, DefaultHTTPTimeout, client.Timeout)
	assert.Equal(t, int(DefaultHTTPTimeout/time.Second), HTTPTimeouts[0])

	require.NoError(t, checkFetchURL("http://crl.example.com/ca.crl"))
	require.NoError(t, checkFetchURL("https://crl.example.com/ca.crl"))
	for _, bad := range []string{"ldap://dc/cn=ca", "file:///etc/passwd", "crl.example.com/ca.crl", "http://", "%zz"} {
		require.ErrorContains(t, checkFetchURL(bad), "is not an address of HTTP or HTTPS", bad)
	}
}

func TestFetchCRL(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	r := inspector()
	ctx := context.Background()
	certs := []*x509.Certificate{w.Leaf.Certificate, w.CA.Certificate, w.Root.Certificate}

	// what would be requested is known before a request is made
	req := &FetchCRLRequest{Certs: certs}
	assert.Equal(t, []FetchTarget{{Subject: "CN=server.example.com", URL: w.Server.URL + pkitest.CRLPath}}, req.Targets())
	assert.Zero(t, w.Requests.Load())

	result, err := r.FetchCRL(ctx, req)
	require.NoError(t, err)
	require.Len(t, result.CRLs, 1)
	fetched := result.CRLs[0]
	assert.Equal(t, req.Targets()[0], fetched.Target)
	assert.Empty(t, fetched.Err)
	assert.Equal(t, "CN=Test CA,O=Example", fetched.List.Issuer.String())
	assert.Contains(t, fetched.Text, "Issuer: CN=Test CA,O=Example")
	// the CA is among the certificates: the signature was checked
	assert.Equal(t, "O=Example, CN=Test CA", fetched.Issuer)
	assert.Empty(t, fetched.Problem)
	assert.Equal(t, certutil.GetIssuerID(w.Leaf.Certificate)+".crl", fetched.Document.Name)
	parsed, err := x509.ParseRevocationList(fetched.Document.Data)
	require.NoError(t, err)
	assert.Equal(t, fetched.List.Number, parsed.Number)
	assert.Equal(t, []Document{fetched.Document}, result.Documents())
	assert.EqualValues(t, 1, w.Requests.Load())

	// every certificate: the ones without a distribution point have no
	// target
	all := &FetchCRLRequest{Certs: certs, All: true}
	assert.Len(t, all.Targets(), 1)
	result, err = r.FetchCRL(ctx, all)
	require.NoError(t, err)
	assert.Len(t, result.CRLs, 1)

	// without the certificate of the issuer the signature is not checked
	result, err = r.FetchCRL(ctx, &FetchCRLRequest{Certs: certs[:1]})
	require.NoError(t, err)
	assert.Empty(t, result.CRLs[0].Issuer)
	assert.Empty(t, result.CRLs[0].Problem)

	// a CRL that the issuer did not sign is shown, and said
	w.CRLSigner.Store(testca.NewEntity(
		testca.Subject(w.CA.Certificate.Subject),
		testca.Authority,
		testca.KeyUsage(x509.KeyUsageCRLSign),
		testca.PrivateKey(pkitest.Key(t)),
	))
	result, err = r.FetchCRL(ctx, &FetchCRLRequest{Certs: certs})
	require.NoError(t, err)
	assert.Equal(t, "O=Example, CN=Test CA", result.CRLs[0].Issuer)
	assert.NotEmpty(t, result.CRLs[0].Problem)

	// a certificate with the name of the CA and another key is not the
	// issuer: the CRL is checked with the CA when the request has both,
	// and with nothing when it has the other alone
	impostor := testca.NewEntity(
		testca.Subject(w.CA.Certificate.Subject),
		testca.Authority,
		testca.KeyUsage(x509.KeyUsageCRLSign|x509.KeyUsageCertSign),
		testca.PrivateKey(pkitest.Key(t)),
	)
	leaf := w.Leaf.Certificate
	w.CRLSigner.Store(w.CA)
	result, err = r.FetchCRL(ctx, &FetchCRLRequest{Certs: []*x509.Certificate{leaf, impostor.Certificate, w.CA.Certificate}})
	require.NoError(t, err)
	assert.Equal(t, "O=Example, CN=Test CA", result.CRLs[0].Issuer)
	assert.Empty(t, result.CRLs[0].Problem)
	w.CRLSigner.Store(impostor)
	result, err = r.FetchCRL(ctx, &FetchCRLRequest{Certs: []*x509.Certificate{leaf, impostor.Certificate, w.CA.Certificate}})
	require.NoError(t, err)
	assert.NotEmpty(t, result.CRLs[0].Problem, "the CRL the other key signed is not the one of the issuer")
	result, err = r.FetchCRL(ctx, &FetchCRLRequest{Certs: []*x509.Certificate{leaf, impostor.Certificate}})
	require.NoError(t, err)
	assert.Empty(t, result.CRLs[0].Issuer, "nothing is said to be verified")
	assert.Empty(t, result.CRLs[0].Problem)
	assert.False(t, (&FetchOCSPRequest{Cert: leaf, Chain: []*x509.Certificate{impostor.Certificate}}).HasIssuer())
	assert.True(t, (&FetchOCSPRequest{Cert: leaf, Chain: []*x509.Certificate{impostor.Certificate, w.CA.Certificate}}).HasIssuer())

	// and so is the CRL of another issuer
	w.CRLSigner.Store(w.Root)
	result, err = r.FetchCRL(ctx, &FetchCRLRequest{Certs: certs})
	require.NoError(t, err)
	assert.Equal(t, "O=Example, CN=Test CA", result.CRLs[0].Issuer)
	assert.Contains(t, result.CRLs[0].Problem, "the CRL names another issuer")
	assert.Contains(t, result.CRLs[0].Problem, "Test Root")
	assert.Len(t, result.Documents(), 1)
	w.CRLSigner.Store(w.CA)

	// nothing to fetch
	_, err = r.FetchCRL(ctx, &FetchCRLRequest{Certs: certs[1:]})
	require.ErrorIs(t, err, ErrNothingToFetch)
	_, err = r.FetchCRL(ctx, &FetchCRLRequest{})
	require.EqualError(t, err, "a certificate is required")
	_, err = r.FetchCRL(ctx, &FetchCRLRequest{Certs: []*x509.Certificate{nil}})
	require.EqualError(t, err, "a certificate is required")
	_, err = r.FetchCRL(ctx, &FetchCRLRequest{Certs: certs, Proxy: "nowhere"})
	require.ErrorContains(t, err, "the proxy is a URL")
	_, err = r.FetchCRL(ctx, &FetchCRLRequest{Certs: certs, Timeout: -1})
	require.EqualError(t, err, "the timeout is not a time")
	assert.Empty(t, (&FetchCRLRequest{Certs: []*x509.Certificate{nil}}).Targets())
}

// A distribution point that fails does not lose the CRL of another one;
// the fetch fails when none answers.
func TestFetchCRLFailures(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	r := inspector()
	ctx := context.Background()
	issue := func(cn, crl string) *x509.Certificate {
		return w.CA.Issue(
			testca.Subject(pkix.Name{CommonName: cn}),
			testca.PrivateKey(pkitest.Key(t)),
			testca.CrlDpURL(crl),
		).Certificate
	}
	missing := issue("missing", w.Server.URL+"/none.crl")
	directory := issue("directory", "ldap://dc.example.com/cn=ca?certificateRevocationList")
	garbage := issue("garbage", w.Server.URL+pkitest.AIAPath)

	result, err := r.FetchCRL(ctx, &FetchCRLRequest{
		Certs: []*x509.Certificate{missing, w.Leaf.Certificate, directory, garbage, w.CA.Certificate},
		All:   true,
	})
	require.NoError(t, err)
	require.Len(t, result.CRLs, 4)
	assert.NotEmpty(t, result.CRLs[0].Err)
	assert.Nil(t, result.CRLs[0].List)
	assert.Empty(t, result.CRLs[1].Err)
	assert.NotNil(t, result.CRLs[1].List)
	assert.Contains(t, result.CRLs[2].Err, "is not an address of HTTP or HTTPS")
	assert.Contains(t, result.CRLs[3].Err, "failed to parse CRL")
	// only what was fetched is saved
	assert.Len(t, result.Documents(), 1)
	// the address that is not HTTP was not requested: three requests
	assert.EqualValues(t, 3, w.Requests.Load())

	_, err = r.FetchCRL(ctx, &FetchCRLRequest{Certs: []*x509.Certificate{missing, directory}, All: true})
	require.ErrorContains(t, err, "no CRL from 2 distribution point(s)")
	require.ErrorContains(t, err, "is not an address of HTTP or HTTPS")
}

// A redirect is followed on the host that was asked, and to no other: the
// operator has seen the address of a request, and not where a server
// sends it.
func TestFetchRedirect(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	r := inspector()
	ctx := context.Background()
	other := strings.Replace(w.Server.URL, "127.0.0.1", "localhost", 1)
	require.NotEqual(t, w.Server.URL, other)

	// a server that sends a request on: to the server of the PKI, which
	// has the same host and another port, to that server under another
	// name, to another scheme, and to itself without an end
	var redirects atomic.Int64
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		redirects.Add(1)
		switch req.URL.Path {
		case "/same":
			http.Redirect(rw, req, w.Server.URL+pkitest.CRLPath, http.StatusFound)
		case "/other":
			http.Redirect(rw, req, other+pkitest.CRLPath, http.StatusFound)
		case "/scheme":
			http.Redirect(rw, req, "ftp://127.0.0.1/ca.crl", http.StatusFound)
		default:
			http.Redirect(rw, req, server.URL+"/loop", http.StatusFound)
		}
	}))
	t.Cleanup(server.Close)
	issue := func(path string) *x509.Certificate {
		return w.CA.Issue(
			testca.Subject(pkix.Name{CommonName: path}),
			testca.PrivateKey(pkitest.Key(t)),
			testca.CrlDpURL(server.URL+path),
		).Certificate
	}

	result, err := r.FetchCRL(ctx, &FetchCRLRequest{
		Certs: []*x509.Certificate{issue("/same"), issue("/other"), issue("/scheme"), issue("/loop"), w.CA.Certificate},
		All:   true,
	})
	require.NoError(t, err)
	require.Len(t, result.CRLs, 4)
	assert.Empty(t, result.CRLs[0].Err)
	assert.NotNil(t, result.CRLs[0].List)
	for _, refused := range result.CRLs[1:3] {
		assert.Nil(t, refused.List)
		assert.Contains(t, refused.Err, "which is not followed")
	}
	assert.Contains(t, result.CRLs[1].Err, "localhost")
	assert.Contains(t, result.CRLs[3].Err, "redirects")
	assert.Nil(t, result.CRLs[3].List)
	// the server of the PKI was asked once: by the redirect that stays
	// on its host
	assert.EqualValues(t, 1, w.Requests.Load())
	assert.EqualValues(t, 3+maxRedirects+1, redirects.Load())
}

// Cancelling ends a fetch that waits for a server, and so does the
// timeout of the request.
func TestFetchIsCancelled(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	t.Cleanup(w.Hold())
	r := inspector()
	certs := []*x509.Certificate{w.Leaf.Certificate, w.CA.Certificate}

	for name, fetch := range map[string]func(ctx context.Context, timeout time.Duration) error{
		"CRL": func(ctx context.Context, timeout time.Duration) error {
			_, err := r.FetchCRL(ctx, &FetchCRLRequest{Certs: certs, Timeout: timeout})
			return err
		},
		"OCSP": func(ctx context.Context, timeout time.Duration) error {
			_, err := r.FetchOCSP(ctx, &FetchOCSPRequest{Cert: certs[0], Chain: certs, Timeout: timeout})
			return err
		},
		"validate": func(ctx context.Context, timeout time.Duration) error {
			_, err := r.ValidateCert(ctx, &ValidateCertRequest{
				Certs:      certs,
				Root:       put(t, t.TempDir(), "root.pem", pkitest.PEM(w.Root)),
				Revocation: true,
				Timeout:    timeout,
			})
			return err
		},
	} {
		before := w.Requests.Load()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		started := time.Now()
		go func() { done <- fetch(ctx, patient) }()
		require.Eventually(t, func() bool { return w.Requests.Load() > before }, patient, time.Millisecond, name)
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled, name)
		case <-time.After(patient):
			require.Fail(t, "the fetch did not end when it was cancelled", name)
		}
		assert.Less(t, time.Since(started), patient, name)

		// the timeout ends a request by itself
		started = time.Now()
		err := fetch(context.Background(), 50*time.Millisecond)
		if name != "validate" {
			// a revocation check that got no answer is a check without a
			// status, not an error
			require.Error(t, err, name)
			require.NotErrorIs(t, err, context.Canceled, name)
		}
		assert.Less(t, time.Since(started), patient, name)
	}
}

// A fetch goes through the proxy of its request.
func TestFetchThroughAProxy(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	asked := make(chan string, 1)
	proxy := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		// a proxy gets the whole address of the request
		asked <- r.URL.String()
		_, _ = rw.Write(w.CRL(t))
	}))
	t.Cleanup(proxy.Close)
	behind := w.CA.Issue(
		testca.Subject(pkix.Name{CommonName: "behind"}),
		testca.PrivateKey(pkitest.Key(t)),
		testca.CrlDpURL("http://crl.invalid/ca.crl"),
	).Certificate

	result, err := inspector().FetchCRL(context.Background(), &FetchCRLRequest{
		Certs: []*x509.Certificate{behind},
		Proxy: proxy.URL,
	})
	require.NoError(t, err)
	assert.Equal(t, "http://crl.invalid/ca.crl", <-asked)
	assert.NotNil(t, result.CRLs[0].List)
	assert.Zero(t, w.Requests.Load())
}

func TestFetchOCSP(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	dir := t.TempDir()
	r := inspector()
	ctx := context.Background()
	leaf := w.Leaf.Certificate
	chain := []*x509.Certificate{leaf, w.CA.Certificate, w.Root.Certificate}

	req := &FetchOCSPRequest{Cert: leaf, Chain: chain}
	assert.Equal(t, []FetchTarget{{Subject: "CN=server.example.com", URL: w.Server.URL + pkitest.OCSPPath}}, req.Targets())
	assert.True(t, req.HasIssuer())
	assert.Zero(t, w.Requests.Load())

	result, err := r.FetchOCSP(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, "CN=server.example.com", result.Subject)
	assert.Equal(t, "O=Example, CN=Test CA", result.Issuer)
	require.Len(t, result.Responses, 1)
	res := result.Responses[0]
	assert.Empty(t, res.Err)
	assert.Equal(t, StatusGood, res.Status)
	assert.Equal(t, leaf.SerialNumber, res.Response.SerialNumber)
	assert.Contains(t, res.Text, "Status: good")
	assert.Equal(t, certutil.GetIssuerID(leaf)+".ocsp", res.Document.Name)
	assert.Equal(t, []Document{res.Document}, result.Documents())
	// what is saved is what OCSPInfo reads
	info, err := r.OCSPInfo(ctx, &OCSPInfoRequest{
		In:     Input{Path: put(t, dir, res.Document.Name, res.Document.Data)},
		Issuer: put(t, dir, "ca.pem", pkitest.PEM(w.CA)),
	})
	require.NoError(t, err)
	assert.True(t, info.Verified)

	// a certificate that was revoked
	w.Revoked.Store(leaf.SerialNumber)
	result, err = r.FetchOCSP(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, StatusRevoked, result.Responses[0].Status)
	assert.Contains(t, result.Responses[0].Text, "Status: revoked")
	w.Revoked.Store(nil)

	// the issuer from a file, when the view does not have it
	alone := &FetchOCSPRequest{Cert: leaf, Chain: chain[:1]}
	assert.False(t, alone.HasIssuer())
	_, err = r.FetchOCSP(ctx, alone)
	require.EqualError(t, err, "the certificate of the issuer was not found: O=Example, CN=Test CA")
	alone.CA = put(t, dir, "roots.pem", pkitest.PEM(w.Root))
	_, err = r.FetchOCSP(ctx, alone)
	require.ErrorContains(t, err, "the certificate of the issuer was not found")
	alone.CA = filepath.Join(dir, "ca.pem")
	result, err = r.FetchOCSP(ctx, alone)
	require.NoError(t, err)
	assert.Equal(t, StatusGood, result.Responses[0].Status)
	alone.CA = filepath.Join(dir, "none.pem")
	_, err = r.FetchOCSP(ctx, alone)
	require.ErrorIs(t, err, os.ErrNotExist)

	// a responder that fails does not lose the answer of another
	two := w.CA.Issue(
		testca.Subject(pkix.Name{CommonName: "two"}),
		testca.PrivateKey(pkitest.Key(t)),
		testca.OCSPServer(w.Server.URL+"/none", "ldap://dc/ocsp", w.Server.URL+pkitest.OCSPPath),
	).Certificate
	result, err = r.FetchOCSP(ctx, &FetchOCSPRequest{Cert: two, Chain: chain})
	// the responder of the test answers for the other certificate
	require.ErrorContains(t, err, "no valid OCSP response from 3 responder(s)")
	assert.Nil(t, result)

	mixed := w.CA.Issue(
		testca.Subject(pkix.Name{CommonName: "mixed"}),
		testca.PrivateKey(pkitest.Key(t)),
		testca.OCSPServer(w.Server.URL+"/none", w.Server.URL+pkitest.OCSPPath, w.Server.URL+pkitest.OCSPPath),
	)
	w.Asked.Store(mixed)
	result, err = r.FetchOCSP(ctx, &FetchOCSPRequest{Cert: mixed.Certificate, Chain: chain})
	w.Asked.Store(w.Leaf)
	require.NoError(t, err)
	require.Len(t, result.Responses, 3)
	assert.NotEmpty(t, result.Responses[0].Err)
	assert.Equal(t, StatusUnknown, result.Responses[0].Status)
	assert.Equal(t, StatusGood, result.Responses[1].Status)
	// two responses of one issuer have names of their own
	docs := result.Documents()
	require.Len(t, docs, 2)
	id := certutil.GetIssuerID(mixed.Certificate)
	assert.Equal(t, []string{id + ".ocsp", id + "-2.ocsp"}, []string{docs[0].Name, docs[1].Name})

	// nothing to ask
	_, err = r.FetchOCSP(ctx, &FetchOCSPRequest{Cert: w.CA.Certificate, Chain: chain})
	require.ErrorIs(t, err, ErrNothingToFetch)
	_, err = r.FetchOCSP(ctx, &FetchOCSPRequest{})
	require.EqualError(t, err, "a certificate is required")
	assert.Empty(t, (&FetchOCSPRequest{}).Targets())
	assert.False(t, (&FetchOCSPRequest{}).HasIssuer())
	_, err = r.FetchOCSP(ctx, &FetchOCSPRequest{Cert: leaf, Chain: chain, Proxy: "nowhere"})
	require.ErrorContains(t, err, "the proxy is a URL")
	_, err = r.FetchOCSP(ctx, &FetchOCSPRequest{Cert: leaf, Chain: chain, Timeout: -1})
	require.EqualError(t, err, "the timeout is not a time")
	// a certificate that is signed by itself is its own issuer
	assert.True(t, (&FetchOCSPRequest{Cert: w.Root.Certificate}).HasIssuer())
}

func TestSave(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	r := inspector()
	ctx := context.Background()
	req := &SaveRequest{
		Folder: dir,
		Files: []Document{
			{Name: "a.pem", Data: []byte("first")},
			{Name: "b.crl", Data: []byte("second")},
		},
	}
	assert.Equal(t, []string{filepath.Join(dir, "a.pem"), filepath.Join(dir, "b.crl")}, req.Paths())

	result, err := r.Save(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, req.Paths(), result.Files)
	assert.Equal(t, "first", text(t, result.Files[0]))
	assert.Equal(t, "second", text(t, result.Files[1]))
	assert.EqualValues(t, 0o644, mode(t, result.Files[0]))

	// a file that exists keeps every file as it is
	again := &SaveRequest{
		Folder: dir,
		Files: []Document{
			{Name: "c.pem", Data: []byte("third")},
			{Name: "a.pem", Data: []byte("changed")},
		},
	}
	_, err = r.Save(ctx, again)
	require.ErrorIs(t, err, ErrOutputExists)
	assert.Equal(t, "first", text(t, filepath.Join(dir, "a.pem")))
	assert.NoFileExists(t, filepath.Join(dir, "c.pem"))

	// unless it is to be replaced
	again.Force = true
	result, err = r.Save(ctx, again)
	require.NoError(t, err)
	assert.Len(t, result.Files, 2)
	assert.Equal(t, "changed", text(t, filepath.Join(dir, "a.pem")))
	assert.EqualValues(t, 0o644, mode(t, filepath.Join(dir, "a.pem")))

	// what cannot be a request
	for want, bad := range map[string]*SaveRequest{
		"a folder is required":                           {Files: req.Files},
		"there is nothing to save":                       {Folder: dir},
		"a name of the file is required":                 {Folder: dir, Files: []Document{{}}},
		`"../a" is not the name of a file in the folder`: {Folder: dir, Files: []Document{{Name: "../a"}}},
		`".." is not the name of a file in the folder`:   {Folder: dir, Files: []Document{{Name: ".."}}},
		`"a/b" is not the name of a file in the folder`:  {Folder: dir, Files: []Document{{Name: "a/b"}}},
		"two files have the name a.pem":                  {Folder: dir, Files: []Document{{Name: "a.pem"}, {Name: "a.pem"}}},
	} {
		_, err := r.Save(ctx, bad)
		require.EqualError(t, err, want)
	}
	require.NoError(t, CheckFileName("chain.pem"))

	// a folder that is not there
	_, err = r.Save(ctx, &SaveRequest{Folder: filepath.Join(dir, "none"), Files: req.Files})
	require.ErrorIs(t, err, os.ErrNotExist)

	// a run that was cancelled writes nothing more
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	result, err = r.Save(cancelled, &SaveRequest{Folder: dir, Files: []Document{{Name: "late.pem"}}})
	require.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, result.Files)
	assert.NoFileExists(t, filepath.Join(dir, "late.pem"))

	// the documents of fetches have names of their own
	docs := uniqueNames([]Document{{Name: "x.crl"}, {Name: "y.crl"}, {Name: "x.crl"}, {Name: "x.crl"}})
	names := make([]string, len(docs))
	for i, d := range docs {
		names[i] = d.Name
	}
	assert.Equal(t, "x.crl y.crl x-2.crl x-3.crl", strings.Join(names, " "))
}

func TestSettingTimeout(t *testing.T) {
	t.Parallel()
	assert.Equal(t, DefaultHTTPTimeout, SettingTimeout(0))
	assert.Equal(t, DefaultHTTPTimeout, SettingTimeout(-5))
	assert.Equal(t, 30*time.Second, SettingTimeout(30))
	// a number the state file may have, which would overflow
	assert.Equal(t, time.Duration(math.MaxInt64), SettingTimeout(math.MaxInt))
	assert.Equal(t, time.Duration(math.MaxInt64), SettingTimeout(int(math.MaxInt64/int64(time.Second))+1))
}

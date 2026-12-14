package ops

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"golang.org/x/crypto/ocsp"
)

// DefaultHTTPTimeout is the timeout of one request of a fetch when a
// request names none: the default of xpki-tool.
const DefaultHTTPTimeout = 3 * time.Second

// HTTPTimeouts are the timeouts of a request the settings offer, in
// seconds, the default first.
var HTTPTimeouts = []int{3, 10, 30, 60}

// SettingTimeout is the timeout of a request for the seconds of the
// settings: DefaultHTTPTimeout for none, and the longest duration for a
// number of seconds that is longer, written to the state file by hand,
// which About shows as it is. The product would overflow otherwise.
func SettingTimeout(seconds int) time.Duration {
	switch {
	case seconds <= 0:
		return DefaultHTTPTimeout
	case int64(seconds) > math.MaxInt64/int64(time.Second):
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(seconds) * time.Second
}

// The extensions of the files a fetch is saved to, as xpki-tool names
// them.
const (
	crlExt  = ".crl"
	ocspExt = ".ocsp"
)

// The methods of a revocation check, and of a fetch.
const (
	MethodOCSP = "OCSP"
	MethodCRL  = "CRL"
)

// The states of a certificate a revocation check reports.
const (
	StatusGood    = "good"
	StatusRevoked = "revoked"
	StatusUnknown = "unknown"
)

// ErrNothingToFetch is the cause when the certificates of a fetch name no
// place to fetch from.
var ErrNothingToFetch = errors.New("nothing to fetch")

// fetchSchemes are the schemes of the addresses a fetch requests. A
// certificate may name others (ldap), which the program does not speak.
var fetchSchemes = []string{"http", "https"}

// maxRedirects is the number of redirects of one request that are
// followed.
const maxRedirects = 5

// proxySchemes are the schemes of a proxy the HTTP client knows.
var proxySchemes = []string{"http", "https", "socks5", "socks5h"}

// statusNames are the names of the states of the library.
var statusNames = map[int]string{
	ocsp.Good:    StatusGood,
	ocsp.Revoked: StatusRevoked,
	ocsp.Unknown: StatusUnknown,
}

// statusName names the state a revocation check of the library returned.
// A check that failed has not found the certificate good, whatever number
// came with the error, and a number the program does not know is not a
// good state either.
func statusName(status int, err error) string {
	if err != nil {
		return StatusUnknown
	}
	return cmp.Or(statusNames[status], StatusUnknown)
}

// ErrProxyPassword is returned for the address of a proxy that has a
// password: the address is a setting, which is kept in the state file and
// shown on the screen, and a password is neither.
var ErrProxyPassword = errors.New("the address of the proxy has a password: a proxy that needs one is set in the environment (HTTPS_PROXY)")

// ParseProxy returns the address of a proxy: a URL with one of the schemes
// http, https and socks5 and a host, and without a password. An empty
// text is no proxy: the environment decides then (HTTP_PROXY, HTTPS_PROXY,
// NO_PROXY).
func ParseProxy(text string) (*url.URL, error) {
	if text == "" {
		return nil, nil
	}
	u, err := url.Parse(text)
	if err != nil {
		// the error of the library quotes the address, which may have a
		// password in it
		return nil, errors.New("the proxy is not a URL")
	}
	if !slices.Contains(proxySchemes, u.Scheme) || u.Host == "" {
		return nil, errors.Errorf("the proxy is a URL such as http://host:3128, with one of the schemes %s", strings.Join(proxySchemes, ", "))
	}
	if _, has := u.User.Password(); has {
		return nil, errors.WithStack(ErrProxyPassword)
	}
	return u, nil
}

// CheckProxy reports what is wrong with the address of a proxy, for a
// field that takes one.
func CheckProxy(text string) error {
	_, err := ParseProxy(text)
	return err
}

// checkTimeout reports a timeout that is not a time.
func checkTimeout(timeout time.Duration) error {
	if timeout < 0 {
		return errors.New("the timeout is not a time")
	}
	return nil
}

// httpClient returns the client of one operation: every request of it
// ends after timeout, DefaultHTTPTimeout when zero, and goes through the
// proxy, or through the one of the environment without one. The caller
// closes its connections when the operation ends.
func httpClient(proxy string, timeout time.Duration) (*http.Client, error) {
	if err := checkTimeout(timeout); err != nil {
		return nil, err
	}
	if timeout == 0 {
		timeout = DefaultHTTPTimeout
	}
	u, err := ParseProxy(proxy)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ForceAttemptHTTP2:     true,
	}
	if u != nil {
		transport.Proxy = http.ProxyURL(u)
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: sameHost,
	}, nil
}

// sameHost follows a redirect that stays on the host that was asked, such
// as the one from HTTP to HTTPS, and no other. The operator has seen the
// address of a request before it was made; a server does not send the
// program to a host nobody has seen.
func sameHost(next *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return errors.Errorf("more than %d redirects", maxRedirects)
	}
	asked := via[0].URL
	if !strings.EqualFold(next.URL.Hostname(), asked.Hostname()) || !slices.Contains(fetchSchemes, next.URL.Scheme) {
		return errors.Errorf("%s redirects to %q, which is not followed: only a redirect on the same host is", asked.Host, next.URL.Redacted())
	}
	return nil
}

// checkFetchURL reports an address the program does not request.
func checkFetchURL(address string) error {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || !slices.Contains(fetchSchemes, u.Scheme) {
		return errors.Errorf("%q is not an address of HTTP or HTTPS", address)
	}
	return nil
}

// FetchTarget is one request a fetch makes.
type FetchTarget struct {
	// Subject is the subject of the certificate the request is for.
	Subject string
	// URL is the address, as the certificate has it. It is text of a
	// certificate and is sanitized where it is drawn.
	URL string
}

// FetchCRLRequest asks for the CRL of a certificate, from the address the
// certificate names: crl fetch.
type FetchCRLRequest struct {
	// Certs are the certificates of a view. The CRL of the first is
	// fetched, or of every one with All.
	Certs []*x509.Certificate
	// All fetches the CRL of every certificate.
	All bool
	// Proxy is the address of the proxy; the one of the environment when
	// empty.
	Proxy string
	// Timeout ends a request; DefaultHTTPTimeout when zero.
	Timeout time.Duration
}

// Validate reports what is wrong with the request. It makes no request.
func (req *FetchCRLRequest) Validate() error {
	if len(req.Certs) == 0 || slices.Contains(req.Certs, nil) {
		return errors.New("a certificate is required")
	}
	if err := checkTimeout(req.Timeout); err != nil {
		return err
	}
	return CheckProxy(req.Proxy)
}

// Targets returns the requests the fetch makes: for each certificate it
// is for, the first distribution point of the certificate, as xpki-tool
// takes it. A certificate without one has no target. A screen shows them
// before the fetch is started.
func (req *FetchCRLRequest) Targets() []FetchTarget {
	certs := req.Certs
	if !req.All && len(certs) > 1 {
		certs = certs[:1]
	}
	var out []FetchTarget
	for _, c := range certs {
		if c == nil || len(c.CRLDistributionPoints) == 0 {
			continue
		}
		out = append(out, FetchTarget{
			Subject: certutil.NameToString(&c.Subject),
			URL:     c.CRLDistributionPoints[0],
		})
	}
	return out
}

// FetchedCRL is the answer to one request of FetchCRL.
type FetchedCRL struct {
	// Target is what was requested.
	Target FetchTarget
	// Err says why there is no CRL; empty when there is one.
	Err string
	// List is the parsed CRL, and Text the CRL as xpki-tool prints it.
	List *x509.RevocationList
	Text string
	// Issuer is the subject of the certificate of the request whose key
	// signed the CRL; empty when the signature was not checked, because
	// the certificates of the request do not have the issuer.
	Issuer string
	// Problem says why the signature of the CRL is not the one of the
	// issuer the request has.
	Problem string
	// Document is the CRL in DER, named after the issuer as xpki-tool
	// names it.
	Document Document
}

// FetchCRLResult has the answer to every request of a fetch.
type FetchCRLResult struct {
	// CRLs has one entry for each target.
	CRLs []FetchedCRL
}

// Documents returns the CRLs that were fetched, to be saved.
func (r *FetchCRLResult) Documents() []Document {
	var out []Document
	for _, c := range r.CRLs {
		if c.List != nil {
			out = append(out, c.Document)
		}
	}
	return uniqueNames(out)
}

// uniqueNames gives every document a name of its own: the second of a
// name gets a number before its extension.
func uniqueNames(docs []Document) []Document {
	seen := make(map[string]int, len(docs))
	out := make([]Document, len(docs))
	for i, doc := range docs {
		seen[doc.Name]++
		if n := seen[doc.Name]; n > 1 {
			ext := doc.Name[strings.LastIndex(doc.Name, "."):]
			doc.Name = fmt.Sprintf("%s-%d%s", strings.TrimSuffix(doc.Name, ext), n, ext)
		}
		out[i] = doc
	}
	return out
}

// FetchCRL requests the targets of the request, one after the other. A
// target that fails has its reason in the result; the operation fails
// when no CRL was fetched, and when the certificates name no distribution
// point (ErrNothingToFetch). A CRL is parsed, and its signature is checked
// when the request has the certificate of its issuer; it is not looked up
// in any other way.
func (r *Runner) FetchCRL(ctx context.Context, req *FetchCRLRequest) (*FetchCRLResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if err := r.online("fetch a CRL"); err != nil {
		return nil, err
	}
	targets := req.Targets()
	if len(targets) == 0 {
		return nil, errors.Wrap(ErrNothingToFetch, "no CRL distribution point in the selected certificates")
	}
	client, err := httpClient(req.Proxy, req.Timeout)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()

	certs := req.Certs
	if !req.All {
		certs = certs[:1]
	}
	result := &FetchCRLResult{}
	var failures []error
	for _, c := range certs {
		if len(c.CRLDistributionPoints) == 0 {
			continue
		}
		fetched := fetchCRL(ctx, client, c, req.Certs)
		if fetched.Err != "" {
			failures = append(failures, errors.Newf("%s: %s", fetched.Target.URL, fetched.Err))
		}
		result.CRLs = append(result.CRLs, fetched)
		if err := ctx.Err(); err != nil {
			return nil, errors.WithStack(err)
		}
	}
	if len(failures) == len(result.CRLs) {
		return nil, errors.WithMessagef(errors.Join(failures...), "no CRL from %d distribution point(s)", len(failures))
	}
	return result, nil
}

// fetchCRL requests the CRL of one certificate.
func fetchCRL(ctx context.Context, client *http.Client, c *x509.Certificate, chain []*x509.Certificate) FetchedCRL {
	fetched := FetchedCRL{
		Target: FetchTarget{
			Subject: certutil.NameToString(&c.Subject),
			URL:     c.CRLDistributionPoints[0],
		},
	}
	if err := checkFetchURL(fetched.Target.URL); err != nil {
		fetched.Err = err.Error()
		return fetched
	}
	logger.KV(xlog.INFO, "status", "fetching", "what", MethodCRL, "url", fetched.Target.URL)
	list, der, err := certutil.FetchCRL(ctx, client, fetched.Target.URL)
	if err != nil {
		fetched.Err = err.Error()
		return fetched
	}
	fetched.List = list
	fetched.Text = crlText(list)
	fetched.Document = Document{
		Name: certutil.GetIssuerID(c) + crlExt,
		Data: der,
	}
	if issuer := issuerOf(c, chain); issuer != nil {
		fetched.Issuer = certutil.NameToString(&issuer.Subject)
		// a CRL of another issuer says nothing about this certificate:
		// the program knows no indirect CRL
		if !bytes.Equal(list.RawIssuer, issuer.RawSubject) {
			fetched.Problem = "the CRL names another issuer: " + list.Issuer.String()
		} else if err := list.CheckSignatureFrom(issuer); err != nil {
			fetched.Problem = err.Error()
		}
	}
	return fetched
}

// issuerOf returns the certificate of the list that issued c, or nil: the
// one issuerIndex finds, with the issuer name of c and the key that signed
// it. A certificate with the name of the issuer and another key is not
// taken: a CRL or a response would be said to be signed by the issuer when
// it is signed by that key. A certificate that is signed by itself is its
// own issuer; one that only has its own name as the issuer (selfSigned)
// has its issuer in the list, like any other.
func issuerOf(c *x509.Certificate, list []*x509.Certificate) *x509.Certificate {
	if selfSigned(c) {
		return c
	}
	all := append([]*x509.Certificate{c}, list...)
	if i := issuerIndex(0, all); i > 0 {
		return all[i]
	}
	return nil
}

// FetchOCSPRequest asks the OCSP responders of a certificate for its
// state: ocsp fetch.
type FetchOCSPRequest struct {
	// Cert is the certificate that is asked about.
	Cert *x509.Certificate
	// Chain are the certificates the issuer is looked for in first: the
	// ones of the view the certificate is in.
	Chain []*x509.Certificate
	// CA is a file with certificates the issuer is looked for in when
	// Chain does not have it.
	CA string
	// Proxy is the address of the proxy; the one of the environment when
	// empty.
	Proxy string
	// Timeout ends a request; DefaultHTTPTimeout when zero.
	Timeout time.Duration
}

// Validate reports what is wrong with the request. It makes no request.
func (req *FetchOCSPRequest) Validate() error {
	if req.Cert == nil {
		return errors.New("a certificate is required")
	}
	if err := checkTimeout(req.Timeout); err != nil {
		return err
	}
	return CheckProxy(req.Proxy)
}

// Targets returns the requests the fetch makes: one for every OCSP
// responder the certificate names. A screen shows them before the fetch
// is started.
func (req *FetchOCSPRequest) Targets() []FetchTarget {
	if req.Cert == nil {
		return nil
	}
	out := make([]FetchTarget, 0, len(req.Cert.OCSPServer))
	for _, address := range req.Cert.OCSPServer {
		out = append(out, FetchTarget{
			Subject: certutil.NameToString(&req.Cert.Subject),
			URL:     address,
		})
	}
	return out
}

// HasIssuer reports whether the certificates of the request have the
// issuer of the certificate, so that no other file is needed.
func (req *FetchOCSPRequest) HasIssuer() bool {
	return req.Cert != nil && issuerOf(req.Cert, req.Chain) != nil
}

// FetchedOCSP is the answer of one responder.
type FetchedOCSP struct {
	// Target is what was requested.
	Target FetchTarget
	// Err says why there is no valid response; empty when there is one.
	Err string
	// Status is the state of the certificate: StatusGood, StatusRevoked
	// or StatusUnknown.
	Status string
	// Response is the parsed response, and Text the response as
	// xpki-tool prints it. A response that was received and is not valid
	// is not parsed.
	Response *ocsp.Response
	Text     string
	// Document is the response in DER, named after the issuer as
	// xpki-tool names it.
	Document Document
}

// FetchOCSPResult has the answer of every responder of a certificate.
type FetchOCSPResult struct {
	// Subject and Issuer are the certificate that was asked about and the
	// one the responses were checked with.
	Subject string
	Issuer  string
	// Responses has one entry for each target.
	Responses []FetchedOCSP
}

// Documents returns the responses that are valid, to be saved.
func (r *FetchOCSPResult) Documents() []Document {
	var out []Document
	for _, res := range r.Responses {
		if res.Err == "" {
			out = append(out, res.Document)
		}
	}
	return uniqueNames(out)
}

// FetchOCSP asks every OCSP responder of the certificate. A response has
// to answer for the certificate and to be signed by the issuer or by a
// responder the issuer authorized; the library checks it. A responder
// that fails has its reason in the result; the operation fails when no
// responder gave a valid response, when the certificate names none
// (ErrNothingToFetch), and when its issuer is not found.
func (r *Runner) FetchOCSP(ctx context.Context, req *FetchOCSPRequest) (*FetchOCSPResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if err := r.online("ask an OCSP responder"); err != nil {
		return nil, err
	}
	subject := certutil.NameToString(&req.Cert.Subject)
	targets := req.Targets()
	if len(targets) == 0 {
		return nil, errors.Wrapf(ErrNothingToFetch, "the certificate names no OCSP responder: %s", subject)
	}
	issuer := issuerOf(req.Cert, req.Chain)
	if issuer == nil && req.CA != "" {
		list, err := certificatesOf(req.CA)
		if err != nil {
			return nil, errors.WithMessage(err, "the certificates of the CA")
		}
		issuer = issuerOf(req.Cert, list)
	}
	if issuer == nil {
		return nil, errors.Errorf("the certificate of the issuer was not found: %s", certutil.NameToString(&req.Cert.Issuer))
	}
	client, err := httpClient(req.Proxy, req.Timeout)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()

	result := &FetchOCSPResult{
		Subject: subject,
		Issuer:  certutil.NameToString(&issuer.Subject),
	}
	var failures []error
	for _, target := range targets {
		fetched := fetchOCSP(ctx, client, req.Cert, issuer, target)
		if fetched.Err != "" {
			failures = append(failures, errors.Newf("%s: %s", target.URL, fetched.Err))
		}
		result.Responses = append(result.Responses, fetched)
		if err := ctx.Err(); err != nil {
			return nil, errors.WithStack(err)
		}
	}
	if len(failures) == len(result.Responses) {
		return nil, errors.WithMessagef(errors.Join(failures...), "no valid OCSP response from %d responder(s)", len(failures))
	}
	return result, nil
}

// fetchOCSP asks one responder.
func fetchOCSP(ctx context.Context, client *http.Client, c, issuer *x509.Certificate, target FetchTarget) FetchedOCSP {
	fetched := FetchedOCSP{
		Target: target,
		Status: StatusUnknown,
	}
	if err := checkFetchURL(target.URL); err != nil {
		fetched.Err = err.Error()
		return fetched
	}
	logger.KV(xlog.INFO, "status", "fetching", "what", MethodOCSP, "url", target.URL)
	status, der, err := certutil.CheckOCSP(ctx, client, c, issuer, target.URL)
	if err != nil {
		fetched.Err = err.Error()
		return fetched
	}
	fetched.Status = statusName(status, nil)
	fetched.Document = Document{
		Name: certutil.GetIssuerID(c) + ocspExt,
		Data: der,
	}
	res, err := certutil.ParseOCSPResponseForCert(der, c, issuer)
	if err != nil {
		// the library has parsed it a moment ago
		fetched.Err = err.Error()
		return fetched
	}
	fetched.Response = res
	fetched.Text = ocspText(res)
	return fetched
}

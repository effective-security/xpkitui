package ops

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/x/print"
	"golang.org/x/crypto/ocsp"

	"github.com/effective-security/xpkitui/internal/filekind"
)

// maxInspect is the largest file or pasted text an operation of Inspect
// reads: the largest CRL the library fetches.
const maxInspect = certutil.MaxCRLSize

// The types of the PEM blocks the operations of Inspect read.
const (
	pemCertificate = "CERTIFICATE"
	pemRequest     = "CERTIFICATE REQUEST"
	pemNewRequest  = "NEW CERTIFICATE REQUEST"
	pemCRL         = "X509 CRL"
	pemOCSP        = "OCSP RESPONSE"
	pemBegin       = "-----BEGIN "
)

// pastedName is how an input that was pasted is named.
const pastedName = "pasted text"

// ErrNotInspected is the cause when a file or a pasted text is none of
// what Inspect shows: a certificate, a certificate request, a CRL or an
// OCSP response.
var ErrNotInspected = errors.New("not a certificate, a certificate request, a CRL or an OCSP response")

// Input is what an operation of Inspect reads: a file that was picked, or
// text that was pasted, which is the "-" of xpki-tool. One of the two is
// set.
type Input struct {
	// Path is the file.
	Path string
	// Text is what was pasted: PEM.
	Text string
}

// Validate reports an input that names nothing, or two things.
func (in Input) Validate() error {
	switch {
	case in.Path == "" && in.Text == "":
		return errors.New("a file or pasted text is required")
	case in.Path != "" && in.Text != "":
		return errors.New("a file and pasted text are given: one of them is expected")
	}
	return nil
}

// Name returns what the input is called on the screen: its path, or that
// it was pasted.
func (in Input) Name() string {
	if in.Path != "" {
		return in.Path
	}
	return pastedName
}

// read returns the content of the input, of at most limit bytes;
// maxInspect when limit is zero.
func (in Input) read(limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = maxInspect
	}
	if in.Path != "" {
		return readFile(in.Path, limit)
	}
	if int64(len(in.Text)) > limit {
		return nil, errors.Wrapf(ErrTooLarge, "the pasted text is larger than %d bytes", limit)
	}
	return []byte(in.Text), nil
}

// derOf returns the DER of an object that is given as DER or as PEM: the
// content of the first PEM block of one of the types. Text that is PEM and
// has no such block is an error; what is not PEM is taken for DER.
func derOf(data []byte, what string, types ...string) ([]byte, error) {
	trimmed := bytes.TrimSpace(data)
	if !bytes.HasPrefix(trimmed, []byte(pemBegin)) && !bytes.Contains(trimmed, []byte("\n"+pemBegin)) {
		return data, nil
	}
	for rest := trimmed; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, errors.Errorf("the PEM text has no %s", what)
		}
		if slices.Contains(types, block.Type) {
			return block.Bytes, nil
		}
	}
}

// Document is something an operation of Inspect made that can be saved to
// a file: the certificates of a view, a chain, a CRL or an OCSP response
// that was fetched. None of them is a secret.
type Document struct {
	// Name is the name the file gets unless the operator gives another.
	Name string
	// Data is the content of the file.
	Data []byte
}

// CSRInfoRequest asks for the view of a certificate request: csr-info.
type CSRInfoRequest struct {
	// In is the request, in PEM or DER.
	In Input
}

// Validate reports what is wrong with the request, without reading
// anything.
func (req *CSRInfoRequest) Validate() error {
	return req.In.Validate()
}

// CSRInfoResult is the view of a certificate request.
type CSRInfoResult struct {
	// Request is the parsed request.
	Request *x509.CertificateRequest
	// Text is the request as xpki-tool prints it.
	Text string
	// SignatureError says why the signature of the request is not the one
	// of its key; empty when it is.
	SignatureError string
}

// CSRInfo reads a certificate request and returns its view.
func (r *Runner) CSRInfo(_ context.Context, req *CSRInfoRequest) (*CSRInfoResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	data, err := req.In.read(0)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to load the certificate request")
	}
	return csrInfo(data)
}

func csrInfo(data []byte) (*CSRInfoResult, error) {
	der, err := derOf(data, "certificate request", pemRequest, pemNewRequest)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to parse the certificate request")
	}
	var text strings.Builder
	print.CertificateRequest(&text, parsed)
	result := &CSRInfoResult{
		Request: parsed,
		Text:    text.String(),
	}
	if err := parsed.CheckSignature(); err != nil {
		result.SignatureError = err.Error()
	}
	return result, nil
}

// CertInfoRequest asks for the view of the certificates of a file or a
// pasted text: cert info.
type CertInfoRequest struct {
	// In has the certificates: PEM, or one certificate in DER.
	In Input
	// NotAfter shows only the certificates that are not valid after the
	// time that is this long from now: "720h" are the certificates that
	// expire within 30 days. It is a duration as Go writes it.
	NotAfter string
	// NoExpired leaves out the certificates that have expired.
	NoExpired bool
	// Extensions prints every extension of a certificate.
	Extensions bool
}

// Validate reports what is wrong with the request, without reading
// anything.
func (req *CertInfoRequest) Validate() error {
	if err := req.In.Validate(); err != nil {
		return err
	}
	_, err := parseNotAfter(req.NotAfter)
	return err
}

// parseNotAfter returns the duration of a NotAfter filter; zero without
// one.
func parseNotAfter(text string) (time.Duration, error) {
	if text == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(text)
	if err != nil {
		return 0, errors.Errorf("the time to the expiry is a duration such as 720h: %q is not one", text)
	}
	return d, nil
}

// Certificate is one certificate of a view.
type Certificate struct {
	// Cert is the parsed certificate.
	Cert *x509.Certificate
	// Subject is the subject of the certificate, as xpki writes a name.
	// It is text of the certificate and is sanitized where it is drawn.
	Subject string
	// Text is the certificate as xpki-tool prints it.
	Text string
	// Issuer is the index, in the list this certificate is in, of the
	// certificate that issued it; -1 when the list does not have it, and
	// for a certificate that is signed by itself.
	Issuer int
	// SelfSigned says that the certificate is signed by its own key. A
	// certificate that has its own name as the issuer and the signature
	// of another key, as one of a key rollover has, is not.
	SelfSigned bool
	// Expired and NotYetValid say where the clock is outside the validity
	// of the certificate.
	Expired     bool
	NotYetValid bool
}

// Branch is one line of the tree of a list of certificates.
type Branch struct {
	// Index is the index of the certificate in the list.
	Index int
	// Depth is the number of certificates of the list above it: zero for
	// a certificate whose issuer is not in the list.
	Depth int
}

// CertInfoResult is the view of the certificates of an input.
type CertInfoResult struct {
	// Certs are the certificates the filters leave, in the order of the
	// input.
	Certs []Certificate
	// Text is the list as xpki-tool prints it.
	Text string
	// All are the certificates of the input, without the filters: what
	// Validate and the fetches work on.
	All []*x509.Certificate
	// Document has Certs in PEM with comments: the --out of cert info.
	Document Document
}

// Tree returns the certificates in the order of a tree, an issuer before
// what it issued: a branch for every certificate of Certs.
func (r *CertInfoResult) Tree() []Branch {
	return tree(r.Certs)
}

// X509 returns the certificates of the view.
func (r *CertInfoResult) X509() []*x509.Certificate {
	out := make([]*x509.Certificate, len(r.Certs))
	for i, c := range r.Certs {
		out[i] = c.Cert
	}
	return out
}

// CertInfo reads the certificates of an input and returns their view.
func (r *Runner) CertInfo(_ context.Context, req *CertInfoRequest) (*CertInfoResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	data, err := req.In.read(0)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to load the certificates")
	}
	return r.certInfo(data, req)
}

func (r *Runner) certInfo(data []byte, req *CertInfoRequest) (*CertInfoResult, error) {
	within, err := parseNotAfter(req.NotAfter)
	if err != nil {
		return nil, err
	}
	all, err := certutil.ParseChainFromPEM(data)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to parse the certificates")
	}
	if len(all) == 0 {
		return nil, errors.New("the input has no certificate")
	}

	now := r.now().UTC()
	list := make([]*x509.Certificate, 0, len(all))
	for _, c := range all {
		switch {
		case req.NoExpired && !c.NotAfter.After(now):
		case req.NotAfter != "" && c.NotAfter.After(now.Add(within)):
		default:
			list = append(list, c)
		}
	}

	result := &CertInfoResult{
		All:   all,
		Certs: describeCerts(list, now, req.Extensions),
	}
	var text strings.Builder
	print.Certificates(&text, list, req.Extensions)
	result.Text = text.String()

	var encoded bytes.Buffer
	if err := certutil.EncodeToPEM(&encoded, true, list...); err != nil {
		return nil, errors.WithMessage(err, "unable to encode the certificates")
	}
	result.Document = Document{
		Name: documentName(req.In, "certificates", ".pem"),
		Data: encoded.Bytes(),
	}
	return result, nil
}

// documentName is the name a document gets that was made from an input:
// the name of the file with another extension, or a name of its own for
// what was pasted.
func documentName(in Input, pasted, ext string) string {
	if in.Path == "" {
		return pasted + ext
	}
	base := filepath.Base(in.Path)
	return strings.TrimSuffix(base, filepath.Ext(base)) + ext
}

// describeCerts returns the certificates of a list as a view has them:
// each with its text, its place under its issuer and where the clock is
// in its validity.
func describeCerts(list []*x509.Certificate, now time.Time, extensions bool) []Certificate {
	out := make([]Certificate, len(list))
	for i, c := range list {
		var text strings.Builder
		print.Certificate(&text, c, extensions)
		out[i] = Certificate{
			Cert:        c,
			Subject:     certutil.NameToString(&c.Subject),
			Text:        text.String(),
			Issuer:      issuerIndex(i, list),
			SelfSigned:  selfSigned(c),
			Expired:     now.After(c.NotAfter),
			NotYetValid: now.Before(c.NotBefore),
		}
	}
	return out
}

// signedBy reports whether the key of parent made the signature of c, and
// whether that could be checked. It cannot be when the standard library
// does not know the algorithm, or refuses it as too weak (MD5): the caller
// goes by the names then. The check is of the signature only: whether
// parent may sign certificates is for a validation to say.
func signedBy(c, parent *x509.Certificate) (signed, checked bool) {
	err := parent.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature)
	var weak x509.InsecureAlgorithmError
	switch {
	case err == nil:
		return true, true
	case errors.Is(err, x509.ErrUnsupportedAlgorithm), errors.As(err, &weak):
		return false, false
	}
	return false, true
}

// selfSigned reports whether a certificate is signed by its own key: its
// issuer name is its subject name, and the signature is the one of its
// key. A certificate with the two names and the signature of another key
// is issued to itself by name only, as the certificates of a key rollover
// and some cross-certificates are (RFC 5280, section 3.2): it has an
// issuer like any other. When the signature cannot be checked, the names
// decide.
func selfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawIssuer, c.RawSubject) {
		return false
	}
	signed, checked := signedBy(c, c)
	return signed || !checked
}

// issuerIndex returns the index of the certificate of the list that issued
// the one at i, or -1: a certificate whose name is the issuer name and
// whose key made the signature. One whose signature is checked and is not
// that of its key is not the issuer, whatever its name. When a signature
// cannot be checked, the name decides. A certificate that is signed by
// itself has no issuer in the list.
func issuerIndex(i int, list []*x509.Certificate) int {
	c := list[i]
	if selfSigned(c) {
		return -1
	}
	named := -1
	for j, parent := range list {
		// the certificate itself, and a copy of it in the list
		if j == i || parent == nil || parent.Equal(c) || !bytes.Equal(c.RawIssuer, parent.RawSubject) {
			continue
		}
		signed, checked := signedBy(c, parent)
		if signed {
			return j
		}
		if named < 0 && !checked {
			named = j
		}
	}
	return named
}

// tree orders certificates as a tree: every certificate without an issuer
// in the list, each followed by what it issued. Certificates that issue
// each other in a circle have no such start; they are listed after the
// others, at the depth zero.
func tree(certs []Certificate) []Branch {
	out := make([]Branch, 0, len(certs))
	seen := make([]bool, len(certs))
	var walk func(index, depth int)
	walk = func(index, depth int) {
		if seen[index] {
			return
		}
		seen[index] = true
		out = append(out, Branch{Index: index, Depth: depth})
		for j, c := range certs {
			if c.Issuer == index {
				walk(j, depth+1)
			}
		}
	}
	for i, c := range certs {
		if c.Issuer < 0 {
			walk(i, 0)
		}
	}
	for i := range certs {
		walk(i, 0)
	}
	return out
}

// CRLInfoRequest asks for the view of a CRL: crl info.
type CRLInfoRequest struct {
	// In is the CRL, in DER or PEM.
	In Input
}

// Validate reports what is wrong with the request, without reading
// anything.
func (req *CRLInfoRequest) Validate() error {
	return req.In.Validate()
}

// CRLInfoResult is the view of a CRL.
type CRLInfoResult struct {
	// List is the parsed CRL.
	List *x509.RevocationList
	// Text is the CRL as xpki-tool prints it.
	Text string
}

// CRLInfo reads a CRL and returns its view. The signature of the CRL is
// not checked: the view has no certificate to check it with.
func (r *Runner) CRLInfo(_ context.Context, req *CRLInfoRequest) (*CRLInfoResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	data, err := req.In.read(0)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to load the CRL")
	}
	return crlInfo(data)
}

func crlInfo(data []byte) (*CRLInfoResult, error) {
	der, err := derOf(data, "CRL", pemCRL)
	if err != nil {
		return nil, err
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to parse the CRL")
	}
	return &CRLInfoResult{
		List: list,
		Text: crlText(list),
	}, nil
}

// crlText returns a CRL as xpki-tool prints it.
func crlText(list *x509.RevocationList) string {
	var text strings.Builder
	print.CertificateList(&text, list)
	return text.String()
}

// OCSPInfoRequest asks for the view of an OCSP response: ocsp info.
type OCSPInfoRequest struct {
	// In is the response, in DER or PEM.
	In Input
	// Issuer is the file with the certificate of the CA the response
	// answers for. With it the signature of the response is checked, and
	// that who signed it may answer for the CA.
	Issuer string
}

// Validate reports what is wrong with the request, without reading
// anything.
func (req *OCSPInfoRequest) Validate() error {
	return req.In.Validate()
}

// OCSPInfoResult is the view of an OCSP response.
type OCSPInfoResult struct {
	// Response is the parsed response.
	Response *ocsp.Response
	// Text is the response as xpki-tool prints it.
	Text string
	// Issuer is the subject of the certificate the response was checked
	// with; empty when the request named none.
	Issuer string
	// Verified says that the response is signed by the issuer, or by a
	// responder the issuer authorized. It is false without an issuer:
	// nothing was checked then that the response does not carry itself.
	Verified bool
	// Problem says why a response that was read is not verified with
	// the issuer; empty when it is, and without an issuer.
	Problem string
}

// OCSPInfo reads an OCSP response and returns its view. With an issuer it
// checks the response as the library checks one it fetched; a response
// that fails the check is still shown, with the reason.
func (r *Runner) OCSPInfo(_ context.Context, req *OCSPInfoRequest) (*OCSPInfoResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	data, err := req.In.read(0)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to load the OCSP response")
	}
	return ocspInfo(data, req.Issuer)
}

func ocspInfo(data []byte, issuerFile string) (*OCSPInfoResult, error) {
	der, err := derOf(data, "OCSP response", pemOCSP)
	if err != nil {
		return nil, err
	}
	var issuer *x509.Certificate
	if issuerFile != "" {
		if issuer, err = firstCertificate(issuerFile); err != nil {
			return nil, errors.WithMessage(err, "the certificate of the issuer")
		}
	}

	result := &OCSPInfoResult{}
	res, err := certutil.ParseOCSPResponse(der, issuer)
	switch {
	case err != nil && issuer == nil:
		return nil, errors.WithMessage(err, "unable to parse the OCSP response")
	case err != nil:
		// the response is shown with what is wrong with it
		result.Problem = err.Error()
		if res, err = certutil.ParseOCSPResponse(der, nil); err != nil {
			return nil, errors.WithMessage(err, "unable to parse the OCSP response")
		}
	case issuer != nil:
		if err := certutil.VerifyOCSPResponder(res, issuer); err != nil {
			result.Problem = err.Error()
		} else {
			result.Verified = true
		}
	}
	if issuer != nil {
		result.Issuer = certutil.NameToString(&issuer.Subject)
	}
	result.Response = res
	result.Text = ocspText(res)
	return result, nil
}

// ocspText returns an OCSP response as xpki-tool prints it.
func ocspText(res *ocsp.Response) string {
	var text strings.Builder
	print.OCSPResponse(&text, res, true)
	return text.String()
}

// certificatesOf reads the certificates of a file: PEM, or one in DER.
func certificatesOf(path string) ([]*x509.Certificate, error) {
	data, err := readInput(path)
	if err != nil {
		return nil, err
	}
	list, err := certutil.ParseChainFromPEM(data)
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to parse %s", path)
	}
	if len(list) == 0 {
		return nil, errors.Errorf("%s has no certificate", path)
	}
	return list, nil
}

// firstCertificate reads the first certificate of a file.
func firstCertificate(path string) (*x509.Certificate, error) {
	list, err := certificatesOf(path)
	if err != nil {
		return nil, err
	}
	return list[0], nil
}

// InspectRequest asks what a file or a pasted text is, and for its view.
// It has the options of every view; the ones of another kind of object
// are not looked at.
type InspectRequest struct {
	// In is what is looked at.
	In Input
	// NotAfter, NoExpired and Extensions are those of CertInfoRequest.
	NotAfter   string
	NoExpired  bool
	Extensions bool
	// Issuer is the one of OCSPInfoRequest.
	Issuer string
	// Limit is the largest input that is read, in bytes; the largest the
	// operations read when zero. A preview sets it, so that looking at a
	// folder does not read a large CRL.
	Limit int64
}

// Validate reports what is wrong with the request, without reading
// anything.
func (req *InspectRequest) Validate() error {
	if err := req.In.Validate(); err != nil {
		return err
	}
	if req.Limit < 0 {
		return errors.New("the limit of the input is not a size")
	}
	_, err := parseNotAfter(req.NotAfter)
	return err
}

// InspectResult is the view of an input: its kind, and the result of the
// operation of that kind.
type InspectResult struct {
	// Kind is what the input is: filekind.Certificate, Request, CRL or
	// OCSP.
	Kind filekind.Kind
	// One of these is set, by Kind.
	Certs   *CertInfoResult
	Request *CSRInfoResult
	CRL     *CRLInfoResult
	OCSP    *OCSPInfoResult
}

// Text returns the view as xpki-tool prints it.
func (r *InspectResult) Text() string {
	switch {
	case r.Certs != nil:
		return r.Certs.Text
	case r.Request != nil:
		return r.Request.Text
	case r.CRL != nil:
		return r.CRL.Text
	case r.OCSP != nil:
		return r.OCSP.Text
	}
	return ""
}

// Inspect reads an input once, recognizes what it is by its content, as
// the browser does, and returns the view of CertInfo, CSRInfo, CRLInfo or
// OCSPInfo. Anything else has the cause ErrNotInspected: a configuration,
// and a key, which is never shown.
func (r *Runner) Inspect(_ context.Context, req *InspectRequest) (*InspectResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	data, err := req.In.read(req.Limit)
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to load %s", req.In.Name())
	}
	info := filekind.DescribeContent(data, true)
	result := &InspectResult{Kind: info.Kind}
	switch info.Kind {
	case filekind.Certificate:
		result.Certs, err = r.certInfo(data, &CertInfoRequest{
			In:         req.In,
			NotAfter:   req.NotAfter,
			NoExpired:  req.NoExpired,
			Extensions: req.Extensions,
		})
	case filekind.Request:
		result.Request, err = csrInfo(data)
	case filekind.CRL:
		result.CRL, err = crlInfo(data)
	case filekind.OCSP:
		result.OCSP, err = ocspInfo(data, req.Issuer)
	default:
		what := info.Kind.String()
		if what == "" {
			what = "not recognized"
		}
		return nil, errors.Wrapf(ErrNotInspected, "%s is %s", req.In.Name(), strings.ToLower(what))
	}
	if err != nil {
		return nil, err
	}
	return result, nil
}

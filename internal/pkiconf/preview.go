package pkiconf

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"slices"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
)

// The key of a CSR profile that names none: what the library takes for
// "hsm-tool csr create", and what a request made with the profile gets.
const (
	DefaultKeyAlgo = csr.AlgoECDSA
	DefaultKeySize = csr.CurveP256
)

// previewLabel is the label of the keys of a preview.
const previewLabel = "preview"

// The errors of a preview.
var (
	// ErrNoPreviewKey is the error of signing with a previewed
	// certificate whose key the preview does not have: one that was made
	// for a request that exists.
	ErrNoPreviewKey = errors.New("the preview has no key for this certificate")
	// ErrPreviewRequest is the error of a preview request that is not
	// complete.
	ErrPreviewRequest = errors.New("invalid preview request")
	// ErrNoStandIn is the error of a certificate whose key no key of a
	// preview can stand in for: the library makes no key of that kind, or
	// such a key does not sign with the algorithm of the real one.
	ErrNoStandIn = errors.New("no key in memory can stand in for the key of the certificate")
)

// pemCertificate is the type of the PEM block of a certificate.
const pemCertificate = "CERTIFICATE"

// Preview makes certificates the way a ceremony will, with keys of its
// own: every key is made in a provider that keeps its keys in the memory
// of the process, which the Preview creates and nobody else gets. No key
// of a provider of the operator signs, so a preview needs no approval, and
// nothing is written.
//
// A certificate of a preview has the subject, the validity, the usages, the
// constraints and the extensions the library gives the real one. Its key,
// its serial number and its dates are its own.
type Preview struct {
	provider cryptoprov.Provider
}

// NewPreview returns a Preview with no keys.
func NewPreview() *Preview {
	return &Preview{
		provider: inmemcrypto.NewProvider(),
	}
}

// PreviewCert is a certificate a Preview made.
type PreviewCert struct {
	// Certificate is the certificate, and PEM its text as the library
	// writes it.
	Certificate *x509.Certificate
	PEM         []byte
	// Request is the certificate request it was signed for, in PEM.
	Request []byte

	// signer is the key of the certificate, when the preview made it.
	signer crypto.Signer
}

// CanSign reports whether the preview has the key of the certificate, so
// that it can stand for an issuer.
func (c *PreviewCert) CanSign() bool {
	return c != nil && c.signer != nil
}

// PreviewRequest says what a Preview signs.
type PreviewRequest struct {
	// Config is the CA configuration as the library loaded it
	// (CAConfigReport.Config), and Profile the name of its certificate
	// profile.
	Config  *authority.Config
	Profile string
	// Request is the CSR profile as the library reads it
	// (CSRProfileReport.Request): the preview makes a key for it. It is
	// not changed.
	Request *csr.CertificateRequest
	// CSR is a certificate request that exists, in PEM, in the place of
	// Request: its key is not known, so the certificate cannot sign
	// another.
	CSR []byte
	// SAN are the names of the signature, as "csr sign --san" has them:
	// they replace the names of the request. For a root they are the
	// names of its request.
	SAN []string
	// AiaURL, OcspURL and CrlURL are the addresses of the issuer the
	// certificate gets. A root has none.
	AiaURL  string
	OcspURL string
	CrlURL  string
}

// validate checks what every preview needs.
func (r *PreviewRequest) validate() error {
	switch {
	case r.Config == nil:
		return errors.Wrap(ErrPreviewRequest, "no CA configuration")
	case r.Profile == "":
		return errors.Wrap(ErrPreviewRequest, "no certificate profile")
	case r.Config.Profiles[r.Profile] == nil:
		return errors.Wrapf(ErrPreviewRequest, "the CA configuration has no profile %q", r.Profile)
	case r.Request == nil && len(r.CSR) == 0:
		return errors.Wrap(ErrPreviewRequest, "no CSR profile and no certificate request")
	case r.Request != nil && len(r.CSR) > 0:
		return errors.Wrap(ErrPreviewRequest, "a CSR profile and a certificate request: one of them")
	}
	return nil
}

// request returns a copy of the CSR profile with a key request of the
// provider of the preview: the key of the profile, or the default one.
func (p *Preview) request(profile *csr.CertificateRequest) (*csr.CertificateRequest, error) {
	creq := *profile
	creq.Names = slices.Clone(profile.Names)
	creq.SAN = slices.Clone(profile.SAN)
	creq.Extensions = slices.Clone(profile.Extensions)

	algo, size, purpose := DefaultKeyAlgo, DefaultKeySize, csr.SigningKey
	if key := profile.KeyRequest; key != nil {
		algo, size, purpose = key.Algo(), key.Size(), key.P
	}
	creq.KeyRequest = csr.NewKeyRequest(p.provider, previewLabel, algo, size, purpose)
	if err := creq.KeyRequest.Validate(); err != nil {
		return nil, errors.WithMessage(err, "the key of the CSR profile")
	}
	if err := creq.Validate(); err != nil {
		return nil, errors.WithMessage(err, "the CSR profile")
	}
	return &creq, nil
}

// guard turns a panic of the library into an error.
func guard(err *error) {
	if r := recover(); r != nil {
		*err = errors.Errorf("the library fails: %v", r)
	}
}

// Root previews a self-signed certificate: a key is made in memory, and
// authority.NewRoot signs its request and its certificate with the profile,
// as "hsm-tool csr gencert --self-sign" and the root of a ceremony do. An
// error says what the library refuses: the profile, the request, or a rule
// of the profile about what it signs.
func (p *Preview) Root(ctx context.Context, req PreviewRequest) (cert *PreviewCert, err error) {
	defer guard(&err)
	if err := req.validate(); err != nil {
		return nil, err
	}
	if req.Request == nil {
		return nil, errors.Wrap(ErrPreviewRequest, "a root needs a CSR profile: its own key signs it")
	}
	if !req.Config.Profiles[req.Profile].CAConstraint.IsCA {
		// the library would sign it; a ceremony does not make such a root
		return nil, errors.Errorf("profile %q is not the profile of a CA: a root is one", req.Profile)
	}
	creq, err := p.request(req.Request)
	if err != nil {
		return nil, err
	}
	if len(req.SAN) > 0 {
		creq.SAN = slices.Clone(req.SAN)
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.WithStack(err)
	}

	certPEM, csrPEM, key, err := authority.NewRoot(ctx, req.Profile, req.Config, p.provider, creq)
	// the key of a preview, exported by the library: it is kept as a
	// signer only
	defer clear(key)
	if err != nil {
		return nil, err
	}
	prv, err := cryptoprov.ParsePrivateKeyPEM(key)
	if err != nil {
		return nil, errors.New("the key of the preview cannot be read")
	}
	signer, ok := prv.(crypto.Signer)
	if !ok {
		return nil, errors.New("the key of the preview does not sign")
	}
	crt, err := certutil.ParseFromPEM(certPEM)
	if err != nil {
		return nil, errors.WithMessage(err, "the certificate of the preview")
	}
	return &PreviewCert{
		Certificate: crt,
		PEM:         certPEM,
		Request:     csrPEM,
		signer:      signer,
	}, nil
}

// Request makes a certificate request of a CSR profile, as "hsm-tool csr
// create" makes one, with a key of the kind the profile asks for that is
// made in memory: what a request of the profile will be, before its key
// exists. The profile is not changed.
func (p *Preview) Request(ctx context.Context, profile *csr.CertificateRequest) (csrPEM []byte, err error) {
	defer guard(&err)
	if profile == nil {
		return nil, errors.Wrap(ErrPreviewRequest, "no CSR profile")
	}
	csrPEM, _, err = p.makeRequest(ctx, profile)
	return csrPEM, err
}

// makeRequest makes a key in memory for a CSR profile and the request it
// signs. The signer is nil for a key that does not sign: its certificate
// is not an issuer of the preview.
func (p *Preview) makeRequest(ctx context.Context, profile *csr.CertificateRequest) ([]byte, crypto.Signer, error) {
	creq, err := p.request(profile)
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, errors.WithStack(err)
	}
	csrPEM, prv, _, err := csr.NewProvider(p.provider).GenerateKeyAndRequest(ctx, creq)
	if err != nil {
		return nil, nil, errors.WithMessage(err, "make the request")
	}
	signer, _ := prv.(crypto.Signer)
	return csrPEM, signer, nil
}

// Sign previews a certificate that issuer signs: an earlier certificate of
// this preview. For a CSR profile a key is made in memory and signs the
// request; a request that exists is taken as it is. The issuer is made
// with authority.CreateIssuer and signs as "hsm-tool csr sign" does.
func (p *Preview) Sign(ctx context.Context, issuer *PreviewCert, req PreviewRequest) (cert *PreviewCert, err error) {
	defer guard(&err)
	if err := req.validate(); err != nil {
		return nil, err
	}
	if !issuer.CanSign() {
		return nil, errors.WithStack(ErrNoPreviewKey)
	}

	var (
		csrPEM []byte
		signer crypto.Signer
	)
	if req.Request != nil {
		if csrPEM, signer, err = p.makeRequest(ctx, req.Request); err != nil {
			return nil, err
		}
	} else {
		csrPEM = slices.Clone(req.CSR)
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.WithStack(err)
	}

	ca, err := authority.CreateIssuer(&authority.IssuerConfig{
		AIA: &authority.AIAConfig{
			AiaURL:  req.AiaURL,
			OcspURL: req.OcspURL,
			CrlURL:  req.CrlURL,
		},
		Profiles: req.Config.Profiles,
	}, issuer.PEM, nil, nil, issuer.signer)
	if err != nil {
		return nil, errors.WithMessage(err, "create the issuer")
	}
	sreq := csr.SignRequest{
		Request: string(csrPEM),
		Profile: req.Profile,
	}
	if len(req.SAN) > 0 {
		// a list that is empty and not nil would take the names of the
		// request away
		sreq.SAN = slices.Clone(req.SAN)
	}
	crt, certPEM, err := ca.Sign(ctx, sreq)
	if err != nil {
		return nil, errors.WithMessage(err, "sign the request")
	}
	return &PreviewCert{
		Certificate: crt,
		PEM:         certPEM,
		Request:     csrPEM,
		signer:      signer,
	}, nil
}

// standIn is a key of a preview that signs with the algorithm of the key
// it stands in for (csr.SignatureAlgorithmer).
type standIn struct {
	crypto.Signer
	algo x509.SignatureAlgorithm
}

// SignatureAlgorithm returns the algorithm of the key that is stood in for.
func (s standIn) SignatureAlgorithm() x509.SignatureAlgorithm {
	return s.algo
}

// StandIn returns an issuer of the preview for a certificate that exists
// and whose key the preview does not have, as the key of a CA on a token:
// a key of the same kind and size is made in memory, and a certificate for
// it that has the subject, the issuer, the validity and every extension of
// cert, the identifier of its key among them. What the library takes from
// the certificate of an issuer, it finds in this one, so a certificate
// that is signed with the stand-in differs from one the real key signs in
// its serial number and its signature only.
//
// algo is the signature algorithm of the real key (csr.DefaultSigAlgo), or
// x509.UnknownSignatureAlgorithm for the one the library takes for a key
// of that kind. The certificate of the stand-in is not one of cert's CA:
// it is never shown or written, and its key signs nothing but previews.
func (p *Preview) StandIn(ctx context.Context, cert *x509.Certificate, algo x509.SignatureAlgorithm) (issuer *PreviewCert, err error) {
	defer guard(&err)
	if cert == nil {
		return nil, errors.Wrap(ErrPreviewRequest, "no certificate to stand in for")
	}
	info, err := certutil.NewKeyInfo(cert.PublicKey)
	if err != nil {
		return nil, errors.Wrapf(ErrNoStandIn, "%s", err)
	}
	request := csr.NewKeyRequest(p.provider, previewLabel, info.Type, info.KeySize, csr.SigningKey)
	if err := request.Validate(); err != nil {
		return nil, errors.Wrapf(ErrNoStandIn, "%s %d: %s", info.Type, info.KeySize, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.WithStack(err)
	}
	prv, err := request.Generate(ctx)
	switch {
	case err != nil && ctx.Err() != nil:
		// the operation was cancelled: a key could have been made
		return nil, errors.WithStack(ctx.Err())
	case err != nil:
		return nil, errors.Wrapf(ErrNoStandIn, "%s %d: %s", info.Type, info.KeySize, err)
	}
	key, ok := prv.(crypto.Signer)
	if !ok {
		return nil, errors.Wrapf(ErrNoStandIn, "the %s key of the preview does not sign", info.Type)
	}
	signer, own := key, csr.DefaultSigAlgo(key)
	other := algo != x509.UnknownSignatureAlgorithm && algo != own
	if other {
		signer = standIn{
			Signer: key,
			algo:   algo,
		}
		own = algo
	}

	// every extension as it is: none is made of the fields of a template.
	// The certificate is signed as the stand-in will sign, which shows
	// that its key signs with the algorithm of the real one
	template := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		RawSubject:         cert.RawSubject,
		NotBefore:          cert.NotBefore,
		NotAfter:           cert.NotAfter,
		ExtraExtensions:    cert.Extensions,
		SignatureAlgorithm: own,
	}
	parent := &x509.Certificate{
		RawSubject: cert.RawIssuer,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), cryptoprov.BindContext(ctx, key))
	switch {
	case err != nil && other:
		return nil, errors.Wrapf(ErrNoStandIn, "the key signs with %s, and a %s key in memory does not: %s", algo, info.Type, err)
	case err != nil:
		return nil, errors.WithMessage(err, "the certificate of the stand-in")
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errors.WithMessage(err, "the certificate of the stand-in")
	}
	return &PreviewCert{
		Certificate: crt,
		PEM: pem.EncodeToMemory(&pem.Block{
			Type:  pemCertificate,
			Bytes: der,
		}),
		signer: signer,
	}, nil
}

// ProfileSource is a profile for a preview: a file, or a content that is
// not written yet under the name of its file.
type ProfileSource struct {
	// Path is the file. The name says whether it is JSON or YAML.
	Path string
	// Data is the content, when it is not the one of the file: what an
	// editor has in memory. The file is read without it.
	Data []byte
}

// read returns the content.
func (s ProfileSource) read() ([]byte, error) {
	if s.Data != nil {
		return s.Data, nil
	}
	return ReadFile(s.Path)
}

// PreviewPlan says what PreviewProfiles previews: a CSR profile with a
// certificate profile of a CA configuration, self-signed or signed by a
// CA the preview makes first.
type PreviewPlan struct {
	// CSRProfile and CAConfig are the two files, and Profile the name of
	// the certificate profile.
	CSRProfile ProfileSource
	CAConfig   ProfileSource
	Profile    string
	// IssuerCSRProfile and IssuerProfile are the CSR profile and the
	// certificate profile of the CA that signs: the preview makes it as a
	// root. Without them the certificate is self-signed.
	IssuerCSRProfile ProfileSource
	IssuerProfile    string
	// SAN are the names of the signature, when the names of the CSR
	// profile are not to be taken.
	SAN []string
}

// selfSigned reports a plan without an issuer.
func (p PreviewPlan) selfSigned() bool {
	return p.IssuerCSRProfile.Path == "" && p.IssuerCSRProfile.Data == nil
}

// PreviewResult is what PreviewProfiles made.
type PreviewResult struct {
	// Certificate is the certificate of the preview, and Issuer the CA
	// that signed it; both nil when nothing could be made.
	Certificate *PreviewCert
	Issuer      *PreviewCert
	// Use is what the certificate is: a root, a CA or a leaf.
	Use Use
	// Findings are what the checks of the files say, and of the profiles
	// together (CAConfigReport.Pair).
	Findings Findings
}

// ErrNotPreviewed is the cause when a file of a preview cannot be used as
// it is: the findings say why.
var ErrNotPreviewed = errors.New("the preview was not made")

// PreviewProfiles checks the files of a plan, each alone and the profiles
// together, and issues the certificate in memory. now is the time the
// validity is checked for. The result has the findings also when the
// error says that nothing was made.
func PreviewProfiles(ctx context.Context, plan PreviewPlan, now time.Time) (*PreviewResult, error) {
	res := &PreviewResult{
		Use: UseLeaf,
	}
	caData, err := plan.CAConfig.read()
	if err != nil {
		return res, errors.WithMessage(err, "the CA configuration")
	}
	ca := LintCAConfigData(plan.CAConfig.Path, caData, CAOptions{})
	profile, known := ca.Profile(plan.Profile)
	switch {
	case plan.selfSigned():
		res.Use = UseRoot
	case known && profile.Profile.CAConstraint.IsCA:
		res.Use = UseCA
	}

	csrData, err := plan.CSRProfile.read()
	if err != nil {
		return res, errors.WithMessage(err, "the CSR profile")
	}
	request := LintCSRProfileData(plan.CSRProfile.Path, csrData, CSROptions{Use: res.Use})
	res.Findings = append(res.Findings, request.Findings...)
	res.Findings = append(res.Findings, ca.Findings...)

	var issuerRequest *CSRProfileReport
	if !plan.selfSigned() {
		data, err := plan.IssuerCSRProfile.read()
		if err != nil {
			return res, errors.WithMessage(err, "the CSR profile of the CA")
		}
		issuerRequest = LintCSRProfileData(plan.IssuerCSRProfile.Path, data, CSROptions{Use: UseRoot})
		if !sameFile(plan.IssuerCSRProfile.Path, plan.CSRProfile.Path) {
			res.Findings = append(res.Findings, issuerRequest.Findings...)
		}
	}

	switch {
	case ca.Config == nil:
		return res, errors.Wrapf(ErrNotPreviewed, "the library does not load the CA configuration %s", plan.CAConfig.Path)
	case request.Request == nil:
		return res, errors.Wrapf(ErrNotPreviewed, "the CSR profile %s cannot be read", plan.CSRProfile.Path)
	case issuerRequest != nil && issuerRequest.Request == nil:
		return res, errors.Wrapf(ErrNotPreviewed, "the CSR profile of the CA %s cannot be read", plan.IssuerCSRProfile.Path)
	}

	pairing := Pairing{
		Profile: plan.Profile,
		Use:     res.Use,
		KeyAlgo: keyAlgoOf(request.Request),
	}
	p := NewPreview()
	if issuerRequest != nil {
		res.Findings = append(res.Findings, ca.Pair(Pairing{
			Profile: plan.IssuerProfile,
			Use:     UseRoot,
			KeyAlgo: keyAlgoOf(issuerRequest.Request),
		}, now)...)
		issuer, err := p.Root(ctx, PreviewRequest{
			Config:  ca.Config,
			Profile: plan.IssuerProfile,
			Request: issuerRequest.Request,
		})
		if err != nil {
			return res, errors.WithMessage(err, "the CA of the preview")
		}
		res.Issuer = issuer
		pairing.Issuer = IssuerOf(issuer.Certificate)
	}
	res.Findings = append(res.Findings, ca.Pair(pairing, now)...)

	req := PreviewRequest{
		Config:  ca.Config,
		Profile: plan.Profile,
		Request: request.Request,
		SAN:     plan.SAN,
	}
	var cert *PreviewCert
	if res.Issuer == nil {
		cert, err = p.Root(ctx, req)
	} else {
		cert, err = p.Sign(ctx, res.Issuer, req)
	}
	if err != nil {
		return res, err
	}
	res.Certificate = cert
	return res, nil
}

// keyAlgoOf returns the algorithm of the key a request made with a CSR
// profile gets.
func keyAlgoOf(profile *csr.CertificateRequest) string {
	if profile.KeyRequest == nil {
		return DefaultKeyAlgo
	}
	return profile.KeyRequest.Algo()
}

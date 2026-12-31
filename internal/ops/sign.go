package ops

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"path/filepath"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"

	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
)

// The warnings of a signature.
const (
	plainIssuerWarning = "The key of the CA is in a file in plain: no token protects it."
	notCAWarning       = "The signing certificate is not the certificate of a CA: what it signs is not trusted."
	expiredWarning     = "The certificate of the CA is not valid now."
	pathLenWarning     = "The certificate of the CA does not allow a CA below it."
)

// ErrKeyMismatch is the cause when the key of a CA is not the key of its
// certificate.
var ErrKeyMismatch = errors.New("the key is not the key of the certificate")

// signPlan is a signature that is ready to be made.
type signPlan struct {
	csrPEM  []byte
	request *x509.CertificateRequest
	profile ProfileInfo
	cert    *x509.Certificate
	issuer  *authority.Issuer
	key     IssuerKey
	// chain are the certificates that follow the certificate in its file.
	chain []*x509.Certificate
}

// signRequest is what the library is asked to sign for req: the request
// in PEM, the profile, and the names of the signature.
func signRequest(req *SignCSRRequest, csrPEM []byte) csr.SignRequest {
	sreq := csr.SignRequest{
		Request: string(csrPEM),
		Profile: req.Profile,
	}
	if len(req.SAN) > 0 {
		// a list that is empty and not nil would take the names of the
		// request away
		sreq.SAN = req.SAN
	}
	return sreq
}

// try returns the certificate the issuer of the plan signs for a request,
// without a signature (authority.Issuer.Preview): the issuer is the one
// SignCSR signs with, so the certificate is the one the key of the CA
// signs, but for its serial number, its signature and the minute of its
// dates, and what the library refuses is refused here. The key of the CA
// signs nothing for it: the library takes its public key only.
func (plan *signPlan) try(req *SignCSRRequest, csrPEM []byte) (*x509.Certificate, error) {
	return libraryPreview(func() (*x509.Certificate, error) {
		return plan.issuer.Preview(signRequest(req, csrPEM))
	})
}

// issuerKey finds the key a key file stands for: a key in PEM, or the key
// a provider of the session keeps under the pkcs11: URI of the file. The
// provider is the one the URI names, and the token it is logged in to has
// to be the token of the URI: a key with the same ID on another token is
// another key.
func (r *Runner) issuerKey(ctx context.Context, path string, content []byte) (crypto.Signer, IssuerKey, error) {
	info := IssuerKey{
		File: path,
	}
	content = bytes.TrimSpace(content)
	if !isKeyURI(content) {
		prv, err := cryptoprov.ParsePrivateKeyPEM(content)
		if err != nil {
			// the error of the parser is kept out: it may quote the file
			return nil, info, errors.Errorf("%s has neither a pkcs11: URI nor a private key in PEM", path)
		}
		signer, ok := prv.(crypto.Signer)
		if !ok {
			return nil, info, errors.Errorf("the key of %s does not sign", path)
		}
		info.Plain = true
		return signer, info, nil
	}

	uri, err := cryptoprov.ParsePrivateKeyURI(string(content))
	if err != nil {
		// the error of the parser is kept out: it quotes the file
		return nil, info, errors.Errorf("%s has a key URI that can not be used: type=private, serial and id are required", path)
	}
	if uri.Manufacturer() == "" {
		return nil, info, errors.Errorf("the key URI of %s names no provider", path)
	}
	info.ID = uri.ID()
	info.Provider = provider.Ref{
		Manufacturer: uri.Manufacturer(),
		Model:        uri.Model(),
	}
	p, err := r.providers.Provider(info.Provider)
	if err != nil {
		return nil, info, errors.WithMessagef(err, "provider of the key %q", info.ID)
	}
	if tokens, ok := p.(cryptoprov.TokenManager); ok {
		list, err := tokens.ListTokens(ctx)
		if err != nil {
			return nil, info, errors.WithMessage(err, "failed to list tokens")
		}
		for _, token := range list {
			if token.Current && uri.TokenSerial() != "" && token.Serial != uri.TokenSerial() {
				return nil, info, errors.Wrapf(ErrTokenNotFound,
					"the key %q is on the token with the serial number %q, and %s %s is logged in to %q",
					info.ID, uri.TokenSerial(), p.Manufacturer(), p.Model(), token.Serial)
			}
		}
	}
	prv, err := p.GetKey(ctx, info.ID)
	if err != nil {
		return nil, info, errors.WithMessagef(err, "key %q of %s %s", info.ID, p.Manufacturer(), p.Model())
	}
	signer, ok := prv.(crypto.Signer)
	if !ok {
		return nil, info, errors.Errorf("the key %q does not sign", info.ID)
	}
	if keys, ok := p.(cryptoprov.KeyManager); ok {
		// the label is an extra: the key signs without it
		if described, err := keys.KeyInfo(ctx, info.ID, cryptoprov.KeyFieldMetadata); err == nil {
			info.Label = described.Label
		}
	}
	return signer, info, nil
}

// signingCA is a CA whose key signs: its certificate and its key.
type signingCA struct {
	// pem is the content of the file of the certificate, and cert the
	// certificate.
	pem    []byte
	cert   *x509.Certificate
	signer crypto.Signer
	key    IssuerKey
}

// caOf reads the certificate and the key file of a CA and finds its key,
// which has to be the key of the certificate. The key signs nothing here.
func (r *Runner) caOf(ctx context.Context, in *inputs, certFile, keyFile string) (*signingCA, error) {
	ca := &signingCA{}
	var err error
	if ca.pem, err = in.read(certFile); err != nil {
		return nil, errors.WithMessage(err, "certificate of the CA")
	}
	if ca.cert, err = certutil.ParseFromPEM(ca.pem); err != nil {
		return nil, errors.WithMessagef(err, "certificate of the CA %s", certFile)
	}
	keyData, err := in.read(keyFile)
	defer clear(keyData)
	if err != nil {
		return nil, errors.WithMessage(err, "key of the CA")
	}
	if ca.signer, ca.key, err = r.issuerKey(ctx, keyFile, keyData); err != nil {
		return nil, err
	}
	// a key that can not be compared is not taken for the key of the
	// certificate
	if pub, ok := ca.signer.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(ca.cert.PublicKey) {
		return nil, errors.Wrapf(ErrKeyMismatch, "%s and %s", keyFile, certFile)
	}
	return ca, nil
}

// planSign reads what a SignCSRRequest names and checks everything that
// can be checked before the key signs: the request and its signature, the
// profile, the certificate of the CA, its key, and the output file.
func (r *Runner) planSign(ctx context.Context, in *inputs, req *SignCSRRequest) (*signPlan, error) {
	plan := &signPlan{}
	var err error
	if plan.csrPEM, err = in.read(req.CSR); err != nil {
		return nil, errors.WithMessage(err, "certificate request")
	}
	if plan.request, err = parseRequest(plan.csrPEM); err != nil {
		return nil, errors.WithMessagef(err, "%s", req.CSR)
	}
	if err := r.planIssuer(ctx, in, req, plan); err != nil {
		return nil, err
	}
	return plan, nil
}

// planIssuer is the part of planSign that needs no certificate request:
// the profile, the certificate of the CA, its key, and the output file.
func (r *Runner) planIssuer(ctx context.Context, in *inputs, req *SignCSRRequest, plan *signPlan) error {
	cfg, err := in.config(req.CAConfig)
	if err != nil {
		return err
	}
	if plan.profile, err = profileInfo(cfg, req.Profile); err != nil {
		return err
	}

	for _, path := range req.Chain {
		data, err := in.read(path)
		if err != nil {
			return errors.WithMessage(err, roleChain)
		}
		certs, err := certutil.ParseChainFromPEM(data)
		if err != nil || len(certs) == 0 {
			return errors.Errorf("%s has no certificate in PEM", path)
		}
		plan.chain = append(plan.chain, certs...)
	}

	ca, err := r.caOf(ctx, in, req.CACert, req.CAKey)
	if err != nil {
		return err
	}
	plan.cert, plan.key = ca.cert, ca.key

	plan.issuer, err = authority.CreateIssuer(&authority.IssuerConfig{
		AIA: &authority.AIAConfig{
			AiaURL:  req.AiaURL,
			OcspURL: req.OcspURL,
			CrlURL:  req.CrlURL,
		},
		Profiles: cfg.Profiles,
	}, ca.pem, nil, nil, ca.signer)
	if err != nil {
		return errors.WithMessage(err, "create the issuer")
	}
	// with Force the file is replaced, unless the signature is made with it
	output := req.Output + ExtCertificate
	request := source{
		path: req.CSR,
		role: roleRequest,
	}
	if err := keepSources([]string{output}, append(req.issuerFiles(), request)...); err != nil {
		return err
	}
	return checkOutput(output, req.Force)
}

// checkIssuer reports what would keep a CA from signing, before the
// request it signs exists: the profile, the certificate of the CA, its
// key, and the output file. The file of the request is not read: a
// request is made in memory of the CSR profile it will be made of, with a
// key of the kind the profile asks for, and the library says whether it
// signs it (signPlan.try).
func (r *Runner) checkIssuer(ctx context.Context, req *SignCSRRequest, profile *csr.CertificateRequest) error {
	if err := req.Validate(); err != nil {
		return err
	}
	plan := &signPlan{}
	if err := r.planIssuer(ctx, reviewing(), req, plan); err != nil {
		return err
	}
	csrPEM, err := pkiconf.NewPreview().Request(ctx, profile)
	if err != nil {
		return errors.WithMessage(err, "the request can not be made of its CSR profile")
	}
	_, err = plan.try(req, csrPEM)
	return err
}

// ReviewIssue is ReviewCSR for a certificate that is issued in a row: the
// request is made first, and follow is the signature that follows it, with
// a review and an approval of its own when the request exists. Nothing is
// made for a signature that can not follow, so what would keep the CA from
// signing is found here, before the request is approved and its key is
// made: the profile, the certificate of the CA, its key, the output file,
// and what the library refuses to sign, which a request of the same CSR
// profile with a key in memory shows. The file of the request is not read:
// it does not exist yet.
//
// No file the request writes is a file of the CA, whatever Force says: a
// new key that is written over the key of its CA leaves the CA without
// one. It is checked here, where both requests are known; CreateCSR knows
// its own only.
func (r *Runner) ReviewIssue(ctx context.Context, req *CreateCSRRequest, follow *SignCSRRequest) (*CSRReview, error) {
	review, plan, err := r.reviewCSR(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := r.checkIssuer(ctx, follow, plan.creq); err != nil {
		return nil, err
	}
	// the request is the one file of the signature that is made here
	if written := req.Output + ExtRequest; follow.CSR != written {
		return nil, errors.Errorf("the signature that follows signs %s, and the request is written to %s", follow.CSR, written)
	}
	if err := keepSources(review.Writes, follow.issuerFiles()...); err != nil {
		return nil, err
	}
	return review, nil
}

// ReviewSign reads what a SignCSRRequest names and returns what the
// operator approves: the certificate as the library signs it now, the
// request with its SHA-256, the profile, the certificate of the CA and its
// key, and the request with the digests of its files. The key of the CA is
// found and compared with its certificate; it signs nothing. The
// certificate of the review is the one the library would sign, without a
// signature (signPlan.try), and a request the library refuses fails here.
func (r *Runner) ReviewSign(ctx context.Context, req *SignCSRRequest) (*SignReview, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	in := reviewing()
	plan, err := r.planSign(ctx, in, req)
	if err != nil {
		return nil, err
	}
	preview, err := plan.try(req, plan.csrPEM)
	if err != nil {
		return nil, err
	}

	reviewed := req.clone()
	reviewed.Inputs = in.seen
	review := &SignReview{
		Request:       reviewed,
		Digest:        Digest(reviewed),
		Preview:       previewOf(preview),
		RequestDigest: sha256Hex(plan.request.Raw),
		PublicKey:     publicKeyName(plan.request.PublicKey),
		Profile:       plan.profile,
		Issuer:        certInfo(plan.cert),
		Key:           plan.key,
		Chain:         chainInfo(plan.chain),
		Writes:        outputs(req.Output, ExtCertificate),
	}

	now := r.now()
	if plan.key.Plain {
		review.Warnings = append(review.Warnings, plainIssuerWarning)
	}
	if !plan.cert.IsCA {
		review.Warnings = append(review.Warnings, notCAWarning)
	}
	if now.Before(plan.cert.NotBefore) || now.After(plan.cert.NotAfter) {
		review.Warnings = append(review.Warnings, expiredWarning)
	}
	if plan.profile.CA && plan.cert.MaxPathLen == 0 && plan.cert.MaxPathLenZero {
		review.Warnings = append(review.Warnings, pathLenWarning)
	}
	return review, nil
}

// SignCSR signs the certificate of a request with the key of a CA and
// writes it. It fails with ErrNotApproved unless a is the approval of req,
// and with ErrNotReviewed or ErrInputChanged when req is not what
// ReviewSign returned for the files as they are now.
//
// Everything is checked before the key signs, and a file is made in the
// output folder. When the certificate was signed and its file could not be
// written, the result describes the certificate and is returned with the
// error.
func (r *Runner) SignCSR(ctx context.Context, req *SignCSRRequest, a Approval) (*SignCSRResult, error) {
	req = req.clone()
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if err := a.spend(req); err != nil {
		return nil, err
	}
	plan, err := r.planSign(ctx, pinned(req.Inputs), req)
	if err != nil {
		return nil, err
	}
	if err := probe(filepath.Dir(req.Output)); err != nil {
		return nil, err
	}

	crt, _, err := plan.issuer.Sign(ctx, signRequest(req, plan.csrPEM))
	if err != nil {
		return nil, errors.WithMessage(err, "sign the request")
	}

	// from here on the certificate exists
	res := &SignCSRResult{
		Certificate: certInfo(crt),
		PlainIssuer: plan.key.Plain,
	}
	logger.KV(xlog.NOTICE,
		"status", "signed",
		"subject", res.Certificate.Subject,
		"serial", res.Certificate.Serial,
		"issuer", res.Certificate.Issuer,
		"key", plan.key.ID,
		"profile", req.Profile,
	)
	encoded, err := certutil.EncodeToPEMString(req.PemInfo, append([]*x509.Certificate{crt}, plan.chain...)...)
	if err != nil {
		return res, errors.WithMessagef(err, "the certificate %s was signed, but it can not be written", res.Certificate.Serial)
	}
	if err := writePublic(req.Output+ExtCertificate, []byte(encoded+"\n"), req.Force); err != nil {
		return res, errors.WithMessagef(err, "the certificate %s was signed, but its file was not written", res.Certificate.Serial)
	}
	res.CertificateFile = req.Output + ExtCertificate
	return res, nil
}

// chainInfo describes the certificates of a chain; nil for none.
func chainInfo(chain []*x509.Certificate) []CertInfo {
	var out []CertInfo
	for _, crt := range chain {
		out = append(out, certInfo(crt))
	}
	return out
}

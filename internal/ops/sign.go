package ops

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"path/filepath"
	"slices"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"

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
	san     *csr.SAN
	profile ProfileInfo
	// rules is the profile as the library has it.
	rules  *authority.CertProfile
	cert   *x509.Certificate
	issuer *authority.Issuer
	key    IssuerKey

	// subject, names and extensions are what the certificate takes from
	// the request, and the three addresses the ones it gets (taken).
	subject    string
	names      []string
	extensions []Extension
	aiaURL     string
	ocspURL    string
	crlURL     string
}

// neverTaken are the extensions the library never takes from a request,
// whatever a profile allows: it makes them of the profile and of the
// fields of the request the profile takes (csrDeniedExtensions of
// authority, xpki v2.1.338, 2026-12-09).
var neverTaken = []asn1.ObjectIdentifier{
	oid.ExtensionSubjectKeyID,
	oid.ExtensionKeyUsage,
	oid.ExtensionSubjectAltName,
	oid.ExtensionBasicConstraints,
	oid.ExtensionAuthorityKeyID,
	oid.ExtensionExtendedKeyUsage,
	oid.OCSPNoCheck,
}

// taken works out what a certificate takes from its request, as the
// library does (authority.Issuer.Sign of xpki v2.1.338, 2026-12-09): the
// subject and each kind of name when the profile takes that field, all of
// them when the profile does not say (requestNames); the names of the
// signature in place of the ones of the request; no name for a CA; and the
// extensions the profile allows. A name that is not valid and an extension
// the profile does not allow fail the signature, so they fail the review.
// The certificate of an OCSP responder that is not checked itself gets no
// address of an OCSP responder and of a CRL.
func (plan *signPlan) taken(req *SignCSRRequest) error {
	plan.subject = ""
	if takenFields(plan.rules).Subject {
		plan.subject = certutil.NameToString(&plan.request.Subject)
	}

	// the names of the request are checked whatever names the certificate
	// gets in the end
	from, err := requestNames(plan.rules, plan.request)
	if err != nil {
		return err
	}
	switch {
	case plan.profile.CA:
		// a CA certificate gets no names
		plan.names = nil
	case len(req.SAN) > 0:
		// the names of the request are replaced, not added to
		plan.names = names(plan.san.DNSNames, plan.san.IPAddresses, plan.san.URIs, plan.san.EmailAddresses)
	default:
		plan.names = names(from.DNSNames, from.IPAddresses, from.URIs, from.EmailAddresses)
	}

	plan.aiaURL, plan.ocspURL, plan.crlURL = plan.issuer.AiaURL(), plan.issuer.OcspURL(), plan.issuer.CrlURL()
	_, usages, _ := plan.rules.Usages()
	responder := !plan.profile.CA && slices.Contains(usages, x509.ExtKeyUsageOCSPSigning) &&
		(plan.rules.OCSPNoCheck || plan.rules.FindExtension(oid.OCSPNoCheck) != nil)
	if responder {
		plan.ocspURL, plan.crlURL = "", ""
	}

	// the addresses of the CA are extensions the request does not replace
	var made []asn1.ObjectIdentifier
	if plan.aiaURL != "" || plan.ocspURL != "" {
		made = append(made, oid.ExtensionAuthorityInfoAccess)
	}
	if plan.crlURL != "" {
		made = append(made, oid.ExtensionCRLDistributionPoints)
	}
	plan.extensions, err = requestExtensions(plan.rules, plan.profile.Name, plan.request.Extensions, made...)
	return err
}

// takenFields says which fields of a request a profile takes: all of them
// when the profile does not say.
func takenFields(rules *authority.CertProfile) *csr.AllowedFields {
	all := csr.AllowedFields{
		Subject:        true,
		DNSNames:       true,
		IPAddresses:    true,
		EmailAddresses: true,
		URIs:           true,
	}
	return cmp.Or(rules.AllowedCSRFields, &all)
}

// requestNames returns the names a certificate takes from its request
// under a profile, as the library does (authority.Issuer.Sign of xpki
// v2.1.338, 2026-12-09): each kind of name when the profile takes that
// field. The library checks them as it checks names that are typed
// (csr.SAN.Validate), and so they are checked here: a name the request has
// twice is taken once, and a name that is not valid fails the signature,
// so it is an error. The request is not changed.
func requestNames(rules *authority.CertProfile, request *x509.CertificateRequest) (*csr.SAN, error) {
	fields := takenFields(rules)
	from := &csr.SAN{}
	if fields.DNSNames {
		from.DNSNames = request.DNSNames
	}
	if fields.IPAddresses {
		from.IPAddresses = request.IPAddresses
	}
	if fields.URIs {
		from.URIs = request.URIs
	}
	if fields.EmailAddresses {
		from.EmailAddresses = request.EmailAddresses
	}
	if err := from.Validate(); err != nil {
		return nil, errors.WithMessage(err, "the request has a name the library does not sign")
	}
	return from, nil
}

// requestExtensions returns the extensions a certificate takes from its
// request under a profile, as the library does (authority.Issuer.Sign of
// xpki v2.1.338, 2026-12-09). The ones of neverTaken are left out. Another
// one has to be allowed by the profile: one that is not fails the
// signature, so it is an error here. An allowed one is still left out when
// the certificate has that extension from another place: the profile sets
// it as bytes, the profile has policies, or it is one of made, the
// extensions the CA makes of its addresses.
func requestExtensions(rules *authority.CertProfile, profile string, request []pkix.Extension, made ...asn1.ObjectIdentifier) ([]Extension, error) {
	var kept []pkix.Extension
	for _, ext := range request {
		if slices.ContainsFunc(neverTaken, ext.Id.Equal) {
			continue
		}
		if !slices.ContainsFunc(rules.AllowedExtensions, csr.OID(ext.Id).Equal) {
			return nil, errors.Errorf("the request has the extension %s, which the profile %q does not allow: the library does not sign it",
				ext.Id, profile)
		}
		owned := rules.FindExtension(ext.Id) != nil ||
			slices.ContainsFunc(made, ext.Id.Equal) ||
			len(rules.Policies) > 0 && ext.Id.Equal(oid.ExtensionCertificatePolicies)
		if !owned {
			kept = append(kept, ext)
		}
	}
	return extensionList(kept), nil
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

// planSign reads what a SignCSRRequest names and checks everything that
// can be checked before the key signs: the request and its signature, the
// profile, the certificate of the CA, its key, and the output file.
func (r *Runner) planSign(ctx context.Context, in *inputs, req *SignCSRRequest) (*signPlan, error) {
	plan := &signPlan{}
	var err error
	if plan.san, err = csr.ParseSAN(req.SAN); err != nil {
		return nil, errors.WithMessage(err, "subject alternative names")
	}
	if plan.csrPEM, err = in.read(req.CSR); err != nil {
		return nil, errors.WithMessage(err, "certificate request")
	}
	if plan.request, err = parseRequest(plan.csrPEM); err != nil {
		return nil, errors.WithMessagef(err, "%s", req.CSR)
	}
	if err := r.planIssuer(ctx, in, req, plan); err != nil {
		return nil, err
	}
	if err := plan.taken(req); err != nil {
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
	if plan.rules, plan.profile, err = signingProfile(cfg, req.Profile); err != nil {
		return err
	}

	certPEM, err := in.read(req.CACert)
	if err != nil {
		return errors.WithMessage(err, "certificate of the CA")
	}
	if plan.cert, err = certutil.ParseFromPEM(certPEM); err != nil {
		return errors.WithMessagef(err, "certificate of the CA %s", req.CACert)
	}

	keyData, err := in.read(req.CAKey)
	defer clear(keyData)
	if err != nil {
		return errors.WithMessage(err, "key of the CA")
	}
	signer, key, err := r.issuerKey(ctx, req.CAKey, keyData)
	if err != nil {
		return err
	}
	plan.key = key
	// a key that can not be compared is not taken for the key of the
	// certificate
	if pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(plan.cert.PublicKey) {
		return errors.Wrapf(ErrKeyMismatch, "%s and %s", req.CAKey, req.CACert)
	}

	plan.issuer, err = authority.CreateIssuer(&authority.IssuerConfig{
		AIA: &authority.AIAConfig{
			AiaURL:  req.AiaURL,
			OcspURL: req.OcspURL,
			CrlURL:  req.CrlURL,
		},
		Profiles: cfg.Profiles,
	}, certPEM, nil, nil, signer)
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
// key, and the output file. The file of the request is not read.
func (r *Runner) checkIssuer(ctx context.Context, req *SignCSRRequest) error {
	if err := req.Validate(); err != nil {
		return err
	}
	return r.planIssuer(ctx, reviewing(), req, &signPlan{})
}

// ReviewIssue is ReviewCSR for a certificate that is issued in a row: the
// request is made first, and follow is the signature that follows it, with
// a review and an approval of its own when the request exists. Nothing is
// made for a signature that can not follow, so what would keep the CA from
// signing is found here, before the request is approved: the profile, the
// certificate of the CA, its key, and the output file. The file of the
// request is not read: it does not exist yet.
//
// No file the request writes is a file of the CA, whatever Force says: a
// new key that is written over the key of its CA leaves the CA without
// one. It is checked here, where both requests are known; CreateCSR knows
// its own only.
func (r *Runner) ReviewIssue(ctx context.Context, req *CreateCSRRequest, follow *SignCSRRequest) (*CSRReview, error) {
	review, err := r.ReviewCSR(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := r.checkIssuer(ctx, follow); err != nil {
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
// operator approves: the request with its SHA-256, the profile and the
// validity, the certificate of the CA and its key, and the request with
// the digests of its files. The key of the CA is found and compared with
// its certificate. Nothing is signed.
func (r *Runner) ReviewSign(ctx context.Context, req *SignCSRRequest) (*SignReview, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	in := reviewing()
	plan, err := r.planSign(ctx, in, req)
	if err != nil {
		return nil, err
	}

	reviewed := req.clone()
	reviewed.Inputs = in.seen
	review := &SignReview{
		Request:       reviewed,
		Digest:        Digest(reviewed),
		Subject:       plan.subject,
		Names:         plan.names,
		Extensions:    plan.extensions,
		AiaURL:        plan.aiaURL,
		OcspURL:       plan.ocspURL,
		CrlURL:        plan.crlURL,
		RequestDigest: sha256Hex(plan.request.Raw),
		PublicKey:     publicKeyName(plan.request.PublicKey),
		Profile:       plan.profile,
		Issuer:        certInfo(plan.cert),
		Key:           plan.key,
		Writes:        outputs(req.Output, ExtCertificate),
	}
	review.NotBefore, review.NotAfter = r.validity(plan.profile, plan.cert.NotAfter)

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

	sreq := csr.SignRequest{
		Request: string(plan.csrPEM),
		Profile: req.Profile,
	}
	if len(req.SAN) > 0 {
		// a list that is empty and not nil would take the names of the
		// request away
		sreq.SAN = req.SAN
	}
	crt, _, err := plan.issuer.Sign(ctx, sreq)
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
	encoded, err := certutil.EncodeToPEMString(req.PemInfo, crt)
	if err != nil {
		return res, errors.WithMessagef(err, "the certificate %s was signed, but it can not be written", res.Certificate.Serial)
	}
	if err := writePublic(req.Output+ExtCertificate, []byte(encoded+"\n"), req.Force); err != nil {
		return res, errors.WithMessagef(err, "the certificate %s was signed, but its file was not written", res.Certificate.Serial)
	}
	res.CertificateFile = req.Output + ExtCertificate
	return res, nil
}

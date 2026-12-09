package ops

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"uuid"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"

	"github.com/effective-security/xpkitui/internal/provider"
)

// The names of the operations in which a key signs, as an approval and
// the operator have them.
const (
	opCreateCSR  = "create a certificate request"
	opCreateRoot = "create a root certificate"
	opSignCSR    = "sign a certificate"
)

// The extensions of the files an operation writes: each is added to the
// output prefix of its request, as hsm-tool adds them.
const (
	// ExtCertificate is the extension of the file with a certificate.
	ExtCertificate = ".pem"
	// ExtRequest is the extension of the file with a certificate request.
	ExtRequest = ".csr"
	// ExtKey is the extension of the file with a key in plain, or with
	// the URI of a key a provider keeps. The file has mode 0600.
	ExtKey = ".key"
)

const (
	// defaultKeyAlgo and defaultKeySize are the key of a CSR profile that
	// names none, as in hsm-tool.
	defaultKeyAlgo = csr.AlgoECDSA
	defaultKeySize = csr.CurveP256

	// defaultBackdate is how far before now a certificate starts when its
	// profile has no backdate (authority.validityWindow of xpki v2.1.338,
	// 2026-12-09). It is used for the validity a review shows; the
	// library decides the one of the certificate.
	defaultBackdate = 5 * time.Minute

	// keyURIPrefix starts the reference to a key a provider keeps, as
	// cryptoprov.Crypto.LoadPrivateKey tells it from a key in PEM.
	keyURIPrefix = "pkcs11"
)

// CreateCSRRequest asks for a new key and the certificate request the key
// signs: csr create.
type CreateCSRRequest struct {
	// Provider is the provider that makes and keeps the key; the zero
	// value is the default one. It is not used with Plain.
	Provider provider.Ref
	// Plain makes the key in memory and not in a provider, and writes it
	// to the key file in plain: the --plain-key of hsm-tool.
	Plain bool
	// CSRProfile is the file with the CSR profile: the subject, the names
	// and the key of the request.
	CSRProfile string
	// KeyLabel names the key. A trailing LabelSuffix is replaced by a time
	// stamp and a random part (KeyLabel). A label in the profile is used
	// in its place.
	KeyLabel string
	// SAN are the subject alternative names of the request. When it is
	// not empty it replaces the names of the profile: the --san of
	// csr gen-cert.
	SAN []string
	// Output is the prefix of the files that are written: the request
	// with ExtRequest and the key, or its URI, with ExtKey.
	Output string
	// Force replaces the files that exist.
	Force bool

	// Label is the label the key is created with. ReviewCSR decides it.
	Label string
	// Token is the serial number of the token the key is made on; empty
	// for a provider without tokens. ReviewCSR sets it, and Provider to the
	// provider that was found: the key is made where the review said.
	Token string
	// Inputs has the SHA-256, in hex, of each file the request names, as
	// the review read it. ReviewCSR sets it.
	Inputs map[string]string
}

// clone returns a copy that shares nothing with req, so that what runs is
// what was approved, whatever the caller does with its request meanwhile.
func (req *CreateCSRRequest) clone() *CreateCSRRequest {
	if req == nil {
		return nil
	}
	c := *req
	c.SAN = slices.Clone(req.SAN)
	c.Inputs = maps.Clone(req.Inputs)
	return &c
}

// Operation names the operation.
func (req *CreateCSRRequest) Operation() string {
	return opCreateCSR
}

func (req *CreateCSRRequest) canonical() any {
	if req == nil {
		return nil
	}
	return req
}

// Validate reports a request that can not be served. It needs no provider
// and reads no file.
func (req *CreateCSRRequest) Validate() error {
	if req == nil {
		return errors.New("invalid certificate request: nil")
	}
	if err := checkText(req); err != nil {
		return err
	}
	return req.spec().validate()
}

func (req *CreateCSRRequest) spec() keySpec {
	return keySpec{
		provider: req.Provider,
		plain:    req.Plain,
		profile:  req.CSRProfile,
		keyLabel: req.KeyLabel,
		san:      req.SAN,
		output:   req.Output,
		force:    req.Force,
		label:    req.Label,
		token:    req.Token,
	}
}

// CreateRootRequest asks for a new key and its self-signed certificate:
// csr gen-cert --self-sign.
type CreateRootRequest struct {
	// Provider is the provider that makes and keeps the key; the zero
	// value is the default one. It is not used with Plain.
	Provider provider.Ref
	// Plain makes the key in memory and not in a provider, and writes it
	// to the key file in plain.
	Plain bool
	// CSRProfile is the file with the CSR profile.
	CSRProfile string
	// KeyLabel names the key, as in CreateCSRRequest.
	KeyLabel string
	// SAN replaces the names of the profile when it is not empty.
	SAN []string
	// CAConfig is the file with the CA configuration that has the
	// profile.
	CAConfig string
	// Profile names the certificate profile of the CA configuration. It
	// has to be the profile of a CA.
	Profile string
	// PemInfo writes the issuer, the subject and the validity as comments
	// before the certificate.
	PemInfo bool
	// Output is the prefix of the files that are written: the certificate
	// with ExtCertificate, the request with ExtRequest and the key, or
	// its URI, with ExtKey.
	Output string
	// Force replaces the files that exist.
	Force bool

	// Label is the label the key is created with. ReviewRoot decides it.
	Label string
	// Token is the serial number of the token the key is made on, as in
	// CreateCSRRequest. ReviewRoot sets it, and Provider.
	Token string
	// Inputs has the SHA-256 of each file the request names, as the
	// review read it. ReviewRoot sets it.
	Inputs map[string]string
}

// clone returns a copy that shares nothing with req.
func (req *CreateRootRequest) clone() *CreateRootRequest {
	if req == nil {
		return nil
	}
	c := *req
	c.SAN = slices.Clone(req.SAN)
	c.Inputs = maps.Clone(req.Inputs)
	return &c
}

// Operation names the operation.
func (req *CreateRootRequest) Operation() string {
	return opCreateRoot
}

func (req *CreateRootRequest) canonical() any {
	if req == nil {
		return nil
	}
	return req
}

// Validate reports a request that can not be served. It needs no provider
// and reads no file.
func (req *CreateRootRequest) Validate() error {
	if req == nil {
		return errors.New("invalid root request: nil")
	}
	if err := checkText(req); err != nil {
		return err
	}
	if err := req.spec().validate(); err != nil {
		return err
	}
	if req.CAConfig == "" {
		return errors.New("a CA configuration is required")
	}
	if req.Profile == "" {
		return errors.New("a certificate profile is required")
	}
	return nil
}

func (req *CreateRootRequest) spec() keySpec {
	return keySpec{
		provider: req.Provider,
		plain:    req.Plain,
		profile:  req.CSRProfile,
		keyLabel: req.KeyLabel,
		san:      req.SAN,
		output:   req.Output,
		force:    req.Force,
		label:    req.Label,
		token:    req.Token,
	}
}

// SignCSRRequest asks for the certificate of a request, signed with the
// key of a CA: csr sign.
type SignCSRRequest struct {
	// CSR is the file with the certificate request in PEM.
	CSR string
	// CACert is the file with the certificate of the CA that signs.
	CACert string
	// CAKey is the file with the key of the CA: the pkcs11: URI of a key a
	// provider of the session keeps, or a key in PEM.
	CAKey string
	// CAConfig is the file with the CA configuration that has the
	// profile.
	CAConfig string
	// Profile names the certificate profile of the CA configuration.
	Profile string
	// SAN are the subject alternative names of the certificate. When it
	// is not empty it replaces the names of the request.
	SAN []string
	// AiaURL, OcspURL and CrlURL are the addresses of the issuer
	// certificate, the OCSP responder and the CRL that the certificate
	// gets. Each may be empty.
	AiaURL  string
	OcspURL string
	CrlURL  string
	// PemInfo writes the issuer, the subject and the validity as comments
	// before the certificate.
	PemInfo bool
	// Output is the prefix of the file that is written: the certificate
	// with ExtCertificate.
	Output string
	// Force replaces the file when it exists.
	Force bool

	// Inputs has the SHA-256 of each file the request names, as the
	// review read it. ReviewSign sets it.
	Inputs map[string]string
}

// clone returns a copy that shares nothing with req.
func (req *SignCSRRequest) clone() *SignCSRRequest {
	if req == nil {
		return nil
	}
	c := *req
	c.SAN = slices.Clone(req.SAN)
	c.Inputs = maps.Clone(req.Inputs)
	return &c
}

// issuerFiles are the files of the CA a signature reads.
func (req *SignCSRRequest) issuerFiles() []source {
	return []source{
		{
			path: req.CACert,
			role: roleCACert,
		},
		{
			path: req.CAKey,
			role: roleCAKey,
		},
		{
			path: req.CAConfig,
			role: roleCAConfig,
		},
	}
}

// Operation names the operation.
func (req *SignCSRRequest) Operation() string {
	return opSignCSR
}

func (req *SignCSRRequest) canonical() any {
	if req == nil {
		return nil
	}
	return req
}

// Validate reports a request that can not be served. It needs no provider
// and reads no file.
func (req *SignCSRRequest) Validate() error {
	switch {
	case req == nil:
		return errors.New("invalid sign request: nil")
	case req.CSR == "":
		return errors.New("a certificate request is required")
	case req.CACert == "":
		return errors.New("the certificate of the CA is required")
	case req.CAKey == "":
		return errors.New("the key of the CA is required")
	case req.CAConfig == "":
		return errors.New("a CA configuration is required")
	case req.Profile == "":
		return errors.New("a certificate profile is required")
	}
	if err := checkText(req); err != nil {
		return err
	}
	if _, err := csr.ParseSAN(req.SAN); err != nil {
		return errors.WithMessage(err, "subject alternative names")
	}
	return validatePrefix(req.Output)
}

// validatePrefix reports an output prefix that names no file.
func validatePrefix(prefix string) error {
	if prefix == "" {
		return errors.Wrap(ErrOutputRequired, "the prefix of the output files")
	}
	if base := filepath.Base(prefix); base == "." || base == string(filepath.Separator) ||
		strings.HasSuffix(prefix, string(filepath.Separator)) {
		return errors.Errorf("output prefix %s names a folder: a name for the files is needed", prefix)
	}
	return nil
}

// keySpec is the part of a request that says which key is created and
// what its certificate request has: what CreateCSRRequest and
// CreateRootRequest share.
type keySpec struct {
	provider provider.Ref
	plain    bool
	profile  string
	keyLabel string
	san      []string
	output   string
	force    bool
	label    string
	token    string
}

func (s keySpec) validate() error {
	if s.profile == "" {
		return errors.New("a CSR profile is required")
	}
	if err := validateLabel(s.keyLabel); err != nil {
		return err
	}
	if _, err := csr.ParseSAN(s.san); err != nil {
		return errors.WithMessage(err, "subject alternative names")
	}
	return validatePrefix(s.output)
}

// validateLabel reports a label no key is created with.
func validateLabel(label string) error {
	if label == "" {
		return errors.New("key label is required")
	}
	if strings.ContainsFunc(label, unicode.IsControl) {
		return errors.New("key label has a control character")
	}
	return nil
}

// NewKey describes the key an operation is going to create.
type NewKey struct {
	// Provider names the provider that makes the key; the zero value for
	// a key that is made outside the session, in plain.
	Provider provider.Ref
	// Token and TokenSerial are the label and the serial number of the
	// token the key is made on; empty for a provider without tokens.
	Token       string
	TokenSerial string
	// Plain reports a key no provider keeps: it is written in plain to
	// File.
	Plain bool
	// Label is the label the key gets.
	Label string
	// Algo and Size are the algorithm and the size of the key.
	Algo string
	Size int
	// File is the file that gets the key, or its URI.
	File string
}

// CreatedKey describes the key an operation created. It has no private
// key: a key in plain is in File and nowhere else.
type CreatedKey struct {
	// Provider names the provider that made the key; the zero value for a
	// key that was made outside the session, in plain.
	Provider provider.Ref
	// KeyID is the ID of the key in its provider; empty when it is not
	// known, and for a key that was made outside the session.
	KeyID string
	// Label is the label the key was created with.
	Label string
	// URI is the pkcs11: URI of a key a provider keeps.
	URI string
	// Plain reports a private key that was written in plain to File.
	Plain bool
	// File is the file with the key or its URI; empty when it was not
	// written.
	File string
}

// ProfileInfo describes a certificate profile of a CA configuration.
type ProfileInfo struct {
	// Name is the name of the profile in the configuration.
	Name string
	// Description is the description the configuration gives.
	Description string
	// Usages are the key usages of the certificate.
	Usages []string
	// CA reports the profile of a CA certificate, and MaxPathLen the
	// number of CA certificates that may follow it; -1 is no limit.
	CA         bool
	MaxPathLen int
	// Expiry is how long the certificate is valid, and Backdate how far
	// before the signature its validity starts.
	Expiry   time.Duration
	Backdate time.Duration
	// Policies are the identifiers of the certificate policies of the
	// certificate, and PoliciesCritical says that their extension is
	// marked critical.
	Policies         []string
	PoliciesCritical bool
	// OCSPNoCheck reports a certificate that says of itself that it is
	// not checked with OCSP.
	OCSPNoCheck bool
	// Extensions are the extensions the profile gives the certificate as
	// bytes. It is filled for a profile that signs, not in a list.
	Extensions []Extension
}

// Extension is an extension of a request or a certificate that is shown
// as it is, since nothing else on the page describes it.
type Extension struct {
	// OID is the identifier of the extension, and Name what it is called
	// when it is a known one.
	OID  string
	Name string
	// Critical reports an extension that is marked critical.
	Critical bool
	// Value is the content of the extension, in hex.
	Value string
}

// CertInfo describes a certificate.
type CertInfo struct {
	// Subject and Issuer are the names in the certificate.
	Subject string
	Issuer  string
	// Serial is the serial number in decimal.
	Serial string
	// SKID and IKID are the subject and authority key identifiers in hex.
	SKID string
	IKID string
	// NotBefore and NotAfter are the validity.
	NotBefore time.Time
	NotAfter  time.Time
	// CA reports a CA certificate, and MaxPathLen its path length
	// constraint; -1 is no limit.
	CA         bool
	MaxPathLen int
	// Names are the subject alternative names.
	Names []string
}

// CSRReview is what the operator approves before CreateCSR.
type CSRReview struct {
	// Request is the request as it runs: with the label of the key and
	// the digests of the files. The approval is for it.
	Request *CreateCSRRequest
	// Digest is the digest of Request, which the approval is given for.
	Digest string
	// Subject is the subject of the certificate request, and Names its
	// subject alternative names, as the library makes them of the profile.
	Subject string
	Names   []string
	// Extensions are the other extensions of the request.
	Extensions []Extension
	// Key is the key that is created and signs the request.
	Key NewKey
	// Writes are the files that are written.
	Writes []string
}

// RootReview is what the operator approves before CreateRoot.
type RootReview struct {
	// Request is the request as it runs. The approval is for it.
	Request *CreateRootRequest
	// Digest is the digest of Request.
	Digest string
	// Subject is the subject of the certificate, which is its issuer too.
	Subject string
	// Extensions are the extensions of the request that the profile lets
	// into the certificate.
	Extensions []Extension
	// Key is the key that is created and signs its own certificate.
	Key NewKey
	// Profile is the profile of the certificate.
	Profile ProfileInfo
	// NotBefore and NotAfter are the validity a certificate gets that is
	// signed now.
	NotBefore time.Time
	NotAfter  time.Time
	// Writes are the files that are written.
	Writes []string
	// Warnings say what the operator should know before approving.
	Warnings []string
}

// IssuerKey describes the key that signs a certificate.
type IssuerKey struct {
	// Provider names the provider that keeps the key; the zero value for
	// a key in plain.
	Provider provider.Ref
	// ID is the ID of the key in its provider, and Label its label, when
	// the provider tells it.
	ID    string
	Label string
	// Plain reports a key that is in File in plain.
	Plain bool
	// File is the file the key or its URI was read from.
	File string
}

// SignReview is what the operator approves before SignCSR.
type SignReview struct {
	// Request is the request as it runs. The approval is for it.
	Request *SignCSRRequest
	// Digest is the digest of Request.
	Digest string
	// Subject is the subject the certificate gets, and Names its subject
	// alternative names: the ones of the request, as far as the profile
	// takes them. A CA certificate gets no names.
	Subject string
	Names   []string
	// Extensions are the extensions of the request that the profile lets
	// into the certificate.
	Extensions []Extension
	// AiaURL, OcspURL and CrlURL are the addresses of the certificate of
	// the CA, of its OCSP responder and of its CRL as the certificate gets
	// them: with the key identifier of the CA where the request has its
	// mark. Each may be empty.
	AiaURL  string
	OcspURL string
	CrlURL  string
	// RequestDigest is the SHA-256, in hex, of the certificate request in
	// DER, and PublicKey the kind of key it is for.
	RequestDigest string
	PublicKey     string
	// Profile is the profile of the certificate.
	Profile ProfileInfo
	// NotBefore and NotAfter are the validity a certificate gets that is
	// signed now.
	NotBefore time.Time
	NotAfter  time.Time
	// Issuer is the certificate of the CA, and Key its key.
	Issuer CertInfo
	Key    IssuerKey
	// Writes are the files that are written.
	Writes []string
	// Warnings say what the operator should know before approving.
	Warnings []string
}

// CreateCSRResult describes a certificate request and its key.
type CreateCSRResult struct {
	// Key is the key that was created.
	Key CreatedKey
	// Subject is the subject of the request, and Names its subject
	// alternative names.
	Subject string
	Names   []string
	// RequestDigest is the SHA-256 of the request in DER.
	RequestDigest string
	// RequestFile is the file with the request; empty when it was not
	// written.
	RequestFile string
}

// CreateRootResult describes a root certificate and its key.
type CreateRootResult struct {
	// Key is the key that was created. In plain it is the key of a CA in
	// a file.
	Key CreatedKey
	// Certificate describes the certificate.
	Certificate CertInfo
	// CertificateFile and RequestFile are the files with the certificate
	// and the request; empty when they were not written.
	CertificateFile string
	RequestFile     string
}

// SignCSRResult describes a certificate that was signed.
type SignCSRResult struct {
	// Certificate describes the certificate.
	Certificate CertInfo
	// CertificateFile is the file with the certificate; empty when it was
	// not written.
	CertificateFile string
	// PlainIssuer reports that the key of the CA was read from a file in
	// plain.
	PlainIssuer bool
}

// keyPlan is a new key and its certificate request, ready to be made.
type keyPlan struct {
	provider cryptoprov.Provider
	ref      provider.Ref
	// token is the token the provider is logged in to.
	token cryptoprov.TokenInfo
	// plain reports a key no provider keeps.
	plain bool
	creq  *csr.CertificateRequest
	// trial is the request as the library makes it of the profile, signed
	// with a key that was thrown away.
	trial *x509.CertificateRequest
}

// info describes the key of the plan.
func (p *keyPlan) info(output string) NewKey {
	return NewKey{
		Provider:    p.ref,
		Token:       p.token.Label,
		TokenSerial: p.token.Serial,
		Plain:       p.plain,
		Label:       p.creq.KeyRequest.Label(),
		Algo:        p.creq.KeyRequest.Algo(),
		Size:        p.creq.KeyRequest.Size(),
		File:        output + ExtKey,
	}
}

// subject returns the subject of the request of the plan as it is shown,
// and names its subject alternative names.
func (p *keyPlan) subject() string {
	return certutil.NameToString(&p.trial.Subject)
}

func (p *keyPlan) names() []string {
	return names(p.trial.DNSNames, p.trial.IPAddresses, p.trial.URIs, p.trial.EmailAddresses)
}

// currentToken returns the token a provider is logged in to; the zero
// value for a provider without tokens.
func currentToken(ctx context.Context, p cryptoprov.Provider) (cryptoprov.TokenInfo, error) {
	tokens, ok := p.(cryptoprov.TokenManager)
	if !ok {
		return cryptoprov.TokenInfo{}, nil
	}
	list, err := tokens.ListTokens(ctx)
	if err != nil {
		return cryptoprov.TokenInfo{}, errors.WithMessage(err, "failed to list tokens")
	}
	for _, token := range list {
		if token.Current {
			return token, nil
		}
	}
	return cryptoprov.TokenInfo{}, nil
}

// extensionList describes extensions, without the ones in skip.
func extensionList(list []pkix.Extension, skip ...asn1.ObjectIdentifier) []Extension {
	var out []Extension
	for _, ext := range list {
		if slices.ContainsFunc(skip, ext.Id.Equal) {
			continue
		}
		out = append(out, Extension{
			OID:      ext.Id.String(),
			Name:     extensionName(ext.Id),
			Critical: ext.Critical,
			Value:    hex.EncodeToString(ext.Value),
		})
	}
	return out
}

// extensionName names an extension the library knows; it is empty for
// another one.
func extensionName(id asn1.ObjectIdentifier) string {
	info, _ := oid.LookupExtension(id)
	return info.Name
}

// planKey reads the CSR profile of a new key and checks everything that
// can be checked before the key is made: the provider and its token, the
// profile, the names, the key and the output files, none of which is the
// profile itself. The request is made once, with a key that is thrown away,
// so that what the library refuses in a profile is found here and not after
// the key exists. In a review the label of the key is decided here; in a run
// the label, the provider and the token are the ones that were reviewed.
func (r *Runner) planKey(ctx context.Context, in *inputs, spec keySpec, extensions ...string) (*keyPlan, error) {
	plan := &keyPlan{}
	if spec.plain {
		plan.provider = inmemcrypto.NewProvider()
	} else {
		if !in.review && spec.provider == (provider.Ref{}) {
			return nil, errors.Wrap(ErrNotReviewed, "the provider of the key is not decided")
		}
		p, err := r.providers.Provider(spec.provider)
		if err != nil {
			return nil, err
		}
		plan.provider = p
		plan.ref = provider.Ref{
			Manufacturer: p.Manufacturer(),
			Model:        p.Model(),
		}
		if plan.token, err = currentToken(ctx, p); err != nil {
			return nil, err
		}
		if !in.review && plan.token.Serial != spec.token {
			return nil, errors.Wrapf(ErrTokenNotFound,
				"the key was reviewed for the token with the serial number %q, and %s %s is logged in to %q",
				spec.token, p.Manufacturer(), p.Model(), plan.token.Serial)
		}
	}
	plan.plain = NeedsOutput(spec.plain, plan.provider.Type())

	label := spec.label
	switch {
	case in.review:
		label = KeyLabel(spec.keyLabel, r.now(), uuid.NewV4().String())
	case label == "":
		return nil, errors.Wrap(ErrNotReviewed, "the key has no label")
	}

	data, err := in.read(spec.profile)
	if err != nil {
		return nil, errors.WithMessage(err, "CSR profile")
	}
	creq := &csr.CertificateRequest{
		KeyRequest: csr.NewKeyRequest(plan.provider, label, defaultKeyAlgo, defaultKeySize, csr.SigningKey),
	}
	if err := csr.DecodeProfile(spec.profile, data, creq); err != nil {
		return nil, errors.WithMessagef(err, "invalid CSR profile %s", spec.profile)
	}
	if creq.KeyRequest == nil {
		return nil, errors.Errorf("CSR profile %s has no key", spec.profile)
	}
	// the key request of the profile, with the provider that makes the key
	creq.KeyRequest = csr.NewKeyRequest(plan.provider,
		creq.KeyRequest.Label(), creq.KeyRequest.Algo(), creq.KeyRequest.Size(), creq.KeyRequest.P)
	if err := validateLabel(creq.KeyRequest.Label()); err != nil {
		return nil, errors.WithMessagef(err, "CSR profile %s", spec.profile)
	}
	if !in.review && creq.KeyRequest.Label() != spec.label {
		return nil, errors.Wrapf(ErrNotReviewed, "the key label %q is not the label of the profile", spec.label)
	}
	if err := creq.KeyRequest.Validate(); err != nil {
		return nil, errors.WithMessagef(err, "CSR profile %s", spec.profile)
	}
	if len(spec.san) > 0 {
		creq.SAN = slices.Clone(spec.san)
	}
	if err := creq.Validate(); err != nil {
		return nil, errors.WithMessagef(err, "CSR profile %s", spec.profile)
	}
	if creq.CommonName == "" && len(creq.Names) == 0 {
		return nil, errors.Errorf("CSR profile %s has no subject", spec.profile)
	}
	if _, err := csr.ParseSAN(creq.SAN); err != nil {
		return nil, errors.WithMessagef(err, "CSR profile %s", spec.profile)
	}
	plan.creq = creq
	if plan.trial, err = tryRequest(ctx, plan.provider, creq); err != nil {
		return nil, errors.WithMessagef(err, "CSR profile %s", spec.profile)
	}

	writes := outputs(spec.output, extensions...)
	profile := source{
		path: spec.profile,
		role: roleCSRProfile,
	}
	if err := keepSources(writes, profile); err != nil {
		return nil, err
	}
	for _, path := range writes {
		if err := checkOutput(path, spec.force); err != nil {
			return nil, err
		}
	}
	return plan, nil
}

// tryRequest makes the certificate request of creq as the library does,
// signed with a key that is made for it and thrown away: no key of a
// provider signs, and nothing is kept. It returns the request, which has
// the subject, the names and the extensions the real one will have, and
// fails where the library would fail after the key was made: an extension
// whose value can not be decoded is one.
func tryRequest(ctx context.Context, p cryptoprov.Provider, creq *csr.CertificateRequest) (*x509.CertificateRequest, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.WithMessage(err, "make a key to try the request with")
	}
	trial, err := csr.NewProvider(p).SignRequest(ctx, key, creq)
	if err != nil {
		return nil, err
	}
	return parseRequest(trial)
}

// outputs returns the files a prefix stands for.
func outputs(prefix string, extensions ...string) []string {
	files := make([]string, len(extensions))
	for i, ext := range extensions {
		files[i] = prefix + ext
	}
	return files
}

// ReviewCSR reads what a CreateCSRRequest names and returns what the
// operator approves: the subject and the names of the request, the key
// that will be created, and the request with the label of the key and the
// digests of its files. Nothing is created.
func (r *Runner) ReviewCSR(ctx context.Context, req *CreateCSRRequest) (*CSRReview, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	in := reviewing()
	plan, err := r.planKey(ctx, in, req.spec(), ExtKey, ExtRequest)
	if err != nil {
		return nil, err
	}

	reviewed := req.clone()
	// the key is made where the review found the provider and its token
	reviewed.Provider = plan.ref
	reviewed.Token = plan.token.Serial
	reviewed.Label = plan.creq.KeyRequest.Label()
	reviewed.Inputs = in.seen
	return &CSRReview{
		Request:    reviewed,
		Digest:     Digest(reviewed),
		Subject:    plan.subject(),
		Names:      plan.names(),
		Extensions: extensionList(plan.trial.Extensions, oid.ExtensionSubjectAltName),
		Key:        plan.info(req.Output),
		Writes:     outputs(req.Output, ExtKey, ExtRequest),
	}, nil
}

// CreateCSR makes a key and the certificate request the key signs, and
// writes both: the request, and the key or its URI. It fails with
// ErrNotApproved unless a is the approval of req, and with ErrNotReviewed
// or ErrInputChanged when req is not what ReviewCSR returned for the
// files as they are now.
//
// Everything is checked before the key is made: the request is made once
// with another key, and a file is made in the output folder. When a step
// after that fails, the key exists already: the others are still done, so
// that as much as can be is written, and the result describes the key as
// far as it is known and is returned with the error.
func (r *Runner) CreateCSR(ctx context.Context, req *CreateCSRRequest, a Approval) (*CreateCSRResult, error) {
	req = req.clone()
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if err := a.spend(req); err != nil {
		return nil, err
	}
	plan, err := r.planKey(ctx, pinned(req.Inputs), req.spec(), ExtKey, ExtRequest)
	if err != nil {
		return nil, err
	}
	if err := probe(filepath.Dir(req.Output)); err != nil {
		return nil, err
	}

	p, kr := plan.provider, plan.creq.KeyRequest
	prv, err := kr.Generate(ctx)
	if err != nil {
		return nil, err
	}

	// from here on the key exists
	res := &CreateCSRResult{
		Key: CreatedKey{
			Provider: plan.ref,
			Label:    kr.Label(),
		},
		Subject: plan.subject(),
		Names:   plan.names(),
	}
	keyID, created, err := p.IdentifyKey(ctx, prv)
	if err != nil {
		return res, errors.WithMessagef(err, "the key %q was created, but it could not be identified", kr.Label())
	}
	if !req.Plain {
		// a key that was made outside the session has no ID in it
		res.Key.KeyID = keyID
	}
	if created != "" {
		res.Key.Label = created
	}
	logger.KV(xlog.NOTICE,
		"status", "generated",
		"manufacturer", p.Manufacturer(),
		"model", p.Model(),
		"id", keyID,
		"label", res.Key.Label,
		"algo", kr.Algo(),
		"size", kr.Size(),
		"plain", plan.plain,
	)

	// the file of the key and the request do not depend on each other,
	// unless the file is the only place of the key: a request of a key
	// that is nowhere is of no use
	failed := r.exportKey(ctx, p, keyID, &res.Key, req.Output+ExtKey, req.Force)
	if failed != nil && plan.plain {
		return nil, errors.WithMessage(failed, "no request was made, since the key is kept nowhere but in its file")
	}

	csrPEM, err := csr.NewProvider(p).SignRequest(ctx, prv, plan.creq)
	if err != nil {
		return res, errors.Join(failed,
			errors.WithMessagef(err, "the key %q was created, but the request was not signed", keyID))
	}
	if parsed, err := parseRequest(csrPEM); err == nil {
		res.RequestDigest = sha256Hex(parsed.Raw)
	}
	if err := writePublic(req.Output+ExtRequest, csrPEM, req.Force); err != nil {
		return res, errors.Join(failed,
			errors.WithMessagef(err, "the key %q was created, but the request was not written", keyID))
	}
	res.RequestFile = req.Output + ExtRequest
	logger.KV(xlog.NOTICE,
		"status", "request_created",
		"subject", res.Subject,
		"key", keyID,
		"sha256", res.RequestDigest,
	)
	return res, failed
}

// exportKey writes what loads the key with an ID in p again to path: its
// URI, or the key itself when no provider keeps it. It fills what the key
// is known by.
func (r *Runner) exportKey(ctx context.Context, p cryptoprov.Provider, keyID string, key *CreatedKey, path string, force bool) error {
	uri, exported, err := p.ExportKey(ctx, keyID)
	defer clear(exported)
	if err != nil {
		return errors.WithMessagef(err, "the key %q was created, but its reference could not be read", keyID)
	}
	key.URI = uri
	key.Plain = uri == ""
	content := exported
	if !key.Plain {
		content = []byte(uri)
	}
	if err := writeSecret(path, content, force); err != nil {
		return errors.WithMessagef(err, "the key %q was created, but its file was not written", keyID)
	}
	key.File = path
	return nil
}

// parseRequest returns the certificate request in PEM data, when its
// signature is good.
func parseRequest(data []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("not a certificate request in PEM")
	}
	if block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST" {
		return nil, errors.Errorf("not a certificate request: the PEM has a %q", block.Type)
	}
	parsed, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, errors.WithMessage(err, "parse the certificate request")
	}
	if err := parsed.CheckSignature(); err != nil {
		return nil, errors.WithMessage(err, "the certificate request is not signed with its key")
	}
	return parsed, nil
}

// profileInfo describes the profile a configuration has under name.
func profileInfo(cfg *authority.Config, name string) (ProfileInfo, error) {
	profile := cfg.Profiles[name]
	if profile == nil {
		names := slices.Sorted(maps.Keys(cfg.Profiles))
		return ProfileInfo{}, errors.Errorf("the CA configuration has no profile %q; it has: %s",
			name, strings.Join(names, ", "))
	}
	info := ProfileInfo{
		Name:        name,
		Description: profile.Description,
		Usages:      slices.Clone(profile.Usage),
		CA:          profile.CAConstraint.IsCA,
		MaxPathLen:  -1,
		Expiry:      profile.Expiry.TimeDuration(),
		Backdate:    profile.Backdate.TimeDuration(),
		OCSPNoCheck: profile.OCSPNoCheck,
	}
	for _, policy := range profile.Policies {
		info.Policies = append(info.Policies, policy.ID.String())
	}
	info.PoliciesCritical = len(info.Policies) > 0 && profile.PoliciesCritical
	if info.CA && profile.CAConstraint.MaxPathLen >= 0 {
		info.MaxPathLen = profile.CAConstraint.MaxPathLen
	}
	if info.Backdate == 0 {
		info.Backdate = defaultBackdate
	}
	return info, nil
}

// replacing are the extensions the library makes of a profile and a
// request: the usages, the constraints of a CA, the key identifiers, the
// names and the addresses of the issuer. A profile that sets one of them
// as bytes replaces what the library would make (authority.Issuer.Sign of
// xpki v2.1.338, 2026-12-09).
var replacing = []asn1.ObjectIdentifier{
	oid.ExtensionKeyUsage,
	oid.ExtensionExtendedKeyUsage,
	oid.ExtensionBasicConstraints,
	oid.ExtensionSubjectKeyID,
	oid.ExtensionAuthorityKeyID,
	oid.ExtensionSubjectAltName,
	oid.ExtensionAuthorityInfoAccess,
	oid.ExtensionCRLDistributionPoints,
}

// signingProfile returns the profile a certificate is signed with, and
// its description with the extensions it sets as bytes.
//
// A review says what a certificate will be from its profile and its
// request; it does not make the certificate. So a profile is refused whose
// certificate would not be what the review says: one that sets, as bytes,
// an extension that says whether the certificate is one of a CA, what its
// key may be used for, or which names it has (replacing).
func signingProfile(cfg *authority.Config, name string) (*authority.CertProfile, ProfileInfo, error) {
	info, err := profileInfo(cfg, name)
	if err != nil {
		return nil, info, err
	}
	profile := cfg.Profiles[name]
	raw := make([]pkix.Extension, 0, len(profile.Extensions))
	for _, ext := range profile.Extensions {
		id := asn1.ObjectIdentifier(ext.ID)
		if slices.ContainsFunc(replacing, id.Equal) {
			return nil, info, errors.Errorf(
				"profile %q sets the extension %s (%s) as bytes, in place of what its other settings and the request say: what such a certificate is can not be shown before it is signed, so it is not signed here",
				name, id, extensionName(id))
		}
		value, err := ext.GetValue()
		if err != nil {
			return nil, info, errors.WithMessagef(err, "profile %q", name)
		}
		raw = append(raw, pkix.Extension{
			Id:       id,
			Critical: ext.Critical,
			Value:    value,
		})
	}
	info.Extensions = extensionList(raw)
	return profile, info, nil
}

// Profiles returns the certificate profiles of a CA configuration, in the
// order of their names, for a form that offers them. It needs no provider.
func Profiles(path string) ([]ProfileInfo, error) {
	if path == "" {
		return nil, errors.New("the CA configuration is required")
	}
	cfg, err := reviewing().config(path)
	if err != nil {
		return nil, err
	}
	out := make([]ProfileInfo, 0, len(cfg.Profiles))
	for _, name := range slices.Sorted(maps.Keys(cfg.Profiles)) {
		info, err := profileInfo(cfg, name)
		if err != nil {
			return nil, err
		}
		out = append(out, info)
	}
	return out, nil
}

// validity returns the validity of a certificate of the profile that is
// signed now, as the library computes it: from now, rounded to a minute,
// less the backdate, for the expiry, and not after the certificate of the
// issuer ends. The zero limit is no limit.
func (r *Runner) validity(profile ProfileInfo, limit time.Time) (notBefore, notAfter time.Time) {
	notBefore = r.now().Round(time.Minute).Add(-profile.Backdate).UTC()
	notAfter = notBefore.Add(profile.Expiry)
	if !limit.IsZero() && notAfter.After(limit) {
		notAfter = limit.UTC()
	}
	return notBefore, notAfter
}

// certInfo describes a certificate.
func certInfo(crt *x509.Certificate) CertInfo {
	info := CertInfo{
		Subject:    certutil.NameToString(&crt.Subject),
		Issuer:     certutil.NameToString(&crt.Issuer),
		SKID:       certutil.GetSubjectKeyID(crt),
		IKID:       certutil.GetAuthorityKeyID(crt),
		NotBefore:  crt.NotBefore.UTC(),
		NotAfter:   crt.NotAfter.UTC(),
		CA:         crt.IsCA,
		MaxPathLen: -1,
		Names:      names(crt.DNSNames, crt.IPAddresses, crt.URIs, crt.EmailAddresses),
	}
	if crt.SerialNumber != nil {
		info.Serial = crt.SerialNumber.String()
	}
	if crt.IsCA && (crt.MaxPathLen > 0 || crt.MaxPathLenZero) {
		info.MaxPathLen = crt.MaxPathLen
	}
	return info
}

// names returns subject alternative names as text, in the order DNS, IP,
// URI, email.
func names[IP, URI interface{ String() string }](dns []string, ips []IP, uris []URI, emails []string) []string {
	out := slices.Clone(dns)
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	for _, uri := range uris {
		out = append(out, uri.String())
	}
	return append(out, emails...)
}

// rootPlan is a root that is ready to be made.
type rootPlan struct {
	key     *keyPlan
	cfg     *authority.Config
	profile ProfileInfo
	// extensions are the extensions the certificate takes from its
	// request.
	extensions []Extension
}

// planRoot checks everything that can be checked before the key of a root
// is made.
func (r *Runner) planRoot(ctx context.Context, in *inputs, req *CreateRootRequest) (*rootPlan, error) {
	config := source{
		path: req.CAConfig,
		role: roleCAConfig,
	}
	if err := keepSources(outputs(req.Output, ExtKey, ExtRequest, ExtCertificate), config); err != nil {
		return nil, err
	}
	key, err := r.planKey(ctx, in, req.spec(), ExtKey, ExtRequest, ExtCertificate)
	if err != nil {
		return nil, err
	}
	cfg, err := in.config(req.CAConfig)
	if err != nil {
		return nil, err
	}
	rules, profile, err := signingProfile(cfg, req.Profile)
	if err != nil {
		return nil, err
	}
	if !profile.CA {
		// the library finds it out after the key is made
		return nil, errors.Errorf("profile %q is not the profile of a CA: a self-signed certificate needs one", req.Profile)
	}
	// and so it does with an extension the profile does not allow
	extensions, err := requestExtensions(rules, req.Profile, key.trial.Extensions)
	if err != nil {
		return nil, err
	}
	return &rootPlan{
		key:        key,
		cfg:        cfg,
		profile:    profile,
		extensions: extensions,
	}, nil
}

// plainCAWarning warns about the key of a CA that no provider keeps.
const plainCAWarning = "The key of this CA is written to a file in plain: no token protects it."

// ReviewRoot reads what a CreateRootRequest names and returns what the
// operator approves: the subject, the key that will be created, the
// profile and the validity, and the request with the label of the key and
// the digests of its files. Nothing is created.
func (r *Runner) ReviewRoot(ctx context.Context, req *CreateRootRequest) (*RootReview, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	in := reviewing()
	plan, err := r.planRoot(ctx, in, req)
	if err != nil {
		return nil, err
	}

	reviewed := req.clone()
	// the key is made where the review found the provider and its token
	reviewed.Provider = plan.key.ref
	reviewed.Token = plan.key.token.Serial
	reviewed.Label = plan.key.creq.KeyRequest.Label()
	reviewed.Inputs = in.seen
	review := &RootReview{
		Request:    reviewed,
		Digest:     Digest(reviewed),
		Subject:    plan.key.subject(),
		Extensions: plan.extensions,
		Key:        plan.key.info(req.Output),
		Profile:    plan.profile,
		Writes:     outputs(req.Output, ExtKey, ExtRequest, ExtCertificate),
	}
	review.NotBefore, review.NotAfter = r.validity(plan.profile, time.Time{})
	if plan.key.plain {
		review.Warnings = append(review.Warnings, plainCAWarning)
	}
	return review, nil
}

// CreateRoot makes a key, the certificate request the key signs and the
// certificate the key signs for itself, and writes the three: one step,
// with one approval, since the library does it in one call. It fails with
// ErrNotApproved unless a is the approval of req, and with ErrNotReviewed
// or ErrInputChanged when req is not what ReviewRoot returned for the
// files as they are now.
//
// Everything that can be is checked before the key is made: the request is
// made once with another key, and a file is made in the output folder. When
// the library fails after that, it does not say whether the key exists: the
// error names the label to look for. When the root exists, every file is
// written that can be, and the error says which was not. A key that no
// provider keeps exists only as its file: when that file can not be
// written, there is no root, and nothing else is written.
func (r *Runner) CreateRoot(ctx context.Context, req *CreateRootRequest, a Approval) (*CreateRootResult, error) {
	req = req.clone()
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if err := a.spend(req); err != nil {
		return nil, err
	}
	plan, err := r.planRoot(ctx, pinned(req.Inputs), req)
	if err != nil {
		return nil, err
	}
	if err := probe(filepath.Dir(req.Output)); err != nil {
		return nil, err
	}

	p, label := plan.key.provider, plan.key.creq.KeyRequest.Label()
	certPEM, csrPEM, key, err := authority.NewRoot(ctx, req.Profile, plan.cfg, p, plan.key.creq)
	defer clear(key)
	if err != nil {
		if plan.key.plain {
			// a key in memory is gone with the call
			return nil, err
		}
		return nil, errors.WithMessagef(err, "no root was created, but a key with the label %q may exist in %s %s",
			label, p.Manufacturer(), p.Model())
	}

	// from here on the key and its certificate exist
	res := &CreateRootResult{
		Key: CreatedKey{
			Provider: plan.key.ref,
			Label:    label,
			Plain:    !isKeyURI(key),
		},
	}
	if !res.Key.Plain {
		res.Key.URI = string(key)
		if uri, err := cryptoprov.ParsePrivateKeyURI(res.Key.URI); err == nil {
			res.Key.KeyID = uri.ID()
		}
	}
	// the three files do not depend on each other: one that can not be
	// written does not keep the others from it. A key that is kept
	// nowhere but in its file is the exception: without the file there is
	// no root, and its certificate is not written
	var failed error
	if err := writeSecret(req.Output+ExtKey, key, req.Force); err != nil {
		if res.Key.Plain {
			return nil, errors.WithMessage(err, "no root was created, since its key is kept nowhere but in its file")
		}
		failed = errors.Join(failed,
			errors.WithMessagef(err, "the root with the key %q was created, but the file of the key was not written", label))
	} else {
		res.Key.File = req.Output + ExtKey
	}
	logger.KV(xlog.NOTICE,
		"status", "root_created",
		"manufacturer", p.Manufacturer(),
		"model", p.Model(),
		"id", res.Key.KeyID,
		"label", label,
		"plain", res.Key.Plain,
	)

	// the certificate as the library returned it, when it can not be
	// written with its comments
	encoded := certPEM
	if crt, err := certutil.ParseFromPEM(certPEM); err != nil {
		failed = errors.Join(failed,
			errors.WithMessagef(err, "the root with the key %q was created, but its certificate can not be read", label))
	} else {
		res.Certificate = certInfo(crt)
		if text, err := certutil.EncodeToPEMString(req.PemInfo, crt); err == nil {
			encoded = []byte(text + "\n")
		}
	}
	if err := writePublic(req.Output+ExtCertificate, encoded, req.Force); err != nil {
		failed = errors.Join(failed,
			errors.WithMessagef(err, "the root with the key %q was created, but its certificate was not written", label))
	} else {
		res.CertificateFile = req.Output + ExtCertificate
	}
	if err := writePublic(req.Output+ExtRequest, csrPEM, req.Force); err != nil {
		failed = errors.Join(failed,
			errors.WithMessagef(err, "the root with the key %q was created, but its request was not written", label))
	} else {
		res.RequestFile = req.Output + ExtRequest
	}
	return res, failed
}

// The warnings about what was made.
const (
	plainKeyResult    = "The private key is in a file in plain: no token protects it."
	plainCAResult     = "The key of this CA is in a file in plain: no token protects it."
	plainIssuerResult = "The certificate was signed with the key of a CA that is in a file in plain."
)

// Warnings returns what the operator should know about what was made, for
// the result of an action: the request of CreateCSR, the root of
// CreateRoot, the certificate of SignCSR, each of which may be nil. A key
// of a CA that is in a file in plain is called out: the key of a root,
// the key of a request whose certificate is one of a CA, and the key that
// signed.
func Warnings(request *CreateCSRResult, root *CreateRootResult, signed *SignCSRResult) []string {
	var out []string
	switch {
	case root != nil && root.Key.Plain:
		out = append(out, plainCAResult)
	case request != nil && request.Key.Plain && signed != nil && signed.Certificate.CA:
		out = append(out, plainCAResult)
	case request != nil && request.Key.Plain:
		out = append(out, plainKeyResult)
	}
	if signed != nil && signed.PlainIssuer {
		out = append(out, plainIssuerResult)
	}
	return out
}

// isKeyURI reports whether the content of a key file is the reference to
// a key a provider keeps, and not a key.
func isKeyURI(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(data), []byte(keyURIPrefix))
}

// publicKeyName names the kind of a public key: "ECDSA 256".
func publicKeyName(pub any) string {
	info, err := certutil.NewKeyInfo(pub)
	if err != nil {
		return ""
	}
	return info.Type + " " + strconv.Itoa(info.KeySize)
}

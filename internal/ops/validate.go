package ops

import (
	"context"
	"crypto/x509"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/x/print"
)

// chainName is the name of the file a chain is saved to.
const chainName = "chain.pem"

// systemRoots is how the trust store of the platform is named.
const systemRoots = "the roots of the system"

// ErrNotVerified is the cause when no chain leads from a certificate to a
// root that is trusted.
var ErrNotVerified = errors.New("the certificate is not verified")

// ValidateCertRequest asks whether a certificate chains to a root that is
// trusted, and optionally whether it or a CA above it is revoked: cert
// validate.
type ValidateCertRequest struct {
	// Certs has the certificate that is validated first, and after it the
	// other certificates of its file, which are taken for its chain.
	Certs []*x509.Certificate
	// CA is a file with the certificates of CAs between the certificate
	// and a root; optional.
	CA string
	// Root is a file with the roots that are trusted. Without it the
	// roots of the system are.
	Root string
	// Revocation asks the OCSP responders and reads the CRLs of every
	// certificate of the chain but the root.
	Revocation bool
	// WithAIA fetches a certificate of a CA that is missing from the
	// address the certificate below it names.
	WithAIA bool
	// Proxy is the address of the proxy of the requests; the one of the
	// environment when empty.
	Proxy string
	// Timeout ends a request; DefaultHTTPTimeout when zero.
	Timeout time.Duration
}

// Validate reports what is wrong with the request. It reads nothing and
// makes no request.
func (req *ValidateCertRequest) Validate() error {
	if len(req.Certs) == 0 || slices.Contains(req.Certs, nil) {
		return errors.New("a certificate is required")
	}
	if err := checkTimeout(req.Timeout); err != nil {
		return err
	}
	return CheckProxy(req.Proxy)
}

// Online reports whether the validation makes requests over the network.
// Without Revocation and WithAIA it makes none.
func (req *ValidateCertRequest) Online() bool {
	return req.Revocation || req.WithAIA
}

// RevocationCheck is the answer of one responder or one CRL about one
// certificate of a chain.
type RevocationCheck struct {
	// Subject is the subject of the certificate.
	Subject string
	// Method is MethodOCSP or MethodCRL.
	Method string
	// URL is the address that was asked; empty when the certificate
	// names none for the method.
	URL string
	// Status is StatusGood, StatusRevoked or StatusUnknown.
	Status string
	// Err says why the status is not known.
	Err string
}

// ValidateCertResult is a chain that was verified.
type ValidateCertResult struct {
	// Chain is the chain from the certificate to its root, the
	// certificate first, each with the index of its issuer.
	Chain []Certificate
	// Text is the chain as xpki-tool prints it.
	Text string
	// Roots says which roots were trusted: the file, or the roots of the
	// system.
	Roots string
	// Untrusted says that the library does not take the chain for
	// trusted on every platform, and Platforms names the ones.
	Untrusted bool
	Platforms []string
	// Expiring has the key identifiers of the certificates of the chain
	// that expire within 30 days.
	Expiring []string
	// Checked says that the revocation was asked for; Revocation then
	// has the answers, and Revoked says that one of them is "revoked".
	Checked    bool
	Revocation []RevocationCheck
	Revoked    bool
	// Document is the chain without its root, in PEM: the --out of cert
	// validate.
	Document Document
}

// ValidateCert builds the chain of the certificate with the certificates
// of its file, the ones of CA and, with WithAIA, the ones it fetches, to
// a root of Root or of the system, and verifies it. A certificate without
// such a chain is an error with the cause ErrNotVerified. With Revocation
// it then asks about every certificate of the chain but the root; what
// could not be asked is a check without a status, and not an error.
func (r *Runner) ValidateCert(ctx context.Context, req *ValidateCertRequest) (*ValidateCertResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if req.Online() {
		if err := r.online("fetch a certificate or ask about revocation"); err != nil {
			return nil, err
		}
	}
	var roots, cas []*x509.Certificate
	var err error
	if req.CA != "" {
		if cas, err = certificatesOf(req.CA); err != nil {
			return nil, errors.WithMessage(err, "the certificates of the CAs")
		}
	}
	trusted := systemRoots
	if req.Root != "" {
		if roots, err = certificatesOf(req.Root); err != nil {
			return nil, errors.WithMessage(err, "the roots")
		}
		trusted = req.Root
	}
	client, err := httpClient(req.Proxy, req.Timeout)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()

	// Without a file of roots the roots of the system are trusted, and
	// not every chain that ends in a certificate signed by itself.
	bundler, err := certutil.NewBundler(roots, cas,
		certutil.WithHTTPClient(client),
		certutil.WithAIA(req.WithAIA),
		certutil.WithSystemRoots(req.Root == ""),
		certutil.WithBundleFlavor(certutil.Optimal),
	)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to create the bundler")
	}
	verified, err := bundler.BundleContext(ctx, req.Certs, nil)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, errors.WithStack(ctxErr)
		}
		return nil, errors.Wrapf(ErrNotVerified, "%s: %s", certutil.NameToString(&req.Certs[0].Subject), err.Error())
	}
	bundle, status, err := certutil.BuildBundle(verified)
	if err != nil {
		return nil, errors.Wrapf(ErrNotVerified, "%s", err.Error())
	}

	chain := slices.Clone(bundle.Chain)
	if bundle.RootCert != nil {
		chain = append(chain, bundle.RootCert)
	}
	result := &ValidateCertResult{
		Chain:     describeCerts(chain, r.now().UTC(), false),
		Roots:     trusted,
		Untrusted: status.IsUntrusted(),
		Platforms: status.Untrusted,
		Expiring:  status.ExpiringSKIs,
		Document: Document{
			Name: chainName,
			Data: []byte(bundle.CertPEM + "\n" + bundle.CACertsPEM),
		},
	}
	var text strings.Builder
	print.Certificates(&text, chain, false)
	result.Text = text.String()

	if req.Revocation {
		result.Checked = true
		result.Revocation = checkRevocation(ctx, client, chain)
		if err := ctx.Err(); err != nil {
			return nil, errors.WithStack(err)
		}
		result.Revoked = slices.ContainsFunc(result.Revocation, func(c RevocationCheck) bool {
			return c.Status == StatusRevoked
		})
	}
	return result, nil
}

// checkRevocation asks every responder and reads every CRL of the
// certificates of a chain, the requests at the same time. The answers
// are in the order of the chain, OCSP before CRL. A certificate that is
// signed by itself is not asked about, and neither is one whose issuer the
// chain does not have. One that has its own name as the issuer and the
// signature of another key, as after a key rollover, is asked about like
// any other (selfSigned, issuerOf).
func checkRevocation(ctx context.Context, client *http.Client, chain []*x509.Certificate) []RevocationCheck {
	type ask struct {
		cert, issuer *x509.Certificate
	}
	var checks []RevocationCheck
	var asks []ask
	add := func(c, issuer *x509.Certificate, method string, urls []string, missing string) {
		subject := certutil.NameToString(&c.Subject)
		if len(urls) == 0 {
			checks = append(checks, RevocationCheck{Subject: subject, Method: method, Status: StatusUnknown, Err: missing})
			asks = append(asks, ask{})
		}
		for _, address := range urls {
			checks = append(checks, RevocationCheck{Subject: subject, Method: method, URL: address, Status: StatusUnknown})
			asks = append(asks, ask{cert: c, issuer: issuer})
		}
	}
	for _, c := range chain {
		if selfSigned(c) {
			continue
		}
		issuer := issuerOf(c, chain)
		if issuer == nil {
			continue
		}
		add(c, issuer, MethodOCSP, c.OCSPServer, "the certificate names no OCSP responder")
		add(c, issuer, MethodCRL, c.CRLDistributionPoints, "the certificate names no CRL distribution point")
	}

	var wg sync.WaitGroup
	for i := range checks {
		if asks[i].cert == nil {
			continue
		}
		wg.Go(func() {
			check, a := &checks[i], asks[i]
			if err := checkFetchURL(check.URL); err != nil {
				check.Err = err.Error()
				return
			}
			var status int
			var err error
			if check.Method == MethodOCSP {
				status, _, err = certutil.CheckOCSP(ctx, client, a.cert, a.issuer, check.URL)
			} else {
				status, _, err = certutil.CheckCRL(ctx, client, a.cert, a.issuer, check.URL)
			}
			check.Status = statusName(status, err)
			if err != nil {
				check.Err = err.Error()
			}
		})
	}
	wg.Wait()
	return checks
}

package pkiconf

import (
	"context"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// trustyRequest returns a CSR profile of trustyca as the library reads it,
// with its keys in lowercase unless the file is to stay as it was.
func trustyRequest(t *testing.T, name string, asItWas bool) *csr.CertificateRequest {
	t.Helper()
	path := filepath.Join(trustyProfiles, name+".yaml")
	if asItWas {
		report, err := LintCSRProfile(path, CSROptions{})
		require.NoError(t, err)
		require.NotNil(t, report.Request)
		return report.Request
	}
	data, err := ReadFile(path)
	require.NoError(t, err)
	fixed := capitalKey.ReplaceAllStringFunc(string(data), strings.ToLower)
	report := LintCSRProfileData(path, []byte(fixed), CSROptions{})
	require.Empty(t, report.Findings, text(report.Findings))
	return report.Request
}

// trustyConfig returns the CA configuration of trustyca.
func trustyConfig(t *testing.T) *authority.Config {
	t.Helper()
	report, err := LintCAConfig(trustyCAConfig, CAOptions{})
	require.NoError(t, err)
	require.NotNil(t, report.Config, text(report.Findings))
	return report.Config
}

// clockOf returns the time the tests pair profiles at.
func clockOf(t *testing.T) time.Time {
	t.Helper()
	return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
}

// TestPreviewChain previews the hierarchy of trustyca: a root, two CAs and
// a server certificate, which verifies along the chain.
func TestPreviewChain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := trustyConfig(t)
	p := NewPreview()

	rootProfile := trustyRequest(t, "trustyca_root", false)
	root, err := p.Root(ctx, PreviewRequest{
		Config:  cfg,
		Profile: "ROOT",
		Request: rootProfile,
	})
	require.NoError(t, err)
	assert.True(t, root.CanSign())
	assert.Equal(t, "CN=Test Trusty Root CA,O=trusty.com,L=WA,C=US", root.Certificate.Subject.String())
	assert.Equal(t, root.Certificate.Subject.String(), root.Certificate.Issuer.String())
	assert.True(t, root.Certificate.IsCA)
	assert.Equal(t, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, root.Certificate.KeyUsage)
	require.NoError(t, root.Certificate.CheckSignatureFrom(root.Certificate))
	assert.Contains(t, string(root.PEM), "-----BEGIN CERTIFICATE-----")
	assert.Contains(t, string(root.Request), "-----BEGIN CERTIFICATE REQUEST-----")
	assert.NotContains(t, string(root.PEM)+string(root.Request), "PRIVATE KEY")
	// the profile is not changed: it has no provider and no label
	assert.Empty(t, rootProfile.KeyRequest.Label())

	l1, err := p.Sign(ctx, root, PreviewRequest{
		Config:  cfg,
		Profile: "L1_CA",
		Request: trustyRequest(t, "trustyca_l1_ca", false),
	})
	require.NoError(t, err)
	assert.True(t, l1.Certificate.IsCA)
	assert.Equal(t, 1, l1.Certificate.MaxPathLen)
	assert.Equal(t, root.Certificate.SubjectKeyId, l1.Certificate.AuthorityKeyId)

	l2, err := p.Sign(ctx, l1, PreviewRequest{
		Config:  cfg,
		Profile: "L2_CA",
		Request: trustyRequest(t, "trustyca_l2_ca", false),
	})
	require.NoError(t, err)
	assert.True(t, l2.Certificate.MaxPathLenZero)

	server, err := p.Sign(ctx, l2, PreviewRequest{
		Config:  cfg,
		Profile: "server",
		Request: trustyRequest(t, "trustyca_server", false),
		AiaURL:  "http://ca.example.com/v1/cert/:ISSUER_ID",
		OcspURL: "http://ca.example.com/v1/ocsp",
		CrlURL:  "http://ca.example.com/v1/crl/:ISSUER_ID",
	})
	require.NoError(t, err)
	assert.False(t, server.Certificate.IsCA)
	assert.Equal(t, []string{"localhost"}, server.Certificate.DNSNames)
	require.Len(t, server.Certificate.IPAddresses, 1)
	assert.Equal(t, "127.0.0.1", server.Certificate.IPAddresses[0].String())
	assert.Equal(t, []string{"http://ca.example.com/v1/ocsp"}, server.Certificate.OCSPServer)
	require.Len(t, server.Certificate.IssuingCertificateURL, 1)
	assert.NotContains(t, server.Certificate.IssuingCertificateURL[0], "ISSUER_ID")
	assert.True(t, server.CanSign(), "the preview has the key; what the certificate allows is another matter")

	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.Certificate)
	intermediates.AddCert(l1.Certificate)
	intermediates.AddCert(l2.Certificate)
	chains, err := server.Certificate.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       "localhost",
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	require.NoError(t, err)
	require.Len(t, chains, 1)
	assert.Len(t, chains[0], 4)

	// the names of the signature replace those of the request
	other, err := p.Sign(ctx, l2, PreviewRequest{
		Config:  cfg,
		Profile: "server",
		Request: trustyRequest(t, "trustyca_server", false),
		SAN:     []string{"ca.example.com"},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"ca.example.com"}, other.Certificate.DNSNames)
	assert.Empty(t, other.Certificate.IPAddresses)

	// a request that exists: its key is not the preview's
	again, err := p.Sign(ctx, l2, PreviewRequest{
		Config:  cfg,
		Profile: "server",
		CSR:     server.Request,
	})
	require.NoError(t, err)
	assert.Equal(t, server.Certificate.Subject.String(), again.Certificate.Subject.String())
	assert.Equal(t, server.Certificate.SubjectKeyId, again.Certificate.SubjectKeyId, "the key of the request")
	assert.NotEqual(t, server.Certificate.SerialNumber, again.Certificate.SerialNumber)
	assert.False(t, again.CanSign())
	_, err = p.Sign(ctx, again, PreviewRequest{
		Config:  cfg,
		Profile: "server",
		CSR:     server.Request,
	})
	require.ErrorIs(t, err, ErrNoPreviewKey)
	_, err = p.Sign(ctx, nil, PreviewRequest{
		Config:  cfg,
		Profile: "server",
		CSR:     server.Request,
	})
	require.ErrorIs(t, err, ErrNoPreviewKey)
}

// TestPreviewShowsTheCapitals is the example of the design: the profile of
// trustyca as it was, with "O:" in capitals, gives a certificate without
// an organization, next to the finding that says why.
func TestPreviewShowsTheCapitals(t *testing.T) {
	t.Parallel()
	report, err := LintCSRProfile(filepath.Join(trustyProfiles, "trustyca_root.yaml"), CSROptions{Use: UseRoot})
	require.NoError(t, err)
	assert.Equal(t, 3, report.Findings.Count(Error))
	assert.Len(t, report.Findings.Of(RuleSubject), 1)

	root, err := NewPreview().Root(context.Background(), PreviewRequest{
		Config:  trustyConfig(t),
		Profile: "ROOT",
		Request: trustyRequest(t, "trustyca_root", true),
	})
	require.NoError(t, err)
	assert.Equal(t, "CN=Test Trusty Root CA", root.Certificate.Subject.String())
	assert.Empty(t, root.Certificate.Subject.Organization)
	assert.Empty(t, root.Certificate.Subject.Country)
}

func TestPreviewRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := trustyConfig(t)
	p := NewPreview()
	rootProfile := trustyRequest(t, "trustyca_root", false)
	good := PreviewRequest{
		Config:  cfg,
		Profile: "ROOT",
		Request: rootProfile,
	}
	root, err := p.Root(ctx, good)
	require.NoError(t, err)

	for name, change := range map[string]func(*PreviewRequest){
		"no configuration":        func(r *PreviewRequest) { r.Config = nil },
		"no profile":              func(r *PreviewRequest) { r.Profile = "" },
		"a profile that is not":   func(r *PreviewRequest) { r.Profile = "none" },
		"nothing to sign":         func(r *PreviewRequest) { r.Request = nil },
		"a profile and a request": func(r *PreviewRequest) { r.CSR = root.Request },
	} {
		req := good
		change(&req)
		_, err := p.Root(ctx, req)
		require.ErrorIs(t, err, ErrPreviewRequest, name)
		_, err = p.Sign(ctx, root, req)
		require.ErrorIs(t, err, ErrPreviewRequest, name)
	}

	// a root is made with a profile and with the profile of a CA
	req := good
	req.Request, req.CSR = nil, root.Request
	_, err = p.Root(ctx, req)
	require.ErrorIs(t, err, ErrPreviewRequest)
	assert.Contains(t, err.Error(), "a root needs a CSR profile")
	req = good
	req.Profile = "server"
	_, err = p.Root(ctx, req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `profile "server" is not the profile of a CA`)

	// a key the library does not make, and a request it does not take
	weak := *rootProfile
	weak.KeyRequest = &csr.KeyRequest{
		A: "RSA",
		S: 1024,
	}
	req = good
	req.Request = &weak
	_, err = p.Root(ctx, req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the key of the CSR profile")
	_, err = p.Sign(ctx, root, req)
	require.Error(t, err)
	empty := csr.CertificateRequest{
		Names: []csr.X509Name{{}},
	}
	req.Request = &empty
	_, err = p.Root(ctx, req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the CSR profile: empty name")

	// a profile without a key gets the default one
	plain := *rootProfile
	plain.KeyRequest = nil
	req = good
	req.Request = &plain
	made, err := p.Root(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, x509.ECDSA, made.Certificate.PublicKeyAlgorithm)
	assert.Equal(t, x509.ECDSAWithSHA256, made.Certificate.SignatureAlgorithm)

	// a request that is no request
	_, err = p.Sign(ctx, root, PreviewRequest{
		Config:  cfg,
		Profile: "L1_CA",
		CSR:     []byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sign the request")

	// the names of a root are the names of its request
	req = good
	req.SAN = []string{"root.example.com"}
	_, err = p.Root(ctx, req)
	require.NoError(t, err)
	assert.Empty(t, rootProfile.SAN, "the profile is not changed")

	// a configuration with a profile that is not there is an error of the
	// library
	broken := &authority.Config{
		Profiles: map[string]*authority.CertProfile{
			"ROOT":  cfg.Profiles["ROOT"],
			"empty": nil,
		},
	}
	req = good
	req.Config = broken
	_, err = p.Root(ctx, req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty profile: empty")

	// a panic of the library is an error
	err = func() (err error) {
		defer guard(&err)
		panic("index out of range")
	}()
	require.EqualError(t, err, "the library fails: index out of range")

	// a context that has ended
	ended, cancel := context.WithCancel(ctx)
	cancel()
	_, err = p.Root(ended, good)
	require.ErrorIs(t, err, context.Canceled)
	_, err = p.Sign(ended, root, good)
	require.ErrorIs(t, err, context.Canceled)
	_, err = p.Sign(ended, root, PreviewRequest{
		Config:  cfg,
		Profile: "L1_CA",
		CSR:     root.Request,
	})
	require.ErrorIs(t, err, context.Canceled)
}

// TestPreviewFindsTheRulesOfAProfile: what a profile refuses about the
// request it signs is an error of the preview, and Pair says the same
// before anything is made.
func TestPreviewFindsTheRulesOfAProfile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	content := `profiles:
  root:
    expiry: 8760h
    usages: [cert sign, crl sign]
    ca_constraint:
      is_ca: true
    allowed_key_algorithms: [rsa]
  open:
    expiry: 8760h
    usages: [cert sign, crl sign]
    ca_constraint:
      is_ca: true
  named:
    expiry: 720h
    usages: [signing, server auth]
    allowed_names: ^[a-z]+\.example\.com$
  cipher:
    expiry: 720h
    usages: [signing, key encipherment]
`
	report := LintCAConfigData("ca.yaml", []byte(content), CAOptions{})
	require.NotNil(t, report.Config, text(report.Findings))
	cfg := report.Config
	p := NewPreview()
	profile := trustyRequest(t, "trustyca_root", false)

	// an ML-DSA key for a profile that allows RSA only
	_, err := p.Root(ctx, PreviewRequest{
		Config:  cfg,
		Profile: "root",
		Request: profile,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key algorithm")
	f := only(t, report.Pair(Pairing{Profile: "root", Use: UseRoot, KeyAlgo: profile.KeyRequest.Algo()}, clockOf(t)), RuleKeyAlgorithm)
	assert.Equal(t, Error, f.Severity)

	root, err := p.Root(ctx, PreviewRequest{
		Config:  cfg,
		Profile: "open",
		Request: profile,
	})
	require.NoError(t, err)

	// a name the profile does not allow
	server := trustyRequest(t, "trustyca_server", false)
	_, err = p.Sign(ctx, root, PreviewRequest{
		Config:  cfg,
		Profile: "named",
		Request: server,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sign the request")
	named := *server
	named.CommonName = "www.example.com"
	crt, err := p.Sign(ctx, root, PreviewRequest{
		Config:  cfg,
		Profile: "named",
		Request: &named,
		SAN:     []string{"www.example.com"},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"www.example.com"}, crt.Certificate.DNSNames)

	// an ML-DSA key with a usage it cannot have
	_, err = p.Sign(ctx, root, PreviewRequest{
		Config:  cfg,
		Profile: "cipher",
		Request: server,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key usage not allowed for an ML-DSA key")
	f = only(t, report.Pair(Pairing{Profile: "cipher", Use: UseLeaf, KeyAlgo: server.KeyRequest.Algo()}, clockOf(t)), RuleMLDSAUsage)
	assert.Equal(t, Error, f.Severity)
}

// TestPreviewKeys previews with the other kinds of key: the signature of a
// certificate is of the kind of the key of its issuer.
func TestPreviewKeys(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := trustyConfig(t)
	p := NewPreview()
	profile := func(algo string, size int) *csr.CertificateRequest {
		return &csr.CertificateRequest{
			CommonName: "Preview " + algo,
			Names: []csr.X509Name{{
				Country:      "US",
				Organization: "Example",
			}},
			KeyRequest: &csr.KeyRequest{
				A: algo,
				S: size,
			},
		}
	}

	root, err := p.Root(ctx, PreviewRequest{
		Config:  cfg,
		Profile: "ROOT",
		Request: profile("RSA", 2048),
	})
	require.NoError(t, err)
	assert.Equal(t, x509.RSA, root.Certificate.PublicKeyAlgorithm)
	assert.Equal(t, x509.SHA256WithRSA, root.Certificate.SignatureAlgorithm)

	ca, err := p.Sign(ctx, root, PreviewRequest{
		Config:  cfg,
		Profile: "L1_CA",
		Request: profile("ECDSA", 384),
	})
	require.NoError(t, err)
	assert.Equal(t, x509.ECDSA, ca.Certificate.PublicKeyAlgorithm)
	assert.Equal(t, x509.SHA256WithRSA, ca.Certificate.SignatureAlgorithm, "signed by the RSA key of the root")
	require.NoError(t, ca.Certificate.CheckSignatureFrom(root.Certificate))

	leaf, err := p.Sign(ctx, ca, PreviewRequest{
		Config:  cfg,
		Profile: "server",
		Request: profile("RSA", 2048),
		SAN:     []string{"localhost"},
	})
	require.NoError(t, err)
	assert.Equal(t, x509.ECDSAWithSHA384, leaf.Certificate.SignatureAlgorithm, "signed by the P-384 key of the CA")
	require.NoError(t, leaf.Certificate.CheckSignatureFrom(ca.Certificate))
}

// TestPreviewProfiles previews from files: the checks of the files and of
// the profiles together come with the certificate.
func TestPreviewProfiles(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := clockOf(t)
	dir := t.TempDir()
	lower := func(name string) string {
		data, err := ReadFile(filepath.Join(trustyProfiles, name+".yaml"))
		require.NoError(t, err)
		return write(t, dir, name+".yaml", capitalKey.ReplaceAllStringFunc(string(data), strings.ToLower), 0o600)
	}
	rootProfile, serverProfile := lower("trustyca_root"), lower("trustyca_server")
	config := ProfileSource{Path: trustyCAConfig}

	// a root
	res, err := PreviewProfiles(ctx, PreviewPlan{
		CSRProfile: ProfileSource{Path: rootProfile},
		CAConfig:   config,
		Profile:    "ROOT",
	}, now)
	require.NoError(t, err)
	assert.Equal(t, UseRoot, res.Use)
	assert.Empty(t, res.Findings, text(res.Findings))
	assert.Nil(t, res.Issuer)
	require.NotNil(t, res.Certificate)
	assert.True(t, res.Certificate.Certificate.IsCA)

	// a server certificate under a CA of the preview, with other names
	res, err = PreviewProfiles(ctx, PreviewPlan{
		CSRProfile:       ProfileSource{Path: serverProfile},
		CAConfig:         config,
		Profile:          "server",
		IssuerCSRProfile: ProfileSource{Path: rootProfile},
		IssuerProfile:    "L2_CA",
		SAN:              []string{"www.example.com"},
	}, now)
	require.NoError(t, err)
	assert.Equal(t, UseLeaf, res.Use)
	assert.Empty(t, res.Findings, text(res.Findings))
	require.NotNil(t, res.Issuer)
	assert.Equal(t, res.Issuer.Certificate.Subject.String(), res.Certificate.Certificate.Issuer.String())
	assert.Equal(t, []string{"www.example.com"}, res.Certificate.Certificate.DNSNames)

	// a CA under a CA that may sign none: the pairing says it, and the
	// library signs all the same
	res, err = PreviewProfiles(ctx, PreviewPlan{
		CSRProfile:       ProfileSource{Path: rootProfile},
		CAConfig:         config,
		Profile:          "L2_CA",
		IssuerCSRProfile: ProfileSource{Path: rootProfile},
		IssuerProfile:    "L2_CA",
	}, now)
	require.NoError(t, err)
	assert.Equal(t, UseCA, res.Use)
	only(t, res.Findings, RulePathLength)
	assert.Len(t, res.Findings, 1, "the findings of a file that is used twice are said once")
	require.NotNil(t, res.Certificate)

	// the content in memory in the place of the file: the profile as it
	// was, with its keys in capitals
	original, err := ReadFile(filepath.Join(trustyProfiles, "trustyca_root.yaml"))
	require.NoError(t, err)
	res, err = PreviewProfiles(ctx, PreviewPlan{
		CSRProfile: ProfileSource{
			Path: rootProfile,
			Data: original,
		},
		CAConfig: config,
		Profile:  "ROOT",
	}, now)
	require.NoError(t, err)
	assert.Equal(t, 3, res.Findings.Count(Error))
	assert.Len(t, res.Findings.Of(RuleSubject), 1, "the rules of a root are checked")
	assert.Equal(t, "CN=Test Trusty Root CA", res.Certificate.Certificate.Subject.String())

	// what cannot be previewed, with the findings that say why
	broken := write(t, dir, "broken.yaml", "common_name: [\n", 0o600)
	res, err = PreviewProfiles(ctx, PreviewPlan{
		CSRProfile: ProfileSource{Path: broken},
		CAConfig:   config,
		Profile:    "ROOT",
	}, now)
	require.ErrorIs(t, err, ErrNotPreviewed)
	only(t, res.Findings, RuleSyntax)
	assert.Nil(t, res.Certificate)
	res, err = PreviewProfiles(ctx, PreviewPlan{
		CSRProfile: ProfileSource{Path: rootProfile},
		CAConfig: ProfileSource{
			Path: "ca.yaml",
			Data: []byte("profiles:\n  p:\n    usages: [signing]\n"),
		},
		Profile: "p",
	}, now)
	require.ErrorIs(t, err, ErrNotPreviewed)
	only(t, res.Findings, RuleRejected)
	res, err = PreviewProfiles(ctx, PreviewPlan{
		CSRProfile:       ProfileSource{Path: serverProfile},
		CAConfig:         config,
		Profile:          "server",
		IssuerCSRProfile: ProfileSource{Path: broken},
		IssuerProfile:    "ROOT",
	}, now)
	require.ErrorIs(t, err, ErrNotPreviewed)
	assert.Contains(t, err.Error(), "the CSR profile of the CA")

	// a profile that is not there, and one the library refuses to sign with
	res, err = PreviewProfiles(ctx, PreviewPlan{
		CSRProfile: ProfileSource{Path: rootProfile},
		CAConfig:   config,
		Profile:    "none",
	}, now)
	require.ErrorIs(t, err, ErrPreviewRequest)
	only(t, res.Findings, RuleNoProfile)
	res, err = PreviewProfiles(ctx, PreviewPlan{
		CSRProfile: ProfileSource{Path: serverProfile},
		CAConfig:   config,
		Profile:    "server",
	}, now)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not the profile of a CA")
	only(t, res.Findings, RuleCAProfile)
	_, err = PreviewProfiles(ctx, PreviewPlan{
		CSRProfile:       ProfileSource{Path: serverProfile},
		CAConfig:         config,
		Profile:          "server",
		IssuerCSRProfile: ProfileSource{Path: rootProfile},
		IssuerProfile:    "server",
	}, now)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the CA of the preview")

	// files that are not there
	missing := ProfileSource{Path: filepath.Join(dir, "none.yaml")}
	_, err = PreviewProfiles(ctx, PreviewPlan{CSRProfile: missing, CAConfig: config, Profile: "ROOT"}, now)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = PreviewProfiles(ctx, PreviewPlan{CSRProfile: ProfileSource{Path: rootProfile}, CAConfig: missing, Profile: "ROOT"}, now)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = PreviewProfiles(ctx, PreviewPlan{
		CSRProfile:       ProfileSource{Path: rootProfile},
		CAConfig:         config,
		Profile:          "ROOT",
		IssuerCSRProfile: missing,
	}, now)
	require.ErrorIs(t, err, os.ErrNotExist)
}

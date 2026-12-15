package ops

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/effective-security/xpki/v2/x/print"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
)

// The files of the tests of a review: a CA configuration whose profiles
// take, add and refuse what a request has, and the CSR profiles of a CA and
// of a request with every kind of name and an extension.
const (
	reviewConfig = `profiles:
  ca:
    expiry: 87600h
    usages:
      - cert sign
      - crl sign
    ca_constraint:
      is_ca: true
      max_path_len: 1
  leaf:
    expiry: 1h
    usages:
      - signing
      - server auth
  uris:
    description: takes the URIs of a request and nothing else
    expiry: 1h
    usages:
      - signing
    allowed_fields:
      subject: false
      dns: false
      ip: false
      email: false
      uri: true
  open:
    description: lets extensions of a request in
    expiry: 1h
    usages:
      - signing
    allowed_extensions:
      - 1.2.3.4
      - 2.5.29.17
      - 1.3.6.1.5.5.7.1.1
      - 2.5.29.32
  open_ca:
    description: a CA that lets an extension of its request in
    expiry: 1h
    usages:
      - cert sign
    ca_constraint:
      is_ca: true
    allowed_extensions:
      - 1.2.3.4
  same:
    description: sets the extension it lets in
    expiry: 1h
    usages:
      - signing
    allowed_extensions:
      - 1.2.3.4
    extensions:
      - id: 1.2.3.4
        value: "hex:0500"
  policed:
    description: has policies of its own
    expiry: 1h
    usages:
      - signing
    policies:
      - oid: 1.2.3.9
    policies_critical: true
    allowed_extensions:
      - 1.2.3.4
      - 1.3.6.1.5.5.7.1.1
      - 2.5.29.32
  marked:
    description: sets an extension of its own
    expiry: 1h
    usages:
      - signing
    allowed_extensions:
      - 1.2.3.4
    extensions:
      - id: 1.2.3.5
        critical: true
        value: "hex:0500"
  responder:
    description: answers for the CA and is not checked itself
    expiry: 1h
    usages:
      - ocsp signing
    ocsp_no_check: true
  quiet_ca:
    description: says with bytes that the certificate is one of a CA
    expiry: 1h
    usages:
      - signing
    allowed_extensions:
      - 1.2.3.4
    extensions:
      - id: 2.5.29.19
        critical: true
        value: "hex:30030101ff"
`
	reviewCA = `common_name: Review Test CA
names:
  - o: Example
key:
  algo: ECDSA
  size: 256
`
	plainLeaf = `common_name: leaf.example.com
names:
  - o: Example
san:
  - leaf.example.com
  - 10.0.0.1
  - spiffe://example.com/leaf
  - ops@example.com
key:
  algo: ECDSA
  size: 256
`
	// extendedLeaf is plainLeaf with an extension that is not one of the
	// library.
	extendedLeaf = plainLeaf + `extensions:
  - id: 1.2.3.4
    critical: false
    value: "hex:0c026869"
`
	// fullLeaf is extendedLeaf with the extensions a CA or a profile may
	// make itself: where the certificate of the CA is (http://a.b/c), and
	// the policy 1.2.3.4.
	fullLeaf = extendedLeaf + `  - id: 1.3.6.1.5.5.7.1.1
    value: "hex:301a301806082b06010505073002860c687474703a2f2f612e622f63"
  - id: 2.5.29.32
    value: "hex:3007300506032a0304"
`
	// extendedCA is reviewCA with an extension that is not one of the
	// library.
	extendedCA = reviewCA + `extensions:
  - id: 1.2.3.4
    value: "hex:0c026869"
`
	leafSubject = "O=Example, CN=leaf.example.com"
	// requestAIA and requestPolicy are what fullLeaf says.
	requestAIA    = "http://a.b/c"
	requestPolicy = "1.2.3.4"
	oidAIA        = "1.3.6.1.5.5.7.1.1"
	oidPolicies   = "2.5.29.32"
)

// reviewFiles has a CA in plain and the files of the tests of a review.
type reviewFiles struct {
	t      *testing.T
	r      *Runner
	dir    string
	config string
	ca     string
}

func newReviewFiles(t *testing.T) *reviewFiles {
	t.Helper()
	r, _ := memory(t)
	f := &reviewFiles{
		t:   t,
		r:   live(r.providers),
		dir: t.TempDir(),
	}
	f.config = f.write("ca.yaml", reviewConfig)
	f.ca = filepath.Join(f.dir, "ca")

	ctx := context.Background()
	review, err := f.r.ReviewRoot(ctx, &CreateRootRequest{
		Plain:      true,
		CSRProfile: f.write("ca_profile.yaml", reviewCA),
		KeyLabel:   "ca",
		CAConfig:   f.config,
		Profile:    "ca",
		Output:     f.ca,
	})
	require.NoError(t, err)
	_, err = f.r.CreateRoot(ctx, review.Request, approved(t, review.Request))
	require.NoError(t, err)
	return f
}

// write writes a file of the test and returns its path.
func (f *reviewFiles) write(name, content string) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	require.NoError(f.t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// request makes a key and its request from a CSR profile and returns the
// file of the request.
func (f *reviewFiles) request(name, profile string) string {
	f.t.Helper()
	ctx := context.Background()
	review, err := f.r.ReviewCSR(ctx, &CreateCSRRequest{
		Plain:      true,
		CSRProfile: f.write(name+"_profile.yaml", profile),
		KeyLabel:   name,
		Output:     filepath.Join(f.dir, name),
	})
	require.NoError(f.t, err)
	res, err := f.r.CreateCSR(ctx, review.Request, approved(f.t, review.Request))
	require.NoError(f.t, err)
	return res.RequestFile
}

// foreign writes a certificate request that another program made, and
// returns its file: the library has not checked what it has.
func (f *reviewFiles) foreign(name string, template *x509.CertificateRequest) string {
	f.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(f.t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	require.NoError(f.t, err)
	block := &pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: der,
	}
	return f.write(name+ExtRequest, string(pem.EncodeToMemory(block)))
}

// sign returns the request of a signature of the CA of the test.
func (f *reviewFiles) sign(request, profile, name string) *SignCSRRequest {
	return &SignCSRRequest{
		CSR:      request,
		CACert:   f.ca + ExtCertificate,
		CAKey:    f.ca + ExtKey,
		CAConfig: f.config,
		Profile:  profile,
		Output:   filepath.Join(f.dir, name),
	}
}

// own are the lines of the text of a certificate that are of one
// signature: the serial number and the dates.
var own = []string{"Serial:", "Issued:", "Expires:"}

// lasting returns the text of a certificate without the lines of own.
func lasting(text string) []string {
	var out []string
	for line := range strings.SplitSeq(text, "\n") {
		if !slices.ContainsFunc(own, func(prefix string) bool {
			return strings.HasPrefix(strings.TrimSpace(line), prefix)
		}) {
			out = append(out, line)
		}
	}
	return out
}

// certText returns the text of a certificate as a review has it.
func certText(crt *x509.Certificate) string {
	var text strings.Builder
	print.Certificate(&text, crt, true)
	return text.String()
}

// print.Certificate computes these two durations from time.Now on every
// call. Keep both absolute dates and the rest of the text in the comparison.
var relativeTime = regexp.MustCompile("(?m)^(Issued: .+ \\(|Expires: .+ \\(in )-?[0-9hms]+( ago\\)|\\))$")

func stableCertText(text string) string {
	return relativeTime.ReplaceAllString(text, "$1...$2")
}

// previewed returns the certificate of a review.
func previewed(t *testing.T, preview CertPreview) *x509.Certificate {
	t.Helper()
	crt, err := certutil.ParseFromPEM(preview.PEM)
	require.NoError(t, err)
	// the three forms of the preview are one certificate
	assert.Equal(t, certInfo(crt), preview.Certificate)
	assert.Equal(t, stableCertText(certText(crt)), stableCertText(preview.Text))
	return crt
}

// TestPreviewAcrossMinute checks a preview read after the relative times
// in the library's certificate text have changed.
func TestPreviewAcrossMinute(t *testing.T) {
	t.Parallel()
	r := live(one{p: newHSM()})
	crt := certificate(t, root(t, r, t.TempDir())+ExtCertificate)
	synctest.Test(t, func(t *testing.T) {
		preview := previewOf(crt)
		time.Sleep(time.Minute)
		require.NotEqual(t, preview.Text, certText(crt))
		previewed(t, preview)
	})
}

// agrees asserts that a certificate is the one its review showed, the
// whole of it: the subject, the issuer, the key, the algorithms and every
// extension in its order with its value, the two key identifiers among
// them, and so the text the operator read. The serial number and the
// signature are of each signature; the dates are those of two moments.
func agrees(t *testing.T, review *SignReview, crt *x509.Certificate) {
	t.Helper()
	shown := previewed(t, review.Preview)
	assert.Equal(t, crt.Version, shown.Version)
	assert.Equal(t, crt.RawSubject, shown.RawSubject)
	assert.Equal(t, crt.RawIssuer, shown.RawIssuer)
	assert.Equal(t, crt.RawSubjectPublicKeyInfo, shown.RawSubjectPublicKeyInfo)
	assert.Equal(t, crt.PublicKeyAlgorithm, shown.PublicKeyAlgorithm)
	assert.Equal(t, crt.SignatureAlgorithm, shown.SignatureAlgorithm)
	assert.Equal(t, crt.Extensions, shown.Extensions, "every extension, in its order, with its value")
	assert.WithinDuration(t, crt.NotBefore, shown.NotBefore, time.Minute)
	assert.WithinDuration(t, crt.NotAfter, shown.NotAfter, time.Minute)
	assert.Equal(t, lasting(certText(crt)), lasting(review.Preview.Text), "the text of the review")

	// what is of each signature
	assert.NotEqual(t, crt.SerialNumber, shown.SerialNumber)
	assert.NotEqual(t, crt.Signature, shown.Signature)

	// the description, which a result has too
	info, said := certInfo(crt), review.Preview.Certificate
	info.Serial, said.Serial = "", ""
	info.NotBefore, said.NotBefore = time.Time{}, time.Time{}
	info.NotAfter, said.NotAfter = time.Time{}, time.Time{}
	assert.Equal(t, info, said)
	assert.Equal(t, review.Issuer.Subject, said.Issuer)
	assert.Equal(t, review.Issuer.SKID, said.IKID)
}

// extension returns the content of an extension of a certificate in hex,
// and whether it is critical; has is false when there is none.
func extension(crt *x509.Certificate, id string) (value string, critical, has bool) {
	for _, ext := range crt.Extensions {
		if ext.Id.String() == id {
			return hex.EncodeToString(ext.Value), ext.Critical, true
		}
	}
	return "", false, false
}

// TestReviewIsTheCertificate signs with profiles that take, add and leave
// out what a request has, and compares each certificate with its review.
func TestReviewIsTheCertificate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newReviewFiles(t)
	plain := f.request("plain", plainLeaf)
	extended := f.request("extended", extendedLeaf)
	full := f.request("full", fullLeaf)
	everyName := []string{"leaf.example.com", "10.0.0.1", "spiffe://example.com/leaf", "ops@example.com"}

	// signed returns the certificate of the review and the one that was
	// signed, which agrees with it
	signed := func(t *testing.T, req *SignCSRRequest) (*x509.Certificate, *x509.Certificate) {
		t.Helper()
		review, err := f.r.ReviewSign(ctx, req)
		require.NoError(t, err)
		assert.NoFileExists(t, req.Output+ExtCertificate, "the certificate of a review is not written")
		res, err := f.r.SignCSR(ctx, review.Request, approved(t, review.Request))
		require.NoError(t, err)
		crt := certificate(t, res.CertificateFile)
		agrees(t, review, crt)
		assert.Equal(t, crt.Raw, certificate(t, req.Output+ExtCertificate).Raw)
		return previewed(t, review.Preview), crt
	}
	names := func(crt *x509.Certificate) []string {
		return certInfo(crt).Names
	}

	t.Run("a profile that says nothing takes the subject and the names", func(t *testing.T) {
		t.Parallel()
		review, crt := signed(t, f.sign(plain, "leaf", "all"))
		assert.Equal(t, leafSubject, certInfo(review).Subject)
		assert.Equal(t, everyName, names(review))
		assert.False(t, review.IsCA)
		assert.False(t, crt.IsCA)
		_, _, has := extension(review, "1.2.3.4")
		assert.False(t, has)
	})

	t.Run("a profile that takes one field takes no other", func(t *testing.T) {
		t.Parallel()
		review, crt := signed(t, f.sign(plain, "uris", "uris"))
		assert.Empty(t, certInfo(review).Subject, "the subject of the request is not taken")
		assert.Equal(t, []string{"spiffe://example.com/leaf"}, names(review))
		assert.Empty(t, crt.Subject.CommonName)
		assert.Empty(t, crt.DNSNames)
		assert.Empty(t, crt.IPAddresses)
		assert.Empty(t, crt.EmailAddresses)
	})

	t.Run("the names of the signature replace those of the request", func(t *testing.T) {
		t.Parallel()
		req := f.sign(plain, "uris", "named")
		req.SAN = []string{"other.example.com"}
		review, crt := signed(t, req)
		assert.Equal(t, []string{"other.example.com"}, names(review))
		assert.Equal(t, []string{"other.example.com"}, crt.DNSNames)
	})

	t.Run("a CA gets no names", func(t *testing.T) {
		t.Parallel()
		review, crt := signed(t, f.sign(plain, "ca", "sub"))
		assert.Equal(t, leafSubject, certInfo(review).Subject)
		assert.Empty(t, names(review))
		assert.True(t, review.IsCA)
		assert.Equal(t, 1, review.MaxPathLen)
		assert.True(t, crt.IsCA)
	})

	t.Run("the addresses of the CA", func(t *testing.T) {
		t.Parallel()
		with := func(profile, name string) *SignCSRRequest {
			req := f.sign(plain, profile, name)
			req.AiaURL = "http://ca.example.com/:ISSUER_ID.crt"
			req.OcspURL = "http://ocsp.example.com/${ISSUER_ID}"
			req.CrlURL = "http://ca.example.com/ca.crl"
			return req
		}
		review, _ := signed(t, with("leaf", "urls"))
		id := certInfo(certificate(t, f.ca+ExtCertificate)).SKID
		require.NotEmpty(t, id)
		assert.Equal(t, []string{"http://ca.example.com/" + id + ".crt"}, review.IssuingCertificateURL,
			"the mark is the key identifier of the CA, not the one of the key that stands in for it")
		assert.Equal(t, []string{"http://ocsp.example.com/" + id}, review.OCSPServer)
		assert.Equal(t, []string{"http://ca.example.com/ca.crl"}, review.CRLDistributionPoints)

		// who answers for the CA is not asked about itself
		review, crt := signed(t, with("responder", "responder"))
		assert.NotEmpty(t, review.IssuingCertificateURL)
		assert.Empty(t, review.OCSPServer)
		assert.Empty(t, review.CRLDistributionPoints)
		assert.True(t, certutil.HasOCSPNoCheck(review))
		assert.Contains(t, crt.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning)
	})

	t.Run("an extension of the request that the profile allows is shown", func(t *testing.T) {
		t.Parallel()
		review, crt := signed(t, f.sign(extended, "open", "open"))
		value, critical, has := extension(review, "1.2.3.4")
		assert.True(t, has)
		assert.False(t, critical)
		assert.Equal(t, "0c026869", value)
		// the names are an extension the profile allows too: it is never
		// taken as one, the names are taken as fields
		assert.Equal(t, everyName, names(review))
		assert.Len(t, crt.DNSNames, 1)
	})

	t.Run("the request does not replace what the certificate has from another place", func(t *testing.T) {
		t.Parallel()
		policies := func(crt *x509.Certificate) []string {
			out := []string{}
			for _, id := range crt.PolicyIdentifiers {
				out = append(out, id.String())
			}
			return out
		}

		// nothing else makes them: the request gives all three
		review, _ := signed(t, f.sign(full, "open", "full"))
		_, _, has := extension(review, "1.2.3.4")
		assert.True(t, has)
		assert.Equal(t, []string{requestAIA}, review.IssuingCertificateURL)
		assert.Equal(t, []string{requestPolicy}, policies(review))

		// the CA has an address: the one of the request is not taken
		req := f.sign(full, "open", "addressed")
		req.OcspURL = "http://ocsp.example.com"
		review, _ = signed(t, req)
		assert.Empty(t, review.IssuingCertificateURL)
		assert.Equal(t, []string{"http://ocsp.example.com"}, review.OCSPServer)
		assert.Equal(t, []string{requestPolicy}, policies(review))

		// the profile has policies: the one of the request is not taken
		review, _ = signed(t, f.sign(full, "policed", "policed"))
		assert.Equal(t, []string{requestAIA}, review.IssuingCertificateURL)
		assert.Equal(t, []string{"1.2.3.9"}, policies(review))
		_, critical, has := extension(review, oidPolicies)
		assert.True(t, has)
		assert.True(t, critical)

		// the profile sets the extension: its content is the one of the
		// profile
		review, _ = signed(t, f.sign(extended, "same", "same"))
		value, _, has := extension(review, "1.2.3.4")
		assert.True(t, has)
		assert.Equal(t, "0500", value)
	})

	t.Run("an extension the profile sets is shown", func(t *testing.T) {
		t.Parallel()
		review, _ := signed(t, f.sign(extended, "marked", "marked"))
		value, critical, has := extension(review, "1.2.3.5")
		assert.True(t, has)
		assert.True(t, critical)
		assert.Equal(t, "0500", value)
		value, _, has = extension(review, "1.2.3.4")
		assert.True(t, has, "the one of the request is taken as well")
		assert.Equal(t, "0c026869", value)
	})

	t.Run("an extension the profile does not allow is not signed", func(t *testing.T) {
		t.Parallel()
		req := f.sign(extended, "leaf", "refused")
		_, err := f.r.ReviewSign(ctx, req)
		require.ErrorContains(t, err, previewFailed)
		require.ErrorContains(t, err, "extension not allowed: 1.2.3.4")
		assert.NoFileExists(t, req.Output+ExtCertificate)

		// it is the library that refuses it, with the key of the CA as well
		cfg, err := authority.LoadConfig(f.config)
		require.NoError(t, err)
		key, err := cryptoprov.ParsePrivateKeyPEM([]byte(text(t, f.ca+ExtKey)))
		require.NoError(t, err)
		issuer, err := authority.CreateIssuer(&authority.IssuerConfig{Profiles: cfg.Profiles},
			[]byte(text(t, f.ca+ExtCertificate)), nil, nil, key.(crypto.Signer))
		require.NoError(t, err)
		_, _, err = issuer.Sign(ctx, csr.SignRequest{
			Request: text(t, extended),
			Profile: "leaf",
		})
		require.ErrorContains(t, err, "extension not allowed: 1.2.3.4")
	})

	t.Run("a profile that says with bytes what the certificate is", func(t *testing.T) {
		t.Parallel()
		// the settings of the profile say a leaf, its bytes a CA: the
		// review shows what the bytes make of the certificate
		review, crt := signed(t, f.sign(plain, "quiet_ca", "quiet"))
		assert.True(t, review.IsCA)
		assert.True(t, crt.IsCA)
		value, critical, has := extension(review, oid.ExtensionBasicConstraints.String())
		assert.True(t, has)
		assert.True(t, critical)
		assert.Equal(t, "30030101ff", value)

		// a root is made with a profile that says so in its settings
		_, err := f.r.ReviewRoot(ctx, &CreateRootRequest{
			Plain:      true,
			CSRProfile: filepath.Join(f.dir, "ca_profile.yaml"),
			KeyLabel:   "quiet",
			CAConfig:   f.config,
			Profile:    "quiet_ca",
			Output:     filepath.Join(f.dir, "quiet_root"),
		})
		require.ErrorContains(t, err, `profile "quiet_ca" is not the profile of a CA`)

		// the list of the profiles has it: a form shows what there is
		list, err := Profiles(f.config)
		require.NoError(t, err)
		assert.Len(t, list, 10)
	})

	t.Run("an extension of a profile that is not bytes", func(t *testing.T) {
		t.Parallel()
		broken := f.write("broken.yaml", `profiles:
  leaf:
    expiry: 1h
    usages:
      - signing
    extensions:
      - id: 1.2.3.6
        value: "zz!!"
`)
		req := f.sign(plain, "leaf", "broken")
		req.CAConfig = broken
		_, err := f.r.ReviewSign(ctx, req)
		require.Error(t, err)
		assert.NoFileExists(t, req.Output+ExtCertificate)
	})
}

// TestNamesOfARequestAreChecked signs requests of another program, whose
// names the library checks when it signs: the review shows the names the
// certificate gets, and refuses the request the library refuses.
func TestNamesOfARequestAreChecked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newReviewFiles(t)
	uri, err := url.Parse("spiffe://example.com/twice")
	require.NoError(t, err)

	t.Run("a name the request has twice is taken once", func(t *testing.T) {
		t.Parallel()
		twice := f.foreign("twice", &x509.CertificateRequest{
			Subject: pkix.Name{
				CommonName: "twice.example.com",
			},
			DNSNames:       []string{"twice.example.com", "TWICE.EXAMPLE.COM", "other.example.com"},
			IPAddresses:    []net.IP{net.ParseIP("10.0.0.1"), net.ParseIP("::ffff:10.0.0.1")},
			URIs:           []*url.URL{uri, uri},
			EmailAddresses: []string{"ops@example.com", "OPS@EXAMPLE.COM"},
		})
		parsed, err := parseRequest([]byte(text(t, twice)))
		require.NoError(t, err)
		require.Len(t, parsed.DNSNames, 3, "the request has the name twice")

		review, err := f.r.ReviewSign(ctx, f.sign(twice, "leaf", "twice"))
		require.NoError(t, err)
		want := []string{"twice.example.com", "other.example.com", "10.0.0.1", "spiffe://example.com/twice", "ops@example.com"}
		assert.Equal(t, want, review.Preview.Certificate.Names)
		res, err := f.r.SignCSR(ctx, review.Request, approved(t, review.Request))
		require.NoError(t, err)
		crt := certificate(t, res.CertificateFile)
		agrees(t, review, crt)
		assert.Equal(t, []string{"twice.example.com", "other.example.com"}, crt.DNSNames)
		assert.Equal(t, want, res.Certificate.Names)
	})

	t.Run("a name that is not valid is not signed", func(t *testing.T) {
		t.Parallel()
		const name = "bad..example.com"
		refusal := `invalid SAN "` + name + `"`
		bad := f.foreign("bad", &x509.CertificateRequest{
			Subject: pkix.Name{
				CommonName: "bad.example.com",
			},
			DNSNames: []string{name},
		})
		// whatever names the certificate gets in the end: none for a CA,
		// and the ones of the signature in place of the ones of the request
		for _, profile := range []string{"leaf", "ca"} {
			for _, typed := range [][]string{nil, {"good.example.com"}} {
				req := f.sign(bad, profile, "bad_"+profile)
				req.SAN = typed
				_, err := f.r.ReviewSign(ctx, req)
				require.ErrorContains(t, err, refusal, profile)
				require.ErrorContains(t, err, previewFailed, profile)

				// the review refuses what the library refuses
				plan := &signPlan{}
				require.NoError(t, f.r.planIssuer(ctx, reviewing(), req, plan))
				_, _, err = plan.issuer.Sign(ctx, csr.SignRequest{
					Request: text(t, bad),
					Profile: profile,
					SAN:     typed,
				})
				require.ErrorContains(t, err, refusal, profile)
			}
		}
		assert.NoFileExists(t, filepath.Join(f.dir, "bad_leaf"+ExtCertificate))

		// a profile that does not take the DNS names does not check them
		review, err := f.r.ReviewSign(ctx, f.sign(bad, "uris", "bad_uris"))
		require.NoError(t, err)
		assert.Empty(t, review.Preview.Certificate.Names)
		res, err := f.r.SignCSR(ctx, review.Request, approved(t, review.Request))
		require.NoError(t, err)
		agrees(t, review, certificate(t, res.CertificateFile))
	})
}

// TestOutputsKeepTheInputs asks for output files that are files the
// operation reads. With Force a file that exists is replaced, and these
// would be replaced by what is made with them: the key of a CA by the key
// of the request the CA was going to sign. Nothing is reviewed, and the
// files stay as they are.
func TestOutputsKeepTheInputs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newReviewFiles(t)
	caKey, caCert := text(t, f.ca+ExtKey), text(t, f.ca+ExtCertificate)
	leaf := f.write("leaf_profile.yaml", plainLeaf)
	// issue returns the two requests of a certificate that is issued in a
	// row, with files that replace the ones that exist
	issue := func(output string) (*CreateCSRRequest, *SignCSRRequest) {
		req := &CreateCSRRequest{
			Plain:      true,
			CSRProfile: leaf,
			KeyLabel:   "leaf",
			Output:     output,
			Force:      true,
		}
		follow := f.sign(output+ExtRequest, "leaf", filepath.Base(output))
		follow.Force = true
		return req, follow
	}
	unchanged := func(t *testing.T) {
		t.Helper()
		assert.Equal(t, caKey, text(t, f.ca+ExtKey), "the key of the CA")
		assert.Equal(t, caCert, text(t, f.ca+ExtCertificate), "the certificate of the CA")
	}

	t.Run("a certificate that is issued in a row", func(t *testing.T) {
		req, follow := issue(filepath.Join(f.dir, "fine"))
		review, err := f.r.ReviewIssue(ctx, req, follow)
		require.NoError(t, err)
		assert.Equal(t, outputs(req.Output, ExtKey, ExtRequest), review.Writes)
		assert.Equal(t, "leaf", review.Request.Label)

		// the signature signs the request that is made
		follow.CSR = filepath.Join(f.dir, "another.csr")
		_, err = f.r.ReviewIssue(ctx, req, follow)
		require.ErrorContains(t, err, "the signature that follows signs")
		_, err = f.r.ReviewIssue(ctx, req, nil)
		require.ErrorContains(t, err, "invalid sign request")
		_, err = f.r.ReviewIssue(ctx, nil, follow)
		require.ErrorContains(t, err, "invalid certificate request")
	})

	t.Run("the name of the CA for the files of the request", func(t *testing.T) {
		req, follow := issue(f.ca)
		_, err := f.r.ReviewIssue(ctx, req, follow)
		require.ErrorIs(t, err, ErrOutputIsInput)
		// without the signature that follows, the request knows no CA: this
		// is why Issue is reviewed as a whole
		_, err = f.r.ReviewCSR(ctx, req)
		require.NoError(t, err)
		unchanged(t)
	})

	t.Run("the key of the request over the key of its CA", func(t *testing.T) {
		// the key of the CA under a name of its own: no other file of the
		// request is one of the CA
		other := filepath.Join(f.dir, "other")
		kept := f.write("other"+ExtKey, caKey)
		req, follow := issue(other)
		follow.CAKey = kept
		_, err := f.r.ReviewIssue(ctx, req, follow)
		require.ErrorIs(t, err, ErrOutputIsInput)
		require.ErrorContains(t, err, kept+" is the key of the CA")
		assert.Equal(t, caKey, text(t, kept))

		// a file that exists is kept without Force, as any other
		req.Force, follow.Force = false, false
		_, err = f.r.ReviewIssue(ctx, req, follow)
		require.ErrorIs(t, err, ErrOutputExists)
	})

	t.Run("the key of the CA under another name", func(t *testing.T) {
		linked := filepath.Join(f.dir, "linked")
		require.NoError(t, os.Symlink(f.ca+ExtKey, linked+ExtKey))
		req, follow := issue(linked)
		_, err := f.r.ReviewIssue(ctx, req, follow)
		require.ErrorIs(t, err, ErrOutputIsInput)
		require.ErrorContains(t, err, linked+ExtKey+" is the key of the CA")
		unchanged(t)
	})

	t.Run("the certificate over the certificate of its CA", func(t *testing.T) {
		request := f.request("signed", plainLeaf)
		req := f.sign(request, "leaf", "ca")
		req.Force = true
		_, err := f.r.ReviewSign(ctx, req)
		require.ErrorIs(t, err, ErrOutputIsInput)
		require.ErrorContains(t, err, f.ca+ExtCertificate+" is the certificate of the CA")

		// and when the file becomes the one of the CA after the review
		req.Output = filepath.Join(f.dir, "late")
		review, err := f.r.ReviewSign(ctx, req)
		require.NoError(t, err)
		require.NoError(t, os.Symlink(f.ca+ExtCertificate, req.Output+ExtCertificate))
		_, err = f.r.SignCSR(ctx, review.Request, approved(t, review.Request))
		require.ErrorIs(t, err, ErrOutputIsInput)
		unchanged(t)

		// the request is a file the signature reads, too
		again := filepath.Join(f.dir, "again")
		require.NoError(t, os.Symlink(request, again+ExtCertificate))
		req.Output = again
		_, err = f.r.ReviewSign(ctx, req)
		require.ErrorIs(t, err, ErrOutputIsInput)
		require.ErrorContains(t, err, "is the certificate request")
	})

	t.Run("the files of a new key over its profile", func(t *testing.T) {
		profile := f.write("named"+ExtKey, plainLeaf)
		_, err := f.r.ReviewCSR(ctx, &CreateCSRRequest{
			Plain:      true,
			CSRProfile: profile,
			KeyLabel:   "named",
			Output:     filepath.Join(f.dir, "named"),
			Force:      true,
		})
		require.ErrorIs(t, err, ErrOutputIsInput)
		require.ErrorContains(t, err, profile+" is the CSR profile")
		assert.Equal(t, plainLeaf, text(t, profile))
	})

	t.Run("the files of a root over its CA configuration", func(t *testing.T) {
		config := f.write("root"+ExtCertificate, reviewConfig)
		_, err := f.r.ReviewRoot(ctx, &CreateRootRequest{
			Plain:      true,
			CSRProfile: f.write("root_profile.yaml", reviewCA),
			KeyLabel:   "root",
			CAConfig:   config,
			Profile:    "ca",
			Output:     filepath.Join(f.dir, "root"),
			Force:      true,
		})
		require.ErrorIs(t, err, ErrOutputIsInput)
		require.ErrorContains(t, err, config+" is the CA configuration")
		assert.Equal(t, reviewConfig, text(t, config))
	})
}

// TestRootTakesWhatItsProfileAllows gives a root a request with an
// extension: a profile that does not allow it refuses the root before its
// key is made, and one that allows it gives the certificate the extension
// the review showed.
func TestRootTakesWhatItsProfileAllows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHSM()
	r := live(one{p: h})
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	config := write("ca.yaml", reviewConfig)
	request := func(profile string) *CreateRootRequest {
		return &CreateRootRequest{
			CSRProfile: write("ca_profile.yaml", extendedCA),
			KeyLabel:   "root",
			CAConfig:   config,
			Profile:    profile,
			Output:     filepath.Join(dir, profile),
		}
	}

	_, err := r.ReviewRoot(ctx, request("ca"))
	require.ErrorContains(t, err, previewFailed)
	require.ErrorContains(t, err, "extension not allowed: 1.2.3.4")
	assert.Zero(t, keyCount(t, r), "the library would refuse it when the key exists")

	review, err := r.ReviewRoot(ctx, request("open_ca"))
	require.NoError(t, err)
	shown := previewed(t, review.Preview)
	value, _, has := extension(shown, "1.2.3.4")
	assert.True(t, has)
	assert.Equal(t, "0c026869", value)
	assert.Zero(t, keyCount(t, r), "the key of the review is not one of the provider")

	res, err := r.CreateRoot(ctx, review.Request, approved(t, review.Request))
	require.NoError(t, err)
	assert.Equal(t, 1, keyCount(t, r))
	crt := certificate(t, res.CertificateFile)
	assert.True(t, crt.IsCA)
	samePreview(t, "root", crt, shown)
	assert.NotEqual(t, crt.RawSubjectPublicKeyInfo, shown.RawSubjectPublicKeyInfo, "the key of the root did not exist")
	assert.Equal(t, crt.PublicKeyAlgorithm, shown.PublicKeyAlgorithm)
	assert.Equal(t, review.Preview.Certificate.Subject, res.Certificate.Subject)
	assert.Equal(t, review.Preview.Certificate.Issuer, res.Certificate.Issuer)
	assert.Equal(t, review.Preview.Certificate.MaxPathLen, res.Certificate.MaxPathLen)
}

// TestRequestIsTriedBeforeItsKey gives a review CSR profiles the library
// refuses only when it makes the request: no key is made for them.
func TestRequestIsTriedBeforeItsKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHSM()
	r := live(one{p: h})
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}

	profiles := map[string]string{
		"value.yaml":   plainLeaf + "extensions:\n  - id: 1.2.3.4\n    value: \"zz!!\"\n",
		"novalue.yaml": plainLeaf + "extensions:\n  - id: 1.2.3.4\n",
		"empty.json":   `{"common_name":"leaf.example.com","key":{"algo":"ECDSA","size":256},"extensions":[{}]}`,
	}
	for name, content := range profiles {
		path := write(name, content)
		_, err := r.ReviewCSR(ctx, &CreateCSRRequest{
			CSRProfile: path,
			KeyLabel:   "tried",
			Output:     filepath.Join(dir, "tried"),
		})
		require.Error(t, err, name)
		assert.ErrorContains(t, err, name, name)
		_, err = r.ReviewRoot(ctx, &CreateRootRequest{
			CSRProfile: path,
			KeyLabel:   "tried",
			CAConfig:   caConfig(t),
			Profile:    profileRoot,
			Output:     filepath.Join(dir, "tried"),
		})
		require.Error(t, err, name)
	}
	assert.Zero(t, keyCount(t, r), "no key was made to find it out")

	// what a profile adds to the request is on the review, as the request
	// has it
	review, err := r.ReviewCSR(ctx, &CreateCSRRequest{
		CSRProfile: write("extended.yaml", extendedLeaf),
		KeyLabel:   "extended",
		SAN:        []string{"b.example.com", "a.example.com", "b.example.com"},
		Output:     filepath.Join(dir, "extended"),
	})
	require.NoError(t, err)
	assert.Equal(t, leafSubject, review.Subject)
	assert.Equal(t, []string{"b.example.com", "a.example.com"}, review.Names, "a name is in a request once")
	assert.Equal(t, []Extension{{
		OID:   "1.2.3.4",
		Value: "0c026869",
	}}, review.Extensions)
	assert.Zero(t, keyCount(t, r), "the key of the review is not one of the provider")

	res, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
	require.NoError(t, err)
	parsed, err := parseRequest([]byte(text(t, res.RequestFile)))
	require.NoError(t, err)
	assert.Equal(t, review.Names, parsed.DNSNames)
	assert.Equal(t, review.Names, res.Names)
	assert.Equal(t, review.Extensions, extensionList(parsed.Extensions, oid.ExtensionSubjectAltName))
	assert.Equal(t, 1, keyCount(t, r))
}

// session is a provider session that changes: which providers it has, and
// which of them the zero reference stands for.
type session struct {
	byRef map[provider.Ref]cryptoprov.Provider
	first provider.Ref
}

func (s *session) Provider(ref provider.Ref) (cryptoprov.Provider, error) {
	if ref == (provider.Ref{}) {
		ref = s.first
	}
	p, ok := s.byRef[ref]
	if !ok {
		return nil, errors.Errorf("no provider %s %s", ref.Manufacturer, ref.Model)
	}
	return p, nil
}

// spare is a second token provider, of another model.
type spare struct {
	*hsm
}

func (spare) Model() string { return "spare" }

// TestKeyIsMadeWhereItWasReviewed changes the session between a review and
// its operation: the key is made in the provider and on the token of the
// review, or not at all.
func TestKeyIsMadeWhereItWasReviewed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	main, other := newHSM(), spare{hsm: newHSM()}
	mainRef := provider.Ref{Manufacturer: "Acme", Model: "hsm"}
	otherRef := provider.Ref{Manufacturer: "Acme", Model: "spare"}
	s := &session{
		byRef: map[provider.Ref]cryptoprov.Provider{
			mainRef:  main,
			otherRef: other,
		},
		first: mainRef,
	}
	r := live(s)
	inMain, inOther := live(one{p: main}), live(one{p: other})
	dir := t.TempDir()

	reviewCSR := func(name string) *CSRReview {
		review, err := r.ReviewCSR(ctx, &CreateCSRRequest{
			CSRProfile: csrProfile(t, trustyL2),
			KeyLabel:   name,
			Output:     filepath.Join(dir, name),
		})
		require.NoError(t, err)
		return review
	}

	review := reviewCSR("bound")
	assert.Equal(t, mainRef, review.Request.Provider, "the request has the provider that was found")
	assert.Equal(t, "s1", review.Request.Token)
	assert.Equal(t, mainRef, review.Key.Provider)
	assert.Equal(t, "first", review.Key.Token)
	assert.Equal(t, "s1", review.Key.TokenSerial)

	// the first provider of the session is another one by now
	s.first = otherRef
	res, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
	s.first = mainRef
	require.NoError(t, err)
	assert.Equal(t, mainRef, res.Key.Provider)
	assert.Equal(t, 1, keyCount(t, inMain))
	assert.Zero(t, keyCount(t, inOther))

	t.Run("the provider is gone", func(t *testing.T) {
		review := reviewCSR("gone")
		delete(s.byRef, mainRef)
		s.first = otherRef
		_, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
		s.byRef[mainRef], s.first = main, mainRef
		require.ErrorContains(t, err, "no provider Acme hsm")
		assert.Zero(t, keyCount(t, inOther))
	})

	t.Run("the provider is logged in to another token", func(t *testing.T) {
		review := reviewCSR("moved")
		main.current = "s2"
		_, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
		main.current = ""
		require.ErrorIs(t, err, ErrTokenNotFound)
		assert.ErrorContains(t, err, `reviewed for the token with the serial number "s1"`)
		assert.Equal(t, 1, keyCount(t, inMain))
		assert.NoFileExists(t, review.Request.Output+ExtKey)
	})

	t.Run("a request without the provider of its review", func(t *testing.T) {
		stripped := *reviewCSR("stripped").Request
		stripped.Provider = provider.Ref{}
		_, err := r.CreateCSR(ctx, &stripped, approved(t, &stripped))
		require.ErrorIs(t, err, ErrNotReviewed)
		assert.Equal(t, 1, keyCount(t, inMain))
	})

	t.Run("a root", func(t *testing.T) {
		review, err := r.ReviewRoot(ctx, &CreateRootRequest{
			CSRProfile: csrProfile(t, trustyRoot),
			KeyLabel:   "root",
			CAConfig:   caConfig(t),
			Profile:    profileRoot,
			Output:     filepath.Join(dir, "root"),
		})
		require.NoError(t, err)
		assert.Equal(t, mainRef, review.Request.Provider)
		assert.Equal(t, "s1", review.Request.Token)
		assert.Equal(t, "first", review.Key.Token)

		main.current = "s3"
		_, err = r.CreateRoot(ctx, review.Request, approved(t, review.Request))
		main.current = ""
		require.ErrorIs(t, err, ErrTokenNotFound)
		assert.Equal(t, 1, keyCount(t, inMain))
		assert.NoFileExists(t, review.Request.Output+ExtCertificate)
	})

	t.Run("the caller changes its request while it runs", func(t *testing.T) {
		review := reviewCSR("copied")
		approval := approved(t, review.Request)
		// the key is made after the request was read: what is changed
		// then is not what runs
		main.onExport = func() {
			review.Request.Output = filepath.Join(dir, "elsewhere")
			review.Request.Force = true
		}
		res, err := r.CreateCSR(ctx, review.Request, approval)
		main.onExport = nil
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dir, "copied.csr"), res.RequestFile)
		assert.NoFileExists(t, filepath.Join(dir, "elsewhere.csr"))
	})
}

// volatile is a provider that keeps its keys in memory only, as the
// in-memory provider of the library does, and says when a key is read.
type volatile struct {
	*hsm
}

func (volatile) Type() cryptoprov.ProviderType { return cryptoprov.ProviderTypeInMemory }

func (v volatile) ExportKey(ctx context.Context, keyID string) (string, []byte, error) {
	if v.onExport != nil {
		v.onExport()
	}
	return v.Provider.ExportKey(ctx, keyID)
}

// TestKeyThatIsOnlyItsFile fails the writing of the file of a key that no
// provider keeps: the key is nowhere then, and nothing is written for it.
func TestKeyThatIsOnlyItsFile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHSM()
	r := live(one{p: volatile{hsm: h}})
	dir := t.TempDir()
	inTheWay := func(path string) func() {
		return func() {
			require.NoError(t, os.WriteFile(path, []byte("in the way"), 0o600))
		}
	}

	t.Run("a root", func(t *testing.T) {
		review, err := r.ReviewRoot(ctx, &CreateRootRequest{
			CSRProfile: csrProfile(t, trustyRoot),
			KeyLabel:   "root",
			CAConfig:   caConfig(t),
			Profile:    profileRoot,
			Output:     filepath.Join(dir, "root"),
		})
		require.NoError(t, err)
		assert.True(t, review.Key.Plain)
		out := review.Request.Output

		h.onExport = inTheWay(out + ExtKey)
		res, err := r.CreateRoot(ctx, review.Request, approved(t, review.Request))
		h.onExport = nil
		require.ErrorIs(t, err, ErrOutputExists)
		assert.ErrorContains(t, err, "no root was created, since its key is kept nowhere but in its file")
		assert.Nil(t, res)
		assert.NoFileExists(t, out+ExtCertificate, "a certificate without a key is of no use")
		assert.NoFileExists(t, out+ExtRequest)
		assert.Equal(t, "in the way", text(t, out+ExtKey))
	})

	t.Run("a request", func(t *testing.T) {
		review, err := r.ReviewCSR(ctx, &CreateCSRRequest{
			CSRProfile: csrProfile(t, trustyL2),
			KeyLabel:   "l2",
			Output:     filepath.Join(dir, "l2"),
		})
		require.NoError(t, err)
		assert.True(t, review.Key.Plain)
		out := review.Request.Output

		h.onExport = inTheWay(out + ExtKey)
		res, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
		h.onExport = nil
		require.ErrorIs(t, err, ErrOutputExists)
		assert.ErrorContains(t, err, "no request was made, since the key is kept nowhere but in its file")
		assert.Nil(t, res)
		assert.NoFileExists(t, out+ExtRequest)
	})

	// and when the file is written, the key is in it and nowhere else
	review, err := r.ReviewCSR(ctx, &CreateCSRRequest{
		CSRProfile: csrProfile(t, trustyL2),
		KeyLabel:   "kept",
		Output:     filepath.Join(dir, "kept"),
	})
	require.NoError(t, err)
	res, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
	require.NoError(t, err)
	assert.True(t, res.Key.Plain)
	assert.Empty(t, res.Key.URI)
	assert.Equal(t, secretMode, mode(t, res.Key.File))
	assert.Contains(t, text(t, res.Key.File), "PRIVATE KEY")
}

// TestFilesOfAKeyThatExists fails the writing of one file after the key was
// made: the others are written, and the error says which was not.
func TestFilesOfAKeyThatExists(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHSM()
	r := live(one{p: h})
	dir := t.TempDir()
	// a file that appears when the key was made and before its file is
	// written
	appears := func(path string) func() {
		return func() {
			require.NoError(t, os.WriteFile(path, []byte("in the way"), 0o600))
		}
	}

	t.Run("a root", func(t *testing.T) {
		review, err := r.ReviewRoot(ctx, &CreateRootRequest{
			CSRProfile: csrProfile(t, trustyRoot),
			KeyLabel:   "root",
			CAConfig:   caConfig(t),
			Profile:    profileRoot,
			Output:     filepath.Join(dir, "root"),
		})
		require.NoError(t, err)
		out := review.Request.Output

		h.onExport = appears(out + ExtKey)
		res, err := r.CreateRoot(ctx, review.Request, approved(t, review.Request))
		h.onExport = nil
		require.ErrorIs(t, err, ErrOutputExists)
		assert.ErrorContains(t, err, "was created, but the file of the key was not written")
		require.NotNil(t, res)
		assert.Empty(t, res.Key.File)
		assert.NotEmpty(t, res.Key.URI, "the reference of the key is in the result")
		assert.Equal(t, "in the way", text(t, out+ExtKey), "the file that was there is not replaced")

		// the certificate is not lost with the file of the key
		assert.Equal(t, out+ExtCertificate, res.CertificateFile)
		assert.Equal(t, out+ExtRequest, res.RequestFile)
		assert.Equal(t, rootSubject, res.Certificate.Subject)
		crt := certificate(t, res.CertificateFile)
		require.NoError(t, crt.CheckSignatureFrom(crt))
	})

	t.Run("a root whose certificate file is in the way", func(t *testing.T) {
		review, err := r.ReviewRoot(ctx, &CreateRootRequest{
			CSRProfile: csrProfile(t, trustyRoot),
			KeyLabel:   "second",
			CAConfig:   caConfig(t),
			Profile:    profileRoot,
			Output:     filepath.Join(dir, "second"),
		})
		require.NoError(t, err)
		out := review.Request.Output

		h.onExport = func() {
			appears(out + ExtCertificate)()
			appears(out + ExtRequest)()
		}
		res, err := r.CreateRoot(ctx, review.Request, approved(t, review.Request))
		h.onExport = nil
		require.ErrorIs(t, err, ErrOutputExists)
		assert.ErrorContains(t, err, "its certificate was not written")
		assert.ErrorContains(t, err, "its request was not written")
		require.NotNil(t, res)
		assert.Equal(t, out+ExtKey, res.Key.File)
		assert.Empty(t, res.CertificateFile)
		assert.Empty(t, res.RequestFile)
		assert.Equal(t, rootSubject, res.Certificate.Subject, "the certificate is described all the same")
	})

	t.Run("a request", func(t *testing.T) {
		review, err := r.ReviewCSR(ctx, &CreateCSRRequest{
			CSRProfile: csrProfile(t, trustyL2),
			KeyLabel:   "l2",
			Output:     filepath.Join(dir, "l2"),
		})
		require.NoError(t, err)
		out := review.Request.Output

		h.onExport = appears(out + ExtKey)
		res, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
		h.onExport = nil
		require.ErrorIs(t, err, ErrOutputExists)
		assert.ErrorContains(t, err, "was created, but its file was not written")
		require.NotNil(t, res)
		assert.Empty(t, res.Key.File)
		assert.NotEmpty(t, res.Key.URI)
		assert.Equal(t, out+ExtRequest, res.RequestFile, "the request of the key is written all the same")
		_, err = parseRequest([]byte(text(t, res.RequestFile)))
		require.NoError(t, err)
	})

	t.Run("a request whose file is in the way", func(t *testing.T) {
		review, err := r.ReviewCSR(ctx, &CreateCSRRequest{
			CSRProfile: csrProfile(t, trustyL2),
			KeyLabel:   "l1",
			Output:     filepath.Join(dir, "l1"),
		})
		require.NoError(t, err)
		out := review.Request.Output

		h.onExport = appears(out + ExtRequest)
		res, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
		h.onExport = nil
		require.ErrorIs(t, err, ErrOutputExists)
		assert.ErrorContains(t, err, "was created, but the request was not written")
		require.NotNil(t, res)
		assert.Equal(t, out+ExtKey, res.Key.File, "the reference of the key is kept")
		assert.Empty(t, res.RequestFile)
		assert.NotEmpty(t, res.RequestDigest, "the request is described all the same")
		assert.Equal(t, "in the way", text(t, out+ExtRequest))
	})
}

// TestFolderIsTriedBeforeTheKey takes the right to write away from the
// output folder after the review: nothing is made for files that can not be
// written.
func TestFolderIsTriedBeforeTheKey(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root writes to a folder that is not writable")
	}
	ctx := context.Background()
	h := newHSM()
	r := live(one{p: h})
	closed := func(t *testing.T) string {
		dir := filepath.Join(t.TempDir(), "out")
		require.NoError(t, os.Mkdir(dir, 0o700))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		return dir
	}

	t.Run("a root", func(t *testing.T) {
		dir := closed(t)
		review, err := r.ReviewRoot(ctx, &CreateRootRequest{
			CSRProfile: csrProfile(t, trustyRoot),
			KeyLabel:   "root",
			CAConfig:   caConfig(t),
			Profile:    profileRoot,
			Output:     filepath.Join(dir, "root"),
		})
		require.NoError(t, err)
		require.NoError(t, os.Chmod(dir, 0o500))
		res, err := r.CreateRoot(ctx, review.Request, approved(t, review.Request))
		require.ErrorContains(t, err, "no file can be written to the folder")
		assert.Nil(t, res)
		assert.Zero(t, keyCount(t, r), "no key is made for files that can not be written")
	})

	t.Run("a request", func(t *testing.T) {
		dir := closed(t)
		review, err := r.ReviewCSR(ctx, &CreateCSRRequest{
			CSRProfile: csrProfile(t, trustyL2),
			KeyLabel:   "l2",
			Output:     filepath.Join(dir, "l2"),
		})
		require.NoError(t, err)
		require.NoError(t, os.Chmod(dir, 0o500))
		res, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
		require.ErrorContains(t, err, "no file can be written to the folder")
		assert.Nil(t, res)
		assert.Zero(t, keyCount(t, r))
	})

	t.Run("a signature", func(t *testing.T) {
		f := newReviewFiles(t)
		dir := closed(t)
		req := f.sign(f.request("plain", plainLeaf), "leaf", "leaf")
		req.Output = filepath.Join(dir, "leaf")
		review, err := f.r.ReviewSign(ctx, req)
		require.NoError(t, err)
		require.NoError(t, os.Chmod(dir, 0o500))
		res, err := f.r.SignCSR(ctx, review.Request, approved(t, review.Request))
		require.ErrorContains(t, err, "no file can be written to the folder")
		assert.Nil(t, res, "no certificate is signed that can not be written")
	})
}

// TestTextThatIsNotUTF8 gives requests paths that differ only in bytes JSON
// has no text for: they would have one digest.
func TestTextThatIsNotUTF8(t *testing.T) {
	t.Parallel()
	one := &SignCSRRequest{
		CSR:      "/in/request.csr",
		CACert:   "/ca/ca.pem",
		CAKey:    "/ca/ca.key",
		CAConfig: "/etc/ca.yaml",
		Profile:  "server",
		Output:   "/out/server\xff",
	}
	other := *one
	other.Output = "/out/server\xfe"

	for _, req := range []*SignCSRRequest{one, &other} {
		require.ErrorContains(t, req.Validate(), "is not valid UTF-8")
		assert.Empty(t, Digest(req), "a request that can not be told from another has no digest")
		_, err := Approve(req, ApprovalWord)
		require.ErrorIs(t, err, ErrNotApproved)
	}

	// in every place a request has text
	inputs := &SignCSRRequest{Inputs: map[string]string{"/etc/ca\xff.yaml": "00"}}
	assert.Empty(t, Digest(inputs))
	names := &CreateCSRRequest{
		CSRProfile: "/etc/profile.yaml",
		KeyLabel:   "key",
		SAN:        []string{"a\xffb.example.com"},
		Output:     "/out/key",
	}
	require.ErrorContains(t, names.Validate(), "is not valid UTF-8")
	assert.Empty(t, Digest(names))
	root := &CreateRootRequest{
		Provider:   provider.Ref{Model: "h\xffsm"},
		CSRProfile: "/etc/profile.yaml",
		KeyLabel:   "key",
		CAConfig:   "/etc/ca.yaml",
		Profile:    "root",
		Output:     "/out/key",
	}
	require.ErrorContains(t, root.Validate(), "is not valid UTF-8")
	assert.Empty(t, Digest(root))

	// text that is UTF-8 has a digest, whatever it is
	other.Output = "/out/сервер"
	require.NoError(t, other.Validate())
	assert.NotEmpty(t, Digest(&other))
}

// blind is a provider whose keys do not say whether a public key is
// theirs.
type blind struct {
	*hsm
}

func (b blind) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	key, err := b.hsm.GetKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	return unseen{Signer: key.(crypto.Signer)}, nil
}

// unseen is a key with a public key that can not be compared.
type unseen struct {
	crypto.Signer
}

func (unseen) Public() crypto.PublicKey { return struct{}{} }

// TestKeyOfTheCAIsChecked gives a signature key files that are no key of
// the certificate, or none at all.
func TestKeyOfTheCAIsChecked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHSM()
	r := live(one{p: h})
	dir := t.TempDir()
	ca := root(t, r, dir)
	request := func(t *testing.T, r *Runner, key string) error {
		t.Helper()
		_, err := r.ReviewSign(ctx, &SignCSRRequest{
			CSR:      ca + ExtRequest,
			CACert:   ca + ExtCertificate,
			CAKey:    key,
			CAConfig: caConfig(t),
			Profile:  profileL1,
			Output:   filepath.Join(dir, "l1"),
		})
		return err
	}
	require.NoError(t, request(t, r, ca+ExtKey))

	t.Run("a key that can not be compared is not taken for it", func(t *testing.T) {
		t.Parallel()
		err := request(t, live(one{p: blind{hsm: h}}), ca+ExtKey)
		require.ErrorIs(t, err, ErrKeyMismatch)
	})

	t.Run("a file that starts as a reference is not quoted", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "odd.key")
		require.NoError(t, os.WriteFile(path, []byte("pkcs11:"+kept+"\n"+kept), 0o600))
		err := request(t, r, path)
		require.ErrorContains(t, err, "odd.key has a key URI that can not be used")
		assert.NotContains(t, err.Error(), kept)
	})
}

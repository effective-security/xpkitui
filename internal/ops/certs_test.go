package ops

import (
	"context"
	"crypto/x509"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
)

// The files of the development hierarchy of trustyca (testdata/trustyca).
const (
	trustyRoot   = "trustyca_root"
	trustyL1     = "trustyca_l1_ca"
	trustyL2     = "trustyca_l2_ca"
	trustyServer = "trustyca_server"

	profileRoot   = "ROOT"
	profileL1     = "L1_CA"
	profileL2     = "L2_CA"
	profileServer = "server"

	rootSubject = "C=US, L=WA, O=trusty.com, CN=Test Trusty Root CA"
)

// trusty returns the path of a file of the development hierarchy.
func trusty(t *testing.T, name string) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("testdata", "trustyca", name))
	require.NoError(t, err)
	return path
}

// caConfig returns the CA configuration of the development hierarchy.
func caConfig(t *testing.T) string {
	t.Helper()
	return trusty(t, "ca-config.bootstrap.yaml")
}

// csrProfile returns a CSR profile of the development hierarchy.
func csrProfile(t *testing.T, name string) string {
	t.Helper()
	return trusty(t, filepath.Join("csr_profile", name+".yaml"))
}

// live returns a runner whose clock is the clock of the library, which
// dates a certificate with time.Now: a review that compares a certificate
// with the time needs it.
func live(providers Providers) *Runner {
	return New(providers, Options{Now: time.Now})
}

// approved returns the approval of a request.
func approved(t *testing.T, req Signing) Approval {
	t.Helper()
	a, err := Approve(req, ApprovalWord)
	require.NoError(t, err)
	return a
}

// mode returns the permissions of a file.
func mode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	stat, err := os.Stat(path)
	require.NoError(t, err)
	return stat.Mode().Perm()
}

// text returns the content of a file.
func text(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}

// certificate returns the certificate of a file.
func certificate(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	crt, err := certutil.ParseFromPEM([]byte(text(t, path)))
	require.NoError(t, err)
	return crt
}

// keyCount returns the number of keys of the session.
func keyCount(t *testing.T, r *Runner) int {
	t.Helper()
	res, err := r.ListKeys(context.Background(), &ListKeysRequest{AllTypes: true})
	require.NoError(t, err)
	return len(res.Keys)
}

// files returns the names of the files of a folder.
func files(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	return names
}

// root makes the root of the development hierarchy under dir and returns
// the prefix of its files.
func root(t *testing.T, r *Runner, dir string) string {
	t.Helper()
	ctx := context.Background()
	review, err := r.ReviewRoot(ctx, &CreateRootRequest{
		CSRProfile: csrProfile(t, trustyRoot),
		KeyLabel:   "root",
		CAConfig:   caConfig(t),
		Profile:    profileRoot,
		Output:     filepath.Join(dir, "root_ca"),
	})
	require.NoError(t, err)
	_, err = r.CreateRoot(ctx, review.Request, approved(t, review.Request))
	require.NoError(t, err)
	return review.Request.Output
}

// issue makes a key and its request from a profile, signs the request
// with the CA of the prefix ca, and returns the prefix of the new files.
func issue(t *testing.T, r *Runner, dir, name, csrName, profile, ca string) (string, *SignCSRResult) {
	t.Helper()
	ctx := context.Background()
	out := filepath.Join(dir, name)
	created, err := r.ReviewCSR(ctx, &CreateCSRRequest{
		CSRProfile: csrProfile(t, csrName),
		KeyLabel:   name,
		Output:     out,
	})
	require.NoError(t, err)
	_, err = r.CreateCSR(ctx, created.Request, approved(t, created.Request))
	require.NoError(t, err)

	signed, err := r.ReviewSign(ctx, &SignCSRRequest{
		CSR:      out + ExtRequest,
		CACert:   ca + ExtCertificate,
		CAKey:    ca + ExtKey,
		CAConfig: caConfig(t),
		Profile:  profile,
		Output:   out,
	})
	require.NoError(t, err)
	res, err := r.SignCSR(ctx, signed.Request, approved(t, signed.Request))
	require.NoError(t, err)
	agrees(t, signed, certificate(t, res.CertificateFile))
	return out, res
}

func TestApprove(t *testing.T) {
	t.Parallel()
	req := &SignCSRRequest{CSR: "a.csr", Profile: "server"}

	for _, word := range []string{"approve", "APPROVE", "Approve"} {
		a, err := Approve(req, word)
		require.NoError(t, err, word)
		assert.Equal(t, Digest(req), a.Digest())
		assert.Len(t, a.Digest(), 64)
	}
	for _, word := range []string{"", "y", "yes", "approved", " approve", "approve ", "approve\n", "\u0430pprove"} {
		a, err := Approve(req, word)
		require.ErrorIs(t, err, ErrNotApproved, "%q", word)
		assert.Empty(t, a.Digest())
		assert.ErrorIs(t, a.spend(req), ErrNotApproved)
	}

	t.Run("no request", func(t *testing.T) {
		_, err := Approve(nil, ApprovalWord)
		require.ErrorIs(t, err, ErrNotApproved)
		for _, none := range []Signing{(*CreateCSRRequest)(nil), (*CreateRootRequest)(nil), (*SignCSRRequest)(nil)} {
			assert.Empty(t, Digest(none))
			_, err := Approve(none, ApprovalWord)
			require.ErrorIs(t, err, ErrNotApproved)
		}
	})

	t.Run("one approval is one call", func(t *testing.T) {
		a := approved(t, req)
		copied := a
		require.NoError(t, a.spend(req))
		require.ErrorIs(t, a.spend(req), ErrNotApproved)
		require.ErrorIs(t, copied.spend(req), ErrNotApproved, "a copy is the same approval")
		assert.ErrorContains(t, copied.spend(req), "used already")
	})

	t.Run("the approval is of the request as it was", func(t *testing.T) {
		a := approved(t, req)
		changed := *req
		changed.Profile = "ROOT"
		err := a.spend(&changed)
		require.ErrorIs(t, err, ErrNotApproved)
		assert.ErrorContains(t, err, "another request")
		require.NoError(t, a.spend(req), "a refused call does not use the approval up")
	})

	t.Run("the zero value approves nothing", func(t *testing.T) {
		assert.ErrorIs(t, Approval{}.spend(req), ErrNotApproved)
	})
}

// Every parameter of a request is in its digest, and two operations with
// the same parameters have different digests.
func TestDigest(t *testing.T) {
	t.Parallel()
	csrReq := CreateCSRRequest{CSRProfile: "p.yaml", KeyLabel: "k", Output: "out", Label: "k", Inputs: map[string]string{"p.yaml": "00"}}
	rootReq := CreateRootRequest{CSRProfile: "p.yaml", KeyLabel: "k", Output: "out", Label: "k", Inputs: map[string]string{"p.yaml": "00"}}
	assert.NotEqual(t, Digest(&csrReq), Digest(&rootReq))

	same := csrReq
	assert.Equal(t, Digest(&csrReq), Digest(&same))

	csrChanges := map[string]func(*CreateCSRRequest){
		"provider": func(r *CreateCSRRequest) { r.Provider = provider.Ref{Manufacturer: "Acme"} },
		"plain":    func(r *CreateCSRRequest) { r.Plain = true },
		"profile":  func(r *CreateCSRRequest) { r.CSRProfile = "q.yaml" },
		"keyLabel": func(r *CreateCSRRequest) { r.KeyLabel = "k*" },
		"san":      func(r *CreateCSRRequest) { r.SAN = []string{"localhost"} },
		"output":   func(r *CreateCSRRequest) { r.Output = "other" },
		"force":    func(r *CreateCSRRequest) { r.Force = true },
		"label":    func(r *CreateCSRRequest) { r.Label = "k2" },
		"inputs":   func(r *CreateCSRRequest) { r.Inputs = map[string]string{"p.yaml": "01"} },
	}
	for name, change := range csrChanges {
		changed := csrReq
		change(&changed)
		assert.NotEqual(t, Digest(&csrReq), Digest(&changed), name)
	}

	rootChanges := map[string]func(*CreateRootRequest){
		"config":  func(r *CreateRootRequest) { r.CAConfig = "ca.yaml" },
		"profile": func(r *CreateRootRequest) { r.Profile = "ROOT" },
		"info":    func(r *CreateRootRequest) { r.PemInfo = true },
		"label":   func(r *CreateRootRequest) { r.Label = "k2" },
	}
	for name, change := range rootChanges {
		changed := rootReq
		change(&changed)
		assert.NotEqual(t, Digest(&rootReq), Digest(&changed), name)
	}

	signReq := SignCSRRequest{CSR: "a.csr", CACert: "ca.pem", CAKey: "ca.key", CAConfig: "ca.yaml", Profile: "server", Output: "out"}
	signChanges := map[string]func(*SignCSRRequest){
		"csr":     func(r *SignCSRRequest) { r.CSR = "b.csr" },
		"cert":    func(r *SignCSRRequest) { r.CACert = "other.pem" },
		"key":     func(r *SignCSRRequest) { r.CAKey = "other.key" },
		"config":  func(r *SignCSRRequest) { r.CAConfig = "other.yaml" },
		"profile": func(r *SignCSRRequest) { r.Profile = "ROOT" },
		"san":     func(r *SignCSRRequest) { r.SAN = []string{"localhost"} },
		"aia":     func(r *SignCSRRequest) { r.AiaURL = "http://ca/issuer" },
		"ocsp":    func(r *SignCSRRequest) { r.OcspURL = "http://ca/ocsp" },
		"crl":     func(r *SignCSRRequest) { r.CrlURL = "http://ca/crl" },
		"info":    func(r *SignCSRRequest) { r.PemInfo = true },
		"output":  func(r *SignCSRRequest) { r.Output = "other" },
		"force":   func(r *SignCSRRequest) { r.Force = true },
		"inputs":  func(r *SignCSRRequest) { r.Inputs = map[string]string{"a.csr": "00"} },
	}
	for name, change := range signChanges {
		changed := signReq
		change(&changed)
		assert.NotEqual(t, Digest(&signReq), Digest(&changed), name)
	}
}

// A function that signs returns ErrNotApproved without an approval, with
// the approval of another request, and with an approval that was used. No
// key is made and no file is written.
func TestNotApproved(t *testing.T) {
	t.Parallel()
	r, _ := memory(t)
	ctx := context.Background()
	dir := t.TempDir()
	ca := root(t, r, dir)
	keys, written := keyCount(t, r), files(t, dir)

	csrReview, err := r.ReviewCSR(ctx, &CreateCSRRequest{
		CSRProfile: csrProfile(t, trustyL1),
		KeyLabel:   "l1",
		Output:     filepath.Join(dir, "l1"),
	})
	require.NoError(t, err)
	rootReview, err := r.ReviewRoot(ctx, &CreateRootRequest{
		CSRProfile: csrProfile(t, trustyRoot),
		KeyLabel:   "second",
		CAConfig:   caConfig(t),
		Profile:    profileRoot,
		Output:     filepath.Join(dir, "second"),
	})
	require.NoError(t, err)
	// a request to sign: the one the root made for itself
	signReview, err := r.ReviewSign(ctx, &SignCSRRequest{
		CSR:      ca + ExtRequest,
		CACert:   ca + ExtCertificate,
		CAKey:    ca + ExtKey,
		CAConfig: caConfig(t),
		Profile:  profileL1,
		Output:   filepath.Join(dir, "signed"),
	})
	require.NoError(t, err)

	calls := map[string]func(Approval) error{
		"CreateCSR": func(a Approval) error {
			_, err := r.CreateCSR(ctx, csrReview.Request, a)
			return err
		},
		"CreateRoot": func(a Approval) error {
			_, err := r.CreateRoot(ctx, rootReview.Request, a)
			return err
		},
		"SignCSR": func(a Approval) error {
			_, err := r.SignCSR(ctx, signReview.Request, a)
			return err
		},
	}
	own := map[string]Signing{
		"CreateCSR":  csrReview.Request,
		"CreateRoot": rootReview.Request,
		"SignCSR":    signReview.Request,
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, call(Approval{}), ErrNotApproved, "no approval")
			for other, req := range own {
				if other != name {
					require.ErrorIs(t, call(approved(t, req)), ErrNotApproved, "the approval of %s", other)
				}
			}
			_, err := Approve(own[name], "yes")
			require.ErrorIs(t, err, ErrNotApproved)

			spent := approved(t, own[name])
			require.NoError(t, spent.spend(own[name]))
			require.ErrorIs(t, call(spent), ErrNotApproved, "an approval that was used")
		})
	}
	assert.Equal(t, keys, keyCount(t, r), "no key was made")
	assert.Equal(t, written, files(t, dir), "no file was written")

	t.Run("a second call needs a second approval", func(t *testing.T) {
		a := approved(t, signReview.Request)
		_, err := r.SignCSR(ctx, signReview.Request, a)
		require.NoError(t, err)
		_, err = r.SignCSR(ctx, signReview.Request, a)
		require.ErrorIs(t, err, ErrNotApproved)
	})

	t.Run("a request that changed after the approval", func(t *testing.T) {
		a := approved(t, csrReview.Request)
		changed := *csrReview.Request
		changed.Label = "another"
		_, err := r.CreateCSR(ctx, &changed, a)
		require.ErrorIs(t, err, ErrNotApproved)
	})
}

// The development hierarchy of trustyca is made on the in-memory provider
// from its files: the root in one step, and a request and a signature for
// each certificate below it.
func TestTrustyCAHierarchy(t *testing.T) {
	t.Parallel()
	r, _ := memory(t)
	ctx := context.Background()
	dir := t.TempDir()

	review, err := r.ReviewRoot(ctx, &CreateRootRequest{
		CSRProfile: csrProfile(t, trustyRoot),
		KeyLabel:   "root" + LabelSuffix,
		CAConfig:   caConfig(t),
		Profile:    profileRoot,
		PemInfo:    true,
		Output:     filepath.Join(dir, "root_ca"),
	})
	require.NoError(t, err)
	shown := previewed(t, review.Preview)
	assert.Equal(t, rootSubject, review.Preview.Certificate.Subject)
	assert.Equal(t, rootSubject, review.Preview.Certificate.Issuer)
	assert.True(t, review.Preview.Certificate.CA)
	assert.Equal(t, -1, review.Preview.Certificate.MaxPathLen)
	assert.Regexp(t, `^root_20261208120405_[0-9a-f]{8}$`, review.Key.Label)
	assert.Equal(t, review.Key.Label, review.Request.Label)
	assert.Equal(t, "ML-DSA", review.Key.Algo)
	assert.Equal(t, 65, review.Key.Size)
	assert.True(t, review.Key.Plain, "the in-memory provider keeps no key")
	assert.Equal(t, filepath.Join(dir, "root_ca.key"), review.Key.File)
	assert.Equal(t, []string{plainCAWarning}, review.Warnings)
	assert.Equal(t, ProfileInfo{
		Name: profileRoot,
		CA:   true,
	}, review.Profile)
	// the library dates a certificate with the clock of the machine
	assert.WithinDuration(t, time.Now().Add(-30*time.Minute), review.Preview.Certificate.NotBefore, 2*time.Minute)
	assert.Equal(t, review.Preview.Certificate.NotBefore.Add(43800*time.Hour), review.Preview.Certificate.NotAfter)
	assert.Equal(t, []string{
		filepath.Join(dir, "root_ca.key"),
		filepath.Join(dir, "root_ca.csr"),
		filepath.Join(dir, "root_ca.pem"),
	}, review.Writes)
	assert.Equal(t, Digest(review.Request), review.Digest)
	assert.Len(t, review.Request.Inputs, 2, "the profile and the configuration")
	assert.Empty(t, files(t, dir), "a review creates nothing")

	made, err := r.CreateRoot(ctx, review.Request, approved(t, review.Request))
	require.NoError(t, err)
	assert.Equal(t, review.Key.Label, made.Key.Label)
	assert.True(t, made.Key.Plain)
	assert.Empty(t, made.Key.URI)
	assert.Equal(t, rootSubject, made.Certificate.Subject)
	assert.Equal(t, rootSubject, made.Certificate.Issuer)
	assert.True(t, made.Certificate.CA)
	assert.Equal(t, -1, made.Certificate.MaxPathLen)
	assert.Empty(t, made.Certificate.Names)
	assert.NotEmpty(t, made.Certificate.Serial)
	assert.NotEmpty(t, made.Certificate.SKID)
	assert.Empty(t, made.Certificate.IKID, "a root names no issuer key")

	ca := review.Request.Output
	assert.Equal(t, fs.FileMode(0o600), mode(t, ca+ExtKey))
	assert.Equal(t, fs.FileMode(0o644), mode(t, ca+ExtCertificate))
	assert.Equal(t, fs.FileMode(0o644), mode(t, ca+ExtRequest))
	assert.Contains(t, text(t, ca+ExtKey), privatePEM)
	assert.Contains(t, text(t, ca+ExtRequest), "-----BEGIN CERTIFICATE REQUEST-----")
	pemText := text(t, ca+ExtCertificate)
	assert.True(t, strings.HasPrefix(pemText, "#   Issuer: "+rootSubject+"\n#   Subject: "+rootSubject+"\n"), pemText)
	assert.NotContains(t, pemText, privatePEM)
	rootCrt := certificate(t, ca+ExtCertificate)
	samePreview(t, "root", rootCrt, shown)
	require.NoError(t, rootCrt.CheckSignatureFrom(rootCrt))
	assert.Equal(t, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, rootCrt.KeyUsage)

	l1, l1Res := issue(t, r, dir, "l1_ca", trustyL1, profileL1, ca)
	assert.Equal(t, "C=US, L=WA, O=Tbilicode, CN=Test Trusty Level 1 CA", l1Res.Certificate.Subject)
	assert.Equal(t, rootSubject, l1Res.Certificate.Issuer)
	assert.Equal(t, made.Certificate.SKID, l1Res.Certificate.IKID)
	assert.True(t, l1Res.Certificate.CA)
	assert.Equal(t, 1, l1Res.Certificate.MaxPathLen)
	assert.True(t, l1Res.PlainIssuer)

	l2, l2Res := issue(t, r, dir, "l2_ca", trustyL2, profileL2, l1)
	assert.True(t, l2Res.Certificate.CA)
	assert.Equal(t, 0, l2Res.Certificate.MaxPathLen)

	server, serverRes := issue(t, r, dir, "server", trustyServer, profileServer, l2)
	assert.False(t, serverRes.Certificate.CA)
	assert.Equal(t, []string{"localhost", "127.0.0.1"}, serverRes.Certificate.Names)
	assert.Equal(t, "C=US, L=WA, O=Tbilicode, CN=localhost", serverRes.Certificate.Subject)
	assert.Equal(t, fs.FileMode(0o600), mode(t, server+ExtKey))
	assert.Equal(t, fs.FileMode(0o644), mode(t, server+ExtCertificate))
	assert.Equal(t, server+ExtCertificate, serverRes.CertificateFile)

	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(rootCrt)
	intermediates.AddCert(certificate(t, l1+ExtCertificate))
	intermediates.AddCert(certificate(t, l2+ExtCertificate))
	chains, err := certificate(t, server+ExtCertificate).Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       "localhost",
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	require.NoError(t, err)
	require.Len(t, chains, 1)
	assert.Len(t, chains[0], 4, "server, level 2, level 1, root")

	// no private key is in a result
	for _, res := range []any{made, l1Res, l2Res, serverRes} {
		assert.NotContains(t, fmt.Sprintf("%+v", res), privatePEM)
	}
}

// The profiles of trustyca as they are in its repository name the parts
// of the subject in capitals. The strict decoding of xpki refuses them,
// and no key is made.
func TestProfileOfTrustyCAIsRefused(t *testing.T) {
	t.Parallel()
	r, _ := memory(t)
	ctx := context.Background()
	dir := t.TempDir()

	_, err := r.ReviewRoot(ctx, &CreateRootRequest{
		CSRProfile: csrProfile(t, "original_root"),
		KeyLabel:   "root",
		CAConfig:   caConfig(t),
		Profile:    profileRoot,
		Output:     filepath.Join(dir, "root_ca"),
	})
	require.ErrorContains(t, err, "invalid CSR profile")
	// the line of the first key in capitals, below the comment of the file
	assert.ErrorContains(t, err, "line 5")
	assert.ErrorContains(t, err, "field C not found")

	_, err = r.ReviewCSR(ctx, &CreateCSRRequest{
		CSRProfile: csrProfile(t, "original_root"),
		KeyLabel:   "root",
		Output:     filepath.Join(dir, "root_ca"),
	})
	require.ErrorContains(t, err, "invalid CSR profile")
	assert.Zero(t, keyCount(t, r))
	assert.Empty(t, files(t, dir))
}

func TestReviewCSR(t *testing.T) {
	t.Parallel()
	r, _ := memory(t)
	ctx := context.Background()
	dir := t.TempDir()
	req := &CreateCSRRequest{
		CSRProfile: csrProfile(t, trustyServer),
		KeyLabel:   "tls" + LabelSuffix,
		Output:     filepath.Join(dir, "tls"),
	}

	review, err := r.ReviewCSR(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, "C=US, L=WA, O=Tbilicode, CN=localhost", review.Subject)
	assert.Equal(t, []string{"localhost", "127.0.0.1"}, review.Names)
	assert.Regexp(t, `^tls_20261208120405_[0-9a-f]{8}$`, review.Key.Label)
	assert.Equal(t, NewKey{
		Provider: provider.Ref{Manufacturer: "inmem"},
		Plain:    true,
		Label:    review.Key.Label,
		Algo:     "ML-DSA",
		Size:     44,
		File:     filepath.Join(dir, "tls.key"),
	}, review.Key)
	assert.Equal(t, []string{filepath.Join(dir, "tls.key"), filepath.Join(dir, "tls.csr")}, review.Writes)
	assert.Empty(t, req.Label, "the request of the caller is not changed")
	assert.Nil(t, req.Inputs)
	assert.Equal(t, map[string]string{
		req.CSRProfile: sha256Hex([]byte(text(t, req.CSRProfile))),
	}, review.Request.Inputs)

	t.Run("two reviews are two labels", func(t *testing.T) {
		second, err := r.ReviewCSR(ctx, req)
		require.NoError(t, err)
		assert.NotEqual(t, review.Key.Label, second.Key.Label)
		assert.NotEqual(t, review.Digest, second.Digest)
	})

	t.Run("names of the request replace those of the profile", func(t *testing.T) {
		named := *req
		named.SAN = []string{"ca.example.com", "ops@example.com"}
		review, err := r.ReviewCSR(ctx, &named)
		require.NoError(t, err)
		assert.Equal(t, named.SAN, review.Names)

		res, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
		require.NoError(t, err)
		assert.Equal(t, named.SAN, res.Names)
		parsed, err := parseRequest([]byte(text(t, res.RequestFile)))
		require.NoError(t, err)
		assert.Equal(t, []string{"ca.example.com"}, parsed.DNSNames)
		assert.Equal(t, []string{"ops@example.com"}, parsed.EmailAddresses)
		assert.Equal(t, sha256Hex(parsed.Raw), res.RequestDigest)
		assert.Equal(t, review.Key.Label, res.Key.Label)
		assert.NotEmpty(t, res.Key.KeyID)
		assert.True(t, res.Key.Plain)
		assert.Equal(t, filepath.Join(dir, "tls.key"), res.Key.File)
	})

	t.Run("a file that exists", func(t *testing.T) {
		_, err := r.ReviewCSR(ctx, req)
		require.ErrorIs(t, err, ErrOutputExists)
		forced := *req
		forced.Force = true
		review, err := r.ReviewCSR(ctx, &forced)
		require.NoError(t, err)
		require.NoError(t, os.Chmod(forced.Output+ExtKey, 0o644))
		_, err = r.CreateCSR(ctx, review.Request, approved(t, review.Request))
		require.NoError(t, err)
		assert.Equal(t, fs.FileMode(0o600), mode(t, forced.Output+ExtKey), "the file of the key gets its mode again")
	})

	t.Run("profile", func(t *testing.T) {
		cases := map[string]struct {
			content string
			want    string
		}{
			"empty":         {"", "invalid CSR profile"},
			"unknown key":   {"common_name: a\nkee:\n  algo: RSA\n", "field kee not found"},
			"no subject":    {"key:\n  algo: ECDSA\n  size: 256\n", "has no subject"},
			"no key":        {"common_name: a\nkey: null\n", "has no key"},
			"bad algorithm": {"common_name: a\nkey:\n  algo: DSA\n  size: 1024\n", "invalid algorithm"},
			"bad size":      {"common_name: a\nkey:\n  algo: ECDSA\n  size: 100\n", "ECDSA"},
			"bad name":      {"common_name: a\nsan:\n  - \"bad name\"\n", "bad name"},
			"control label": {"common_name: a\nkey:\n  label: \"a\\tb\"\n  algo: ECDSA\n  size: 256\n", "control character"},
		}
		for name, tc := range cases {
			path := filepath.Join(t.TempDir(), "profile.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.content), 0o600))
			_, err := r.ReviewCSR(ctx, &CreateCSRRequest{CSRProfile: path, KeyLabel: "k", Output: filepath.Join(dir, "p")})
			require.ErrorContains(t, err, tc.want, name)
		}

		_, err := r.ReviewCSR(ctx, &CreateCSRRequest{CSRProfile: filepath.Join(dir, "missing.yaml"), KeyLabel: "k", Output: filepath.Join(dir, "p")})
		require.ErrorIs(t, err, fs.ErrNotExist)
		_, err = r.ReviewCSR(ctx, &CreateCSRRequest{CSRProfile: dir, KeyLabel: "k", Output: filepath.Join(dir, "p")})
		require.ErrorContains(t, err, "is not a file")
	})

	t.Run("the label of the profile is the label of the key", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "profile.json")
		require.NoError(t, os.WriteFile(path, []byte(`{"common_name":"labelled","key":{"label":"from_profile","algo":"RSA","size":2048}}`), 0o600))
		review, err := r.ReviewCSR(ctx, &CreateCSRRequest{CSRProfile: path, KeyLabel: "typed*", Output: filepath.Join(dir, "labelled")})
		require.NoError(t, err)
		assert.Equal(t, "from_profile", review.Key.Label)
		assert.Equal(t, "RSA", review.Key.Algo)
		res, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
		require.NoError(t, err)
		assert.Equal(t, "from_profile", res.Key.Label)
		assert.Equal(t, "CN=labelled", res.Subject)
	})

	t.Run("a profile without a key gets the key of hsm-tool", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "profile.yaml")
		require.NoError(t, os.WriteFile(path, []byte("common_name: plain\n"), 0o600))
		review, err := r.ReviewCSR(ctx, &CreateCSRRequest{CSRProfile: path, KeyLabel: "k", Plain: true, Output: filepath.Join(dir, "defaults")})
		require.NoError(t, err)
		assert.Equal(t, "ECDSA", review.Key.Algo)
		assert.Equal(t, 256, review.Key.Size)
		assert.True(t, review.Key.Plain)
		assert.Equal(t, provider.Ref{}, review.Key.Provider)
		before := keyCount(t, r)
		res, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
		require.NoError(t, err)
		assert.True(t, res.Key.Plain)
		assert.Contains(t, text(t, res.Key.File), "EC "+privatePEM)
		assert.Equal(t, before, keyCount(t, r), "a key in plain is not a key of the session")
		assert.Empty(t, res.Key.KeyID, "and has no ID in it")
	})

	t.Run("no provider", func(t *testing.T) {
		_, err := New(one{err: provider.ErrNoSession}, Options{}).ReviewCSR(ctx, req)
		assert.ErrorIs(t, err, provider.ErrNoSession)
	})
}

// What is signed is what was reviewed: a file that changed, and a request
// that no review made, are refused before a key is made.
func TestInputsArePinned(t *testing.T) {
	t.Parallel()
	r, _ := memory(t)
	ctx := context.Background()
	dir := t.TempDir()
	ca := root(t, r, dir)
	keys := keyCount(t, r)

	copyOf := func(src string) string {
		path := filepath.Join(t.TempDir(), filepath.Base(src))
		require.NoError(t, os.WriteFile(path, []byte(text(t, src)), 0o600))
		return path
	}

	t.Run("profile", func(t *testing.T) {
		profile := copyOf(csrProfile(t, trustyL1))
		review, err := r.ReviewCSR(ctx, &CreateCSRRequest{CSRProfile: profile, KeyLabel: "k", Output: filepath.Join(dir, "changed")})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(profile, []byte("common_name: Evil CA\n"), 0o600))
		_, err = r.CreateCSR(ctx, review.Request, approved(t, review.Request))
		require.ErrorIs(t, err, ErrInputChanged)
		assert.ErrorContains(t, err, profile)
	})

	t.Run("configuration of a root", func(t *testing.T) {
		cfg := copyOf(caConfig(t))
		review, err := r.ReviewRoot(ctx, &CreateRootRequest{
			CSRProfile: csrProfile(t, trustyRoot), KeyLabel: "k", CAConfig: cfg, Profile: profileRoot, Output: filepath.Join(dir, "root2"),
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(cfg, []byte(strings.ReplaceAll(text(t, cfg), "43800h", "438000h")), 0o600))
		_, err = r.CreateRoot(ctx, review.Request, approved(t, review.Request))
		require.ErrorIs(t, err, ErrInputChanged)
	})

	t.Run("request, certificate, key and configuration of a signature", func(t *testing.T) {
		for _, changed := range []string{"csr", "cert", "key", "config"} {
			req := &SignCSRRequest{
				CSR:      copyOf(ca + ExtRequest),
				CACert:   copyOf(ca + ExtCertificate),
				CAKey:    copyOf(ca + ExtKey),
				CAConfig: copyOf(caConfig(t)),
				Profile:  profileL1,
				Output:   filepath.Join(dir, "pinned_"+changed),
			}
			review, err := r.ReviewSign(ctx, req)
			require.NoError(t, err)
			assert.Len(t, review.Request.Inputs, 4)
			path := map[string]string{"csr": req.CSR, "cert": req.CACert, "key": req.CAKey, "config": req.CAConfig}[changed]
			require.NoError(t, os.WriteFile(path, []byte(text(t, path)+"\n"), 0o600))
			_, err = r.SignCSR(ctx, review.Request, approved(t, review.Request))
			require.ErrorIs(t, err, ErrInputChanged, changed)
			assert.ErrorContains(t, err, path)
		}
	})

	t.Run("a request that was not reviewed", func(t *testing.T) {
		csrReq := &CreateCSRRequest{CSRProfile: csrProfile(t, trustyL1), KeyLabel: "k", Output: filepath.Join(dir, "unseen")}
		_, err := r.CreateCSR(ctx, csrReq, approved(t, csrReq))
		require.ErrorIs(t, err, ErrNotReviewed)

		csrReq.Label = "k"
		_, err = r.CreateCSR(ctx, csrReq, approved(t, csrReq))
		require.ErrorIs(t, err, ErrNotReviewed, "no digest of the profile")

		rootReq := &CreateRootRequest{
			CSRProfile: csrProfile(t, trustyRoot), KeyLabel: "k", CAConfig: caConfig(t), Profile: profileRoot, Output: filepath.Join(dir, "unseen"),
			Label: "k", Inputs: map[string]string{csrProfile(t, trustyRoot): sha256Hex([]byte(text(t, csrProfile(t, trustyRoot))))},
		}
		_, err = r.CreateRoot(ctx, rootReq, approved(t, rootReq))
		require.ErrorIs(t, err, ErrNotReviewed, "no digest of the configuration")

		signReq := &SignCSRRequest{
			CSR: ca + ExtRequest, CACert: ca + ExtCertificate, CAKey: ca + ExtKey, CAConfig: caConfig(t), Profile: profileL1,
			Output: filepath.Join(dir, "unseen"),
		}
		_, err = r.SignCSR(ctx, signReq, approved(t, signReq))
		require.ErrorIs(t, err, ErrNotReviewed)
	})

	t.Run("a label that is not the label of the profile", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "profile.yaml")
		require.NoError(t, os.WriteFile(path, []byte("common_name: a\nkey:\n  label: fixed\n  algo: ECDSA\n  size: 256\n"), 0o600))
		review, err := r.ReviewCSR(ctx, &CreateCSRRequest{CSRProfile: path, KeyLabel: "k", Output: filepath.Join(dir, "relabelled")})
		require.NoError(t, err)
		review.Request.Label = "other"
		_, err = r.CreateCSR(ctx, review.Request, approved(t, review.Request))
		require.ErrorIs(t, err, ErrNotReviewed)
	})

	assert.Equal(t, keys, keyCount(t, r), "no key was made")
}

func TestReviewRoot(t *testing.T) {
	t.Parallel()
	r, _ := memory(t)
	ctx := context.Background()
	dir := t.TempDir()
	req := CreateRootRequest{
		CSRProfile: csrProfile(t, trustyRoot),
		KeyLabel:   "root",
		CAConfig:   caConfig(t),
		Profile:    profileRoot,
		Output:     filepath.Join(dir, "root_ca"),
	}

	t.Run("a profile that is not of a CA", func(t *testing.T) {
		leaf := req
		leaf.Profile = profileServer
		_, err := r.ReviewRoot(ctx, &leaf)
		require.ErrorContains(t, err, `profile "server" is not the profile of a CA`)
	})

	t.Run("a profile the configuration does not have", func(t *testing.T) {
		unknown := req
		unknown.Profile = "root"
		_, err := r.ReviewRoot(ctx, &unknown)
		require.ErrorContains(t, err, `no profile "root"; it has: L1_CA, L2_CA, ROOT, client, default, peer, server`)
	})

	t.Run("a configuration that is not one", func(t *testing.T) {
		bad := req
		bad.CAConfig = csrProfile(t, trustyRoot)
		_, err := r.ReviewRoot(ctx, &bad)
		require.ErrorContains(t, err, "CA configuration")
		bad.CAConfig = filepath.Join(dir, "missing.yaml")
		_, err = r.ReviewRoot(ctx, &bad)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	t.Run("a file that exists", func(t *testing.T) {
		require.NoError(t, os.WriteFile(req.Output+ExtCertificate, []byte("old"), 0o600))
		_, err := r.ReviewRoot(ctx, &req)
		require.ErrorIs(t, err, ErrOutputExists)
		assert.ErrorContains(t, err, "root_ca.pem")
		assert.Zero(t, keyCount(t, r))

		forced := req
		forced.Force = true
		review, err := r.ReviewRoot(ctx, &forced)
		require.NoError(t, err)
		res, err := r.CreateRoot(ctx, review.Request, approved(t, review.Request))
		require.NoError(t, err)
		assert.Equal(t, fs.FileMode(0o644), mode(t, res.CertificateFile))
		assert.Contains(t, text(t, res.CertificateFile), "-----BEGIN CERTIFICATE-----")
		assert.False(t, strings.HasPrefix(text(t, res.CertificateFile), "#"), "no comments unless asked for")
	})

	t.Run("in a file, in plain", func(t *testing.T) {
		plain := req
		plain.Plain = true
		plain.Output = filepath.Join(dir, "plain_root")
		review, err := r.ReviewRoot(ctx, &plain)
		require.NoError(t, err)
		assert.Equal(t, provider.Ref{}, review.Key.Provider)
		before := keyCount(t, r)
		res, err := r.CreateRoot(ctx, review.Request, approved(t, review.Request))
		require.NoError(t, err)
		assert.True(t, res.Key.Plain)
		assert.Equal(t, before, keyCount(t, r))
	})
}

// A provider that keeps its keys gives their URI: the file of the key has
// the reference, and a signature finds the key through it.
func TestCertificatesInAProvider(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHSM()
	r := live(one{p: h})
	dir := t.TempDir()

	review, err := r.ReviewRoot(ctx, &CreateRootRequest{
		CSRProfile: csrProfile(t, trustyRoot),
		KeyLabel:   "root",
		CAConfig:   caConfig(t),
		Profile:    profileRoot,
		Output:     filepath.Join(dir, "root_ca"),
	})
	require.NoError(t, err)
	assert.False(t, review.Key.Plain)
	assert.Empty(t, review.Warnings)
	assert.Equal(t, provider.Ref{Manufacturer: "Acme", Model: "hsm"}, review.Key.Provider)

	made, err := r.CreateRoot(ctx, review.Request, approved(t, review.Request))
	require.NoError(t, err)
	assert.False(t, made.Key.Plain)
	assert.NotEmpty(t, made.Key.KeyID)
	assert.Equal(t, hsmURI(made.Key.KeyID), made.Key.URI)
	ca := review.Request.Output
	assert.Equal(t, made.Key.URI, text(t, ca+ExtKey), "the file has the reference and not the key")
	assert.Equal(t, fs.FileMode(0o600), mode(t, ca+ExtKey))

	created, err := r.ReviewCSR(ctx, &CreateCSRRequest{
		CSRProfile: csrProfile(t, trustyL1),
		KeyLabel:   "l1",
		Output:     filepath.Join(dir, "l1_ca"),
	})
	require.NoError(t, err)
	l1, err := r.CreateCSR(ctx, created.Request, approved(t, created.Request))
	require.NoError(t, err)
	assert.Equal(t, hsmURI(l1.Key.KeyID), l1.Key.URI)
	assert.Equal(t, l1.Key.URI, text(t, l1.Key.File))
	assert.Equal(t, provider.Ref{Manufacturer: "Acme", Model: "hsm"}, l1.Key.Provider)

	signReq := &SignCSRRequest{
		CSR:      l1.RequestFile,
		CACert:   ca + ExtCertificate,
		CAKey:    ca + ExtKey,
		CAConfig: caConfig(t),
		Profile:  profileL1,
		SAN:      []string{"ignored.example.com"},
		AiaURL:   "http://ca.example.com/issuer/${ISSUER_ID}",
		OcspURL:  "http://ca.example.com/ocsp",
		CrlURL:   "http://ca.example.com/crl",
		Output:   filepath.Join(dir, "l1_ca"),
	}
	signed, err := r.ReviewSign(ctx, signReq)
	require.NoError(t, err)
	assert.Equal(t, IssuerKey{
		Provider: provider.Ref{Manufacturer: "Acme", Model: "hsm"},
		ID:       made.Key.KeyID,
		Label:    "root",
		File:     ca + ExtKey,
	}, signed.Key)
	assert.Empty(t, signed.Warnings)
	assert.Equal(t, rootSubject, signed.Issuer.Subject)
	assert.Equal(t, made.Certificate.SKID, signed.Issuer.SKID)
	assert.Equal(t, "C=US, L=WA, O=Tbilicode, CN=Test Trusty Level 1 CA", signed.Preview.Certificate.Subject)
	assert.Equal(t, rootSubject, signed.Preview.Certificate.Issuer)
	assert.Equal(t, l1.RequestDigest, signed.RequestDigest)
	assert.Equal(t, "ML-DSA 44", signed.PublicKey)
	assert.Empty(t, signed.Preview.Certificate.Names, "a CA certificate gets no names")
	assert.Equal(t, profileL1, signed.Profile.Name)
	assert.Equal(t, 1, signed.Preview.Certificate.MaxPathLen)
	assert.WithinDuration(t, time.Now().Add(-30*time.Minute), signed.Preview.Certificate.NotBefore, 2*time.Minute)
	// The root has the same lifetime, and the library ends a certificate
	// no later than its issuer: when the review is dated in a later minute
	// than the root (the library rounds the time to the minute), the end is
	// the one of the root, a minute earlier.
	notAfter := signed.Preview.Certificate.NotBefore.Add(43800 * time.Hour)
	assert.WithinDuration(t, notAfter, signed.Preview.Certificate.NotAfter, time.Minute, "the expiry of the profile")
	if signed.Issuer.NotAfter.Before(notAfter) {
		notAfter = signed.Issuer.NotAfter
	}
	assert.Equal(t, notAfter, signed.Preview.Certificate.NotAfter)
	assert.Equal(t, []string{filepath.Join(dir, "l1_ca.pem")}, signed.Writes)
	assert.Nil(t, signReq.Inputs)

	res, err := r.SignCSR(ctx, signed.Request, approved(t, signed.Request))
	require.NoError(t, err)
	assert.False(t, res.PlainIssuer)
	crt := certificate(t, res.CertificateFile)
	require.NoError(t, crt.CheckSignatureFrom(certificate(t, ca+ExtCertificate)))
	assert.Equal(t, []string{"http://ca.example.com/issuer/" + made.Certificate.SKID}, crt.IssuingCertificateURL)
	assert.Equal(t, []string{"http://ca.example.com/ocsp"}, crt.OCSPServer)
	assert.Equal(t, []string{"http://ca.example.com/crl"}, crt.CRLDistributionPoints)
	assert.Empty(t, crt.DNSNames)

	t.Run("a key of another token", func(t *testing.T) {
		other := filepath.Join(t.TempDir(), "other.key")
		require.NoError(t, os.WriteFile(other, []byte(strings.Replace(made.Key.URI, "serial=s1", "serial=s2", 1)+"\n"), 0o600))
		moved := *signReq
		moved.CAKey = other
		moved.Output = filepath.Join(dir, "moved")
		_, err := r.ReviewSign(ctx, &moved)
		require.ErrorIs(t, err, ErrTokenNotFound)
		assert.ErrorContains(t, err, `serial number "s2"`)
	})

	t.Run("a key that is not the key of the certificate", func(t *testing.T) {
		wrong := *signReq
		wrong.CAKey = l1.Key.File
		wrong.Output = filepath.Join(dir, "wrong")
		_, err := r.ReviewSign(ctx, &wrong)
		require.ErrorIs(t, err, ErrKeyMismatch)
	})

	t.Run("a key the provider does not have", func(t *testing.T) {
		gone := filepath.Join(t.TempDir(), "gone.key")
		require.NoError(t, os.WriteFile(gone, []byte(hsmURI("no-such-key")), 0o600))
		missing := *signReq
		missing.CAKey = gone
		missing.Output = filepath.Join(dir, "missing")
		_, err := r.ReviewSign(ctx, &missing)
		require.ErrorContains(t, err, `key "no-such-key" of Acme hsm`)
	})

	t.Run("a URI that names no key", func(t *testing.T) {
		for name, uri := range map[string]string{
			"no serial":   "pkcs11:manufacturer=Acme;model=hsm;id=1;type=private",
			"no provider": "pkcs11:serial=s1;id=1;type=private",
			"not private": "pkcs11:manufacturer=Acme;model=hsm;serial=s1;id=1;type=public",
		} {
			path := filepath.Join(t.TempDir(), "bad.key")
			require.NoError(t, os.WriteFile(path, []byte(uri), 0o600))
			bad := *signReq
			bad.CAKey = path
			bad.Output = filepath.Join(dir, "bad")
			_, err := r.ReviewSign(ctx, &bad)
			require.Error(t, err, name)
			assert.ErrorContains(t, err, "bad.key", name)
		}
	})

	t.Run("the list of tokens fails", func(t *testing.T) {
		h.listErr = errors.New("module is gone")
		defer func() { h.listErr = nil }()
		again := *signReq
		again.Output = filepath.Join(dir, "again")
		_, err := r.ReviewSign(ctx, &again)
		require.ErrorContains(t, err, "failed to list tokens: module is gone")
	})

	t.Run("the key exists when a later step fails", func(t *testing.T) {
		half, err := r.ReviewCSR(ctx, &CreateCSRRequest{CSRProfile: csrProfile(t, trustyL2), KeyLabel: "half", Output: filepath.Join(dir, "half")})
		require.NoError(t, err)
		h.exportErr = errors.New("token is gone")
		res, err := r.CreateCSR(ctx, half.Request, approved(t, half.Request))
		h.exportErr = nil
		require.ErrorContains(t, err, "was created, but its reference could not be read: token is gone")
		require.NotNil(t, res)
		assert.NotEmpty(t, res.Key.KeyID)
		assert.Equal(t, "half", res.Key.Label)
		assert.Empty(t, res.Key.File)
		assert.Equal(t, filepath.Join(dir, "half.csr"), res.RequestFile, "the request does not need the file of the key")

		unknown, err := r.ReviewCSR(ctx, &CreateCSRRequest{CSRProfile: csrProfile(t, trustyL2), KeyLabel: "unknown", Output: filepath.Join(dir, "unknown")})
		require.NoError(t, err)
		h.identifyErr = errors.New("no such handle")
		res, err = r.CreateCSR(ctx, unknown.Request, approved(t, unknown.Request))
		h.identifyErr = nil
		require.ErrorContains(t, err, `the key "unknown" was created, but it could not be identified: no such handle`)
		require.NotNil(t, res)
		assert.Empty(t, res.Key.KeyID)
	})

	t.Run("a root that fails after its checks", func(t *testing.T) {
		failing, err := r.ReviewRoot(ctx, &CreateRootRequest{
			CSRProfile: csrProfile(t, trustyRoot), KeyLabel: "failing", CAConfig: caConfig(t), Profile: profileRoot,
			Output: filepath.Join(dir, "failing"),
		})
		require.NoError(t, err)
		h.exportErr = errors.New("token is gone")
		res, err := r.CreateRoot(ctx, failing.Request, approved(t, failing.Request))
		h.exportErr = nil
		require.ErrorContains(t, err, `no root was created, but a key with the label "failing" may exist in Acme hsm`)
		assert.Nil(t, res)
	})

	t.Run("cancelled", func(t *testing.T) {
		late, err := r.ReviewCSR(ctx, &CreateCSRRequest{CSRProfile: csrProfile(t, trustyL2), KeyLabel: "late", Output: filepath.Join(dir, "late")})
		require.NoError(t, err)
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, err = r.CreateCSR(cancelled, late.Request, approved(t, late.Request))
		assert.ErrorIs(t, err, context.Canceled)
	})
}

func TestReviewSign(t *testing.T) {
	t.Parallel()
	fixed, m := memory(t)
	r := live(m)
	ctx := context.Background()
	dir := t.TempDir()
	ca := root(t, r, dir)
	l2, _ := issue(t, r, dir, "l2_ca", trustyL2, profileL2, ca)
	server, _ := issue(t, r, dir, "server", trustyServer, profileServer, l2)
	req := SignCSRRequest{
		CSR:      server + ExtRequest,
		CACert:   ca + ExtCertificate,
		CAKey:    ca + ExtKey,
		CAConfig: caConfig(t),
		Profile:  profileServer,
		SAN:      []string{"localhost", "tls.example.com"},
		Output:   filepath.Join(dir, "again"),
	}

	t.Run("names", func(t *testing.T) {
		named := req
		named.Output = filepath.Join(dir, "named")
		review, err := r.ReviewSign(ctx, &named)
		require.NoError(t, err)
		shown := review.Preview.Certificate
		assert.Equal(t, []string{"localhost", "tls.example.com"}, shown.Names, "the names of the request are replaced")
		assert.Equal(t, []string{plainIssuerWarning}, review.Warnings)
		assert.True(t, review.Key.Plain)
		assert.Empty(t, review.Key.ID)
		assert.Equal(t, shown.NotBefore.Add(2190*time.Hour), shown.NotAfter)

		res, err := r.SignCSR(ctx, review.Request, approved(t, review.Request))
		require.NoError(t, err)
		assert.Equal(t, shown.Names, res.Certificate.Names)
		assert.True(t, res.PlainIssuer)
		agrees(t, review, certificate(t, res.CertificateFile))
	})

	t.Run("an empty list of names keeps those of the request", func(t *testing.T) {
		kept := req
		kept.SAN = []string{}
		kept.Output = filepath.Join(dir, "kept")
		review, err := r.ReviewSign(ctx, &kept)
		require.NoError(t, err)
		assert.Equal(t, []string{"localhost", "127.0.0.1"}, review.Preview.Certificate.Names)
		res, err := r.SignCSR(ctx, review.Request, approved(t, review.Request))
		require.NoError(t, err)
		assert.Equal(t, review.Preview.Certificate.Names, res.Certificate.Names)
		agrees(t, review, certificate(t, res.CertificateFile))
	})

	t.Run("the default backdate", func(t *testing.T) {
		cfg := filepath.Join(t.TempDir(), "ca.yaml")
		require.NoError(t, os.WriteFile(cfg, []byte("profiles:\n  short:\n    expiry: 1h\n    usages:\n      - signing\n"), 0o600))
		short := req
		short.CAConfig = cfg
		short.Profile = "short"
		short.Output = filepath.Join(dir, "short")
		// the clock of the runner does not date a certificate: the library
		// takes the one of the machine, at the review as at the signature
		review, err := fixed.ReviewSign(ctx, &short)
		require.NoError(t, err)
		shown := review.Preview.Certificate
		assert.WithinDuration(t, time.Now().Add(-5*time.Minute), shown.NotBefore, 2*time.Minute)
		assert.Equal(t, shown.NotBefore.Add(time.Hour), shown.NotAfter)
	})

	t.Run("a certificate that is not of a CA signs", func(t *testing.T) {
		leaf := req
		leaf.CACert = server + ExtCertificate
		leaf.CAKey = server + ExtKey
		leaf.Profile = profileL2
		leaf.Output = filepath.Join(dir, "leaf")
		review, err := r.ReviewSign(ctx, &leaf)
		require.NoError(t, err)
		assert.Equal(t, []string{plainIssuerWarning, notCAWarning}, review.Warnings)
		assert.Empty(t, review.Preview.Certificate.Names)
	})

	t.Run("a CA below a CA that allows none", func(t *testing.T) {
		below := req
		below.CACert = l2 + ExtCertificate
		below.CAKey = l2 + ExtKey
		below.Profile = profileL2
		below.Output = filepath.Join(dir, "below")
		review, err := r.ReviewSign(ctx, &below)
		require.NoError(t, err)
		assert.Equal(t, []string{plainIssuerWarning, pathLenWarning}, review.Warnings)
	})

	t.Run("the validity ends with the CA", func(t *testing.T) {
		caCrt := certificate(t, ca+ExtCertificate)
		at := func(now time.Time) *Runner {
			return New(one{}, Options{Now: func() time.Time { return now }})
		}
		// a profile that is valid as long as the CA: the certificate ends
		// with the CA, at the latest
		long := req
		long.Profile = profileL1
		long.SAN = nil
		long.Output = filepath.Join(dir, "long")
		review, err := r.ReviewSign(ctx, &long)
		require.NoError(t, err)
		assert.True(t, caCrt.NotAfter.Equal(review.Preview.Certificate.NotAfter))
		assert.True(t, review.Issuer.NotAfter.Equal(review.Preview.Certificate.NotAfter))

		// the warnings go by the clock of the runner
		review, err = at(caCrt.NotAfter.Add(-time.Hour)).ReviewSign(ctx, &req)
		require.NoError(t, err)
		assert.Equal(t, []string{plainIssuerWarning}, review.Warnings)

		review, err = at(caCrt.NotAfter.Add(time.Hour)).ReviewSign(ctx, &req)
		require.NoError(t, err)
		assert.Equal(t, []string{plainIssuerWarning, expiredWarning}, review.Warnings)

		review, err = at(caCrt.NotBefore.Add(-time.Hour)).ReviewSign(ctx, &req)
		require.NoError(t, err)
		assert.Equal(t, []string{plainIssuerWarning, expiredWarning}, review.Warnings)
	})

	t.Run("files that are not what they stand for", func(t *testing.T) {
		garbage := filepath.Join(t.TempDir(), "garbage.key")
		secret := "-----BEGIN PRIVATE KEY-----\nc2VjcmV0LXRoYXQtbXVzdC1ub3QtYmUtcXVvdGVk\n-----END PRIVATE KEY-----\n"
		require.NoError(t, os.WriteFile(garbage, []byte(secret), 0o600))
		cases := map[string]struct {
			change func(*SignCSRRequest)
			want   string
		}{
			"request is a certificate":  {func(r *SignCSRRequest) { r.CSR = ca + ExtCertificate }, `the PEM has a "CERTIFICATE"`},
			"request is not PEM":        {func(r *SignCSRRequest) { r.CSR = caConfig(t) }, "not a certificate request in PEM"},
			"certificate is a request":  {func(r *SignCSRRequest) { r.CACert = ca + ExtRequest }, "certificate of the CA"},
			"key is a certificate":      {func(r *SignCSRRequest) { r.CAKey = ca + ExtCertificate }, "has neither a pkcs11: URI nor a private key in PEM"},
			"key is not a key":          {func(r *SignCSRRequest) { r.CAKey = garbage }, "has neither a pkcs11: URI nor a private key in PEM"},
			"key of another CA":         {func(r *SignCSRRequest) { r.CAKey = l2 + ExtKey }, ErrKeyMismatch.Error()},
			"profile that is not there": {func(r *SignCSRRequest) { r.Profile = "tls" }, `no profile "tls"`},
			"output exists":             {func(r *SignCSRRequest) { r.Output = server }, ErrOutputExists.Error()},
			"folder of the output":      {func(r *SignCSRRequest) { r.Output = filepath.Join(dir, "none", "x") }, "folder of output"},
		}
		for name, tc := range cases {
			bad := req
			tc.change(&bad)
			_, err := r.ReviewSign(ctx, &bad)
			require.ErrorContains(t, err, tc.want, name)
			assert.NotContains(t, err.Error(), "c2VjcmV0", name)
		}
	})

	t.Run("the CA is checked before its request exists", func(t *testing.T) {
		later := req
		later.CSR = filepath.Join(dir, "later.csr")
		later.Output = filepath.Join(dir, "later")
		// the CSR profile the request will be made of
		of := previewProfile(t, trustyServer)
		require.NoError(t, r.checkIssuer(ctx, &later, of))

		later.Profile = "tls"
		require.ErrorContains(t, r.checkIssuer(ctx, &later, of), `no profile "tls"`)
		later.Profile = profileServer
		later.CAKey = l2 + ExtKey
		require.ErrorIs(t, r.checkIssuer(ctx, &later, of), ErrKeyMismatch)
		later.CAKey = ca + ExtKey
		later.Output = server
		require.ErrorIs(t, r.checkIssuer(ctx, &later, of), ErrOutputExists)
		later.CACert = ""
		require.ErrorContains(t, r.checkIssuer(ctx, &later, of), "the certificate of the CA is required")
	})

	t.Run("a request whose signature is not of its key", func(t *testing.T) {
		good := text(t, server+ExtRequest)
		other := text(t, l2+ExtRequest)
		// the body of one request with the end of another
		forged := good[:len(good)/2] + other[len(other)/2:]
		path := filepath.Join(t.TempDir(), "forged.csr")
		require.NoError(t, os.WriteFile(path, []byte(forged), 0o600))
		bad := req
		bad.CSR = path
		_, err := r.ReviewSign(ctx, &bad)
		require.Error(t, err)
	})

	t.Run("a file that is too large", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "large.csr")
		require.NoError(t, os.WriteFile(path, make([]byte, maxInput+1), 0o600))
		bad := req
		bad.CSR = path
		_, err := r.ReviewSign(ctx, &bad)
		require.ErrorContains(t, err, "is larger than")
	})

	t.Run("no provider is needed for a key in a file", func(t *testing.T) {
		review, err := New(one{err: provider.ErrNoSession}, Options{Now: func() time.Time { return clock }}).ReviewSign(ctx, &req)
		require.NoError(t, err)
		assert.True(t, review.Key.Plain)
	})

	t.Run("no provider for a key of a provider", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "hsm.key")
		require.NoError(t, os.WriteFile(path, []byte(hsmURI("1")), 0o600))
		kept := req
		kept.CAKey = path
		_, err := New(one{err: provider.ErrNoSession}, Options{}).ReviewSign(ctx, &kept)
		require.ErrorIs(t, err, provider.ErrNoSession)
	})
}

func TestCertificateRequestsAreValidated(t *testing.T) {
	t.Parallel()
	csrReq := CreateCSRRequest{CSRProfile: "p.yaml", KeyLabel: "k", Output: "out/k"}
	require.NoError(t, csrReq.Validate())
	csrCases := map[string]struct {
		change func(*CreateCSRRequest)
		want   string
	}{
		"no profile":    {func(r *CreateCSRRequest) { r.CSRProfile = "" }, "a CSR profile is required"},
		"no label":      {func(r *CreateCSRRequest) { r.KeyLabel = "" }, "key label is required"},
		"control label": {func(r *CreateCSRRequest) { r.KeyLabel = "a\x1b[2Jb" }, "control character"},
		"bad name":      {func(r *CreateCSRRequest) { r.SAN = []string{"not a name"} }, "subject alternative names"},
		"no output":     {func(r *CreateCSRRequest) { r.Output = "" }, ErrOutputRequired.Error()},
		"folder":        {func(r *CreateCSRRequest) { r.Output = "out" + string(filepath.Separator) }, "names a folder"},
	}
	for name, tc := range csrCases {
		bad := csrReq
		tc.change(&bad)
		require.ErrorContains(t, bad.Validate(), tc.want, name)
	}
	require.Error(t, (*CreateCSRRequest)(nil).Validate())
	noOutput := csrReq
	noOutput.Output = ""
	require.ErrorIs(t, noOutput.Validate(), ErrOutputRequired)

	rootReq := CreateRootRequest{CSRProfile: "p.yaml", KeyLabel: "k", CAConfig: "ca.yaml", Profile: "ROOT", Output: "out/k"}
	require.NoError(t, rootReq.Validate())
	rootCases := map[string]struct {
		change func(*CreateRootRequest)
		want   string
	}{
		"no profile":      {func(r *CreateRootRequest) { r.CSRProfile = "" }, "a CSR profile is required"},
		"no config":       {func(r *CreateRootRequest) { r.CAConfig = "" }, "a CA configuration is required"},
		"no cert profile": {func(r *CreateRootRequest) { r.Profile = "" }, "a certificate profile is required"},
		"no output":       {func(r *CreateRootRequest) { r.Output = "" }, ErrOutputRequired.Error()},
	}
	for name, tc := range rootCases {
		bad := rootReq
		tc.change(&bad)
		require.ErrorContains(t, bad.Validate(), tc.want, name)
	}
	require.Error(t, (*CreateRootRequest)(nil).Validate())

	signReq := SignCSRRequest{CSR: "a.csr", CACert: "ca.pem", CAKey: "ca.key", CAConfig: "ca.yaml", Profile: "server", Output: "out/a"}
	require.NoError(t, signReq.Validate())
	signCases := map[string]struct {
		change func(*SignCSRRequest)
		want   string
	}{
		"no request": {func(r *SignCSRRequest) { r.CSR = "" }, "a certificate request is required"},
		"no cert":    {func(r *SignCSRRequest) { r.CACert = "" }, "the certificate of the CA is required"},
		"no key":     {func(r *SignCSRRequest) { r.CAKey = "" }, "the key of the CA is required"},
		"no config":  {func(r *SignCSRRequest) { r.CAConfig = "" }, "a CA configuration is required"},
		"no profile": {func(r *SignCSRRequest) { r.Profile = "" }, "a certificate profile is required"},
		"bad name":   {func(r *SignCSRRequest) { r.SAN = []string{"not a name"} }, "subject alternative names"},
		"no output":  {func(r *SignCSRRequest) { r.Output = "" }, ErrOutputRequired.Error()},
		"dot":        {func(r *SignCSRRequest) { r.Output = "." }, "names a folder"},
	}
	for name, tc := range signCases {
		bad := signReq
		tc.change(&bad)
		require.ErrorContains(t, bad.Validate(), tc.want, name)
	}
	require.Error(t, (*SignCSRRequest)(nil).Validate())

	// the calls refuse what Validate refuses, before the approval is looked at
	r := New(one{err: provider.ErrNoSession}, Options{})
	ctx := context.Background()
	_, err := r.ReviewCSR(ctx, nil)
	require.Error(t, err)
	_, err = r.CreateCSR(ctx, nil, Approval{})
	require.Error(t, err)
	_, err = r.ReviewRoot(ctx, nil)
	require.Error(t, err)
	_, err = r.CreateRoot(ctx, nil, Approval{})
	require.Error(t, err)
	_, err = r.ReviewSign(ctx, nil)
	require.Error(t, err)
	_, err = r.SignCSR(ctx, nil, Approval{})
	require.Error(t, err)
}

func TestProfiles(t *testing.T) {
	t.Parallel()
	all, err := Profiles(caConfig(t))
	require.NoError(t, err)
	names := make([]string, len(all))
	cas := map[string]bool{}
	for i, p := range all {
		names[i] = p.Name
		cas[p.Name] = p.CA
	}
	assert.True(t, slices.IsSorted(names))
	assert.Contains(t, names, profileServer)
	assert.True(t, cas[profileRoot])
	assert.False(t, cas[profileServer])

	_, err = Profiles("")
	require.ErrorContains(t, err, "the CA configuration is required")
	_, err = Profiles(filepath.Join(t.TempDir(), "missing.yaml"))
	require.ErrorContains(t, err, "CA configuration")
	// a file that is not a configuration
	_, err = Profiles(csrProfile(t, trustyRoot))
	require.Error(t, err)
}

func TestWarnings(t *testing.T) {
	t.Parallel()
	plain := &CreateCSRResult{Key: CreatedKey{Plain: true}}
	kept := &CreateCSRResult{Key: CreatedKey{URI: "pkcs11:id=1"}}
	leaf := &SignCSRResult{}
	ca := &SignCSRResult{Certificate: CertInfo{CA: true}}
	byPlain := &SignCSRResult{PlainIssuer: true}

	assert.Empty(t, Warnings(nil, nil, nil))
	assert.Empty(t, Warnings(kept, nil, ca))
	assert.Empty(t, Warnings(nil, &CreateRootResult{}, nil))
	assert.Equal(t, []string{plainKeyResult}, Warnings(plain, nil, nil))
	assert.Equal(t, []string{plainKeyResult}, Warnings(plain, nil, leaf))
	assert.Equal(t, []string{plainCAResult}, Warnings(plain, nil, ca))
	assert.Equal(t, []string{plainCAResult}, Warnings(nil, &CreateRootResult{Key: CreatedKey{Plain: true}}, nil))
	assert.Equal(t, []string{plainIssuerResult}, Warnings(nil, nil, byPlain))
	assert.Equal(t, []string{plainKeyResult, plainIssuerResult}, Warnings(plain, nil, byPlain))
}

func TestIssuerKeyOfATokenlessProvider(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHSM()
	made, err := runner(h).GenerateKey(ctx, &GenerateKeyRequest{Label: "ca", Algo: "ECDSA", Size: 256, Purpose: csr.SigningKey})
	require.NoError(t, err)

	// a provider that lists neither tokens nor keys still signs
	r := runner(bare{Provider: h})
	signer, info, err := r.issuerKey(ctx, "ca.key", []byte(made.URI+"\n"))
	require.NoError(t, err)
	assert.NotNil(t, signer)
	assert.Equal(t, made.KeyID, info.ID)
	assert.Empty(t, info.Label)
	assert.False(t, info.Plain)
	assert.Equal(t, cryptoprov.ProviderTypePKCS11, h.Type())
}

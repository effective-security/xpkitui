package ops

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestApprovalCheck checks an approval without using it.
func TestApprovalCheck(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := live(one{p: newHSM()})
	review, err := r.ReviewCSR(ctx, &CreateCSRRequest{
		CSRProfile: csrProfile(t, trustyL1),
		KeyLabel:   "l1",
		Output:     filepath.Join(t.TempDir(), "l1_ca"),
	})
	require.NoError(t, err)
	other := review.Request.clone()
	other.Label = "another"

	require.ErrorIs(t, Approval{}.Check(review.Request), ErrNotApproved)
	a := approved(t, review.Request)
	require.ErrorIs(t, a.Check(other), ErrNotApproved)
	require.NoError(t, a.Check(review.Request))
	require.NoError(t, a.Check(review.Request), "a check uses nothing up")

	_, err = r.CreateCSR(ctx, review.Request, a)
	require.NoError(t, err)
	err = a.Check(review.Request)
	require.ErrorIs(t, err, ErrNotApproved)
	assert.Contains(t, err.Error(), "used already")
}

// TestRequestOfAKeyThatExists signs a request again with the key a request
// was made with: no key is created, and the key keeps its label.
func TestRequestOfAKeyThatExists(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := live(one{p: newHSM()})
	dir := t.TempDir()
	first, err := r.ReviewCSR(ctx, &CreateCSRRequest{
		CSRProfile: csrProfile(t, trustyL1),
		KeyLabel:   "l1*",
		Output:     filepath.Join(dir, "l1_ca"),
	})
	require.NoError(t, err)
	made, err := r.CreateCSR(ctx, first.Request, approved(t, first.Request))
	require.NoError(t, err)
	before := text(t, made.RequestFile)
	keys := keyCount(t, r)

	req := &CreateCSRRequest{
		Provider:   made.Key.Provider,
		CSRProfile: csrProfile(t, trustyL1),
		KeyLabel:   "l1*",
		KeyID:      made.Key.KeyID,
		Output:     filepath.Join(dir, "l1_ca"),
		Force:      true,
	}
	review, err := r.ReviewCSR(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, made.Key.KeyID, review.Key.KeyID)
	assert.Equal(t, made.Key.Label, review.Key.Label, "the key keeps its label")
	again, err := r.CreateCSR(ctx, review.Request, approved(t, review.Request))
	require.NoError(t, err)
	assert.Equal(t, keys, keyCount(t, r), "no key was created")
	assert.Equal(t, made.Key.KeyID, again.Key.KeyID)
	assert.Equal(t, made.Key.URI, again.Key.URI)
	after := text(t, again.RequestFile)
	first1, err := parseRequest([]byte(before))
	require.NoError(t, err)
	second, err := parseRequest([]byte(after))
	require.NoError(t, err)
	assert.Equal(t, first1.RawSubjectPublicKeyInfo, second.RawSubjectPublicKeyInfo)

	// a key of another size than the profile asks for
	other := *req
	other.CSRProfile = csrProfile(t, trustyRoot)
	_, err = r.ReviewCSR(ctx, &other)
	require.ErrorContains(t, err, "and the profile asks for ML-DSA 65")

	// a key that does not exist
	missing := *req
	missing.KeyID = "no-such-key"
	_, err = r.ReviewCSR(ctx, &missing)
	require.ErrorContains(t, err, `the key "no-such-key"`)

	// a key in plain is made for its request
	plain := *req
	plain.Plain = true
	_, err = r.ReviewCSR(ctx, &plain)
	require.ErrorContains(t, err, "a key in plain is made for its request")

	// a provider that does not describe its keys
	bare := live(one{p: bareProvider{newHSM()}})
	_, err = bare.ReviewCSR(ctx, req)
	require.Error(t, err)
}

// bareProvider is a provider without a list of keys.
type bareProvider struct {
	cryptoprov.Provider
}

// TestSignWithChain writes the certificates of the issuers after the
// certificate.
func TestSignWithChain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := live(one{p: newHSM()})
	dir := t.TempDir()
	ca := root(t, r, dir)
	l1, _ := issue(t, r, dir, "l1_ca", trustyL1, profileL1, ca)

	created, err := r.ReviewCSR(ctx, &CreateCSRRequest{
		CSRProfile: csrProfile(t, trustyL2),
		KeyLabel:   "l2",
		Output:     filepath.Join(dir, "l2_ca"),
	})
	require.NoError(t, err)
	_, err = r.CreateCSR(ctx, created.Request, approved(t, created.Request))
	require.NoError(t, err)

	req := &SignCSRRequest{
		CSR:      filepath.Join(dir, "l2_ca") + ExtRequest,
		CACert:   l1 + ExtCertificate,
		CAKey:    l1 + ExtKey,
		CAConfig: caConfig(t),
		Profile:  profileL2,
		Output:   filepath.Join(dir, "l2_ca"),
		Chain:    []string{l1 + ExtCertificate},
	}
	review, err := r.ReviewSign(ctx, req)
	require.NoError(t, err)
	require.Len(t, review.Chain, 1)
	assert.Equal(t, review.Issuer, review.Chain[0])
	assert.Contains(t, review.Request.Inputs, l1+ExtCertificate)
	res, err := r.SignCSR(ctx, review.Request, approved(t, review.Request))
	require.NoError(t, err)
	chain, err := certutil.ParseChainFromPEM([]byte(text(t, res.CertificateFile)))
	require.NoError(t, err)
	require.Len(t, chain, 2)
	require.NoError(t, chain[0].CheckSignatureFrom(chain[1]))
	assert.True(t, chain[1].Equal(certificate(t, l1+ExtCertificate)))

	empty := *req
	empty.Chain = []string{""}
	_, err = r.ReviewSign(ctx, &empty)
	require.ErrorContains(t, err, "a file of the chain has no name")

	notCert := filepath.Join(dir, "not.pem")
	require.NoError(t, os.WriteFile(notCert, []byte("text"), 0o600))
	wrong := *req
	wrong.Chain = []string{notCert}
	_, err = r.ReviewSign(ctx, &wrong)
	require.ErrorContains(t, err, "has no certificate in PEM")

	gone := *req
	gone.Chain = []string{filepath.Join(dir, "missing.pem")}
	_, err = r.ReviewSign(ctx, &gone)
	require.True(t, errors.Is(err, os.ErrNotExist), "%v", err)
}

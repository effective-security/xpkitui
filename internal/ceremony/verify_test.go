package ceremony

import (
	"context"
	"crypto"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
)

// verified verifies sessions and requires that each one does, with what
// a session that verifies has.
func verified(t *testing.T, opts evidence.VerifyOptions) []*evidence.Verified {
	t.Helper()
	list := evidence.Verify(context.Background(), opts)
	require.Len(t, list, len(opts.Dirs))
	for _, v := range list {
		require.True(t, v.OK(), "%s: %v", v.Dir, v.Findings)
		m := manifest(t, v.Dir)
		assert.Equal(t, m.Transcript.Head, v.Seal.TranscriptHead)
		assert.Equal(t, m.Name, v.Name)
		assert.Equal(t, m.Type, v.Type)
		assert.Equal(t, m.Result, v.Result)
	}
	return list
}

// TestVerifyCeremony verifies the sessions of the engine: a request and a
// signing session on a token, with the keys read back, and the sessions
// of a plan in memory and of a CA from outside the plan.
func TestVerifyCeremony(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	req := e.request()
	all(t, req)
	reqSeal, err := req.Close(e.ctx)
	require.NoError(t, err)
	sign := e.signing(req.Dir())
	all(t, sign)
	signSeal, err := sign.Close(e.ctx)
	require.NoError(t, err)

	list := verified(t, evidence.VerifyOptions{
		Dirs:           []string{req.Dir(), sign.Dir()},
		PublicKey:      PublicKeys(e.providers),
		ApprovalDigest: ApprovalDigest,
	})
	assert.Equal(t, reqSeal, list[0].Seal)
	assert.Equal(t, signSeal, list[1].Seal)
	assert.Empty(t, list[0].Notes)
	assert.Empty(t, list[1].Notes)
	assert.True(t, list[0].KeysChecked)
	assert.Equal(t, 3, list[0].KeysRead, "the root and the two requests")
	assert.Equal(t, 2, list[1].KeysRead, "the two certificates")

	// without the request session, the link is not checked
	list = verified(t, evidence.VerifyOptions{Dirs: []string{sign.Dir()}})
	assert.Equal(t, []string{
		"the approvals were compared with the operations of their steps, not with their requests",
		"the input " + filepath.Base(req.Dir()) + " was not given: its link is not checked",
		"the keys were not read back from their providers",
	}, list[0].Notes)
	assert.False(t, list[0].KeysChecked)

	// a key that is not the one of the result
	other := func(ctx context.Context, key evidence.Key) (crypto.PublicKey, error) {
		l1 := manifest(t, req.Dir()).Results[1]
		return PublicKeys(e.providers)(ctx, evidence.Key{URI: l1.KeyURI})
	}
	found := evidence.Verify(e.ctx, evidence.VerifyOptions{
		Dirs:      []string{req.Dir()},
		PublicKey: other,
	})[0]
	assert.Equal(t, []evidence.Finding{
		{Check: evidence.VerifyKeys, Problem: "the key of the step root in its provider is not the key of out/t_root.pem"},
		{Check: evidence.VerifyKeys, Problem: "the key of the step l2 in its provider is not the key of out/t_l2.csr"},
	}, found.Findings)
	assert.Equal(t, 1, found.KeysRead, "only l1 is the key of its result")

	// a key that its provider does not have
	gone := func(context.Context, evidence.Key) (crypto.PublicKey, error) {
		return nil, errors.New("no such key")
	}
	found = evidence.Verify(e.ctx, evidence.VerifyOptions{
		Dirs:      []string{sign.Dir()},
		PublicKey: gone,
	})[0]
	require.Len(t, found.Findings, 2)
	assert.Equal(t, evidence.Finding{Check: evidence.VerifyKeys, Problem: "the key of the step l1: no such key"}, found.Findings[0])
}

// TestVerifyInMemory verifies the sessions of a plan in memory: the keys
// are in plain and in no provider.
func TestVerifyInMemory(t *testing.T) {
	t.Parallel()
	e := newInMemoryEngine(t)
	req := e.request()
	all(t, req)
	_, err := req.Close(e.ctx)
	require.NoError(t, err)
	sign := e.signing(req.Dir())
	all(t, sign)
	_, err = sign.Close(e.ctx)
	require.NoError(t, err)

	list := verified(t, evidence.VerifyOptions{
		Dirs:      []string{sign.Dir(), req.Dir()},
		PublicKey: PublicKeys(e.providers),
	})
	assert.Contains(t, list[1].Notes, "the key of the step root has no URI: it is not read back")
	// the keys were checked, and none could be read back
	assert.True(t, list[1].KeysChecked)
	assert.Zero(t, list[1].KeysRead)
}

// TestVerifyExternalIssuer verifies a signing session whose chain ends at
// a CA from outside the plan, which is in the plan.
func TestVerifyExternalIssuer(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	useExternalPlan(t, e)
	s := e.signing()
	all(t, s)
	_, err := s.Close(e.ctx)
	require.NoError(t, err)
	verified(t, evidence.VerifyOptions{
		Dirs:      []string{s.Dir()},
		PublicKey: PublicKeys(e.providers),
	})

	// without the CA in the plan, the chain does not end
	ca := filepath.Join(s.Dir(), "plan", "external", "ca.pem")
	require.NoError(t, os.Remove(ca))
	found := evidence.Verify(e.ctx, evidence.VerifyOptions{Dirs: []string{s.Dir()}})[0]
	var results []string
	for _, f := range found.Findings {
		if f.Check == evidence.VerifyResults {
			results = append(results, f.Problem)
		}
	}
	// the certificate and the CA in its chain, which is no certificate of
	// the session or of its plan any more
	require.Len(t, results, 3)
	assert.Contains(t, results[0], `out/x_l2.pem: no certificate of the session or of its plan signs "CN=Test Level 1 CA`)
}

// TestVerifyAborted verifies a session that was aborted after a step
// failed: it is evidence too.
func TestVerifyAborted(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	s := e.request()
	next(t, s)
	_, err := s.Abort("the test aborts")
	require.NoError(t, err)
	list := verified(t, evidence.VerifyOptions{Dirs: []string{s.Dir()}})
	assert.Equal(t, evidence.OutcomeAborted, list[0].Result)
}

// TestPublicKeys: a key without a URI, with one that is not, and in a
// provider that is not loaded.
func TestPublicKeys(t *testing.T) {
	t.Parallel()
	manager := provider.New(provider.Options{Loaders: (&providertest.HSM{}).Loaders()})
	t.Cleanup(func() { _ = manager.Close() })
	read := PublicKeys(manager)
	for key, want := range map[evidence.Key]string{
		{}:                      "the key has no URI",
		{URI: "pkcs11:nothing"}: "the URI of the key",
		{URI: "pkcs11:manufacturer=SoftHSM;model=x;serial=1;token=t;id=01;type=private"}: "no provider is open",
	} {
		_, err := read(context.Background(), key)
		require.Error(t, err)
		assert.True(t, strings.Contains(err.Error(), want), "%v: %v", key, err)
	}
}

// TestApprovalDigest reads the request of a step back as the request of
// its operation.
func TestApprovalDigest(t *testing.T) {
	t.Parallel()
	for _, req := range []ops.Signing{&ops.CreateCSRRequest{}, &ops.CreateRootRequest{}, &ops.SignCSRRequest{}, &ops.SignCRLRequest{}} {
		data, err := json.Marshal(req)
		require.NoError(t, err)
		digest, err := ApprovalDigest(req.Operation(), data)
		require.NoError(t, err)
		assert.Equal(t, ops.Digest(req), digest)
	}
	_, err := ApprovalDigest("write a bundle", []byte("{}"))
	require.ErrorContains(t, err, `"write a bundle" is not an operation in which a key signs`)
	op := (&ops.SignCSRRequest{}).Operation()
	_, err = ApprovalDigest(op, []byte(`{"more":1}`))
	require.ErrorContains(t, err, "the request of the step")
}

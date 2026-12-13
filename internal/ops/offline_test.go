package ops

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/pkitest"
)

// TestOffline: a runner that is offline makes no request to a network, and
// does what needs none.
func TestOffline(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	ctx := context.Background()
	r := New(nil, Options{Offline: true})
	assert.True(t, r.Offline())
	assert.False(t, inspector().Offline())
	certs := []*x509.Certificate{w.Leaf.Certificate, w.CA.Certificate, w.Root.Certificate}

	_, err := r.FetchCRL(ctx, &FetchCRLRequest{Certs: certs})
	require.ErrorIs(t, err, ErrOffline)
	_, err = r.FetchOCSP(ctx, &FetchOCSPRequest{Cert: w.Leaf.Certificate, Chain: certs[1:]})
	require.ErrorIs(t, err, ErrOffline)
	_, err = r.ValidateCert(ctx, &ValidateCertRequest{Certs: certs, Revocation: true})
	require.ErrorIs(t, err, ErrOffline)
	_, err = r.ValidateCert(ctx, &ValidateCertRequest{Certs: certs, WithAIA: true})
	require.ErrorIs(t, err, ErrOffline)

	// a validation without a request to a network runs
	_, err = r.ValidateCert(ctx, &ValidateCertRequest{Certs: certs})
	assert.NotErrorIs(t, err, ErrOffline)
}

// TestNetworkSwitch: a runner with a switch is offline while the switch
// is off, and on again after it.
func TestNetworkSwitch(t *testing.T) {
	t.Parallel()
	w := pkitest.New(t)
	ctx := context.Background()
	var nilSwitch *NetworkSwitch
	nilSwitch.SetOff(true)
	assert.False(t, nilSwitch.Off())
	network := &NetworkSwitch{}
	r := New(nil, Options{Network: network})
	assert.False(t, r.Offline())

	network.SetOff(true)
	assert.True(t, r.Offline())
	_, err := r.FetchCRL(ctx, &FetchCRLRequest{Certs: []*x509.Certificate{w.Leaf.Certificate}})
	require.ErrorIs(t, err, ErrOffline)
	network.SetOff(false)
	assert.False(t, r.Offline())
}

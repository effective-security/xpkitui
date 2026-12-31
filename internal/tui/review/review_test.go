package review

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/assert"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/tui/kit"
)

// TestValues checks the texts of the values a review shows.
func TestValues(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "no", CAText(false, 3))
	assert.Equal(t, "yes, with CAs below it", CAText(true, NoLimit))
	assert.Equal(t, "yes, with no CA below it", CAText(true, 0))
	assert.Equal(t, "yes, with 2 CA below it", CAText(true, 2))

	assert.Equal(t, "Acme", ProviderName(provider.Ref{Manufacturer: "Acme"}))
	assert.Equal(t, "Acme/hsm", ProviderName(provider.Ref{Manufacturer: "Acme", Model: "hsm"}))

	at := time.Date(2026, 12, 12, 15, 4, 5, 0, time.FixedZone("X", 3600))
	assert.Equal(t, "2026-12-12 14:04 UTC", Stamp(at))

	theme := kit.NewTheme(false)
	assert.Empty(t, Warnings(theme, nil, 40))
	lines := Warnings(theme, []string{"evil\x1b[2J"}, 40)
	assert.Len(t, lines, 2, "a warning and an empty line")
	assert.Contains(t, lines[0], `evil\x1b[2J`)
}

// TestAsk checks the question of each kind of signing: it says what the
// word does.
func TestAsk(t *testing.T) {
	t.Parallel()
	tcs := []struct {
		req  ops.Signing
		want string
	}{
		{&ops.CreateCSRRequest{}, "Type approve to create the key and sign the request with it"},
		{&ops.CreateCSRRequest{KeyID: "key-1"}, "Type approve to sign the request with the key that exists"},
		{&ops.CreateRootRequest{}, "Type approve to create the key and sign its own certificate with it"},
		{&ops.SignCSRRequest{}, "Type approve to sign with this key"},
		{&ops.SignCRLRequest{}, "Type approve to sign with this key"},
	}
	for _, tc := range tcs {
		assert.Equal(t, tc.want, Ask(tc.req))
	}
}

// TestCRL: the page has each certificate a CRL revokes, the ones it keeps
// too, and a text from a file is drawn escaped.
func TestCRL(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	r := &ops.CRLReview{
		Request:    &ops.SignCRLRequest{Number: 8},
		Digest:     "abcd",
		Issuer:     ops.CertInfo{Subject: "CN=Offline Root", SKID: "0102"},
		Key:        ops.IssuerKey{Label: "root", ID: "key-1"},
		ThisUpdate: at,
		NextUpdate: at.AddDate(0, 6, 0),
		Revoked: []ops.RevokedCert{{
			Serial:  "77",
			Subject: "CN=Evil\x1b[31m CA",
			Reason:  "keyCompromise",
			Date:    at.AddDate(0, 0, -1),
		}},
		Writes:   []string{"/out/root.crl"},
		Warnings: []string{"it ends early"},
	}
	first := strings.Join(CRL(kit.NewTheme(false), r, 100), "\n")
	for _, want := range []string{
		"it ends early", "What is signed: a CRL", "Number", "8", "this is the first CRL of the CA",
		"Revoked with this CRL: 1", "77", "keyCompromise, from 2026-12-11 12:00 UTC", "CN=Offline Root", "/out/root.crl",
	} {
		assert.Contains(t, ansi.Strip(first), want)
	}
	assert.NotContains(t, first, "\x1b[31m CA", "a subject does not color the screen")

	empty := *r
	empty.Revoked = nil
	text := ansi.Strip(strings.Join(CRL(kit.NewTheme(false), &empty, 100), "\n"))
	assert.Contains(t, text, "the CA has revoked none")
	assert.NotContains(t, text, "renews the last one", "the first CRL follows none")

	r.Last = &ops.CRLSummary{
		Number:     "7",
		ThisUpdate: at.AddDate(0, -5, 0),
		Entries:    []ops.RevokedCert{{Serial: "55", Reason: "superseded", Date: at}},
	}
	r.LastDigest, r.Revoked, r.Key.Plain = "ef01", nil, true
	next := ansi.Strip(strings.Join(CRL(kit.NewTheme(false), r, 100), "\n"))
	for _, want := range []string{
		"number 7 of 2026-07-12 12:00 UTC", "SHA-256 ef01", "Revoked with this CRL: 0", "the CRL renews the last one",
		"Kept from the last CRL: 1", "55", plainText,
	} {
		assert.Contains(t, next, want)
	}
}

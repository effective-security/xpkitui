package ops

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/pkitest"
)

const crlValid = 180 * 24 * time.Hour

// crlFixture is an offline root with two CAs it signed, and a runner whose
// clock is a second later each time it is read.
type crlFixture struct {
	t    *testing.T
	r    *Runner
	dir  string
	root string
	l1   string
	l1b  string
}

func newCRLFixture(t *testing.T) *crlFixture {
	t.Helper()
	f := &crlFixture{
		t:   t,
		r:   live(one{p: newHSM()}),
		dir: t.TempDir(),
	}
	f.root = root(t, f.r, f.dir)
	f.l1, _ = issue(t, f.r, f.dir, "l1", trustyL1, profileL1, f.root)
	f.l1b, _ = issue(t, f.r, f.dir, "l1b", trustyL1, profileL1, f.root)
	now := time.Now()
	f.r.now = func() time.Time {
		now = now.Add(time.Second)
		return now
	}
	return f
}

// request asks for a CRL of the root.
func (f *crlFixture) request(name, last string, revoke ...Revocation) *SignCRLRequest {
	req := &SignCRLRequest{
		CACert: f.root + ExtCertificate,
		CAKey:  f.root + ExtKey,
		Revoke: revoke,
		Valid:  crlValid,
		Output: filepath.Join(f.dir, name),
	}
	if last != "" {
		req.Last = filepath.Join(f.dir, last+ExtCRL)
	}
	return req
}

// sign reviews and signs a request.
func (f *crlFixture) sign(req *SignCRLRequest) (*CRLReview, *x509.RevocationList) {
	f.t.Helper()
	ctx := context.Background()
	review, err := f.r.ReviewCRL(ctx, req)
	require.NoError(f.t, err)
	res, err := f.r.SignCRL(ctx, review.Request, approved(f.t, review.Request))
	require.NoError(f.t, err)
	list, err := ParseCRL([]byte(text(f.t, res.CRLFile)))
	require.NoError(f.t, err)
	assert.Equal(f.t, SummarizeCRL(list), res.CRL)
	assert.Equal(f.t, review.Writes, []string{res.CRLFile})
	return review, list
}

// write writes a CRL the key of the root of the fixture signs from a
// template.
func (f *crlFixture) write(name string, template *x509.RevocationList) {
	f.t.Helper()
	ctx := context.Background()
	ca, err := f.r.caOf(ctx, reviewing(), f.root+ExtCertificate, f.root+ExtKey)
	require.NoError(f.t, err)
	der, err := x509.CreateRevocationList(rand.Reader, template, ca.cert, ca.signer)
	require.NoError(f.t, err)
	require.NoError(f.t, os.WriteFile(filepath.Join(f.dir, name+ExtCRL), EncodeCRL(der), 0o600))
}

// TestSignCRL signs a first CRL and a second one that revokes a CA, and a
// third that only renews it.
func TestSignCRL(t *testing.T) {
	t.Parallel()
	f := newCRLFixture(t)
	ca := certificate(t, f.root+ExtCertificate)
	l1 := certificate(t, f.l1+ExtCertificate)
	l1b := certificate(t, f.l1b+ExtCertificate)

	review, first := f.sign(f.request("first", ""))
	assert.Nil(t, review.Last)
	assert.Empty(t, review.Revoked)
	assert.Equal(t, int64(1), review.Request.Number)
	assert.Equal(t, "1", first.Number.String())
	assert.Empty(t, first.RevokedCertificateEntries)
	require.NoError(t, first.CheckSignatureFrom(ca))
	assert.Equal(t, ca.SubjectKeyId, first.AuthorityKeyId)
	assert.Equal(t, crlValid, first.NextUpdate.Sub(first.ThisUpdate))
	assert.Equal(t, os.FileMode(0o644), mode(t, filepath.Join(f.dir, "first.crl")))

	date := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Second)
	review, second := f.sign(f.request("second", "first", Revocation{
		Cert:   f.l1 + ExtCertificate,
		Reason: "keyCompromise",
		Date:   date,
	}))
	require.NotNil(t, review.Last)
	assert.Equal(t, "1", review.Last.Number)
	assert.Equal(t, sha256Hex(first.Raw), review.LastDigest)
	assert.Equal(t, []RevokedCert{{
		Serial:  l1.SerialNumber.String(),
		Subject: certutil.NameToString(&l1.Subject),
		Reason:  "keyCompromise",
		Date:    date,
	}}, review.Revoked)
	assert.Equal(t, "2", second.Number.String())
	assert.True(t, second.ThisUpdate.After(first.ThisUpdate))
	require.Len(t, second.RevokedCertificateEntries, 1)

	_, third := f.sign(f.request("third", "second", Revocation{Serial: "0x" + l1b.SerialNumber.Text(16)}))
	assert.Equal(t, "3", third.Number.String())
	require.Len(t, third.RevokedCertificateEntries, 2)
	assert.Equal(t, second.RevokedCertificateEntries[0], third.RevokedCertificateEntries[0], "an entry is kept as it is")
	added := third.RevokedCertificateEntries[1]
	assert.Zero(t, l1b.SerialNumber.Cmp(added.SerialNumber))
	assert.Zero(t, added.ReasonCode)
	assert.Equal(t, third.ThisUpdate, added.RevocationTime, "without a date it is the one of the CRL")

	_, fourth := f.sign(f.request("fourth", "third"))
	assert.Equal(t, "4", fourth.Number.String())
	assert.Equal(t, third.RevokedCertificateEntries, fourth.RevokedCertificateEntries)
}

// TestSignCRLKeepsExtensions: an entry keeps what the last CRL says of it.
func TestSignCRLKeepsExtensions(t *testing.T) {
	t.Parallel()
	f := newCRLFixture(t)
	invalid, err := asn1.MarshalWithParams(time.Now().Add(-time.Hour).UTC(), "generalized")
	require.NoError(t, err)
	now := time.Now().Add(-time.Hour)
	f.write("last", &x509.RevocationList{
		Number:     big.NewInt(41),
		ThisUpdate: now,
		NextUpdate: now.Add(time.Minute),
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber:   big.NewInt(7),
			RevocationTime: now,
			ReasonCode:     4,
			ExtraExtensions: []pkix.Extension{{
				Id:    oidInvalidityDate,
				Value: invalid,
			}},
		}},
	})
	review, list := f.sign(f.request("next", "last"))
	assert.Equal(t, "superseded", review.Last.Entries[0].Reason)
	assert.Contains(t, review.Warnings, extensionsWarning)
	assert.Equal(t, "42", list.Number.String())
	require.Len(t, list.RevokedCertificateEntries, 1)
	entry := list.RevokedCertificateEntries[0]
	assert.Equal(t, 4, entry.ReasonCode)
	require.Len(t, entry.Extensions, 2)
	assert.Equal(t, invalid, entry.Extensions[0].Value)
}

// TestCRLRefused: what a next CRL can not be made of.
func TestCRLRefused(t *testing.T) {
	t.Parallel()
	f := newCRLFixture(t)
	ctx := context.Background()
	now := time.Now().Add(-time.Hour)
	template := func(change func(*x509.RevocationList)) *x509.RevocationList {
		list := &x509.RevocationList{
			Number:     big.NewInt(1),
			ThisUpdate: now,
			NextUpdate: now.Add(time.Hour),
		}
		change(list)
		return list
	}
	entry := func(change func(*x509.RevocationListEntry)) func(*x509.RevocationList) {
		return func(list *x509.RevocationList) {
			e := x509.RevocationListEntry{
				SerialNumber:   big.NewInt(7),
				RevocationTime: now,
			}
			change(&e)
			list.RevokedCertificateEntries = []x509.RevocationListEntry{e}
		}
	}
	extension := func(id asn1.ObjectIdentifier, critical bool) pkix.Extension {
		return pkix.Extension{
			Id:       id,
			Critical: critical,
			Value:    []byte{0x02, 0x01, 0x01},
		}
	}
	for name, tc := range map[string]struct {
		change func(*x509.RevocationList)
		want   string
	}{
		"delta": {
			change: func(l *x509.RevocationList) {
				l.ExtraExtensions = []pkix.Extension{extension(oidDeltaCRL, true)}
			},
			want: "a delta CRL",
		},
		"distribution point": {
			change: func(l *x509.RevocationList) {
				l.ExtraExtensions = []pkix.Extension{extension(oidIssuingDistPoint, true)}
			},
			want: "of a distribution point",
		},
		"critical": {
			change: func(l *x509.RevocationList) {
				l.ExtraExtensions = []pkix.Extension{extension(asn1.ObjectIdentifier{1, 2, 3}, true)}
			},
			want: "the critical extension 1.2.3",
		},
		"number": {
			change: func(l *x509.RevocationList) { l.Number = big.NewInt(0) },
			want:   "no number",
		},
		"last number": {
			change: func(l *x509.RevocationList) { l.Number = big.NewInt(math.MaxInt64) },
			want:   "the last number there is",
		},
		"future": {
			change: func(l *x509.RevocationList) {
				l.ThisUpdate = time.Now().Add(time.Hour)
				l.NextUpdate = l.ThisUpdate.Add(time.Hour)
			},
			want: "and the clock says",
		},
		"entry that removes": {
			change: entry(func(e *x509.RevocationListEntry) { e.ReasonCode = reasonRemoveFromCRL }),
			want:   "takes a certificate off the list",
		},
		"entry of another CA": {
			change: entry(func(e *x509.RevocationListEntry) {
				e.ExtraExtensions = []pkix.Extension{extension(oidCertificateIssuer, true)}
			}),
			want: "a certificate of another CA",
		},
		"critical entry": {
			change: entry(func(e *x509.RevocationListEntry) {
				e.ExtraExtensions = []pkix.Extension{extension(asn1.ObjectIdentifier{1, 2, 3}, true)}
			}),
			want: "the critical extension 1.2.3",
		},
	} {
		f.write("last", template(tc.change))
		_, err := f.r.ReviewCRL(ctx, f.request("next", "last"))
		require.ErrorIs(t, err, ErrCRL, name)
		assert.ErrorContains(t, err, tc.want, name)
	}

	// a certificate that is revoked already, twice, of another CA, or the CA
	l1 := certificate(t, f.l1+ExtCertificate)
	f.write("last", template(entry(func(e *x509.RevocationListEntry) { e.SerialNumber = l1.SerialNumber })))
	revokeL1 := Revocation{Cert: f.l1 + ExtCertificate}
	world := pkitest.New(t)
	foreign := filepath.Join(f.dir, "foreign.pem")
	require.NoError(t, os.WriteFile(foreign, pkitest.PEM(world.Leaf), 0o600))
	for name, tc := range map[string]struct {
		req  *SignCRLRequest
		want string
	}{
		"revoked before": {f.request("next", "last", revokeL1), "is revoked already"},
		"twice":          {f.request("next", "", revokeL1, revokeL1), "is revoked already"},
		"foreign":        {f.request("next", "", Revocation{Cert: foreign}), "of another CA"},
		"itself":         {f.request("next", "", Revocation{Cert: f.root + ExtCertificate}), "signed itself"},
		"own serial": {
			f.request("next", "", Revocation{Serial: certificate(t, f.root+ExtCertificate).SerialNumber.String()}),
			"of the CA itself",
		},
		"later": {
			f.request("next", "", Revocation{Serial: "7", Date: time.Now().Add(time.Hour)}),
			"later than the date of the CRL",
		},
	} {
		_, err := f.r.ReviewCRL(ctx, tc.req)
		require.ErrorIs(t, err, ErrCRL, name)
		assert.ErrorContains(t, err, tc.want, name)
	}

	// the last CRL of another CA, and what is no CRL
	require.NoError(t, os.WriteFile(filepath.Join(f.dir, "last.crl"), world.CRL(t), 0o600))
	_, err := f.r.ReviewCRL(ctx, f.request("next", "last"))
	require.ErrorIs(t, err, ErrCRL)
	assert.ErrorContains(t, err, "the CRL is of another CA")
	require.NoError(t, os.WriteFile(filepath.Join(f.dir, "last.crl"), pkitest.PEM(world.Leaf), 0o600))
	_, err = f.r.ReviewCRL(ctx, f.request("next", "last"))
	require.ErrorContains(t, err, "has no X509 CRL")
	_, err = f.r.ReviewCRL(ctx, f.request("next", "missing"))
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.NoFileExists(t, filepath.Join(f.dir, "next.crl"))
}

// TestSignCRLGuards: nothing is signed without the approval of what was
// reviewed, for the files as they are now.
func TestSignCRLGuards(t *testing.T) {
	t.Parallel()
	f := newCRLFixture(t)
	ctx := context.Background()
	req := f.request("first", "")

	_, err := f.r.SignCRL(ctx, req, Approval{})
	require.ErrorIs(t, err, ErrNotApproved)
	_, err = f.r.SignCRL(ctx, req, approved(t, req))
	require.ErrorIs(t, err, ErrNotReviewed)

	review, err := f.r.ReviewCRL(ctx, req)
	require.NoError(t, err)
	assert.Zero(t, req.Number, "the review changes no request of the caller")
	other := review.Request.clone()
	other.Number = 9
	_, err = f.r.SignCRL(ctx, other, approved(t, review.Request))
	require.ErrorIs(t, err, ErrNotApproved)
	_, err = f.r.SignCRL(ctx, other, approved(t, other))
	require.ErrorIs(t, err, ErrNotReviewed)
	assert.NoFileExists(t, filepath.Join(f.dir, "first.crl"))

	f.sign(req)
	_, err = f.r.ReviewCRL(ctx, req)
	require.ErrorIs(t, err, ErrOutputExists)
	force := f.request("first", "first")
	force.Force = true
	_, err = f.r.ReviewCRL(ctx, force)
	require.ErrorIs(t, err, ErrOutputIsInput)

	review, err = f.r.ReviewCRL(ctx, f.request("second", "first"))
	require.NoError(t, err)
	now := time.Now().Add(-time.Hour)
	f.write("first", &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now,
		NextUpdate: now.Add(time.Hour),
	})
	_, err = f.r.SignCRL(ctx, review.Request, approved(t, review.Request))
	require.ErrorIs(t, err, ErrInputChanged)

	// the request survives the transcript of a ceremony
	data, err := json.Marshal(review.Request)
	require.NoError(t, err)
	var read SignCRLRequest
	require.NoError(t, json.Unmarshal(data, &read))
	assert.Equal(t, review.Digest, Digest(&read))
}

// TestCRLDates: the date of a CRL is later than the one of the last, and
// it does not outlive its CA.
func TestCRLDates(t *testing.T) {
	t.Parallel()
	f := newCRLFixture(t)
	f.r.now = time.Now
	_, first := f.sign(f.request("first", ""))
	_, second := f.sign(f.request("second", "first"))
	assert.True(t, second.ThisUpdate.After(first.ThisUpdate), "two CRLs in one second")

	// a clock that stands still
	at := second.ThisUpdate
	f.r.now = func() time.Time { return at }
	review, err := f.r.ReviewCRL(context.Background(), f.request("third", "second"))
	require.NoError(t, err)
	assert.True(t, review.ThisUpdate.After(second.ThisUpdate))
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = f.r.SignCRL(cancelled, review.Request, approved(t, review.Request))
	require.Error(t, err)
	_, err = f.r.SignCRL(context.Background(), review.Request, approved(t, review.Request))
	require.ErrorIs(t, err, ErrCRL)

	ca := certificate(t, f.root+ExtCertificate)
	f.r.now = time.Now
	long := f.request("long", "second")
	long.Valid = 100 * 365 * 24 * time.Hour
	review, list := f.sign(long)
	assert.Contains(t, review.Warnings, cutCRLWarning)
	assert.Equal(t, ca.NotAfter, list.NextUpdate)

	bySerial, err := f.r.ReviewCRL(context.Background(), f.request("serial", "", Revocation{Serial: "0x1f"}))
	require.NoError(t, err)
	require.Len(t, bySerial.Revoked, 1)
	assert.Contains(t, bySerial.Warnings, fmt.Sprintf(serialWarning, bySerial.Revoked[0].Serial))
	f.r.now = func() time.Time { return ca.NotBefore.Add(time.Hour + time.Millisecond) }
	_, err = f.r.ReviewCRL(context.Background(), f.request("now", "", Revocation{Serial: "31", Date: f.r.now()}))
	require.NoError(t, err, "a date of the same second is not later")
	f.r.now = time.Now
	byCert, err := f.r.ReviewCRL(context.Background(), f.request("cert", "", Revocation{Cert: f.l1 + ExtCertificate}))
	require.NoError(t, err)
	assert.Empty(t, byCert.Warnings)

	f.r.now = func() time.Time { return ca.NotAfter.Add(time.Hour) }
	_, err = f.r.ReviewCRL(context.Background(), f.request("late", "second"))
	require.ErrorIs(t, err, ErrCRL)
	assert.ErrorContains(t, err, "is not valid at")
}

func TestCRLRequestIsValidated(t *testing.T) {
	t.Parallel()
	var none *SignCRLRequest
	require.Error(t, none.Validate())
	assert.Empty(t, Digest(none))
	for want, change := range map[string]func(*SignCRLRequest){
		"the certificate of the CA": func(r *SignCRLRequest) { r.CACert = "" },
		"the key of the CA":         func(r *SignCRLRequest) { r.CAKey = "" },
		"the next update":           func(r *SignCRLRequest) { r.Valid = 0 },
		"named by its file or by":   func(r *SignCRLRequest) { r.Revoke = []Revocation{{}} },
		"is not a serial number":    func(r *SignCRLRequest) { r.Revoke = []Revocation{{Serial: "1f"}} },
		"is not a reason":           func(r *SignCRLRequest) { r.Revoke = []Revocation{{Serial: "1", Reason: "certificateHold"}} },
		"is not valid UTF-8":        func(r *SignCRLRequest) { r.Last = "\xff" },
		"output":                    func(r *SignCRLRequest) { r.Output = "" },
	} {
		req := &SignCRLRequest{
			CACert: "ca.pem",
			CAKey:  "ca.key",
			Valid:  time.Hour,
			Output: "out",
		}
		require.NoError(t, req.Validate())
		change(req)
		assert.ErrorContains(t, req.Validate(), want)
	}
}

func TestParseSerial(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]int64{
		"31":   31,
		"0x1f": 31,
		"0X1F": 31,
	} {
		got, err := ParseSerial(text)
		require.NoError(t, err)
		assert.Equal(t, want, got.Int64())
	}
	for _, text := range []string{"", "0", "-1", "+1", "0x", "0x-1", "1f", "1_0", "1 2", "0x0"} {
		_, err := ParseSerial(text)
		assert.Error(t, err, text)
	}
}

func TestCheckCRLIssuer(t *testing.T) {
	t.Parallel()
	world := pkitest.New(t)
	require.NoError(t, CheckCRLIssuer(world.CA.Certificate))
	require.ErrorContains(t, CheckCRLIssuer(world.Leaf.Certificate), "not the certificate of a CA")
	signs := testca.NewEntity(testca.Authority, testca.KeyUsage(x509.KeyUsageCertSign))
	require.ErrorContains(t, CheckCRLIssuer(signs.Certificate), "crl sign")
}

func TestParseCRL(t *testing.T) {
	t.Parallel()
	world := pkitest.New(t)
	der := world.CRL(t)
	for _, data := range [][]byte{der, EncodeCRL(der)} {
		list, err := ParseCRL(data)
		require.NoError(t, err)
		assert.Equal(t, der, list.Raw)
	}
	_, err := ParseCRL(append(EncodeCRL(der), EncodeCRL(der)...))
	require.ErrorContains(t, err, "more than the CRL")
	_, err = ParseCRL([]byte("no CRL"))
	require.Error(t, err)
}

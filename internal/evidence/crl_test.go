package evidence

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newCRL returns a CRL of the CA.
func newCRL(t *testing.T, ca *x509.Certificate, key *ecdsa.PrivateKey, number int64, date time.Time, entries ...x509.RevocationListEntry) *x509.RevocationList {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                date,
		NextUpdate:                date.AddDate(0, 6, 0),
		RevokedCertificateEntries: entries,
	}, ca, key)
	require.NoError(t, err)
	list, err := x509.ParseRevocationList(der)
	require.NoError(t, err)
	return list
}

// TestVerifyCRL: a signing session of a CRL, sealed as the program seals
// it, with a CRL that is not the next one after the CRL of its plan.
func TestVerifyCRL(t *testing.T) {
	t.Parallel()
	const (
		step      = "root_crl"
		operation = "sign a CRL"
	)
	p := newPKI(t)
	date := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	revoked := x509.RevocationListEntry{
		SerialNumber:   big.NewInt(4711),
		RevocationTime: date.Add(-time.Hour),
		ReasonCode:     1,
	}
	added := x509.RevocationListEntry{
		SerialNumber:   big.NewInt(4712),
		RevocationTime: date.Add(time.Hour),
	}
	otherReason, otherDate := revoked, revoked
	otherReason.ReasonCode = 4
	otherDate.RevocationTime = date.Add(-2 * time.Hour)
	last := newCRL(t, p.root, p.rootKey, 1, date, revoked)
	next := newCRL(t, p.root, p.rootKey, 2, date.Add(time.Hour), revoked, added)

	for name, c := range map[string]struct {
		// der has the files of the plan in DER
		der  bool
		list *x509.RevocationList
		// made is the CRL of the step.finish record, list without it
		made *x509.RevocationList
		// subject is the CA of the record, the root without it
		subject string
		want    string
	}{
		"the next one": {
			list: next,
		},
		"the next one, after files in DER": {
			der:  true,
			list: next,
		},
		"an entry of a CRL in DER is lost": {
			der:  true,
			list: newCRL(t, p.root, p.rootKey, 2, date.Add(time.Hour), added),
			want: "the CRL 2 does not have the entry of 4711 as the CRL 1 has it",
		},
		"an entry is lost": {
			list: newCRL(t, p.root, p.rootKey, 2, date.Add(time.Hour), added),
			want: "the CRL 2 does not have the entry of 4711 as the CRL 1 has it",
		},
		"an entry has another reason": {
			list: newCRL(t, p.root, p.rootKey, 2, date.Add(time.Hour), otherReason, added),
			want: "the CRL 2 does not have the entry of 4711 as the CRL 1 has it",
		},
		"an entry has another date": {
			list: newCRL(t, p.root, p.rootKey, 2, date.Add(time.Hour), otherDate, added),
			want: "the CRL 2 does not have the entry of 4711 as the CRL 1 has it",
		},
		"it goes back": {
			list: newCRL(t, p.root, p.rootKey, 1, date.Add(time.Hour), revoked, added),
			want: "the CRL 1 does not follow the CRL 1",
		},
		"it leaves a number out": {
			list: newCRL(t, p.root, p.rootKey, 3, date.Add(time.Hour), revoked, added),
			want: "the CRL has the number 3, and 2 is the next one",
		},
		"the record has another CA": {
			list:    next,
			subject: "CN=Other",
			want:    "the CRL 1 is not the CRL of the step root_crl",
		},
		"it is not newer": {
			list: newCRL(t, p.root, p.rootKey, 2, date, revoked, added),
			want: "the CRL 2 is not newer than the CRL 1",
		},
		"it is of another key": {
			list: newCRL(t, p.root, newKey(t), 2, date.Add(time.Hour), revoked, added),
			want: `no certificate of the session or of its plan signs the CRL of "CN=Root"`,
		},
		"the record is of another CRL": {
			list: next,
			made: newCRL(t, p.root, p.rootKey, 3, date.Add(time.Hour), revoked, added),
			want: "the CRL 1 is not the CRL of the step root_crl",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := options(t, step)
			opts.Type = SessionSigning
			root, crl := pemOf(pemCertificate, p.root.Raw), pemOf(pemCRL, last.Raw)
			if c.der {
				root, crl = p.root.Raw, last.Raw
			}
			opts.Plan = append(opts.Plan, File{Path: "root.pem", Data: root}, File{Path: "last.crl", Data: crl})
			s := create(t, opts)
			made := c.made
			if made == nil {
				made = c.list
			}
			record(t, s, step,
				Approval{Operation: operation, Key: keyOf(t, "root", p.rootKey), Request: requestDigest(operation, step)},
				StepStart{Kind: KindCRL, Operation: operation, Request: map[string]string{"step": step}})
			require.NoError(t, s.WriteFile(step, "out/t_root_crl.crl", pemOf(pemCRL, c.list.Raw)))
			record(t, s, step, StepFinish{
				Subject: cmp.Or(c.subject, "CN=Root"),
				SHA256:  hexSum(c.list.Raw),
				CRL: &CRLMade{
					Number:     made.Number.String(),
					Entries:    len(made.RevokedCertificateEntries),
					ThisUpdate: made.ThisUpdate,
					NextUpdate: made.NextUpdate,
				},
			})
			_, err := s.Close()
			require.NoError(t, err)

			v := verify(s.Dir())[0]
			if c.want == "" {
				assert.True(t, v.OK(), "%v", v.Findings)
				return
			}
			require.False(t, v.OK())
			assert.Contains(t, problems(v, VerifyResults), "out/t_root_crl.crl: "+c.want, "%v", v.Findings)
		})
	}
}

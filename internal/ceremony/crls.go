package ceremony

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/oid"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// usageCRLSign is the key usage a certificate profile gives a CA that
// signs CRLs.
const usageCRLSign = "crl sign"

// privateKeyLabel ends the first line of a private key in PEM, of any kind.
const privateKeyLabel = "PRIVATE KEY-----"

// addresses are the rules of the addresses of a signing: each is one a
// client can ask, and none is an extension the certificate profile has as
// well, since the library takes that one and drops the address.
func (l *linter) addresses(e entry, s Signing) {
	profile := l.profile(s.Profile)
	for _, a := range []struct {
		key, value string
		extension  asn1.ObjectIdentifier
	}{
		{keyCRL, s.Addresses.CRL, oid.ExtensionCRLDistributionPoints},
		{keyIssuer, s.Addresses.Issuer, oid.ExtensionAuthorityInfoAccess},
		{keyOCSP, s.Addresses.OCSP, oid.ExtensionAuthorityInfoAccess},
	} {
		if a.value == "" {
			continue
		}
		line := l.at(e, keyAddresses, a.key)
		if problem := addressProblem(a.value); problem != "" {
			l.add(pkiconf.Error, RuleAddress, line,
				fmt.Sprintf("%s: the address %q %s", e, a.value, problem),
				fmt.Sprintf("http://<host>/<path>/%s, where %s becomes the key identifier of the issuer", IssuerIDMark, IssuerIDMark))
			continue
		}
		if profile == nil {
			continue
		}
		for _, ext := range profile.Extensions {
			if asn1.ObjectIdentifier(ext.ID).Equal(a.extension) {
				l.add(pkiconf.Error, RuleAddress, line,
					fmt.Sprintf("%s: the certificate profile %q has the extension %s, and the address is not used", e, s.Profile, a.extension),
					"remove the extension from the profile, or the address")
			}
		}
	}
}

// The keys of the addresses of a signing.
const (
	keyCRL  = "crl"
	keyOCSP = "ocsp"
)

// addressProblem says why an address is none a certificate can have;
// empty for one it can have.
func addressProblem(address string) string {
	if strings.ContainsFunc(address, func(r rune) bool { return r > unicode.MaxASCII || r <= ' ' || r == 0x7f }) {
		return "has a character no address has"
	}
	// the library puts the key identifier in the place of both, and of no
	// other variable
	if strings.Contains(strings.ReplaceAll(address, "${ISSUER_ID}", ""), "${") {
		return "has a variable that nothing replaces"
	}
	u, err := url.Parse(address)
	switch {
	case err != nil || u.Hostname() == "":
		return "is not an address"
	case u.Scheme != "http" && u.Scheme != "https":
		return "is not of http or https"
	case u.User != nil:
		return "has a user"
	}
	return ""
}

// crls are the rules of the CRLs: the CRLs of a CA follow each other, each
// is made with a certificate that signs CRLs, and what it revokes was
// signed by the CA.
func (l *linter) crls() {
	p := l.plan
	// the CRL that follows a last one, for each CA: a CA has one line of
	// CRLs, which starts with none or with a file
	next := make(map[[2]string]entry)
	// what the CRLs of the plan revoke, by their IDs, each with what the
	// ones before it do
	revoked := make(map[string]map[string]bool)
	for i, c := range p.CRLs {
		e := entry{
			kind:  kindCRL,
			list:  listCRLs,
			index: i,
			id:    c.ID,
		}
		ca, known := l.crlIssuer(e, c.Issuer)
		if known {
			at := [2]string{c.Issuer.ID, ""}
			if ca != nil {
				at[0] = hexDigest(ca.Raw)
			}
			if isEntryID(c.Last) {
				at[1] = c.Last
			}
			if other, ok := next[at]; ok {
				l.add(pkiconf.Error, RuleCRL, cmp.Or(l.at(e, keyLast), l.at(e, keyID)),
					fmt.Sprintf("%s and %s follow the same CRL of %s, or none does: the CRLs of a CA follow each other", other, e, c.Issuer),
					fmt.Sprintf("%s: %s", keyLast, other.id))
			} else {
				next[at] = e
			}
		}
		seen := make(map[string]bool)
		if isEntryID(c.Last) {
			maps.Copy(seen, revoked[c.Last])
		}
		if known {
			if list := l.lastCRL(e, c, i, ca); list != nil {
				for _, old := range list.RevokedCertificateEntries {
					seen[old.SerialNumber.String()] = true
				}
			}
		}
		l.crlValid(e, c.Valid)
		for at, rev := range c.Revoke {
			name := l.revoked(e, at, c, rev, ca, known)
			if name != "" && seen[name] {
				l.add(pkiconf.Error, RuleCRL, l.at(e, keyRevoke, at),
					fmt.Sprintf("%s revokes %q, which is revoked already", e, cmp.Or(rev.Cert, rev.Serial)), "")
			}
			seen[name] = true
		}
		if _, ok := revoked[c.ID]; !ok {
			revoked[c.ID] = seen
		}
	}
}

// holdsKey reports a file of the plan with a private key next to what it is
// named for: a session copies the file into evidence that others get.
func (l *linter) holdsKey(e entry, name string, data []byte, line int) bool {
	if !bytes.Contains(data, []byte(privateKeyLabel)) {
		return false
	}
	l.add(pkiconf.Error, RuleFile, line,
		fmt.Sprintf("%s: %q holds a private key: a session copies the files of the plan", e, name),
		"a file without the key")
	return true
}

// crlIssuer are the rules of the CA of a CRL. It returns the certificate
// of a CA from outside the plan, and whether the CA is known.
func (l *linter) crlIssuer(e entry, issuer Issuer) (*x509.Certificate, bool) {
	p := l.plan
	line := l.at(e, keyIssuer)
	switch {
	case issuer.IsZero():
		l.add(pkiconf.Error, RuleIssuer, line, e.String()+" has no issuer",
			"the id of a root or of a signing of the plan, or the cert and the key of a CA that is not in it")
		return nil, false
	case issuer.External():
		ca := l.externalIssuer(e, issuer, x509.KeyUsageCRLSign)
		return ca, ca != nil
	}
	name, csr, ids := "", "", make([]string, 0, len(p.Roots)+len(p.Signings))
	found := false
	for _, r := range p.Roots {
		ids = append(ids, r.ID)
		if r.ID == issuer.ID && !found {
			name, found = r.Profile, true
		}
	}
	for _, s := range p.Signings {
		ids = append(ids, s.ID)
		if s.ID == issuer.ID && !found {
			name, csr, found = s.Profile, s.CSR, true
		}
	}
	if !found {
		l.add(pkiconf.Error, RuleIssuer, line,
			fmt.Sprintf("%s: issuer %q is no root and no signing of the plan", e, issuer.ID),
			meant(issuer.ID, ids, "the roots and the signings are: "))
		return nil, false
	}
	if csr != "" {
		l.add(pkiconf.Error, RuleIssuer, line,
			fmt.Sprintf("%s: the key of %q was created elsewhere, for the request %q: no session of the plan has it", e, issuer.ID, csr),
			"the CA signs its CRL where its key is, with a plan that has its cert and its key")
		return nil, false
	}
	if profile := l.profile(name); profile != nil &&
		(!profile.CAConstraint.IsCA || pkiconf.KeyUsageOf(profile)&x509.KeyUsageCRLSign == 0) {
		l.add(pkiconf.Error, RuleIssuer, line,
			fmt.Sprintf("%s: the certificate of %q is made with the profile %q, which signs no CRL", e, issuer.ID, name),
			fmt.Sprintf("a profile of a CA with %q in its usages", usageCRLSign))
	}
	return nil, true
}

// lastCRL are the rules of the last CRL of the CA: an earlier CRL of the
// plan of the same CA, or a file with the last CRL of a CA from outside
// it, whose certificate is ca. It returns the CRL of a file.
func (l *linter) lastCRL(e entry, c CRL, index int, ca *x509.Certificate) *x509.RevocationList {
	p := l.plan
	line := l.at(e, keyLast)
	switch {
	case c.Last == "" && c.Issuer.External():
		l.add(pkiconf.Warning, RuleCRL, l.at(e, keyID),
			fmt.Sprintf("%s has no %s: it is the first CRL of %s, with the number 1 and no earlier entry", e, keyLast, c.Issuer),
			"the file with the last CRL of the CA, when there is one")
	case c.Last == "":
	case isEntryID(c.Last):
		var earlier []string
		for _, other := range p.CRLs[:index] {
			if other.Issuer == c.Issuer {
				earlier = append(earlier, other.ID)
			}
		}
		if !slices.Contains(earlier, c.Last) {
			l.add(pkiconf.Error, RuleCRL, line,
				fmt.Sprintf("%s: %q is no earlier CRL of %s in the plan", e, c.Last, c.Issuer),
				meant(c.Last, earlier, "the earlier ones are: "))
		}
	case !c.Issuer.External():
		l.add(pkiconf.Error, RuleCRL, line,
			fmt.Sprintf("%s: the last CRL is the file %q, and its CA %q is of the plan", e, c.Last, c.Issuer),
			"the id of the earlier CRL, or the cert and the key of the CA in the place of its id")
	default:
		_, data, ok := l.file(c.Last, "the last CRL", line)
		if !ok || l.holdsKey(e, c.Last, data, line) {
			return nil
		}
		list, err := ops.ParseCRL(data)
		if err != nil {
			l.add(pkiconf.Error, RuleFile, line, fmt.Sprintf("%s: %q is not a CRL", e, c.Last), "")
			return nil
		}
		if err := ops.CheckCRL(list, ca); err != nil {
			l.add(pkiconf.Error, RuleCRL, line, fmt.Sprintf("%s: %q: %s", e, c.Last, err), "")
			return nil
		}
		return list
	}
	return nil
}

// crlValid are the rules of the time to the next update.
func (l *linter) crlValid(e entry, valid string) {
	line := l.at(e, keyValid)
	suggestion := fmt.Sprintf("the time to the next CRL, as %s: 4380h for six months", keyValid)
	switch d, err := time.ParseDuration(valid); {
	case valid == "":
		l.add(pkiconf.Error, RuleCRL, cmp.Or(line, l.at(e, keyID)),
			fmt.Sprintf("%s has no %s: a CRL says when the next one is there", e, keyValid), suggestion)
	case err != nil || d < time.Second:
		l.add(pkiconf.Error, RuleCRL, line,
			fmt.Sprintf("%s: %q is no time to the next CRL", e, valid), suggestion)
	}
}

// revoked are the rules of a certificate a CRL revokes. known says that
// the CA is known, and ca is its certificate when it is from outside the
// plan. It returns what names the certificate in every CRL: its serial
// number, or the ID of its signing; empty when neither is known.
func (l *linter) revoked(e entry, at int, c CRL, rev Revoked, ca *x509.Certificate, known bool) string {
	name := ""
	entryLine := l.at(e, keyRevoke, at)
	line := func(key string) int { return l.at(e, keyRevoke, at, key) }
	if (rev.Cert == "") == (rev.Serial == "") {
		l.add(pkiconf.Error, RuleCRL, entryLine,
			fmt.Sprintf("%s: a certificate to revoke is named by its %s or by its %s", e, keyCert, keySerial), "one of the two")
	}
	if rev.Serial != "" {
		serial, err := ops.ParseSerial(rev.Serial)
		if err != nil {
			l.add(pkiconf.Error, RuleCRL, line(keySerial), fmt.Sprintf("%s: %s", e, err), "")
		} else {
			name = serial.String()
		}
	}
	if err := ops.CheckReason(rev.Reason); err != nil {
		l.add(pkiconf.Error, RuleCRL, line(keyReason), fmt.Sprintf("%s: %s", e, err), "")
	}
	switch date, err := revokedAt(rev.Date); {
	case err != nil:
		l.add(pkiconf.Error, RuleCRL, line(keyDate),
			fmt.Sprintf("%s: %q is no date", e, rev.Date), "2026-12-31, or 2026-12-31T10:00:00Z")
	case date.After(l.now):
		l.add(pkiconf.Error, RuleCRL, line(keyDate),
			fmt.Sprintf("%s: %q is not there yet: a certificate is revoked from a date before the CRL", e, rev.Date), "")
	}
	if rev.Cert == "" || !known {
		return name
	}
	switch {
	case isEntryID(rev.Cert):
		name = rev.Cert
		var signed []string
		for _, s := range l.plan.Signings {
			if s.Issuer == c.Issuer {
				signed = append(signed, s.ID)
			}
		}
		if !slices.Contains(signed, rev.Cert) {
			l.add(pkiconf.Error, RuleCRL, line(keyCert),
				fmt.Sprintf("%s: %q is no signing of the plan with the issuer %s", e, rev.Cert, c.Issuer),
				meant(rev.Cert, signed, "the signings of the issuer are: "))
		}
	case !c.Issuer.External():
		l.add(pkiconf.Error, RuleCRL, line(keyCert),
			fmt.Sprintf("%s: the certificate is the file %q, and its CA %q is of the plan", e, rev.Cert, c.Issuer),
			fmt.Sprintf("the id of its signing, or its %s", keySerial))
	default:
		_, data, ok := l.file(rev.Cert, "the certificate to revoke", line(keyCert))
		if !ok || l.holdsKey(e, rev.Cert, data, line(keyCert)) {
			return ""
		}
		crt, err := certutil.ParseFromPEM(data)
		if err != nil {
			l.add(pkiconf.Error, RuleFile, line(keyCert), fmt.Sprintf("%s: %q is not a certificate in PEM", e, rev.Cert), "")
			return ""
		}
		name = crt.SerialNumber.String()
		if err := ops.CheckRevoked(crt, ca); err != nil {
			l.add(pkiconf.Error, RuleCRL, line(keyCert), fmt.Sprintf("%s: %q: %s", e, rev.Cert, err), "")
		}
	}
	return name
}

// firstRevocation is the first year a certificate was revoked in: a date
// before it is a mistake, and a CRL has no date of the year 0.
const firstRevocation = 1980

// revokedAt reads the date of a revocation; the zero time for none.
func revokedAt(date string) (time.Time, error) {
	if date == "" {
		return time.Time{}, nil
	}
	at, err := time.Parse(time.DateOnly, date)
	if err != nil {
		at, err = time.Parse(time.RFC3339, date)
	}
	if err == nil && at.UTC().Year() < firstRevocation {
		err = errors.Errorf("%q is before the year %d", date, firstRevocation)
	}
	return at.UTC().Truncate(time.Second), err
}

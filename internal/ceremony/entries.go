package ceremony

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// newKey is what a plan says about the key of a root or of a request.
type newKey struct {
	entry entry
	// provider is where the key is made; nil for a key in plain, and for
	// a provider that was not found.
	provider *providerInfo
	// plain says that the plan asks for a key in a file.
	plain bool
	// algo, size and purpose are the key request of the CSR profile, or
	// the key a profile without one gets. algo is empty when the profile
	// was not read.
	algo    string
	size    int
	purpose csr.KeyPurpose
	// valid says that the library takes the key request: the rules of a
	// provider are for such a key.
	valid bool
	// label is the label the key is created with, and series says that a
	// time stamp and a random part are put at its end.
	label  string
	series bool
}

// uses works out what the certificate of each signing is: of a CA, when
// another signing names it as its issuer or its profile makes one, or of
// a leaf. A signing whose profile is not known has no use.
func (l *linter) uses() {
	// an issuer is looked for among the roots first
	issuing := make(map[string]bool)
	for _, s := range l.plan.Signings {
		isRoot := slices.ContainsFunc(l.plan.Roots, func(r Root) bool { return r.ID == s.Issuer.ID })
		if s.Issuer.ID != "" && !isRoot {
			issuing[s.Issuer.ID] = true
		}
	}
	for _, c := range l.plan.CRLs {
		if c.Issuer.ID != "" && !l.plan.isRoot(c.Issuer.ID) {
			issuing[c.Issuer.ID] = true
		}
	}
	l.used = make(map[string]pkiconf.Use)
	for _, s := range l.plan.Signings {
		if _, ok := l.used[s.ID]; ok || s.ID == "" {
			continue
		}
		use := pkiconf.UseUnknown
		if profile := l.profile(s.Profile); profile != nil {
			use = pkiconf.UseLeaf
			if profile.CAConstraint.IsCA {
				use = pkiconf.UseCA
			}
		}
		if issuing[s.ID] {
			use = pkiconf.UseCA
		}
		l.used[s.ID] = use
	}
}

// profile returns a certificate profile of the CA configuration, or nil.
func (l *linter) profile(name string) *authority.CertProfile {
	if l.ca == nil {
		return nil
	}
	info, ok := l.ca.Profile(name)
	if !ok {
		return nil
	}
	return info.Profile
}

// roots are the rules of the roots.
func (l *linter) roots() {
	for i, r := range l.plan.Roots {
		e := entry{
			kind:  kindRoot,
			list:  listRoots,
			index: i,
			id:    r.ID,
		}
		key := l.key(e, r.Provider, r.CSRProfile, r.KeyLabel, r.SAN, false, pkiconf.UseRoot)
		l.pair(e, r.Profile, pkiconf.Pairing{
			Use:     pkiconf.UseRoot,
			KeyAlgo: key.algo,
		})
	}
}

// requests are the rules of the requests.
func (l *linter) requests() {
	for i, r := range l.plan.Requests {
		e := entry{
			kind:  kindRequest,
			list:  listRequests,
			index: i,
			id:    r.ID,
		}
		use := l.used[r.ID]
		l.key(e, r.Provider, r.CSRProfile, r.KeyLabel, r.SAN, r.PlainKey, use)
		if r.PlainKey && use == pkiconf.UseCA {
			l.add(pkiconf.Error, RulePlainKey, l.at(e, keyPlainKey),
				fmt.Sprintf("%s has %s, and its certificate is the one of a CA: the key of a CA is not written to a file", e, keyPlainKey),
				fmt.Sprintf("remove %s and name the provider that keeps the key", keyPlainKey))
		}
	}
}

// key are the rules of the key of a root or of a request, and of its
// request: the provider, the CSR profile, the label and the names.
func (l *linter) key(e entry, providerName, csrProfile, label string, san []string, plain bool, use pkiconf.Use) *newKey {
	key := &newKey{
		entry: e,
		plain: plain,
	}
	l.keys = append(l.keys, key)

	switch line := l.at(e, keyProvider); {
	case plain && providerName != "":
		l.add(pkiconf.Warning, RulePlainKey, line,
			fmt.Sprintf("%s has %s: its key is made in memory, and provider %q is not used", e, keyPlainKey, providerName),
			fmt.Sprintf("remove %s, or %s", keyProvider, keyPlainKey))
	case plain:
	case providerName == "":
		l.add(pkiconf.Error, RuleProvider, line, e.String()+" has no provider: nothing says where its key is created",
			fmt.Sprintf("%s, or the manufacturer and the model of a provider of the crypto configuration", ProviderDefault))
	default:
		key.provider = l.provider(providerName, line)
	}

	if path, data, ok := l.file(csrProfile, keyCSRProfile, l.at(e, keyCSRProfile)); ok {
		report := pkiconf.LintCSRProfileData(path, data, pkiconf.CSROptions{
			Use:    use,
			Lookup: l.opts.Lookup,
		})
		l.expanded(path, report.Content, report.Variables)
		l.addAll(report.Findings)
		if req := report.Request; req != nil {
			key.algo, key.size, key.purpose = pkiconf.DefaultKeyAlgo, pkiconf.DefaultKeySize, csr.SigningKey
			key.valid = true
			if kr := req.KeyRequest; kr != nil {
				key.algo, key.size, key.purpose = kr.Algo(), kr.Size(), csr.KeyPurpose(kr.Purpose())
				key.valid = kr.Validate() == nil
				key.label = kr.Label()
			}
		}
	}

	line := l.at(e, keyKeyLabel)
	switch {
	case label == "":
		l.add(pkiconf.Error, RuleKeyLabel, line, e.String()+" has no key_label: a key is found again by its label",
			fmt.Sprintf("a label that ends with %s gets a time stamp and a random part", ops.LabelSuffix))
	case strings.ContainsFunc(label, unicode.IsControl):
		l.add(pkiconf.Error, RuleKeyLabel, line, e.String()+": the key label has a control character", "")
	case key.label != "":
		// ops takes the label of the profile in the place of the one of
		// the request, as it is written
		l.add(pkiconf.Warning, RuleKeyLabel, line,
			fmt.Sprintf("%s: the CSR profile gives the key the label %q, and key_label of the plan is not used", e, key.label),
			"remove label from the key of the CSR profile")
	default:
		key.label = label
		key.series = strings.HasSuffix(label, ops.LabelSuffix)
	}

	l.names(e, san)
	l.supported(key)

	if p := key.provider; p != nil && p.kind == cryptoprov.ProviderTypeInMemory && isCA(use) {
		l.add(pkiconf.Warning, RulePlainKey, l.at(e, keyProvider),
			fmt.Sprintf("%s: provider %s keeps its keys in the memory of the program, so the key of this CA is written to a file in plain", e, p.name()),
			"a provider with a token or a KMS for a ceremony that is not a test")
	}
	return key
}

// isCA reports the use of a CA, a root included.
func isCA(use pkiconf.Use) bool {
	return use == pkiconf.UseCA || use == pkiconf.UseRoot
}

// names checks the subject alternative names an entry gives.
func (l *linter) names(e entry, san []string) {
	for i, name := range san {
		if _, err := csr.ParseSAN([]string{name}); err != nil {
			l.add(pkiconf.Error, pkiconf.RuleSAN, l.at(e, keySAN, i),
				fmt.Sprintf("%s: %q is not a subject alternative name the library takes", e, name),
				"a DNS name, an IP address, an email address or a URI")
		}
	}
}

// pair checks the certificate profile of an entry together with what the
// plan uses it for. The findings are the ones of pkiconf, at the line the
// plan names the profile on: the plan decides what a profile is used for.
func (l *linter) pair(e entry, profile string, pairing pkiconf.Pairing) {
	line := l.at(e, keyProfile)
	if profile == "" {
		l.add(pkiconf.Error, pkiconf.RuleNoProfile, line, e.String()+" has no profile",
			"the name of a certificate profile of the CA configuration")
		return
	}
	// a configuration that is not read has said so itself
	if l.ca == nil || len(l.ca.Profiles) == 0 {
		return
	}
	pairing.Profile = profile
	for _, f := range l.ca.Pair(pairing, l.now) {
		f.File = l.path
		f.Line = line
		f.Message = e.String() + ": " + f.Message
		l.addFinding(f)
	}
}

// The states of the issuer of a signing while the plan is walked.
const (
	unresolved = iota
	resolving
	resolved
)

// signer is the issuer of a signing, as far as it is worked out.
type signer struct {
	state int
	// info is what a pairing needs of the issuer; nil when the issuer is
	// not known.
	info *pkiconf.IssuerInfo
}

// signings are the rules of the signings.
func (l *linter) signings() {
	p := l.plan
	l.signers = make([]signer, len(p.Signings))
	seen := make(map[string]bool)
	for i, s := range p.Signings {
		e := l.signing(i)
		// the rules of a signing whose ID another one has were said for
		// the first
		first := !seen[s.ID]
		seen[s.ID] = true

		algo := ""
		request, key := l.requestOf(s.ID)
		switch {
		case s.CSR != "" && request != nil:
			l.add(pkiconf.Error, RuleRequest, l.at(e, keyCSR),
				fmt.Sprintf("%s has a %s, and the plan has the request %q: a signing signs one request", e, keyCSR, s.ID),
				fmt.Sprintf("remove %s, or give the signing another id", keyCSR))
		case s.CSR != "":
			algo = l.externalRequest(e, s.CSR)
		case request == nil && s.ID != "":
			l.add(pkiconf.Error, RuleRequest, l.at(e, keyID),
				fmt.Sprintf("%s signs no request: the plan has no request %q, and the signing names no %s", e, s.ID, keyCSR),
				meant(s.ID, l.requestIDs(), "the requests are: "))
		case key != nil:
			algo = key.algo
		}

		issuer := l.signer(i)
		if first {
			l.pair(e, s.Profile, pkiconf.Pairing{
				Use:     l.used[s.ID],
				KeyAlgo: algo,
				Issuer:  issuer,
			})
		}
		l.names(e, s.SAN)
		l.addresses(e, s)
	}
}

// signing returns the entry of a signing.
func (l *linter) signing(i int) entry {
	return entry{
		kind:  kindSigning,
		list:  listSignings,
		index: i,
		id:    l.plan.Signings[i].ID,
	}
}

// requestOf returns the request of the plan with an ID, and what is known
// of its key.
func (l *linter) requestOf(id string) (*Request, *newKey) {
	if id == "" {
		return nil, nil
	}
	for i := range l.plan.Requests {
		if l.plan.Requests[i].ID != id {
			continue
		}
		for _, key := range l.keys {
			if key.entry.kind == kindRequest && key.entry.index == i {
				return &l.plan.Requests[i], key
			}
		}
		return &l.plan.Requests[i], nil
	}
	return nil, nil
}

func (l *linter) requestIDs() []string {
	ids := make([]string, 0, len(l.plan.Requests))
	for _, r := range l.plan.Requests {
		if r.ID != "" {
			ids = append(ids, r.ID)
		}
	}
	return ids
}

// meant returns the suggestion for a name that is not one of the known
// ones: the nearest of them, or all of them after intro.
func meant(name string, known []string, intro string) string {
	lower := strings.ToLower(name)
	for _, k := range known {
		if strings.ToLower(k) == lower {
			return fmt.Sprintf("write %q", k)
		}
	}
	if len(known) == 0 {
		return ""
	}
	return intro + strings.Join(slices.Sorted(slices.Values(known)), ", ")
}

// The types of a PEM block with a certificate request, and with a
// certificate.
const (
	pemRequest     = "CERTIFICATE REQUEST"
	pemNewRequest  = "NEW CERTIFICATE REQUEST"
	pemCertificate = "CERTIFICATE"
)

// externalRequest checks the file of a request that does not come from
// the plan, and returns the algorithm of its key, or "".
func (l *linter) externalRequest(e entry, name string) string {
	line := l.at(e, keyCSR)
	_, data, ok := l.file(name, keyCSR, line)
	if !ok {
		return ""
	}
	refuse := func(reason string) string {
		l.add(pkiconf.Error, RuleFile, line, fmt.Sprintf("%s %q %s", keyCSR, name, reason), "")
		return ""
	}
	if l.holdsKey(e, name, data, line) {
		return ""
	}
	block, _ := pem.Decode(data)
	if block == nil || (block.Type != pemRequest && block.Type != pemNewRequest) {
		return refuse("is not a certificate request in PEM")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return refuse("is not read as a certificate request")
	}
	if err := request.CheckSignature(); err != nil {
		return refuse("is not signed with its own key")
	}
	info, err := certutil.NewKeyInfo(request.PublicKey)
	if err != nil {
		return ""
	}
	return info.Type
}

// signer returns the issuer of signing i, as a pairing takes it, or nil
// when it is not known. It follows the issuers of the plan up to a root or
// to a CA that is not in the plan, and finds a plan that leads back to
// the signing.
func (l *linter) signer(i int) *pkiconf.IssuerInfo {
	switch l.signers[i].state {
	case resolved:
		return l.signers[i].info
	case resolving:
		e := l.signing(i)
		l.add(pkiconf.Error, RuleIssuer, l.at(e, keyIssuer),
			fmt.Sprintf("the issuers of %s lead back to it: none of these certificates can be signed first", e),
			"one of them is signed by a root, or by a CA that is not in the plan")
		return nil
	}
	l.signers[i].state = resolving
	info := l.issuerOf(i)
	l.signers[i] = signer{
		state: resolved,
		info:  info,
	}
	return info
}

// issuerOf finds the issuer signing i names.
func (l *linter) issuerOf(i int) *pkiconf.IssuerInfo {
	p := l.plan
	s := p.Signings[i]
	e := l.signing(i)
	line := l.at(e, keyIssuer)
	switch {
	case s.Issuer.IsZero():
		l.add(pkiconf.Error, RuleIssuer, line, e.String()+" has no issuer",
			"the id of a root or of a signing of the plan, or the cert and the key of a CA that is not in it")
		return nil
	case s.Issuer.External():
		return pairingIssuer(l.externalIssuer(e, s.Issuer, x509.KeyUsageCertSign))
	case s.Issuer.ID == s.ID:
		l.add(pkiconf.Error, RuleIssuer, line,
			fmt.Sprintf("%s names itself as its issuer: a certificate that signs itself is a root", e),
			fmt.Sprintf("an entry of %s", listRoots))
		return nil
	}
	for _, r := range p.Roots {
		if r.ID == s.Issuer.ID {
			return pkiconf.IssuerOfProfile(r.ID, l.profile(r.Profile), l.now)
		}
	}
	for j, other := range p.Signings {
		if other.ID == s.Issuer.ID {
			return l.certificate(j)
		}
	}

	ids := make([]string, 0, len(p.Roots)+len(p.Signings))
	for _, r := range p.Roots {
		ids = append(ids, r.ID)
	}
	for _, other := range p.Signings {
		if other.ID != s.ID {
			ids = append(ids, other.ID)
		}
	}
	message := fmt.Sprintf("%s: issuer %q is no root and no signing of the plan", e, s.Issuer.ID)
	if request, _ := l.requestOf(s.Issuer.ID); request != nil {
		message = fmt.Sprintf("%s: issuer %q is a request the plan does not sign: it has no certificate to sign with", e, s.Issuer.ID)
	}
	l.add(pkiconf.Error, RuleIssuer, line, message, meant(s.Issuer.ID, ids, "the roots and the signings are: "))
	return nil
}

// certificate returns what the certificate of signing j is as an issuer:
// what its profile makes it, within what its own issuers allow. The
// library ends a validity with the one of the issuer, and a chain has no
// more CAs below a certificate than every certificate above allows.
func (l *linter) certificate(j int) *pkiconf.IssuerInfo {
	s := l.plan.Signings[j]
	info := pkiconf.IssuerOfProfile(s.ID, l.profile(s.Profile), l.now)
	parent := l.signer(j)
	if parent == nil {
		return info
	}
	if !parent.NotAfter.IsZero() && (info.NotAfter.IsZero() || info.NotAfter.After(parent.NotAfter)) {
		info.NotAfter = parent.NotAfter
	}
	if parent.PathLen >= 0 {
		allowed := max(parent.PathLen-1, 0)
		if info.PathLen < 0 || info.PathLen > allowed {
			info.PathLen = allowed
		}
	}
	return info
}

// externalIssuer checks the files of a CA that is not in the plan: its
// certificate, which has to be the one of a CA that is valid, and the
// file of its key, which holds the pkcs11: URI of a key of a provider of
// the plan and never a key. usage is what the key signs: certificates or
// CRLs. It returns the certificate, or nil when it cannot sign.
func (l *linter) externalIssuer(e entry, issuer Issuer, usage x509.KeyUsage) *x509.Certificate {
	var found *x509.Certificate
	line := l.at(e, keyIssuer, issuerCert)
	if _, data, ok := l.file(issuer.Cert, "the certificate of the issuer", line); ok {
		switch cert, err := certutil.ParseFromPEM(data); {
		case l.holdsKey(e, issuer.Cert, data, line):
		case err != nil:
			l.add(pkiconf.Error, RuleFile, line,
				fmt.Sprintf("%q is not a certificate in PEM", issuer.Cert), "")
		case usage == x509.KeyUsageCRLSign && ops.CheckCRLIssuer(cert) != nil:
			l.add(pkiconf.Error, RuleIssuer, line,
				fmt.Sprintf("%s: %q: %s", e, issuer.Cert, ops.CheckCRLIssuer(cert)), "")
		case !cert.IsCA || cert.KeyUsage&usage == 0:
			l.add(pkiconf.Error, RuleIssuer, line,
				fmt.Sprintf("%s: the certificate %q is not the one of a CA: what it signs is not trusted", e, issuer.Cert), "")
		case l.now.After(cert.NotAfter):
			l.add(pkiconf.Error, RuleIssuer, line,
				fmt.Sprintf("%s: the certificate %q of the issuer expired on %s", e, issuer.Cert,
					cert.NotAfter.UTC().Format(time.DateOnly)), "")
		default:
			found = cert
		}
	}

	line = l.at(e, keyIssuer, issuerKey)
	if _, data, ok := l.file(issuer.Key, "the key of the issuer", line); ok {
		switch kind := filekind.DescribeContent(data, true).Kind; kind {
		case filekind.KeyRef:
			l.keyURI(e, issuer.Key, string(data), line)
		case filekind.PlainKey:
			l.add(pkiconf.Error, RuleIssuer, line,
				fmt.Sprintf("%s: %q holds a private key in plain: the key of a CA stays in its provider, and a session copies the files of the plan", e, issuer.Key),
				"a file with the pkcs11: URI of the key")
		default:
			l.add(pkiconf.Error, RuleIssuer, line,
				fmt.Sprintf("%s: %q does not hold the pkcs11: URI of a key", e, issuer.Key), "")
		}
	}
	return found
}

// pairingIssuer returns what a pairing needs of a certificate; nil for
// none.
func pairingIssuer(cert *x509.Certificate) *pkiconf.IssuerInfo {
	if cert == nil {
		return nil
	}
	return pkiconf.IssuerOf(cert)
}

// keyURI checks that the URI of the key of an issuer names a provider of
// the plan. Nothing of the URI but the names of its provider is in a
// finding.
func (l *linter) keyURI(e entry, name, text string, line int) {
	if pins := uriPINs(text); len(pins) > 0 {
		// before anything else is done with the URI
		if l.opts.Redact != nil {
			for _, pin := range pins {
				l.opts.Redact(pin)
			}
		}
		// the file is a file of the plan, and no copy of the plan has a
		// PIN: the plan has no files and no digest
		l.withheld = true
		l.add(pkiconf.Error, RuleIssuer, line,
			fmt.Sprintf("%s: the key URI of %q has a PIN (%s): a session copies the files of the plan into evidence that others read", e, name, uriPINValue),
			fmt.Sprintf("remove %s from the URI: the PIN of a token is asked for when its provider is opened, or named by its token configuration", uriPINValue))
	}
	uri, err := cryptoprov.ParsePrivateKeyURI(strings.TrimSpace(text))
	if err != nil {
		l.add(pkiconf.Error, RuleIssuer, line,
			fmt.Sprintf("%s: the key URI of %q cannot be used: type=private, serial and id are required", e, name), "")
		return
	}
	if len(l.providers) == 0 {
		return
	}
	found := slices.ContainsFunc(l.providers, func(p providerInfo) bool {
		return p.ref.Manufacturer == uri.Manufacturer() && p.ref.Model == uri.Model()
	})
	if !found {
		names := make([]string, len(l.providers))
		for i, p := range l.providers {
			names[i] = p.name()
		}
		l.add(pkiconf.Error, RuleProvider, line,
			fmt.Sprintf("%s: the key of the issuer is in the provider %q with the model %q, which is not in the crypto configuration",
				e, uri.Manufacturer(), uri.Model()),
			"the providers are: "+strings.Join(names, ", "))
	}
}

// uriPINValue is the attribute of a pkcs11: URI that holds a PIN (RFC
// 7512, section 2.4). The library takes it in the query of a URI and, as
// older versions wrote it, in its path (xpki v2.1.339, cryptoprov/uri.go,
// read on 2026-12-11).
const uriPINValue = "pin-value"

// uriPINs returns every PIN a pkcs11: URI has as a pin-value, as it is
// written and as it reads without its percent escapes. It parses no more
// than that, so it finds the PIN of a URI the library refuses as well.
func uriPINs(uri string) []string {
	rest := strings.TrimSpace(uri)
	if _, after, ok := strings.Cut(rest, ":"); ok {
		rest = after
	}
	path, query, _ := strings.Cut(rest, "?")
	var pins []string
	add := func(segments []string) {
		for _, segment := range segments {
			name, value, ok := strings.Cut(segment, "=")
			if !ok || name != uriPINValue || value == "" {
				continue
			}
			pins = append(pins, value)
			if plain, err := url.PathUnescape(value); err == nil && plain != value {
				pins = append(pins, plain)
			}
		}
	}
	// a value of the path ends at ";" and one of the query at "&"
	add(strings.Split(path, ";"))
	add(strings.Split(query, "&"))
	return pins
}

// bundles are the rules of the bundles: each has certificates, and each
// of them is the one of a signing.
func (l *linter) bundles() {
	p := l.plan
	var signed []string
	for _, s := range p.Signings {
		signed = append(signed, s.ID)
	}
	for i, b := range p.Bundles {
		e := entry{
			kind:  kindBundle,
			list:  listBundles,
			index: i,
			id:    b.ID,
		}
		if len(b.Certs) == 0 {
			l.add(pkiconf.Error, RuleBundle, l.at(e, keyCerts), e.String()+" has no certificates",
				fmt.Sprintf("the ids of signings, in the order of the file: %s", strings.Join(signed, ", ")))
			continue
		}
		seen := make(map[string]bool)
		for at, id := range b.Certs {
			line := l.at(e, keyCerts, at)
			switch {
			case seen[id]:
				l.add(pkiconf.Warning, RuleBundle, line,
					fmt.Sprintf("%s has the certificate %q twice", e, id), "")
			case slices.Contains(signed, id):
			case slices.ContainsFunc(p.Roots, func(r Root) bool { return r.ID == id }):
				l.add(pkiconf.Error, RuleBundle, line,
					fmt.Sprintf("%s: %q is a root, and a bundle has the certificates of signings: the certificate of a root is a file of its own", e, id), "")
			default:
				l.add(pkiconf.Error, RuleBundle, line,
					fmt.Sprintf("%s: %q is no signing of the plan", e, id),
					meant(id, signed, "the signings are: "))
			}
			seen[id] = true
		}
	}
}

// labels finds a label two keys of the plan get. A label that ends with
// ops.LabelSuffix is another one for every key.
func (l *linter) labels() {
	first := make(map[string]*newKey)
	for _, key := range l.keys {
		if key.label == "" || key.series {
			continue
		}
		other, ok := first[key.label]
		if !ok {
			first[key.label] = key
			continue
		}
		l.add(pkiconf.Error, RuleKeyLabel, l.at(key.entry, keyKeyLabel),
			fmt.Sprintf("%s and %s get a key with the label %q: a key is found again by its label", key.entry, other.entry, key.label),
			fmt.Sprintf("a label of its own for each key; one that ends with %s gets a time stamp and a random part", ops.LabelSuffix))
	}
}

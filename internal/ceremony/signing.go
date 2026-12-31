package ceremony

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
)

// ErrInput is the cause when the sealed sessions a signing session takes
// do not have a file it needs, have it twice, or are not sessions of the
// plan.
var ErrInput = errors.New("the sessions taken do not have what the signing session needs")

// operationBundle names the step of a bundle in the transcript.
const operationBundle = "write a bundle"

// SigningSession is a signing session (ceremony.md, section 2): its steps
// sign requests and CRLs with keys that exist, and write bundles. It
// creates no key: its operations are the signature of a request and of a
// CRL, and its providers are behind a guard that creates none.
type SigningSession struct {
	*core
}

// issuerKeyFile is a key in plain a signing session reads from the folder of the
// session that made it, with the digest its manifest has.
type issuerKeyFile struct {
	path   string
	digest string
}

// BundleReview is what a bundle step writes. No key signs it.
type BundleReview struct {
	// Certs are the files of the certificates, in their order, Digests
	// their SHA-256 as the review read them, and Subjects the subjects of
	// their certificates.
	Certs    []string
	Digests  []string
	Subjects []string
	// Output is the file of the bundle.
	Output string
}

// input is a sealed session a signing session takes files from.
type input struct {
	name     string
	dir      string
	root     *os.Root
	manifest evidence.Manifest
	digest   string
	// files has the digest of each file of the session, by its path.
	files map[string]string
}

// NewSigningSession opens a signing session on the providers of the plan:
// it reads the sealed sessions of opts.Inputs, creates its evidence,
// records each input session and copies to InFolder every file its steps
// take from them, as each manifest has it.
func NewSigningSession(opts Options) (_ *SigningSession, err error) {
	if opts.Report == nil || opts.Report.Plan == nil {
		return nil, errors.Wrap(ErrPlanBlocked, "the plan was not read")
	}
	steps, err := chooseSteps(opts.Report.Plan, evidence.SessionSigning, opts.Steps)
	if err != nil {
		return nil, err
	}
	if opts.Rehearsal != nil {
		// a rehearsal of another plan stops the session before its inputs
		// are read
		if _, err := parseExpect(opts.Rehearsal, opts.Report); err != nil {
			return nil, err
		}
	}
	inputs, err := readInputs(opts.Inputs, opts.Report.Plan.Name)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, in := range inputs {
			_ = in.root.Close()
		}
	}()
	taken, err := takeFiles(opts.Report.Plan, steps, inputs)
	if err != nil {
		return nil, err
	}

	c, err := open(opts, evidence.SessionSigning)
	if err != nil {
		return nil, err
	}
	c.plainKeys = make(map[string]issuerKeyFile)
	s := &SigningSession{
		core: c,
	}
	if err := s.copyInputs(inputs, taken); err != nil {
		// the session is evidence of what was tried
		if _, abortErr := c.ev.Abort("the files of the input sessions were not copied: " + err.Error()); abortErr != nil {
			err = errors.Join(err, abortErr)
		}
		return nil, err
	}
	return s, nil
}

// readInputs reads the manifests of the sealed sessions of a plan.
func readInputs(dirs []string, name string) ([]*input, error) {
	var list []*input
	for _, dir := range dirs {
		in, err := readInput(dir, name)
		if err != nil {
			for _, open := range list {
				_ = open.root.Close()
			}
			return nil, err
		}
		list = append(list, in)
	}
	return list, nil
}

func readInput(dir, name string) (*input, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.WithMessage(err, "open an input session")
	}
	data, err := root.ReadFile(evidence.ManifestFile)
	if err != nil {
		_ = root.Close()
		return nil, errors.WithMessagef(err, "read the manifest of %s", dir)
	}
	in := &input{
		name:   filepath.Base(dir),
		dir:    dir,
		root:   root,
		digest: hexDigest(data),
		files:  make(map[string]string),
	}
	err = json.Unmarshal(data, &in.manifest)
	switch {
	case err != nil:
		err = errors.Wrapf(ErrInput, "the manifest of %s is not one: %v", dir, err)
	case in.manifest.Result != evidence.OutcomeClosed:
		err = errors.Wrapf(ErrInput, "the session %s was not closed: %s", in.name, in.manifest.Result)
	case in.manifest.Name != name:
		err = errors.Wrapf(ErrInput, "the session %s is of the plan %q, and this one of %q", in.name, in.manifest.Name, name)
	}
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	for _, f := range in.manifest.Files {
		in.files[f.Path] = f.SHA256
	}
	return in, nil
}

// NeedsInput reports whether a signing session of the plan that runs the
// entries ids, or all of them without any, takes a file from a sealed
// session. One that signs requests from outside the plan with CAs from
// outside it takes none.
func NeedsInput(p *Plan, ids []string) bool {
	if p == nil {
		return false
	}
	steps, err := chooseSteps(p, evidence.SessionSigning, ids)
	if err != nil {
		return false
	}
	_, err = takeFiles(p, steps, nil)
	return err != nil
}

// taken is a file a signing session takes from an input session.
type taken struct {
	name string
	from *input
}

// takeFiles returns the files the steps of a signing session take from the
// input sessions: the request of a signing, the key reference of an issuer,
// the certificates of its issuers up to the root that this session does not
// sign itself, the certificate of a signing in a bundle or in a CRL that was
// signed before, and the last CRL. A file the session makes itself is not
// taken. A request and a key reference are taken from a request session
// only, and a CRL from a signing session: the certificates may be of
// either.
func takeFiles(p *Plan, steps []*stepState, inputs []*input) ([]taken, error) {
	runs := func(id, kind string) bool {
		return slices.ContainsFunc(steps, func(st *stepState) bool { return st.ID == id && st.Kind == kind })
	}
	need := make(map[string]bool)
	want := func(name string, required bool) {
		need[name] = need[name] || required
	}
	pem := func(id string) string { return p.Output.Prefix + id + ops.ExtCertificate }
	key := func(id string) string { return p.Output.Prefix + id + ops.ExtKey }
	// the key reference of an issuer, and the certificates of the issuers,
	// up to the root, that this session does not sign: the chain and the
	// check at the close need them
	wantIssuer := func(issuer Issuer) {
		if issuer.External() {
			return
		}
		want(key(issuer.ID), true)
		for range len(p.Signings) + 1 {
			if issuer.External() || runs(issuer.ID, kindSigning) {
				break
			}
			want(pem(issuer.ID), true)
			at := slices.IndexFunc(p.Signings, func(s Signing) bool { return s.ID == issuer.ID })
			if p.isRoot(issuer.ID) || at < 0 {
				break
			}
			issuer = p.Signings[at].Issuer
		}
	}
	for _, st := range steps {
		switch st.Kind {
		case kindSigning:
			sg := p.Signings[st.entry.index]
			if sg.CSR == "" {
				want(p.Output.Prefix+sg.ID+ops.ExtRequest, true)
				// the reference of the key of the certificate, for the
				// handover
				want(key(sg.ID), false)
			}
			wantIssuer(sg.Issuer)
		case kindBundle:
			for _, id := range p.Bundles[st.entry.index].Certs {
				if !runs(id, kindSigning) {
					want(pem(id), true)
				}
			}
		case kindCRL:
			c := p.CRLs[st.entry.index]
			wantIssuer(c.Issuer)
			if isEntryID(c.Last) && !runs(c.Last, kindCRL) {
				want(p.Output.Prefix+c.Last+ops.ExtCRL, true)
			}
			for _, rev := range c.Revoke {
				if isEntryID(rev.Cert) && !runs(rev.Cert, kindSigning) {
					want(pem(rev.Cert), true)
				}
			}
		}
	}

	var list []taken
	for _, name := range slices.Sorted(maps.Keys(need)) {
		// the type of session a file is taken from; a certificate from
		// either
		from := evidence.SessionRequest
		if strings.HasSuffix(name, ops.ExtCRL) {
			from = evidence.SessionSigning
		}
		certificate := strings.HasSuffix(name, ops.ExtCertificate)
		var found []*input
		for _, in := range inputs {
			if !certificate && in.manifest.Type != from {
				continue
			}
			if _, ok := in.files[path.Join(evidence.OutFolder, name)]; ok {
				found = append(found, in)
			}
		}
		switch {
		case len(found) > 1:
			return nil, errors.Wrapf(ErrInput, "%s is in %s and in %s", name, found[0].name, found[1].name)
		case len(found) == 0 && need[name]:
			return nil, errors.Wrapf(ErrInput, "no session has %s", name)
		case len(found) == 1:
			list = append(list, taken{
				name: name,
				from: found[0],
			})
		}
	}
	return list, nil
}

// copyInputs records the input sessions and copies the files taken from
// them, each checked against the manifest of its session.
func (s *SigningSession) copyInputs(inputs []*input, files []taken) error {
	s.inputDigests = make(map[string]string, len(inputs))
	for _, in := range inputs {
		s.inputDigests[in.dir] = in.digest
		err := s.ev.Record("", evidence.Input{
			Session:        in.name,
			Type:           in.manifest.Type,
			ManifestSHA256: in.digest,
			Head:           in.manifest.Transcript.Head,
		})
		if err != nil {
			return err
		}
	}
	return s.takeInputs(files, nil)
}

// takeInputs copies the files taken from the input sessions to InFolder,
// each checked against the manifest of its session; a file that written
// has, by its name in InFolder, was copied before the program stopped,
// with that digest. A key in plain is not copied (plainKeys).
func (s *SigningSession) takeInputs(files []taken, written map[string]string) error {
	s.takenDigests = make(map[string]string, len(files))
	for _, f := range files {
		from := path.Join(evidence.OutFolder, f.name)
		s.takenDigests[f.name] = f.from.files[from]
		if digest, ok := written[path.Join(evidence.InFolder, f.name)]; ok {
			if digest != f.from.files[from] {
				return errors.Wrapf(ErrInput, "%s of %s is not the file the session took", from, f.from.name)
			}
			continue
		}
		data, err := f.from.root.ReadFile(filepath.FromSlash(from))
		if err != nil {
			return errors.WithMessagef(err, "read %s of %s", from, f.from.name)
		}
		if hexDigest(data) != f.from.files[from] {
			clear(data)
			return errors.Wrapf(ErrInput, "%s of %s is not the file its manifest has", from, f.from.name)
		}
		err = s.ev.WriteFile("", path.Join(evidence.InFolder, f.name), data)
		clear(data)
		if errors.Is(err, evidence.ErrPrivateKey) {
			// the key of a plan on a provider in memory: it is read
			// where it is, and its digest is in the step that reads it
			s.plainKeys[f.name] = issuerKeyFile{
				path:   filepath.Join(f.from.dir, evidence.OutFolder, f.name),
				digest: f.from.files[from],
			}
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// hexDigest returns the SHA-256 of data, in hex.
func hexDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Review returns what the next step does: the signature of a request or of
// a CRL, for the operator to approve, or a bundle.
func (s *SigningSession) Review(ctx context.Context) (*Review, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, seq, err := s.reviewing()
	if err != nil {
		return nil, err
	}
	review := &Review{
		Step: st.Step,
		seq:  seq,
	}
	switch st.Kind {
	case kindBundle:
		review.Bundle, err = s.reviewBundle(st)
	case kindCRL:
		review.CRL, err = s.reviewCRL(ctx, st)
	default:
		review.Sign, err = s.reviewSigning(ctx, st)
	}
	if err != nil {
		return nil, err
	}
	return review, nil
}

func (s *SigningSession) reviewSigning(ctx context.Context, st *stepState) (*ops.SignReview, error) {
	sg := s.plan.Signings[st.entry.index]
	req := &ops.SignCSRRequest{
		Profile: sg.Profile,
		SAN:     sg.SAN,
		AiaURL:  sg.Addresses.Issuer,
		OcspURL: sg.Addresses.OCSP,
		CrlURL:  sg.Addresses.CRL,
		Output:  s.output(evidence.OutFolder, st.ID),
		Force:   st.Attempts > 0,
	}
	var err error
	if sg.CSR != "" {
		req.CSR, err = s.planFile(sg.CSR)
	} else {
		req.CSR = s.output(evidence.InFolder, sg.ID) + ops.ExtRequest
	}
	if err != nil {
		return nil, err
	}
	if req.CACert, req.CAKey, err = s.issuerFiles(sg.Issuer); err != nil {
		return nil, err
	}
	if err := s.checkPlainKey(req.CAKey); err != nil {
		return nil, err
	}
	if req.CAConfig, err = s.planFile(s.plan.CAConfig); err != nil {
		return nil, err
	}
	if sg.Chain {
		if req.Chain, err = s.chainFiles(sg.Issuer, len(s.plan.Signings)); err != nil {
			return nil, err
		}
	}
	review, err := s.runner.ReviewSign(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := s.samePlainKeys(review.Request.Inputs); err != nil {
		return nil, err
	}
	return review, nil
}

// samePlainKeys checks that a key in plain a review read, by the digests of
// its files, is the file the manifest of its session has: the run signs
// with the file as the review read it.
func (s *SigningSession) samePlainKeys(inputs map[string]string) error {
	for _, plain := range s.plainKeys {
		if digest, ok := inputs[plain.path]; ok && digest != plain.digest {
			return errors.Wrapf(ErrInput, "%s is not the file the manifest of its session has", plain.path)
		}
	}
	return nil
}

// checkPlainKey checks that a key in plain of an issuer, which the session
// reads from the folder of the session that made it, is the file the
// manifest of that session has; nothing for another key.
func (c *core) checkPlainKey(name string) error {
	for _, plain := range c.plainKeys {
		if plain.path != name {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return errors.WithMessage(err, "read the key of the issuer")
		}
		digest := hexDigest(data)
		clear(data)
		if digest != plain.digest {
			return errors.Wrapf(ErrInput, "%s is not the file the manifest of its session has", name)
		}
	}
	return nil
}

// issuerFiles returns the certificate and the key reference of an issuer:
// the files of a CA from outside the plan, or those a session of the plan
// made.
func (s *SigningSession) issuerFiles(issuer Issuer) (cert, key string, err error) {
	if issuer.External() {
		if cert, err = s.planFile(issuer.Cert); err != nil {
			return "", "", err
		}
		key, err = s.planFile(issuer.Key)
		return cert, key, err
	}
	key = s.output(evidence.InFolder, issuer.ID) + ops.ExtKey
	if plain, ok := s.plainKeys[s.plan.Output.Prefix+issuer.ID+ops.ExtKey]; ok {
		key = plain.path
	}
	return s.certFile(issuer.ID), key, nil
}

// certFile returns the certificate of a root or a signing: made by this
// session, or taken from another.
func (s *SigningSession) certFile(id string) string {
	if slices.ContainsFunc(s.steps, func(st *stepState) bool { return st.ID == id && st.Kind == kindSigning }) {
		return s.output(evidence.OutFolder, id) + ops.ExtCertificate
	}
	return s.output(evidence.InFolder, id) + ops.ExtCertificate
}

// chainFiles returns the files with the certificates that follow a
// certificate an issuer signs: the issuers up to the root, without it.
func (s *SigningSession) chainFiles(issuer Issuer, depth int) ([]string, error) {
	if depth < 0 {
		return nil, errors.New("the issuers of the plan go round in a circle")
	}
	if issuer.External() {
		cert, err := s.planFile(issuer.Cert)
		if err != nil {
			return nil, err
		}
		crt, _, err := readCert(cert)
		if err != nil {
			return nil, err
		}
		if crt.CheckSignatureFrom(crt) == nil {
			return nil, nil
		}
		return []string{cert}, nil
	}
	at := slices.IndexFunc(s.plan.Signings, func(sg Signing) bool { return sg.ID == issuer.ID })
	if at < 0 {
		// a root
		return nil, nil
	}
	file := s.certFile(issuer.ID)
	if s.plan.Signings[at].Chain {
		// its file has its chain
		return []string{file}, nil
	}
	rest, err := s.chainFiles(s.plan.Signings[at].Issuer, depth-1)
	if err != nil {
		return nil, err
	}
	return append([]string{file}, rest...), nil
}

func (s *SigningSession) reviewBundle(st *stepState) (*BundleReview, error) {
	b := s.plan.Bundles[st.entry.index]
	review := &BundleReview{
		Output: s.output(evidence.OutFolder, b.ID) + ops.ExtCertificate,
	}
	for _, id := range b.Certs {
		file := s.certFile(id)
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, errors.WithMessagef(err, "the certificate of %s", id)
		}
		certs, err := parseCerts(data)
		if err != nil {
			return nil, errors.WithMessagef(err, "the certificate of %s", id)
		}
		review.Certs = append(review.Certs, file)
		review.Digests = append(review.Digests, hexDigest(data))
		review.Subjects = append(review.Subjects, certutil.NameToString(&certs[0].Subject))
	}
	return review, nil
}

// Run runs a step: a signature the operator approved (a, for the request
// of review), or a bundle, which needs no approval. review is the last
// review of the step to run. A signature without its approval records and
// runs nothing (ops.ErrNotApproved). A step that fails is reviewed, and a
// signature approved, again to run again.
func (s *SigningSession) Run(ctx context.Context, review *Review, a ops.Approval) (*Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.begin(review)
	if err != nil {
		return nil, err
	}
	switch {
	case st.Kind == kindSigning && review.Sign != nil:
		return s.runSigning(ctx, st, review, a)
	case st.Kind == kindCRL && review.CRL != nil:
		return s.runCRL(ctx, st, review, a)
	case st.Kind == kindBundle && review.Bundle != nil:
		return s.runBundle(st, review.Bundle)
	}
	return nil, errors.Wrapf(ErrStepOrder, "the review is not of the %s %q", st.Kind, st.ID)
}

func (s *SigningSession) runSigning(ctx context.Context, st *stepState, review *Review, a ops.Approval) (*Result, error) {
	rev := review.Sign
	if err := s.approve(st, review, signingKey(rev.Key), a); err != nil {
		return nil, err
	}
	res := &Result{}
	if err := s.at(PointRun); err != nil {
		return res, s.fail(st, res, err)
	}
	out, err := s.runner.SignCSR(ctx, rev.Request, a)
	if out != nil {
		err = errors.Join(err, s.addFile(st, res, out.CertificateFile, false))
	}
	if err != nil {
		return res, s.fail(st, res, err)
	}

	crt, checks := s.signingChecks(rev.Request, out.CertificateFile)
	if crt != nil {
		checks = append(checks, s.rehearsalCheck(st, "", out.CertificateFile, rev.Request.CACert)...)
	}
	if err := s.checks(st, res, checks); err != nil {
		return res, s.fail(st, res, err)
	}
	f := certFinish(crt)
	f.Key = s.certKey(st.ID, crt)
	if err := s.finish(st, res, f); err != nil {
		return res, s.fail(st, res, err)
	}
	return res, nil
}

// signingKey is the key of an issuer as an approval records it.
func signingKey(issuer ops.IssuerKey) evidence.Key {
	key := evidence.Key{
		KeyID: issuer.ID,
		Label: issuer.Label,
	}
	if !issuer.Plain {
		key.Provider = providerName(issuer.Provider)
	}
	return key
}

// signingChecks are the checks of a certificate a signing made.
func (s *SigningSession) signingChecks(req *ops.SignCSRRequest, certFile string) (*x509.Certificate, []evidence.Check) {
	crt, chain, err := readCert(certFile)
	details := ""
	if err == nil {
		details = "sha256 " + fingerprint(crt.Raw)
	}
	checks := []evidence.Check{passed(checkCert, err, details)}
	if err != nil {
		return nil, checks
	}

	request, err := readRequest(req.CSR)
	if err == nil && !samePublic(crt.PublicKey, request.PublicKey) {
		err = errors.New("the certificate is not for the key of the request")
	}
	checks = append(checks, passed(checkCertKey, err, "the certificate is for the key of the request"))

	issuer, _, err := readCert(req.CACert)
	if err == nil {
		err = crt.CheckSignatureFrom(issuer)
	}
	checks = append(checks, passed(checkSignature, err, "the certificate is signed by the key of its issuer"))

	if len(req.Chain) > 0 {
		var want []*x509.Certificate
		for _, file := range req.Chain {
			first, rest, err := readCert(file)
			if err != nil {
				checks = append(checks, passed(checkChain, err, ""))
				return crt, checks
			}
			want = append(want, first)
			want = append(want, rest...)
		}
		err = nil
		if !slices.EqualFunc(chain, want, func(a, b *x509.Certificate) bool { return a.Equal(b) }) {
			err = errors.New("the certificates after the certificate are not its issuers")
		}
		checks = append(checks, passed(checkChain, err, "the issuers follow the certificate"))
	}
	return crt, checks
}

// certKey returns the key a certificate is for: its public key, and where
// it is kept when the request session wrote its reference.
func (s *SigningSession) certKey(id string, crt *x509.Certificate) evidence.Key {
	key := evidence.Key{
		SPKISHA256: spkiDigest(crt.PublicKey),
	}
	data, err := os.ReadFile(s.output(evidence.InFolder, id) + ops.ExtKey)
	if err != nil {
		return key
	}
	text := strings.TrimSpace(string(data))
	clear(data)
	if !strings.HasPrefix(text, keyURIPrefix) {
		return key
	}
	if uri, err := cryptoprov.ParsePrivateKeyURI(text); err == nil {
		key.URI = text
		key.KeyID = uri.ID()
		key.Provider = providerName(provider.Ref{
			Manufacturer: uri.Manufacturer(),
			Model:        uri.Model(),
		})
	}
	return key
}

func (s *SigningSession) runBundle(st *stepState, review *BundleReview) (*Result, error) {
	if len(review.Digests) != len(review.Certs) {
		return nil, errors.Wrap(ErrStepOrder, "the review of the bundle has no digests")
	}
	inputs := make(map[string]string, len(review.Certs))
	for i, file := range review.Certs {
		inputs[file] = review.Digests[i]
	}
	if err := s.start(st, operationBundle, review, inputs); err != nil {
		return nil, err
	}
	res := &Result{}
	if err := s.at(PointRun); err != nil {
		return res, s.fail(st, res, err)
	}
	// the certificates as they were reviewed, or none
	var certs []*x509.Certificate
	for i, file := range review.Certs {
		data, err := os.ReadFile(file)
		if err != nil {
			return res, s.fail(st, res, errors.WithMessage(err, "read a certificate of the bundle"))
		}
		if hexDigest(data) != review.Digests[i] {
			return res, s.fail(st, res, errors.Wrapf(ops.ErrInputChanged, "%s", s.rel(file)))
		}
		crt, err := parseCerts(data)
		if err != nil {
			return res, s.fail(st, res, err)
		}
		certs = append(certs, crt[0])
	}
	var text bytes.Buffer
	if err := certutil.EncodeToPEM(&text, false, certs...); err != nil {
		return res, s.fail(st, res, errors.WithMessage(err, "encode the bundle"))
	}
	if err := os.WriteFile(review.Output, text.Bytes(), pkiconf.FileMode); err != nil {
		return res, s.fail(st, res, errors.WithMessage(err, "write the bundle"))
	}
	if err := s.addFile(st, res, review.Output, false); err != nil {
		return res, s.fail(st, res, err)
	}

	data, err := os.ReadFile(review.Output)
	if err == nil {
		var got []*x509.Certificate
		if got, err = parseCerts(data); err == nil &&
			!slices.EqualFunc(got, certs, func(a, b *x509.Certificate) bool { return a.Equal(b) }) {
			err = errors.New("the bundle does not have the certificates in their order")
		}
	}
	check := passed(checkBundle, err, "the certificates are in their order")
	if err := s.checks(st, res, []evidence.Check{check}); err != nil {
		return res, s.fail(st, res, err)
	}
	if err := s.finish(st, res, evidence.StepFinish{}); err != nil {
		return res, s.fail(st, res, err)
	}
	return res, nil
}

// Close ends a session whose steps are all done: it verifies the chain of
// every certificate it signed up to a root of the plan, or to the
// certificate of a CA from outside it, records the checks, writes the
// handover and seals the session.
func (s *SigningSession) Close(context.Context) (evidence.Seal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return evidence.Seal{}, errors.WithStack(ErrEnded)
	}
	if seal, ok, err := s.closedAgain(); ok {
		return seal, err
	}
	if st := s.current(); st != nil {
		return evidence.Seal{}, errors.Wrapf(ErrStepOrder, "the step %q is not done", st.ID)
	}
	roots, intermediates, err := s.anchors()
	var checks []evidence.Check
	for _, st := range s.steps {
		if st.Kind != kindSigning {
			continue
		}
		checks = append(checks, s.chainCheck(st.ID, roots, intermediates, err))
	}
	return s.seal(checks)
}

// anchors returns the certificates a chain is verified with: the roots,
// and the certificates of CAs from outside the plan, which are trusted as
// they are; and every other certificate of the session.
func (s *SigningSession) anchors() (roots, intermediates []*x509.Certificate, err error) {
	add := func(crt *x509.Certificate, trusted bool) {
		if trusted || crt.CheckSignatureFrom(crt) == nil {
			roots = append(roots, crt)
		} else {
			intermediates = append(intermediates, crt)
		}
	}
	for _, folder := range []string{evidence.InFolder, evidence.OutFolder} {
		entries, err := os.ReadDir(s.ev.Path(folder))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, errors.WithMessage(err, "read the certificates of the session")
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ops.ExtCertificate) {
				continue
			}
			data, err := os.ReadFile(s.ev.Path(path.Join(folder, e.Name())))
			if err != nil {
				return nil, nil, errors.WithMessage(err, "read a certificate of the session")
			}
			certs, err := parseCerts(data)
			if err != nil {
				return nil, nil, errors.WithMessagef(err, "%s/%s", folder, e.Name())
			}
			for _, crt := range certs {
				add(crt, false)
			}
		}
	}
	for _, sg := range s.plan.Signings {
		if !sg.Issuer.External() {
			continue
		}
		file, err := s.planFile(sg.Issuer.Cert)
		if err != nil {
			return nil, nil, err
		}
		crt, _, err := readCert(file)
		if err != nil {
			return nil, nil, err
		}
		add(crt, true)
	}
	return roots, intermediates, nil
}

// chainCheck verifies the chain of the certificate of a signing with the
// certutil bundler.
func (s *SigningSession) chainCheck(id string, roots, intermediates []*x509.Certificate, err error) evidence.Check {
	fail := func(err error) evidence.Check {
		return passed(checkChain, errors.WithMessagef(err, "%s", id), "")
	}
	if err != nil {
		return fail(err)
	}
	if len(roots) == 0 {
		return fail(errors.New("the session has no root to verify the chain with"))
	}
	data, err := os.ReadFile(s.output(evidence.OutFolder, id) + ops.ExtCertificate)
	if err != nil {
		return fail(err)
	}
	certs, err := parseCerts(data)
	if err != nil {
		return fail(err)
	}
	b, err := certutil.NewBundler(roots, intermediates)
	if err != nil {
		return fail(err)
	}
	encoded, err := certutil.EncodeToPEMString(false, certs[0])
	if err != nil {
		return fail(err)
	}
	chain, err := b.ChainFromPEM([]byte(encoded), nil, "")
	if err != nil {
		return fail(err)
	}
	if chain.Root == nil {
		return fail(errors.New("the chain does not end at a root"))
	}
	return passed(checkChain, nil, id+": up to "+certutil.NameToString(&chain.Root.Subject))
}

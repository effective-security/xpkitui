package ceremony

import (
	"context"
	"crypto"
	"crypto/x509"
	"fmt"
	"os"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
)

// RequestSession is a request session (ceremony.md, section 2): its steps
// create keys, the requests the keys sign, and the certificates of roots,
// which their own keys sign. It loads no key it did not create, and makes
// no certificate but the one of a root: its operations are those two, and
// its providers are behind a guard that creates keys and loads only them.
type RequestSession struct {
	*core
}

// NewRequestSession opens a request session on the providers of the plan
// and creates its evidence.
func NewRequestSession(opts Options) (*RequestSession, error) {
	c, err := open(opts, evidence.SessionRequest)
	if err != nil {
		return nil, err
	}
	return &RequestSession{
		core: c,
	}, nil
}

// Review returns what the next step does, for the operator to approve. A
// request step that ran and left its key signs with that key; a root step
// that ran creates another, and is refused while a key it left over has
// the label of the new one (ErrLeftOverKey).
func (s *RequestSession) Review(ctx context.Context) (*Review, error) {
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
	if st.Kind == kindRoot {
		review.Root, err = s.reviewRoot(ctx, st)
	} else {
		review.CSR, err = s.reviewRequest(ctx, st)
	}
	if err != nil {
		return nil, err
	}
	return review, nil
}

func (s *RequestSession) reviewRoot(ctx context.Context, st *stepState) (*ops.RootReview, error) {
	root := s.plan.Roots[st.entry.index]
	if err := s.labelFree(st, root.KeyLabel); err != nil {
		return nil, err
	}
	ref, err := s.resolve(root.Provider)
	if err != nil {
		return nil, err
	}
	profile, err := s.planFile(root.CSRProfile)
	if err != nil {
		return nil, err
	}
	cfg, err := s.planFile(s.plan.CAConfig)
	if err != nil {
		return nil, err
	}
	return s.runner.ReviewRoot(ctx, &ops.CreateRootRequest{
		Provider:   ref,
		CSRProfile: profile,
		KeyLabel:   root.KeyLabel,
		SAN:        root.SAN,
		CAConfig:   cfg,
		Profile:    root.Profile,
		Output:     s.output(evidence.OutFolder, st.ID),
		Force:      st.Attempts > 0,
	})
}

func (s *RequestSession) reviewRequest(ctx context.Context, st *stepState) (*ops.CSRReview, error) {
	r := s.plan.Requests[st.entry.index]
	profile, err := s.planFile(r.CSRProfile)
	if err != nil {
		return nil, err
	}
	req := &ops.CreateCSRRequest{
		// a rehearsal writes no key: its keys stay in its provider
		Plain:      r.PlainKey && !s.rehearsing,
		CSRProfile: profile,
		KeyLabel:   r.KeyLabel,
		SAN:        r.SAN,
		Output:     s.output(evidence.OutFolder, st.ID),
		Force:      st.Attempts > 0,
	}
	if !req.Plain {
		name := r.Provider
		if r.PlainKey {
			// a rehearsal keeps the key of a plain_key in memory: the
			// provider a plain key does not use is not resolved
			name = ProviderDefault
		}
		if req.Provider, err = s.resolve(name); err != nil {
			return nil, err
		}
	}
	if key := s.keyOf(st); key != nil {
		// the key exists: it signs, and no other is created
		req.Provider, req.KeyID = key.ref, key.id
	} else if err := s.labelFree(st, r.KeyLabel); err != nil {
		return nil, err
	}
	return s.runner.ReviewCSR(ctx, req)
}

// keyOf returns the key a request step created and can sign with: the last
// one with an ID and a public key that was not destroyed. A key that its
// provider did not have when the session was resumed has no public key,
// and the step makes another.
func (s *RequestSession) keyOf(st *stepState) *madeKey {
	keys := s.guard.created()
	for i := len(keys) - 1; i >= 0; i-- {
		if k := keys[i]; k.step == st.ID && k.id != "" && k.public != nil && !k.destroyed {
			return k
		}
	}
	return nil
}

// labelFree reports a key a step left over that the label of a new key
// would name too: a label without ops.LabelSuffix is the same each time.
func (s *RequestSession) labelFree(st *stepState, label string) error {
	if strings.HasSuffix(label, ops.LabelSuffix) {
		return nil
	}
	for _, key := range s.guard.created() {
		if key.step == st.ID && key.leftOver() {
			return errors.Wrapf(ErrLeftOverKey, "the key %q of %s, with the ID %q",
				key.key.Label, key.key.Provider, key.key.KeyID)
		}
	}
	return nil
}

// Run runs a step the operator approved: a with the word, for the request
// of review, which is the last review of the step to run. Without that
// nothing is recorded and nothing runs (ops.ErrNotApproved). The new key is
// recorded as soon as the provider returns it, each file as it is written,
// then the checks, and the step is done when they pass. A step that fails
// is recorded with the keys it left over; it is reviewed and approved
// again to run again.
func (s *RequestSession) Run(ctx context.Context, review *Review, a ops.Approval) (*Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.begin(review)
	if err != nil {
		return nil, err
	}
	switch {
	case st.Kind == kindRoot && review.Root != nil:
		return s.runRoot(ctx, st, review, a)
	case st.Kind == kindRequest && review.CSR != nil:
		return s.runRequest(ctx, st, review, a)
	}
	return nil, errors.Wrapf(ErrStepOrder, "the review is not of the %s %q", st.Kind, st.ID)
}

func (s *RequestSession) runRequest(ctx context.Context, st *stepState, review *Review, a ops.Approval) (*Result, error) {
	rev := review.CSR
	if err := s.approve(st, review, approvedKey(rev.Key), a); err != nil {
		return nil, err
	}
	res := &Result{}
	if err := s.at(PointRun); err != nil {
		return res, s.fail(st, res, err)
	}
	from := len(s.guard.created())
	out, err := s.runner.CreateCSR(ctx, rev.Request, a)
	var plain *evidence.Key
	if out != nil {
		var fileErr error
		if plain, fileErr = s.plainKeyMade(st, rev.Key, out.Key); fileErr == nil {
			fileErr = s.addFile(st, res, out.Key.File, out.Key.Plain)
		}
		if fileErr == nil {
			fileErr = s.addFile(st, res, out.RequestFile, false)
		}
		err = errors.Join(err, fileErr)
	}
	if err != nil {
		return res, s.fail(st, res, err)
	}

	key := s.keyFor(out.Key, from)
	checks := s.requestChecks(ctx, rev.Key, out.Key, out.RequestFile, key)
	checks = append(checks, s.rehearsalCheck(st, out.RequestFile, "", "")...)
	if err := s.checks(st, res, checks); err != nil {
		return res, s.fail(st, res, err)
	}
	f := evidence.StepFinish{
		Subject: out.Subject,
		SHA256:  out.RequestDigest,
	}
	switch {
	case key != nil:
		f.Key = key.key
	case plain != nil:
		f.Key = *plain
	}
	if err := s.finish(st, res, f); err != nil {
		return res, s.fail(st, res, err)
	}
	if key != nil {
		key.result = true
	}
	return res, nil
}

func (s *RequestSession) runRoot(ctx context.Context, st *stepState, review *Review, a ops.Approval) (*Result, error) {
	rev := review.Root
	if err := s.approve(st, review, approvedKey(rev.Key), a); err != nil {
		return nil, err
	}
	res := &Result{}
	if err := s.at(PointRun); err != nil {
		return res, s.fail(st, res, err)
	}
	from := len(s.guard.created())
	out, err := s.runner.CreateRoot(ctx, rev.Request, a)
	if out != nil {
		fileErr := s.addFile(st, res, out.Key.File, out.Key.Plain)
		if fileErr == nil {
			fileErr = s.addFile(st, res, out.CertificateFile, false)
		}
		if fileErr == nil {
			fileErr = s.addFile(st, res, out.RequestFile, false)
		}
		err = errors.Join(err, fileErr)
	}
	if err != nil {
		return res, s.fail(st, res, err)
	}

	key := s.keyFor(out.Key, from)
	checks := s.requestChecks(ctx, rev.Key, out.Key, out.RequestFile, key)
	crt, err := s.rootChecks(&checks, out.CertificateFile, key)
	if err == nil {
		checks = append(checks, s.rehearsalCheck(st, out.RequestFile, out.CertificateFile, "")...)
	}
	if err := s.checks(st, res, checks); err != nil {
		return res, s.fail(st, res, err)
	}
	if err != nil {
		return res, s.fail(st, res, err)
	}
	f := certFinish(crt)
	if key != nil {
		f.Key = key.key
	}
	if err := s.finish(st, res, f); err != nil {
		return res, s.fail(st, res, err)
	}
	if key != nil {
		key.result = true
	}
	return res, nil
}

// approvedKey returns the key an approval is for: the key that is created,
// or the one that exists and signs.
func approvedKey(key ops.NewKey) evidence.Key {
	out := evidence.Key{
		KeyID: key.KeyID,
		Label: key.Label,
		Type:  key.Algo,
		Size:  key.Size,
	}
	if !key.Provider.IsDefault() {
		out.Provider = providerName(key.Provider)
	}
	return out
}

// keyFor returns the key of a provider a step signed with: the one with the
// ID of the result, or the one this run created. A URI the provider did not
// tell when it created the key is the one of the result.
func (s *RequestSession) keyFor(made ops.CreatedKey, from int) *madeKey {
	s.guard.mu.Lock()
	defer s.guard.mu.Unlock()
	var key *madeKey
	if made.KeyID != "" && !made.Provider.IsDefault() {
		key = s.guard.find(made.Provider, made.KeyID)
	}
	if key == nil && len(s.guard.keys) > from {
		key = s.guard.keys[len(s.guard.keys)-1]
	}
	if key != nil && key.key.URI == "" {
		key.key.URI = made.URI
	}
	return key
}

// plainKeyMade records a key that was made in plain, in no provider of the
// session, once it is in its file: it is no key a provider returned.
func (s *RequestSession) plainKeyMade(st *stepState, planned ops.NewKey, made ops.CreatedKey) (*evidence.Key, error) {
	if !made.Provider.IsDefault() || made.File == "" || !made.Plain {
		return nil, nil
	}
	key := evidence.Key{
		Label: made.Label,
		Type:  planned.Algo,
		Size:  planned.Size,
	}
	if pub, err := plainPublic(made.File); err == nil {
		key.SPKISHA256 = spkiDigest(pub)
	}
	if err := s.ev.Record(st.ID, evidence.KeyCreated{Key: key}); err != nil {
		return nil, err
	}
	return &key, nil
}

// plainPublic returns the public key of a private key in a file in PEM.
func plainPublic(name string) (crypto.PublicKey, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, errors.WithMessage(err, "read the key")
	}
	defer clear(data)
	prv, err := cryptoprov.ParsePrivateKeyPEM(data)
	if err != nil {
		// the error of the parser is kept out: it may quote the file
		return nil, errors.New("the file has no private key in PEM")
	}
	signer, ok := prv.(crypto.Signer)
	if !ok {
		return nil, errors.New("the key does not sign")
	}
	return signer.Public(), nil
}

// publicOf returns the public key of the key of a step: the one the
// provider returned, or the one in the file of a key in plain.
func publicOf(made ops.CreatedKey, key *madeKey) (crypto.PublicKey, error) {
	if key != nil && key.public != nil {
		return key.public, nil
	}
	if made.Plain && made.File != "" {
		return plainPublic(made.File)
	}
	return nil, errors.New("the public key of the new key is not known")
}

// requestChecks are the checks of a request and of its key.
func (s *RequestSession) requestChecks(ctx context.Context, planned ops.NewKey, made ops.CreatedKey, requestFile string, key *madeKey) []evidence.Check {
	var checks []evidence.Check
	req, err := readRequest(requestFile)
	details := ""
	if err == nil {
		details = "sha256 " + fingerprint(req.Raw)
	}
	checks = append(checks, passed(checkRequest, err, details))

	pub, err := publicOf(made, key)
	if err == nil && (req == nil || !samePublic(req.PublicKey, pub)) {
		err = errors.New("the request is not for the new key")
	}
	checks = append(checks, passed(checkRequestKey, err, "the request is for the new key"))
	checks = append(checks, s.keyInfoCheck(ctx, planned, made, key))
	checks = append(checks, keyRefCheck(made))
	return checks
}

// keyInfoCheck compares what the provider says of a new key with what was
// asked: its label, type and size.
func (s *RequestSession) keyInfoCheck(ctx context.Context, planned ops.NewKey, made ops.CreatedKey, key *madeKey) evidence.Check {
	if key == nil {
		return passed(checkKeyInfo, nil, "the key is in plain, and no provider keeps it")
	}
	p, err := s.guard.Provider(key.ref)
	if err != nil {
		return passed(checkKeyInfo, err, "")
	}
	keys, ok := p.(cryptoprov.KeyManager)
	if !ok {
		return passed(checkKeyInfo, nil, "the provider does not describe its keys")
	}
	info, err := keys.KeyInfo(ctx, key.id, cryptoprov.KeyFieldMetadata)
	if err != nil {
		return passed(checkKeyInfo, err, "")
	}
	want, err := ops.KeyType(planned.Algo)
	if err != nil {
		return passed(checkKeyInfo, err, "")
	}
	switch {
	case info.Label != made.Label:
		err = errors.Errorf("the key has the label %q, and %q was asked for", info.Label, made.Label)
	case info.Type != want || info.Size != planned.Size:
		err = errors.Errorf("the key is %s %d, and %s %d was asked for", info.Type, info.Size, want, planned.Size)
	case info.Meta[cryptoprov.MetaExtractable] == "true":
		err = errors.New("the token lets the key be exported (CKA_EXTRACTABLE)")
	case info.Meta[cryptoprov.MetaSensitive] == "false":
		err = errors.New("the token lets the value of the key be read (CKA_SENSITIVE is false)")
	}
	return passed(checkKeyInfo, err, fmt.Sprintf("%s, %s %d, %s", info.Label, info.Type, info.Size, protection(info)))
}

// protectionMeta are the attributes of a PKCS#11 key that say whether its
// value can leave the token, in the order they are shown.
var protectionMeta = []string{
	cryptoprov.MetaExtractable,
	cryptoprov.MetaNeverExtractable,
	cryptoprov.MetaSensitive,
	cryptoprov.MetaAlwaysSensitive,
}

// protection describes the attributes of a key that say whether its value
// can leave the token, as far as the provider reports them.
func protection(info *cryptoprov.KeyInfo) string {
	var list []string
	for _, name := range protectionMeta {
		if value, ok := info.Meta[name]; ok {
			list = append(list, name+"="+value)
		}
	}
	if len(list) == 0 {
		return "the provider reports no protection attribute"
	}
	return strings.Join(list, ", ")
}

// keyRefCheck checks that a key that stays in its provider left no key
// bytes: its file has its pkcs11: URI.
func keyRefCheck(made ops.CreatedKey) evidence.Check {
	if made.Plain {
		return passed(checkKeyRef, nil, "the key is in plain in its file, as the plan asks")
	}
	data, err := os.ReadFile(made.File)
	switch {
	case err != nil:
		err = errors.WithMessage(err, "read the reference of the key")
	case !strings.HasPrefix(made.URI, keyURIPrefix) || strings.TrimSpace(string(data)) != made.URI:
		err = errors.New("the file of the key does not have the pkcs11: URI of the key")
	}
	return passed(checkKeyRef, err, made.URI)
}

// rootChecks adds the checks of the certificate of a root and returns it.
func (s *RequestSession) rootChecks(checks *[]evidence.Check, certFile string, key *madeKey) (*x509.Certificate, error) {
	crt, _, err := readCert(certFile)
	details := ""
	if err == nil {
		details = "sha256 " + fingerprint(crt.Raw)
	}
	*checks = append(*checks, passed(checkCert, err, details))
	if err != nil {
		return nil, err
	}

	err = crt.CheckSignatureFrom(crt)
	if err == nil && string(crt.RawSubject) != string(crt.RawIssuer) {
		err = errors.New("the issuer of the certificate is not its subject")
	}
	*checks = append(*checks, passed(checkSelfSigned, err, "the certificate is signed by its own key"))

	err = nil
	switch {
	case key != nil && key.public != nil:
		if !samePublic(crt.PublicKey, key.public) {
			err = errors.New("the certificate is not for the new key")
		}
	default:
		err = errors.New("the public key of the new key is not known")
	}
	*checks = append(*checks, passed(checkCertKey, err, "the certificate is for the new key"))
	return crt, nil
}

// certFinish returns what a step that made a certificate made.
func certFinish(crt *x509.Certificate) evidence.StepFinish {
	return evidence.StepFinish{
		Subject:   certutil.NameToString(&crt.Subject),
		CA:        crt.IsCA,
		Serial:    crt.SerialNumber.String(),
		NotBefore: crt.NotBefore.UTC(),
		NotAfter:  crt.NotAfter.UTC(),
		SHA256:    fingerprint(crt.Raw),
	}
}

// DestroyLeftOver destroys a key a step of the session created and no
// result has, when confirm is its label (ops.DestroyKey), and records it.
// The session destroys no other key.
func (s *RequestSession) DestroyLeftOver(ctx context.Context, key evidence.Key, confirm string) (*ops.DestroyKeyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return nil, errors.WithStack(ErrEnded)
	}
	var found *madeKey
	for _, k := range s.guard.created() {
		if k.leftOver() && k.id != "" && k.id == key.KeyID && k.key.Provider == key.Provider {
			found = k
		}
	}
	if found == nil {
		return nil, errors.Wrapf(ErrNoKeyDestroyed, "the key %q of %s", key.KeyID, key.Provider)
	}

	s.guard.mu.Lock()
	s.guard.destroy = found
	s.guard.mu.Unlock()
	defer func() {
		s.guard.mu.Lock()
		s.guard.destroy = nil
		s.guard.mu.Unlock()
	}()
	res, err := s.runner.DestroyKey(ctx, &ops.DestroyKeyRequest{
		Provider: found.ref,
		ID:       found.id,
		Confirm:  confirm,
	})
	if err != nil {
		return nil, err
	}
	found.destroyed = true
	if err := s.ev.Record(found.step, evidence.KeyDestroyed{Key: found.key}); err != nil {
		return res, err
	}
	return res, nil
}

// Close ends a session whose steps are all done: it reads every key that a
// result has back from its provider, compares it with the request and the
// certificate of its step, records the checks and seals the session.
func (s *RequestSession) Close(ctx context.Context) (evidence.Seal, error) {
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
	var checks []evidence.Check
	for _, st := range s.steps {
		checks = append(checks, s.readBack(ctx, st))
	}
	return s.seal(checks)
}

// readBack checks the key of a step that is done against its request and
// its certificate: a key of a provider as the provider has it now, a key in
// plain as its file has it. A key of a provider that the provider does not
// have, and whose file has it in plain, is the key of its file.
func (s *RequestSession) readBack(ctx context.Context, st *stepState) evidence.Check {
	out := s.output(evidence.OutFolder, st.ID)
	fail := func(err error) evidence.Check {
		return passed(checkKeyReadBack, errors.WithMessagef(err, "%s", st.ID), "")
	}
	var pub crypto.PublicKey
	var err error
	if key := s.resultKey(st); key != nil {
		pub, err = s.publicNow(ctx, key)
		if err != nil {
			// a key of the provider in memory is gone with the program
			// that made it, when the session was resumed: its file has
			// it in plain. The file of a key of a token has its URI.
			if inFile, fileErr := plainPublic(out + ops.ExtKey); fileErr == nil {
				pub, err = inFile, nil
			}
		}
	} else {
		pub, err = plainPublic(out + ops.ExtKey)
	}
	if err != nil {
		return fail(err)
	}
	req, err := readRequest(out + ops.ExtRequest)
	if err != nil {
		return fail(err)
	}
	if !samePublic(req.PublicKey, pub) {
		return fail(errors.New("the key is not the key of the request"))
	}
	if st.Kind == kindRoot {
		crt, _, err := readCert(out + ops.ExtCertificate)
		if err != nil {
			return fail(err)
		}
		if !samePublic(crt.PublicKey, pub) {
			return fail(errors.New("the key is not the key of the certificate"))
		}
		if err := crt.CheckSignatureFrom(crt); err != nil {
			return fail(errors.WithMessage(err, "the certificate is not signed by the key"))
		}
	}
	return passed(checkKeyReadBack, nil, st.ID+": the key is the key of its results")
}

// resultKey returns the key of a provider that the result of a step has;
// nil for a key in plain.
func (s *RequestSession) resultKey(st *stepState) *madeKey {
	for _, key := range s.guard.created() {
		if key.step == st.ID && key.result && key.id != "" {
			return key
		}
	}
	return nil
}

// publicNow returns the public key of a key as its provider has it now.
func (s *RequestSession) publicNow(ctx context.Context, key *madeKey) (crypto.PublicKey, error) {
	p, err := s.guard.Provider(key.ref)
	if err != nil {
		return nil, err
	}
	prv, err := p.GetKey(ctx, key.id)
	if err != nil {
		return nil, errors.WithMessagef(err, "the key %q", key.id)
	}
	signer, ok := prv.(crypto.Signer)
	if !ok {
		return nil, errors.Errorf("the key %q does not sign", key.id)
	}
	return signer.Public(), nil
}

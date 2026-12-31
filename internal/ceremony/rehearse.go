package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"

	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
)

const (
	// rehearsalSerial is the serial number of the tokens of a rehearsal,
	// in the URIs of its keys.
	rehearsalSerial = "rehearsal"
	// standInLabel is the label of the key that stands in for a CA from
	// outside the plan.
	standInLabel = "rehearsal-issuer"
)

// RehearseOptions say where a rehearsal runs, and where it is written.
type RehearseOptions struct {
	// Output is the output folder: the rehearsal is written to its
	// RehearsalPath.
	Output string
	// Replace says that a rehearsal that is there may be replaced
	// (FindPlace). Without it, it is ErrRehearsalThere.
	Replace bool
	// Folder is where the sessions of the rehearsal are made, and removed
	// at its end; the folder of temporary files when it is empty.
	Folder string
	// Tool and Host are the program and the machine, as a session has
	// them.
	Tool evidence.Tool
	Host evidence.Host
	// Redactor has the secrets of the run.
	Redactor *logcapture.Redactor
	// Clock is the time, time.Now when it is nil.
	Clock func() time.Time
}

// Rehearsal is what a rehearsal wrote.
type Rehearsal struct {
	// Dir is its folder (RehearsalPath).
	Dir string
	// Expect is ExpectFile.
	Expect *Expect
	// Certificates are the files of the certificates of the roots, the
	// signings and the bundles, in the order of the plan, and CRLs the
	// files of its CRLs.
	Certificates []string
	CRLs         []string
}

// Rehearse runs the whole plan of a report in memory, and writes its
// RehearsalPath in the output folder: the certificates, ExpectFile and
// DigestFile. The folder of the plan is not changed. It runs a request session and a signing session, as the
// ceremony does, with the same profiles, the same operations and the same
// checks, in a folder that is removed at the end. Their providers are its
// own: one provider in memory takes the place of every provider of the
// plan, keeps its keys and gives the URI of a key, so that no key is
// written and no provider of the plan is loaded. A request with a key in
// plain gets its key there too. A CA from outside the plan is stood in for
// by a certificate with its subject, its issuer, its validity and its
// constraints, and a key of its kind. The rehearsal approves its own
// steps: no key of the plan signs.
func Rehearse(ctx context.Context, r *Report, opts RehearseOptions) (*Rehearsal, error) {
	switch {
	case r == nil || r.Plan == nil:
		return nil, errors.Wrap(ErrPlanBlocked, "the plan was not read")
	case r.BlocksRehearsal():
		return nil, errors.Wrapf(ErrPlanBlocked, "the check of %s has an error a rehearsal meets", r.Path)
	case len(r.Files) == 0 || r.Digest == "":
		return nil, errors.Wrapf(ErrPlanBlocked, "the files of %s were not all read", r.Path)
	}
	// what cannot be written is said before the plan runs
	if err := opts.place(r); err != nil {
		return nil, err
	}
	providers := newRehearsalProviders(r.Providers)
	files, err := providers.standIns(ctx, r)
	if err != nil {
		return nil, err
	}
	rehearsed := *r
	rehearsed.Files = files

	dir, err := os.MkdirTemp(opts.Folder, "rehearsal-")
	if err != nil {
		return nil, errors.WithMessage(err, "create the folder of the rehearsal")
	}
	defer func() { _ = os.RemoveAll(dir) }()
	session := Options{
		Report:     &rehearsed,
		Providers:  providers,
		Folder:     dir,
		Tool:       opts.Tool,
		Host:       opts.Host,
		Redactor:   opts.Redactor,
		Clock:      opts.Clock,
		rehearsing: true,
	}

	var requestDir, signingDir string
	if hasKinds(r.Plan, evidence.SessionRequest) {
		s, err := NewRequestSession(session)
		if err != nil {
			return nil, err
		}
		if err := rehearseSteps(ctx, s.core, s.Review, s.Run, func() error {
			_, err := s.Close(ctx)
			return err
		}); err != nil {
			return nil, err
		}
		requestDir = s.Dir()
		session.Inputs = []string{requestDir}
	}
	if hasKinds(r.Plan, evidence.SessionSigning) {
		s, err := NewSigningSession(session)
		if err != nil {
			return nil, err
		}
		if err := rehearseSteps(ctx, s.core, s.Review, s.Run, func() error {
			_, err := s.Close(ctx)
			return err
		}); err != nil {
			return nil, err
		}
		signingDir = s.Dir()
	}

	out, err := rehearsalOf(r, RehearsalPath(opts.Output, r), requestDir, signingDir)
	if err != nil {
		return nil, err
	}
	if err := out.write(r, opts); err != nil {
		return nil, err
	}
	return out.Rehearsal, nil
}

// place checks that the rehearsal of a plan can be written.
func (o RehearseOptions) place(r *Report) error {
	place, err := FindPlace(o.Output, r)
	if err != nil {
		return err
	}
	if place.There && !o.Replace {
		return errors.Wrapf(ErrRehearsalThere, "%s is not replaced", place.Dir)
	}
	// what an interrupted replacement left is removed as well
	dir := rehearsalDir(r)
	for _, at := range []string{dir, newDir(dir), oldDir(dir)} {
		if err := outsideOf(filepath.Join(o.Output, filepath.FromSlash(at)), r); err != nil {
			return err
		}
	}
	return nil
}

// hasKinds reports a plan with an entry a session type runs.
func hasKinds(p *Plan, typ evidence.SessionType) bool {
	kinds := kindsOf(typ)
	return slices.ContainsFunc(p.entries(), func(e entry) bool { return slices.Contains(kinds, e.kind) })
}

// rehearseSteps reviews, approves and runs each step of a session of a
// rehearsal, and closes it. A step that fails aborts the session.
func rehearseSteps(
	ctx context.Context,
	c *core,
	review func(context.Context) (*Review, error),
	run func(context.Context, *Review, ops.Approval) (*Result, error),
	closeSession func() error,
) error {
	fail := func(id string, err error) error {
		if _, abortErr := c.Abort("the rehearsal failed"); abortErr != nil {
			err = errors.Join(err, abortErr)
		}
		if id == "" {
			return errors.WithMessage(err, "rehearsal")
		}
		return errors.WithMessagef(err, "rehearsal of %q", id)
	}
	for {
		st, ok := c.Current()
		if !ok {
			break
		}
		rev, err := review(ctx)
		if err != nil {
			return fail(st.ID, err)
		}
		var a ops.Approval
		if req := rev.Request(); req != nil {
			// the keys of a rehearsal are its own, in memory
			if a, err = ops.Approve(req, ops.ApprovalWord); err != nil {
				return fail(rev.Step.ID, err)
			}
		}
		if _, err := run(ctx, rev, a); err != nil {
			return fail(rev.Step.ID, err)
		}
	}
	if err := closeSession(); err != nil {
		return fail("", err)
	}
	return nil
}

// rehearsalFiles is a rehearsal and the content of its files.
type rehearsalFiles struct {
	*Rehearsal
	// results has the content of each certificate and CRL, by its name.
	results map[string][]byte
}

// rehearsalOf reads what the sessions of a rehearsal made, which is written
// to target.
func rehearsalOf(r *Report, target, requestDir, signingDir string) (*rehearsalFiles, error) {
	p := r.Plan
	out := &rehearsalFiles{
		Rehearsal: &Rehearsal{
			Dir: target,
			Expect: &Expect{
				Version:    ExpectVersion,
				Plan:       p.Name,
				PlanDigest: r.Digest,
			},
		},
		results: make(map[string][]byte),
	}
	file := func(dir, id, ext string) string {
		return filepath.Join(dir, evidence.OutFolder, p.Output.Prefix+id+ext)
	}
	keep := func(name string) (*x509.Certificate, error) {
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, errors.WithMessage(err, "read a certificate of the rehearsal")
		}
		certs, err := parseCerts(data)
		if err != nil {
			return nil, err
		}
		base := filepath.Base(name)
		out.results[base] = data
		out.Certificates = append(out.Certificates, filepath.Join(out.Dir, base))
		return certs[0], nil
	}
	var err error
	for _, e := range p.entries() {
		x := Expectation{
			ID:   e.id,
			Kind: e.kind,
		}
		if e.kind == kindCRL {
			if x.CRL, err = out.keepCRL(file(signingDir, e.id, ops.ExtCRL), p, e, requestDir, signingDir); err != nil {
				return nil, errors.WithMessagef(err, "the CRL of %q", e.id)
			}
		}
		if e.kind == kindRoot || e.kind == kindRequest {
			req, err := readRequest(file(requestDir, e.id, ops.ExtRequest))
			if err != nil {
				return nil, errors.WithMessagef(err, "the request of %q", e.id)
			}
			x.Request = requestShape(req)
		}
		var dir string
		switch e.kind {
		case kindRoot:
			dir = requestDir
		case kindSigning, kindBundle:
			dir = signingDir
		}
		if dir != "" {
			crt, err := keep(file(dir, e.id, ops.ExtCertificate))
			if err != nil {
				return nil, errors.WithMessagef(err, "the certificate of %q", e.id)
			}
			if e.kind != kindBundle {
				issuer, err := issuerOf(p, e, requestDir, signingDir)
				if err != nil {
					return nil, errors.WithMessagef(err, "the issuer of %q", e.id)
				}
				x.Certificate = certShape(crt, issuer)
			}
		}
		if e.kind != kindBundle {
			out.Expect.Entries = append(out.Expect.Entries, x)
		}
	}
	return out, nil
}

// keepCRL keeps a CRL of the rehearsal, and describes it.
func (out *rehearsalFiles) keepCRL(name string, p *Plan, e entry, requestDir, signingDir string) (*CRLShape, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, errors.WithMessage(err, "read a CRL of the rehearsal")
	}
	list, err := ops.ParseCRL(data)
	if err != nil {
		return nil, err
	}
	ca, err := issuerOf(p, e, requestDir, signingDir)
	if err != nil {
		return nil, err
	}
	base := filepath.Base(name)
	out.results[base] = data
	out.CRLs = append(out.CRLs, filepath.Join(out.Dir, base))
	return crlShape(list, ca), nil
}

// issuerOf returns the certificate of the issuer of a signing or a CRL of a
// rehearsal: of a root, of a signing, or the one that stands in for a CA
// from outside the plan in the plan of the signing session; nil for a
// root, which is its own issuer.
func issuerOf(p *Plan, e entry, requestDir, signingDir string) (*x509.Certificate, error) {
	issuer, ok := p.issuerOf(e)
	if !ok {
		return nil, nil
	}
	var name string
	switch {
	case issuer.External():
		name = filepath.Join(signingDir, evidence.PlanFolder, filepath.FromSlash(issuer.Cert))
	case p.isRoot(issuer.ID):
		name = filepath.Join(requestDir, evidence.OutFolder, p.Output.Prefix+issuer.ID+ops.ExtCertificate)
	default:
		name = filepath.Join(signingDir, evidence.OutFolder, p.Output.Prefix+issuer.ID+ops.ExtCertificate)
	}
	crt, _, err := readCert(name)
	return crt, err
}

// write replaces the folder of the rehearsal with its files. They are
// written to a new folder, through the output folder, which then takes the
// place of the one that was there: that one is moved aside first, put back
// when the new one cannot take its place, and removed after. What an
// earlier replacement that was interrupted left is put right first: a
// rehearsal that was moved aside and has no successor is put back, and the
// rest is removed. Nothing is removed that a rehearsal does not write
// (leftIn), and the files that mark a rehearsal are written first. No other reader runs meanwhile: the program runs one operation
// at a time.
func (out *rehearsalFiles) write(r *Report, opts RehearseOptions) (err error) {
	expect, err := json.MarshalIndent(out.Expect, "", "  ")
	if err != nil {
		return errors.WithMessage(err, "encode the rehearsal")
	}
	marks := map[string][]byte{
		ExpectFile: append(expect, '\n'),
		DigestFile: []byte(r.Digest + "\n"),
	}

	// the plan ran since it was looked at
	if err := opts.place(r); err != nil {
		return err
	}
	root, err := openOutput(opts.Output)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	dir := rehearsalDir(r)
	fresh, aside := newDir(dir), oldDir(dir)
	if err := root.MkdirAll(path.Dir(dir), dirMode); err != nil {
		return errors.WithMessagef(err, "create %s", path.Dir(dir))
	}
	if err := recoverRehearsal(root, dir); err != nil {
		return err
	}
	if err := root.Mkdir(fresh, dirMode); err != nil {
		return errors.WithMessage(err, "create the folder of the rehearsal")
	}
	defer func() {
		if err != nil {
			_ = removeFiles(root, fresh)
		}
	}()
	for _, files := range []map[string][]byte{marks, out.results} {
		for _, name := range slices.Sorted(maps.Keys(files)) {
			if err := writeNew(root, path.Join(fresh, name), files[name]); err != nil {
				return err
			}
		}
	}

	moved, err := exists(root, dir)
	if err != nil {
		return err
	}
	if moved {
		if err := root.Rename(dir, aside); err != nil {
			return errors.WithMessage(err, "move the earlier rehearsal aside")
		}
	}
	if err := root.Rename(fresh, dir); err != nil {
		if moved {
			if backErr := root.Rename(aside, dir); backErr != nil {
				err = errors.Join(err, errors.WithMessage(backErr, "put the earlier rehearsal back"))
			}
		}
		return errors.WithMessage(err, "put the rehearsal in place")
	}
	return errors.WithMessage(removeFiles(root, aside), "remove the earlier rehearsal")
}

// recoverRehearsal puts right what an interrupted replacement of the folder
// of a rehearsal left: a rehearsal that was moved aside and has no successor
// is put back; a new folder that was not put in place, and a rehearsal that
// was moved aside and has one, are removed.
func recoverRehearsal(root *os.Root, dir string) error {
	current, err := exists(root, dir)
	if err != nil {
		return err
	}
	aside, err := exists(root, oldDir(dir))
	if err != nil {
		return err
	}
	if aside && !current {
		if err := root.Rename(oldDir(dir), dir); err != nil {
			return errors.WithMessage(err, "put back the rehearsal that was moved aside")
		}
	}
	for _, name := range []string{newDir(dir), oldDir(dir)} {
		if err := removeFiles(root, name); err != nil {
			return errors.WithMessage(err, "put an earlier rehearsal right")
		}
	}
	return nil
}

// exists reports a name in a folder, which may be a link.
func exists(root *os.Root, name string) (bool, error) {
	_, err := root.Lstat(name)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, errors.WithMessagef(err, "find %s", name)
}

// writeNew writes a file that is not there, through a folder.
func writeNew(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, pkiconf.FileMode)
	if err != nil {
		return errors.WithMessagef(err, "create %s", name)
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return errors.WithMessagef(err, "write %s", name)
}

// rehearsalProviders are the providers of a rehearsal: one provider in
// memory, under the name of each provider of the plan.
type rehearsalProviders struct {
	tokens []*rehearsalToken
}

// newRehearsalProviders returns the providers of a rehearsal of a plan
// with these providers.
func newRehearsalProviders(list []PlanProvider) *rehearsalProviders {
	keys := inmemcrypto.NewProvider()
	out := &rehearsalProviders{}
	for _, p := range list {
		out.tokens = append(out.tokens, &rehearsalToken{
			Provider: keys,
			ref:      p.Ref,
		})
	}
	return out
}

// Provider returns the provider of a rehearsal that stands in for the
// provider ref names; the default for the zero Ref.
func (r *rehearsalProviders) Provider(ref provider.Ref) (cryptoprov.Provider, error) {
	if len(r.tokens) == 0 {
		return nil, errors.New("the plan has no provider")
	}
	if ref.IsDefault() {
		return r.tokens[0], nil
	}
	for _, t := range r.tokens {
		if t.ref == ref {
			return t, nil
		}
	}
	return nil, errors.Errorf("the plan has no provider %s", providerName(ref))
}

// Providers describes the providers of a rehearsal.
func (r *rehearsalProviders) Providers() []provider.Info {
	var out []provider.Info
	for i, t := range r.tokens {
		out = append(out, provider.Info{
			Ref:      t.ref,
			Location: provider.InMemory,
			Type:     t.Type(),
			Region:   cryptoprov.RegionLocal,
			Default:  i == 0,
			HasKeys:  true,
		})
	}
	return out
}

// outsideCA is a CA that stands in for a CA from outside the plan: the
// contents of the files of its certificate and its key reference, its
// certificate, and its key.
type outsideCA struct {
	cert, key []byte
	crt       *x509.Certificate
	signer    crypto.Signer
}

// standIns returns the files of the plan of a rehearsal: the files of the
// report, with the certificate and the key reference of each CA from
// outside the plan in place of the files of the CA. Its last CRL and the
// certificates it signed, which a CRL of the plan names, are signed again
// by the CA that stands in for it: the lint checked that the CA signed
// them.
func (r *rehearsalProviders) standIns(ctx context.Context, report *Report) ([]File, error) {
	files := slices.Clone(report.Files)
	at := func(name string) int {
		name = filepath.ToSlash(filepath.Clean(filepath.FromSlash(name)))
		return slices.IndexFunc(files, func(f File) bool { return f.Path == name })
	}
	// one stand-in for each certificate, whatever file has its key
	made := map[int]*outsideCA{}
	for _, e := range report.Plan.entries() {
		issuer, ok := report.Plan.issuerOf(e)
		if !ok || !issuer.External() {
			continue
		}
		certAt, keyAt := at(issuer.Cert), at(issuer.Key)
		if certAt < 0 || keyAt < 0 {
			return nil, errors.Errorf("the files of the issuer %s are not files of the plan", issuer.Cert)
		}
		if made[certAt] == nil {
			standIn, err := r.standIn(ctx, report.Files[certAt].Data, report.Files[keyAt].Data)
			if err != nil {
				return nil, errors.WithMessagef(err, "the issuer %s", issuer.Cert)
			}
			made[certAt] = standIn
		}
		files[certAt].Data, files[keyAt].Data = made[certAt].cert, made[certAt].key
	}

	for _, c := range report.Plan.CRLs {
		if !c.Issuer.External() {
			continue
		}
		ca := made[at(c.Issuer.Cert)]
		again := func(name string, sign func([]byte) ([]byte, error)) error {
			i := at(name)
			if i < 0 {
				return errors.Errorf("%s is not a file of the plan", name)
			}
			if made[i] != nil {
				return errors.Errorf("%s is the certificate of an issuer of the plan too: give what a CRL revokes a file of its own", name)
			}
			data, err := sign(report.Files[i].Data)
			files[i].Data = data
			return errors.WithMessagef(err, "%s", name)
		}
		if c.Last != "" && !isEntryID(c.Last) {
			if err := again(c.Last, ca.crlAgain); err != nil {
				return nil, err
			}
		}
		for _, rev := range c.Revoke {
			if rev.Cert != "" && !isEntryID(rev.Cert) {
				if err := again(rev.Cert, ca.certAgain); err != nil {
					return nil, err
				}
			}
		}
	}
	return files, nil
}

// crlAgain returns a CRL of the CA from outside the plan, signed by the one
// that stands in for it.
func (ca *outsideCA) crlAgain(data []byte) ([]byte, error) {
	list, err := ops.ParseCRL(data)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    list.Number,
		ThisUpdate:                list.ThisUpdate,
		NextUpdate:                list.NextUpdate,
		RevokedCertificateEntries: ops.KeptEntries(list),
	}, ca.crt, ca.signer)
	if err != nil {
		return nil, errors.WithMessage(err, "sign the last CRL for the rehearsal")
	}
	return ops.EncodeCRL(der), nil
}

// certAgain returns a certificate the CA from outside the plan signed,
// signed by the one that stands in for it.
func (ca *outsideCA) certAgain(data []byte) ([]byte, error) {
	certs, err := parseCerts(data)
	if err != nil {
		return nil, err
	}
	crt := certs[0]
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:    crt.SerialNumber,
		RawSubject:      crt.RawSubject,
		NotBefore:       crt.NotBefore,
		NotAfter:        crt.NotAfter,
		ExtraExtensions: crt.Extensions,
	}, ca.crt, crt.PublicKey, ca.signer)
	if err != nil {
		return nil, errors.WithMessage(err, "sign the certificate for the rehearsal")
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemCertificate,
		Bytes: der,
	}), nil
}

// standIn returns a CA that stands in for a CA from outside the plan, with
// its key reference: its subject, its issuer, its
// validity and its constraints, and a new key of the kind of its key, on
// the provider its key reference names. It is signed by its own key when
// the CA is, and by another key otherwise.
func (r *rehearsalProviders) standIn(ctx context.Context, certPEM, keyRef []byte) (*outsideCA, error) {
	certs, err := parseCerts(certPEM)
	if err != nil {
		return nil, err
	}
	ca := certs[0]
	uri, err := cryptoprov.ParsePrivateKeyURI(strings.TrimSpace(string(keyRef)))
	if err != nil {
		return nil, errors.New("the key reference of the CA cannot be used")
	}
	p, err := r.Provider(provider.Ref{
		Manufacturer: uri.Manufacturer(),
		Model:        uri.Model(),
	})
	if err != nil {
		return nil, err
	}
	token := p.(*rehearsalToken)
	signer, keyID, err := token.newKey(ctx, ca.PublicKey)
	if err != nil {
		return nil, err
	}

	// every extension as it is, its name constraints among them: none is
	// made of the fields of the template
	tmpl := &x509.Certificate{
		SerialNumber:    ca.SerialNumber,
		RawSubject:      ca.RawSubject,
		NotBefore:       ca.NotBefore,
		NotAfter:        ca.NotAfter,
		ExtraExtensions: ca.Extensions,
	}
	parent, parentKey := tmpl, signer
	if ca.CheckSignatureFrom(ca) != nil || !bytes.Equal(ca.RawSubject, ca.RawIssuer) {
		// a CA with an issuer: that issuer is stood in for too
		if parentKey, _, err = token.newKey(ctx, ca.PublicKey); err != nil {
			return nil, err
		}
		parent = &x509.Certificate{
			SerialNumber:          ca.SerialNumber,
			RawSubject:            ca.RawIssuer,
			NotBefore:             ca.NotBefore,
			NotAfter:              ca.NotAfter,
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, signer.Public(), parentKey)
	if err != nil {
		return nil, errors.WithMessage(err, "make the certificate that stands in for the CA")
	}
	cert := pem.EncodeToMemory(&pem.Block{
		Type:  pemCertificate,
		Bytes: der,
	})
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errors.WithMessage(err, "the certificate that stands in for the CA")
	}
	return &outsideCA{
		cert:   cert,
		key:    []byte(token.uri(keyID) + "\n"),
		crt:    crt,
		signer: signer,
	}, nil
}

// rehearsalToken is a provider of a plan in a rehearsal: the provider in
// memory of the rehearsal, under the name of the provider of the plan. It
// keeps its keys and gives the URI of a key, as a token does, so that ops
// writes no key.
type rehearsalToken struct {
	*inmemcrypto.Provider
	ref provider.Ref
}

// Manufacturer is the manufacturer of the provider of the plan.
func (t *rehearsalToken) Manufacturer() string {
	return t.ref.Manufacturer
}

// Model is the model of the provider of the plan.
func (t *rehearsalToken) Model() string {
	return t.ref.Model
}

// Type is the type of a provider that keeps its keys.
func (t *rehearsalToken) Type() cryptoprov.ProviderType {
	return cryptoprov.ProviderTypePKCS11
}

// ExportKey gives the URI of a key, and never the key.
func (t *rehearsalToken) ExportKey(ctx context.Context, keyID string) (string, []byte, error) {
	if _, err := t.KeyInfo(ctx, keyID, 0); err != nil {
		return "", nil, err
	}
	return t.uri(keyID), nil, nil
}

// uri returns the URI of a key of the token.
func (t *rehearsalToken) uri(keyID string) string {
	parts := []string{"manufacturer=" + t.ref.Manufacturer}
	if t.ref.Model != "" {
		parts = append(parts, "model="+t.ref.Model)
	}
	parts = append(parts, "serial="+rehearsalSerial, "id="+keyID, "type=private")
	return keyURIPrefix + strings.Join(parts, ";")
}

// newKey makes a key of the kind of a public key.
func (t *rehearsalToken) newKey(ctx context.Context, pub crypto.PublicKey) (crypto.Signer, string, error) {
	info, err := certutil.NewKeyInfo(pub)
	if err != nil {
		return nil, "", errors.WithMessage(err, "the key of the CA")
	}
	prv, err := t.GenerateKey(ctx, &cryptoprov.GenerateKeyRequest{
		Label: standInLabel,
		Type:  info.Type,
		Size:  info.KeySize,
	})
	if err != nil {
		return nil, "", errors.WithMessage(err, "make the key that stands in for the key of the CA")
	}
	signer, ok := prv.(crypto.Signer)
	if !ok {
		return nil, "", errors.New("the key that stands in for the key of the CA does not sign")
	}
	keyID, _, err := t.IdentifyKey(ctx, prv)
	if err != nil {
		return nil, "", errors.WithMessage(err, "identify the key that stands in for the key of the CA")
	}
	return signer, keyID, nil
}

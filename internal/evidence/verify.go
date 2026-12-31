package evidence

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
)

// The checks of Verify (ceremony.md, section 7, "Verify"), as a Finding
// names them.
const (
	// VerifyManifest: the manifest is there and is what the transcript and
	// the files of the session make of it.
	VerifyManifest = "manifest"
	// VerifyTranscript: the records, their chain, and the head and the
	// number the manifest has.
	VerifyTranscript = "transcript"
	// VerifyPlan: the plan digest of the files in plan/.
	VerifyPlan = "plan"
	// VerifyLog: every log.anchor against xpki.log.
	VerifyLog = "log"
	// VerifyFiles: every file against the manifest, and no other file.
	VerifyFiles = "files"
	// VerifyReport: REPORT.md is the report of the transcript.
	VerifyReport = "report"
	// VerifyResults: each request, certificate and CRL against its digest,
	// the signature of each request, the chain of each certificate, the CA
	// of each CRL and the CRL before it.
	VerifyResults = "results"
	// VerifyRecords: the transcript is consistent with the results.
	VerifyRecords = "records"
	// VerifyLinks: the sessions this one took files from.
	VerifyLinks = "links"
	// VerifyKeys: the keys of the results, as their providers have them.
	VerifyKeys = "keys"
)

// maxChain is the longest chain Verify follows from a certificate to its
// root.
const maxChain = 16

// pemCertificate, pemRequest and pemCRL are the types of the PEM blocks of
// the results.
const (
	pemCertificate = "CERTIFICATE"
	pemRequest     = "CERTIFICATE REQUEST"
	pemCRL         = "X509 CRL"
)

// The extensions of a CRL that has a part of the revocations only: a delta
// CRL, and the CRL of a distribution point (RFC 5280, 5.2).
var (
	oidDeltaCRL         = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
)

// resultTypes are the types of the PEM blocks a result has.
var resultTypes = []string{pemCertificate, pemRequest, pemCRL}

// VerifyOptions say what Verify checks.
type VerifyOptions struct {
	// Dirs are the folders of sealed sessions. A session whose input is
	// one of them is verified with its link to it.
	Dirs []string
	// PublicKey, when it is set, returns the public key of a key of a
	// provider as the provider has it now: the key of every result is
	// read back with it and compared. Without it the keys are not read.
	PublicKey func(ctx context.Context, key Key) (crypto.PublicKey, error)
	// ApprovalDigest, when it is set, returns the digest an approval is
	// given for (ops.Digest) of the request a step.start record has: the
	// digest of each approval is compared with it. Without it an approval
	// is compared with its step by its operation only.
	ApprovalDigest func(operation string, request json.RawMessage) (string, error)
}

// Finding is a check of Verify that failed, and why.
type Finding struct {
	// Check is one of the Verify constants.
	Check   string
	Problem string
}

// Verified is what Verify found of one session.
type Verified struct {
	// Dir is the folder as it was given.
	Dir  string
	Name string
	Type SessionType
	// Result is how the session ended, as its manifest says.
	Result Outcome
	// Seal has the head of the transcript and the digest of the manifest
	// as the files have them. Whoever verifies compares them with the
	// values the witnesses kept; without them a session that verifies
	// only agrees with itself.
	Seal Seal
	// Findings are the checks that failed. A session without one
	// verifies.
	Findings []Finding
	// Notes say what was not checked, and why.
	Notes []string
	// KeysChecked reports that the keys were read back from their
	// providers (VerifyOptions.PublicKey was given).
	KeysChecked bool
	// KeysRead is the number of keys that were read back from their
	// providers and are the keys of their results.
	KeysRead int
}

// OK reports a session that verifies.
func (v *Verified) OK() bool {
	return len(v.Findings) == 0
}

func (v *Verified) fail(check, format string, args ...any) {
	v.Findings = append(v.Findings, Finding{
		Check:   check,
		Problem: fmt.Sprintf(format, args...),
	})
}

func (v *Verified) note(format string, args ...any) {
	v.Notes = append(v.Notes, fmt.Sprintf(format, args...))
}

// Verify checks sealed sessions without a provider: the plan, the
// transcript, the log, the files, the manifest and the report against one
// another, the requests and certificates of the results, that the
// transcript is consistent with them, and the links to the sessions that
// are given too. With opts.PublicKey it also reads the key of every result
// back. It returns one Verified for each folder, in their order; what it
// cannot read is a Finding, not an error.
func Verify(ctx context.Context, opts VerifyOptions) []*Verified {
	sessions := make([]*verifier, len(opts.Dirs))
	for i, dir := range opts.Dirs {
		sessions[i] = openVerifier(dir)
	}
	out := make([]*Verified, len(sessions))
	for i, v := range sessions {
		if v.s != nil {
			v.check(ctx, sessions, opts)
		}
		v.close()
		out[i] = v.out
	}
	return out
}

// verifier is one session that is verified.
type verifier struct {
	out  *Verified
	root *os.Root
	// manifest is manifest.json, data its content.
	manifest Manifest
	data     []byte
	// s is the session as its transcript has it; nil when there is no
	// transcript to read. raw are its records as they were read.
	s   *Session
	raw []Record
	// results are the certificates, requests and CRLs in out/ and in/, and
	// plan and planCRLs the certificates and the CRLs in plan/.
	results  []parsed
	plan     []*x509.Certificate
	planCRLs []*x509.RevocationList
}

// parsed is a certificate, a request or a CRL of a file of a session.
type parsed struct {
	file string
	// index counts the PEM blocks of its file from 0.
	index int
	// sha256 is the digest of its DER.
	sha256 string
	cert   *x509.Certificate
	req    *x509.CertificateRequest
	crl    *x509.RevocationList
}

// openVerifier reads the manifest and the transcript of a session.
func openVerifier(dir string) *verifier {
	v := &verifier{
		out: &Verified{Dir: dir},
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		v.out.fail(VerifyFiles, "the folder cannot be opened: %s", err.Error())
		return v
	}
	v.root = root
	if info, err := root.Lstat(ManifestFile); err != nil || !info.Mode().IsRegular() {
		v.out.fail(VerifyManifest, "the session has no %s: it was not sealed", ManifestFile)
		return v
	}
	if v.data, err = root.ReadFile(ManifestFile); err != nil {
		v.out.fail(VerifyManifest, "%s cannot be read: %s", ManifestFile, err.Error())
		return v
	}
	v.out.Seal.ManifestDigest = hexSum(v.data)
	if err := strictJSON(v.data, &v.manifest); err != nil {
		v.out.fail(VerifyManifest, "%s is not a manifest: %s", ManifestFile, err.Error())
		return v
	}
	v.out.Name, v.out.Type, v.out.Result = v.manifest.Name, v.manifest.Type, v.manifest.Result
	if v.manifest.Version != Version {
		v.out.fail(VerifyManifest, "the manifest is of version %d, and this program reads version %d", v.manifest.Version, Version)
		return v
	}

	data, err := readRegular(root, TranscriptFile)
	if err != nil {
		v.out.fail(VerifyTranscript, "%s cannot be read: %s", TranscriptFile, err.Error())
		return v
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		v.out.fail(VerifyTranscript, "the last record was not written whole")
		return v
	}
	read, err := readTranscript(data)
	if err != nil {
		v.out.fail(VerifyTranscript, "%s", err.Error())
		return v
	}
	v.out.Seal.TranscriptHead = read.head
	v.raw = read.records
	first := read.entries[0].data.(opened)
	v.s = &Session{
		opts: Options{
			Type:  first.Session,
			Name:  first.Name,
			Steps: first.Steps,
			Tool:  first.Tool,
			Host:  first.Host,
		},
		root:       root,
		planDigest: first.PlanDigest,
		openedAt:   read.entries[0].time,
		records:    read.entries,
		transcript: &transcript{
			head: read.head,
			next: len(read.entries),
		},
	}
	last := read.entries[len(read.entries)-1]
	switch last.data.(type) {
	case closed:
		v.s.end = OutcomeClosed
	case aborted:
		v.s.end = OutcomeAborted
	default:
		v.out.fail(VerifyTranscript, "the transcript has no %s or %s record: the session did not end", TypeClose, TypeAbort)
	}
	v.s.closedAt = last.time
	return v
}

func (v *verifier) close() {
	if v.root != nil {
		_ = v.root.Close()
	}
}

// check runs every check of a session whose transcript was read.
func (v *verifier) check(ctx context.Context, all []*verifier, opts VerifyOptions) {
	v.checkTranscript()
	files, err := v.s.files()
	if err != nil {
		v.out.fail(VerifyFiles, "%s", err.Error())
		return
	}
	v.checkFiles(files)
	v.checkPlan()
	v.checkLog()
	// the manifest as the transcript and the files make it
	m, err := v.s.manifest()
	if err != nil {
		v.out.fail(VerifyManifest, "%s", err.Error())
		return
	}
	v.checkManifest(m)
	v.checkReport(m)
	v.readResults(files)
	v.checkResults()
	v.checkResultKinds()
	v.checkRecords(files, opts)
	v.checkLinks(m, all)
	v.checkKeys(ctx, opts)
}

// checkTranscript compares the transcript with the manifest, and each
// resume with the first record.
func (v *verifier) checkTranscript() {
	t := v.manifest.Transcript
	if t.Records != v.s.transcript.next || t.Head != v.s.transcript.head {
		v.out.fail(VerifyTranscript, "the transcript has %d records and the head %s, and the manifest %d and %s",
			v.s.transcript.next, v.s.transcript.head, t.Records, t.Head)
	}
	for _, r := range v.s.records {
		e, ok := r.data.(resumed)
		if !ok {
			continue
		}
		if e.Session != v.s.opts.Type || e.Name != v.s.opts.Name || e.PlanDigest != v.s.planDigest ||
			!slices.Equal(e.Steps, v.s.opts.Steps) {
			v.out.fail(VerifyTranscript, "a %s record is of another session than %s", TypeResume, TypeOpen)
		}
	}
}

// checkFiles compares the files of the folder with the manifest.
func (v *verifier) checkFiles(files []FileInfo) {
	listed := make(map[string]FileInfo, len(v.manifest.Files))
	for _, f := range v.manifest.Files {
		listed[f.Path] = f
	}
	for _, f := range files {
		want, ok := listed[f.Path]
		switch {
		case !ok:
			v.out.fail(VerifyFiles, "%s is not in the manifest", f.Path)
		case want != f:
			v.out.fail(VerifyFiles, "%s is not the file of the manifest", f.Path)
		}
		delete(listed, f.Path)
	}
	for _, f := range v.manifest.Files {
		if _, ok := listed[f.Path]; ok {
			v.out.fail(VerifyFiles, "%s of the manifest is not there", f.Path)
		}
	}
	if info, err := v.root.Lstat(ReportFile); err != nil || !info.Mode().IsRegular() {
		v.out.fail(VerifyFiles, "%s is not there", ReportFile)
	}

	// every file a record names is as it was recorded last
	found := make(map[string]FileInfo, len(files))
	for _, f := range files {
		found[f.Path] = f
	}
	for _, w := range v.s.written() {
		if found[w.Path] != w.FileInfo {
			v.out.fail(VerifyFiles, "%s is not the file its %s record has", w.Path, TypeFileWritten)
		}
	}
	if v.s.end == OutcomeClosed {
		if list := v.s.strays(files); len(list) > 0 {
			v.out.fail(VerifyFiles, "%s is a file no record names, in a session that was closed", strings.Join(list, ", "))
		}
	}
}

// checkPlan compares the plan in plan/ with the plan digest.
func (v *verifier) checkPlan() {
	digest, err := v.s.planNow()
	switch {
	case err != nil:
		v.out.fail(VerifyPlan, "%s", err.Error())
	case digest != v.s.planDigest:
		v.out.fail(VerifyPlan, "the files of %s/ have the digest %s, and the transcript %s", PlanFolder, digest, v.s.planDigest)
	}
}

// checkLog compares the log with every anchor.
func (v *verifier) checkLog() {
	for _, r := range v.s.records {
		a, ok := r.data.(anchor)
		if !ok {
			continue
		}
		if err := v.s.anchoredAt(&a); err != nil {
			v.out.fail(VerifyLog, "%s", err.Error())
			return
		}
	}
}

// checkManifest compares the manifest with want, what the transcript and
// the files of the session make of it, the list of the files included: one
// that is there twice or in another order is not the manifest of the
// session.
func (v *verifier) checkManifest(want *Manifest) {
	content, err := marshal(want, "  ")
	if err != nil {
		v.out.fail(VerifyManifest, "%s", err.Error())
		return
	}
	content = append(content, '\n')
	if bytes.Equal(content, v.data) {
		return
	}
	var got, made map[string]json.RawMessage
	_ = json.Unmarshal(v.data, &got)
	_ = json.Unmarshal(content, &made)
	var fields []string
	for _, key := range slices.Sorted(maps.Keys(made)) {
		if !jsonEqual(got[key], made[key]) {
			fields = append(fields, key)
		}
	}
	if len(fields) == 0 {
		v.out.fail(VerifyManifest, "the manifest is not written as this program writes it")
		return
	}
	v.out.fail(VerifyManifest, "%s of the manifest is not what the transcript and the files have", strings.Join(fields, ", "))
}

// jsonEqual reports whether two values of JSON are one.
func jsonEqual(a, b json.RawMessage) bool {
	var x, y bytes.Buffer
	if json.Compact(&x, a) != nil || json.Compact(&y, b) != nil {
		return false
	}
	return bytes.Equal(x.Bytes(), y.Bytes())
}

// checkReport compares REPORT.md with the report the transcript makes of
// the manifest m.
func (v *verifier) checkReport(m *Manifest) {
	data, err := v.root.ReadFile(ReportFile)
	if err != nil {
		// checkFiles has it
		return
	}
	strays, err := v.s.readStrays(m.Files)
	if err != nil {
		v.out.fail(VerifyReport, "%s", err.Error())
		return
	}
	want := v.s.report(m, Seal{
		TranscriptHead: v.s.transcript.head,
		ManifestDigest: v.out.Seal.ManifestDigest,
	}, strays)
	if bytes.Equal(want, data) {
		return
	}
	line := 1
	for i := range min(len(want), len(data)) {
		if want[i] != data[i] {
			break
		}
		if want[i] == '\n' {
			line++
		}
	}
	v.out.fail(VerifyReport, "%s is not the report of the transcript from its line %d", ReportFile, line)
}

// readResults parses the certificates, the requests and the CRLs of out/
// and in/, and the certificates and the CRLs of plan/. A file of out/ or
// in/ with one of them has PEM blocks of these types, without headers, blank
// lines, and before a certificate the comment xpki writes for it
// (certutil.EncodeToPEM with comments), and nothing else: text that is not
// of a block is not evidence of anything.
func (v *verifier) readResults(files []FileInfo) {
	for _, f := range files {
		_, inOut := cutFolder(f.Path, OutFolder)
		_, inIn := cutFolder(f.Path, InFolder)
		_, inPlan := cutFolder(f.Path, PlanFolder)
		if !inOut && !inIn && !inPlan {
			continue
		}
		data, err := v.root.ReadFile(filepath.FromSlash(f.Path))
		if err != nil {
			v.out.fail(VerifyResults, "%s cannot be read: %s", f.Path, err.Error())
			continue
		}
		v.readFile(f.Path, data, inPlan)
		// the PEM text, which can be a key in plain of a plan in memory:
		// a parsed value has the bytes pem.Decode made, not these
		clear(data)
	}
}

// readFile parses the certificates, the requests and the CRLs of a file.
func (v *verifier) readFile(name string, data []byte, inPlan bool) {
	blocks, prefixes, problem := pemBlocks(data)
	if inPlan && len(blocks) == 0 {
		v.readDER(data)
		return
	}
	if !slices.ContainsFunc(blocks, func(b *pem.Block) bool { return slices.Contains(resultTypes, b.Type) }) {
		// a key, a key reference, the handover, a file of the plan
		// without a certificate
		return
	}
	strict := !inPlan
	if strict && problem != "" {
		v.out.fail(VerifyResults, "%s %s", name, problem)
	}
	index := 0
	for i, block := range blocks {
		p := parsed{
			file:   name,
			index:  index,
			sha256: hexSum(block.Bytes),
		}
		var err error
		switch {
		case block.Type == pemCertificate:
			p.cert, err = x509.ParseCertificate(block.Bytes)
		case block.Type == pemRequest && !inPlan:
			p.req, err = x509.ParseCertificateRequest(block.Bytes)
			if err == nil {
				err = errors.WithMessage(p.req.CheckSignature(), "the signature of the request")
			}
		case block.Type == pemCRL:
			p.crl, err = x509.ParseRevocationList(block.Bytes)
		case strict:
			v.out.fail(VerifyResults, "%s has a PEM block of the type %q", name, block.Type)
			continue
		default:
			continue
		}
		if err != nil {
			v.out.fail(VerifyResults, "%s: %s", name, err.Error())
			continue
		}
		switch {
		case inPlan && p.crl != nil:
			v.planCRLs = append(v.planCRLs, p.crl)
			continue
		case inPlan:
			v.plan = append(v.plan, p.cert)
			continue
		}
		if len(block.Headers) > 0 {
			v.out.fail(VerifyResults, "%s has a PEM block with headers", name)
		}
		if text := bytes.TrimSpace(prefixes[i]); len(text) > 0 && (p.cert == nil || !bytes.Equal(text, comment(p.cert))) {
			v.out.fail(VerifyResults, "%s has text before its PEM block %d that is not the comment of its certificate", name, index+1)
		}
		v.results = append(v.results, p)
		index++
	}
}

// readDER takes the certificate or the CRL of a file of the plan in DER: a
// step takes such a file, so what it made is checked against it. Any other
// file is none of them. What is parsed has the bytes it was parsed from, and
// the caller clears data: it is of a copy.
func (v *verifier) readDER(data []byte) {
	data = bytes.Clone(data)
	if cert, err := x509.ParseCertificate(data); err == nil {
		v.plan = append(v.plan, cert)
	} else if list, err := x509.ParseRevocationList(data); err == nil {
		v.planCRLs = append(v.planCRLs, list)
	}
}

// pemBegin begins a PEM block.
var pemBegin = []byte("-----BEGIN ")

// pemBlocks returns the PEM blocks of a file, and the text before each of
// them. problem says what else is in the file: a block that cannot be
// read, or text after the last block.
func pemBlocks(data []byte) (blocks []*pem.Block, prefixes [][]byte, problem string) {
	rest := data
	for {
		i := bytes.Index(rest, pemBegin)
		if i < 0 {
			if len(bytes.TrimSpace(rest)) > 0 {
				problem = "has text after its last PEM block"
			}
			return blocks, prefixes, problem
		}
		block, after := pem.Decode(rest[i:])
		// pem.Decode skips a block it cannot read and returns the next one
		consumed := len(rest) - i - len(after)
		next := bytes.Index(rest[i+1:], pemBegin)
		if block == nil || next >= 0 && consumed > next+1 {
			return blocks, prefixes, "has a PEM block that cannot be read"
		}
		blocks = append(blocks, block)
		prefixes = append(prefixes, rest[:i])
		rest = after
	}
}

// comment returns the comment xpki writes before a certificate, without
// the space around it.
func comment(crt *x509.Certificate) []byte {
	var b bytes.Buffer
	if certutil.EncodeToPEM(&b, true, crt) != nil {
		return nil
	}
	text, _, _ := bytes.Cut(b.Bytes(), pemBegin)
	return bytes.TrimSpace(text)
}

// checkResults checks each step that is done against a request, a
// certificate or a CRL its step wrote, the chain of every certificate in
// out/, and every CRL there.
func (v *verifier) checkResults() {
	for _, step := range v.s.opts.Steps {
		f, ok := v.s.finished(step)
		if !ok || f.SHA256 == "" {
			continue
		}
		if _, ok := v.resultOf(step, f.SHA256); !ok {
			v.out.fail(VerifyResults, "the step %s has no request, certificate or CRL with the digest %s of its %s record",
				step, f.SHA256, TypeStepFinish)
		}
	}
	var pool []*x509.Certificate
	for _, p := range v.results {
		if p.cert != nil {
			pool = append(pool, p.cert)
		}
	}
	for _, p := range v.results {
		_, inOut := cutFolder(p.file, OutFolder)
		if inOut && p.crl != nil {
			if err := v.checkCRL(p.crl, pool); err != nil {
				v.out.fail(VerifyResults, "%s: %s", p.file, err.Error())
			}
		}
		if !inOut || p.cert == nil {
			continue
		}
		if _, err := chainUp(p.cert, pool, v.plan); err != nil {
			v.out.fail(VerifyResults, "%s: %s", p.file, err.Error())
		}
	}
}

// checkCRL checks that a certificate of the session, in pool, or of its plan
// signs a CRL, and that the CRL has every entry of the one before it, when
// the session or its plan has that one: the CRL of the same CA whose number
// is one less.
func (v *verifier) checkCRL(list *x509.RevocationList, pool []*x509.Certificate) error {
	signs := func(c *x509.Certificate) bool {
		return bytes.Equal(c.RawSubject, list.RawIssuer) && list.CheckSignatureFrom(c) == nil
	}
	i := slices.IndexFunc(v.plan, signs)
	var ca *x509.Certificate
	if i >= 0 {
		ca = v.plan[i]
	} else if i = slices.IndexFunc(pool, signs); i >= 0 {
		ca = pool[i]
	}
	if ca == nil {
		return errors.Errorf("no certificate of the session or of its plan signs the CRL of %q", list.Issuer.String())
	}
	switch {
	case list.Number == nil || list.Number.Sign() <= 0:
		return errors.New("the CRL has no number")
	case !list.NextUpdate.After(list.ThisUpdate):
		return errors.New("the CRL ends when it starts")
	case slices.ContainsFunc(list.Extensions, func(e pkix.Extension) bool {
		return e.Id.Equal(oidDeltaCRL) || e.Id.Equal(oidIssuingDistPoint)
	}):
		return errors.New("the CRL is not a complete one")
	}
	if _, err := chainUp(ca, pool, v.plan); err != nil {
		return errors.WithMessage(err, "the CA of the CRL")
	}
	return v.follows(list, ca)
}

// follows checks that a CRL is the next one of its CA: a CRL the session took
// has a lower number, and the one with the highest number below that of the
// CRL is the last one, or the CRL is the first.
func (v *verifier) follows(list *x509.RevocationList, ca *x509.Certificate) error {
	ofCA := func(other *x509.RevocationList) bool {
		return other.Number != nil && bytes.Equal(other.RawIssuer, list.RawIssuer) && other.CheckSignatureFrom(ca) == nil
	}
	taken := slices.Clone(v.planCRLs)
	var made []*x509.RevocationList
	for _, p := range v.results {
		if p.crl == nil {
			continue
		}
		if _, ok := cutFolder(p.file, InFolder); ok {
			taken = append(taken, p.crl)
		} else {
			made = append(made, p.crl)
		}
	}
	last := &x509.RevocationList{Number: new(big.Int)}
	for i, other := range slices.Concat(taken, made) {
		if !ofCA(other) || bytes.Equal(other.Raw, list.Raw) {
			continue
		}
		switch c := other.Number.Cmp(list.Number); {
		case c == 0, c > 0 && i < len(taken):
			return errors.Errorf("the CRL %s does not follow the CRL %s", list.Number, other.Number)
		case c < 0 && other.Number.Cmp(last.Number) > 0:
			last = other
		}
	}
	if want := new(big.Int).Add(last.Number, big.NewInt(1)); list.Number.Cmp(want) != 0 {
		return errors.Errorf("the CRL has the number %s, and %s is the next one", list.Number, want)
	}
	if !list.ThisUpdate.After(last.ThisUpdate) {
		return errors.Errorf("the CRL %s is not newer than the CRL %s", list.Number, last.Number)
	}
	for _, entry := range last.RevokedCertificateEntries {
		if !slices.ContainsFunc(list.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool {
			return e.SerialNumber.Cmp(entry.SerialNumber) == 0 && e.ReasonCode == entry.ReasonCode &&
				e.RevocationTime.Equal(entry.RevocationTime)
		}) {
			return errors.Errorf("the CRL %s does not have the entry of %s as the CRL %s has it", list.Number, entry.SerialNumber, last.Number)
		}
	}
	return nil
}

// madeCRL reports whether a CRL is the one a step.finish record describes.
func madeCRL(f StepFinish, list *x509.RevocationList) bool {
	return f.CRL != nil && list.Number != nil && f.Subject == certutil.NameToString(&list.Issuer) && f.CRL.Number == list.Number.String() &&
		f.CRL.Entries == len(list.RevokedCertificateEntries) &&
		f.CRL.ThisUpdate.Equal(list.ThisUpdate) && f.CRL.NextUpdate.Equal(list.NextUpdate)
}

// resultOf returns the request, the certificate or the CRL with this digest
// that a step wrote.
func (v *verifier) resultOf(step, sha256 string) (parsed, bool) {
	for _, r := range v.s.records {
		w, ok := r.data.(fileWritten)
		if !ok || r.step != step {
			continue
		}
		for _, p := range v.results {
			if p.file == w.Path && p.sha256 == sha256 {
				return p, true
			}
		}
	}
	return parsed{}, false
}

// checkResultKinds checks each certificate, request and CRL in out/ against
// the step that wrote it, when the step is done: a root writes its
// certificate and a request of its key, a request step its request, a
// signing step its certificate and after it the chain of its issuers, a
// bundle certificates of the session, a CRL step its CRL. A result that no
// step wrote, or that its step does not make, is not evidence of the step.
func (v *verifier) checkResultKinds() {
	kinds := v.kinds()
	for i, p := range v.results {
		if _, ok := cutFolder(p.file, OutFolder); !ok {
			continue
		}
		step := v.writer(p.file)
		if step == "" {
			v.out.fail(VerifyResults, "%s was written by no step", p.file)
			continue
		}
		f, done := v.s.finished(step)
		if !done {
			// a step that failed, in a session that was aborted
			continue
		}
		if kinds[step] == KindCRL || p.crl != nil {
			switch {
			case p.crl == nil || kinds[step] != KindCRL:
				v.out.fail(VerifyResults, "%s: the block %d is not what the step %s makes", p.file, p.index+1, step)
			case p.index != 0 || p.sha256 != f.SHA256 || !madeCRL(f, p.crl):
				v.out.fail(VerifyResults, "%s: the CRL %d is not the CRL of the step %s", p.file, p.index+1, step)
			}
			continue
		}
		switch kinds[step] {
		case KindRoot:
			if p.cert != nil && (p.index != 0 || p.sha256 != f.SHA256) {
				v.out.fail(VerifyResults, "%s: the certificate %d is not the root of the step %s", p.file, p.index+1, step)
			}
			if root, ok := v.resultOf(step, f.SHA256); ok && root.cert != nil && p.req != nil &&
				!bytes.Equal(root.cert.RawSubjectPublicKeyInfo, p.req.RawSubjectPublicKeyInfo) {
				v.out.fail(VerifyResults, "%s is not a request of the key of the root %s", p.file, step)
			}
		case KindRequest:
			// a certificate is checkRecords'
			if p.req != nil && p.sha256 != f.SHA256 {
				v.out.fail(VerifyResults, "%s: the request %d is not the request of the step %s", p.file, p.index+1, step)
			}
		case KindSigning:
			switch {
			case p.req != nil:
				v.out.fail(VerifyResults, "%s: the signing %s writes no request", p.file, step)
			case p.index == 0 && p.sha256 != f.SHA256:
				v.out.fail(VerifyResults, "%s is not the certificate of the step %s", p.file, step)
			case p.index > 0 && (v.results[i-1].cert == nil || v.results[i-1].cert.CheckSignatureFrom(p.cert) != nil || !v.known(p)):
				v.out.fail(VerifyResults, "%s: the certificate %d is not the issuer of the one before it, from the session or its plan", p.file, p.index+1)
			}
		case KindBundle:
			if p.req != nil || !v.known(p) {
				v.out.fail(VerifyResults, "%s: the bundle %s has a block %d that is not a certificate of the session or its plan", p.file, step, p.index+1)
			}
		}
	}
}

// known reports a certificate that is in another file of the session or in
// its plan.
func (v *verifier) known(p parsed) bool {
	if p.cert == nil {
		return false
	}
	if slices.ContainsFunc(v.plan, p.cert.Equal) {
		return true
	}
	return slices.ContainsFunc(v.results, func(other parsed) bool {
		return other.file != p.file && other.cert != nil && other.cert.Equal(p.cert)
	})
}

// kinds returns the kind of each step as its last step.start has it.
func (v *verifier) kinds() map[string]string {
	out := make(map[string]string)
	for _, r := range v.s.records {
		if e, ok := r.data.(StepStart); ok {
			out[r.step] = e.Kind
		}
	}
	return out
}

// chainUp returns the certificate the chain of crt ends at: a root, which
// signs itself, or a certificate of the plan, a CA from outside it that is
// trusted as it is. Each certificate of the chain is signed by the next,
// which is in pool or in trusted. Validity is not checked: a session is
// verified long after its certificates were made.
func chainUp(crt *x509.Certificate, pool, trusted []*x509.Certificate) (*x509.Certificate, error) {
	candidates := slices.Concat(trusted, pool)
	for range maxChain {
		if slices.ContainsFunc(trusted, crt.Equal) || selfSigned(crt) {
			return crt, nil
		}
		i := slices.IndexFunc(candidates, func(c *x509.Certificate) bool {
			return !c.Equal(crt) && bytes.Equal(c.RawSubject, crt.RawIssuer) && crt.CheckSignatureFrom(c) == nil
		})
		if i < 0 {
			return nil, errors.Errorf("no certificate of the session or of its plan signs %q", crt.Subject.String())
		}
		crt = candidates[i]
	}
	return nil, errors.Errorf("the chain is longer than %d certificates", maxChain)
}

// selfSigned reports a certificate that its own key signs.
func selfSigned(crt *x509.Certificate) bool {
	return bytes.Equal(crt.RawSubject, crt.RawIssuer) && crt.CheckSignatureFrom(crt) == nil
}

// checkRecords checks that the transcript is consistent with the results:
// a step starts after its approval, but for a bundle, and ends after it
// started; the approval is of the operation and the request of its start;
// a closed session has every step done, and the last record has the
// states of the steps the records make; a request session creates the key
// of each of its results, and its only certificates are roots, each
// signed by the key its step created; a signing session creates no key
// and has only kinds of steps it may have.
func (v *verifier) checkRecords(files []FileInfo, opts VerifyOptions) {
	kinds := []string{KindRoot, KindRequest}
	if v.s.opts.Type == SessionSigning {
		kinds = []string{KindSigning, KindBundle, KindCRL}
	}
	approved := make(map[string]Approval)
	started := make(map[string]bool)
	kindOf := make(map[string]string)
	created := make(map[string][]Key)
	for i, r := range v.s.records {
		if r.step != "" && !slices.Contains(v.s.opts.Steps, r.step) {
			v.out.fail(VerifyRecords, "record %s is of the step %s, which the session does not run", r.data.recordType(), r.step)
			continue
		}
		switch e := r.data.(type) {
		case Approval:
			approved[r.step] = e
		case StepStart:
			if !slices.Contains(kinds, e.Kind) {
				v.out.fail(VerifyRecords, "the step %s is a %s, which a %s session does not run", r.step, e.Kind, v.s.opts.Type)
			}
			if a, ok := approved[r.step]; e.Kind != KindBundle && !ok {
				v.out.fail(VerifyRecords, "the step %s started without its approval", r.step)
			} else if e.Kind != KindBundle {
				v.checkApproval(r.step, a, e, v.raw[i], opts)
			}
			delete(approved, r.step)
			started[r.step], kindOf[r.step] = true, e.Kind
		case StepFinish, StepFail:
			if !started[r.step] {
				v.out.fail(VerifyRecords, "the step %s ended without a start", r.step)
			}
			started[r.step] = false
		case KeyCreated:
			switch {
			case v.s.opts.Type == SessionSigning:
				v.out.fail(VerifyRecords, "a signing session created a key (%s)", keyName(e.Key))
			case !started[r.step]:
				v.out.fail(VerifyRecords, "a key was created outside of a step (%s)", keyName(e.Key))
			}
			created[r.step] = append(created[r.step], e.Key)
		}
	}
	if opts.ApprovalDigest == nil && slices.ContainsFunc(v.s.records, func(e entry) bool {
		_, ok := e.data.(Approval)
		return ok
	}) {
		v.out.note("the approvals were compared with the operations of their steps, not with their requests")
	}
	v.checkStates()
	if v.s.opts.Type != SessionRequest {
		return
	}

	for _, step := range v.s.opts.Steps {
		f, ok := v.s.finished(step)
		if !ok {
			continue
		}
		if !slices.ContainsFunc(created[step], func(k Key) bool { return sameKey(k, f.Key) }) {
			v.out.fail(VerifyRecords, "the key of the step %s was not created by it", step)
		}
	}
	for _, f := range files {
		if _, ok := cutFolder(f.Path, InFolder); ok {
			v.out.fail(VerifyRecords, "%s: a request session takes no file of another", f.Path)
		}
	}
	for _, p := range v.results {
		if _, ok := cutFolder(p.file, OutFolder); !ok || p.crl != nil {
			// a CRL is checkResultKinds'
			continue
		}
		step := v.writer(p.file)
		if p.cert != nil && (!selfSigned(p.cert) || kindOf[step] != KindRoot) {
			v.out.fail(VerifyRecords, "%s: a request session has no certificate but a root", p.file)
			continue
		}
		key, _ := p.spki()
		spki := hexSum(key)
		if !slices.ContainsFunc(created[step], func(k Key) bool { return k.SPKISHA256 == "" || k.SPKISHA256 == spki }) {
			v.out.fail(VerifyRecords, "%s is not signed by the key its step created", p.file)
		}
	}
}

// checkApproval compares an approval with the start of its step: the
// operation, and with opts.ApprovalDigest the digest of the request the
// start has.
func (v *verifier) checkApproval(step string, a Approval, start StepStart, raw Record, opts VerifyOptions) {
	if a.Operation != start.Operation {
		v.out.fail(VerifyRecords, "the approval of the step %s is of the operation %q, and the step runs %q", step, a.Operation, start.Operation)
		return
	}
	if opts.ApprovalDigest == nil {
		return
	}
	var data struct {
		Request json.RawMessage `json:"request"`
	}
	digest := ""
	err := json.Unmarshal(raw.Data, &data)
	if err == nil {
		digest, err = opts.ApprovalDigest(start.Operation, data.Request)
	}
	switch {
	case err != nil:
		v.out.fail(VerifyRecords, "the request of the step %s cannot be read: %s", step, err.Error())
	case digest != a.Request:
		v.out.fail(VerifyRecords, "the approval of the step %s is of another request than the one it runs", step)
	}
}

// checkStates checks that a closed session has every step done, and that
// its last record has the states of the steps the records make.
func (v *verifier) checkStates() {
	states := v.s.states()
	if v.s.end == OutcomeClosed {
		for _, st := range states {
			if st.Result != StepDone {
				v.out.fail(VerifyRecords, "the session was closed with the step %s %s", st.Step, st.Result)
			}
		}
	}
	var recorded []StepResult
	switch e := v.s.records[len(v.s.records)-1].data.(type) {
	case closed:
		recorded = e.Steps
	case aborted:
		recorded = e.Steps
	default:
		// checkTranscript has it
		return
	}
	if !slices.Equal(recorded, states) {
		v.out.fail(VerifyRecords, "the last record has other states of the steps than the records make")
	}
}

// writer returns the step that recorded a file last.
func (v *verifier) writer(name string) string {
	step := ""
	for _, r := range v.s.records {
		if w, ok := r.data.(fileWritten); ok && w.Path == name {
			step = r.step
		}
	}
	return step
}

// sameKey reports whether a key that was created is the key of a result:
// by its public key when both have it, as far as it is known otherwise.
func sameKey(made, result Key) bool {
	if made.SPKISHA256 != "" && result.SPKISHA256 != "" {
		return made.SPKISHA256 == result.SPKISHA256
	}
	return made == result || made.same(result)
}

// keyName names a key in a finding.
func keyName(k Key) string {
	return strings.TrimSpace(strings.Join([]string{k.Provider, k.Label, k.KeyID}, " "))
}

// checkLinks compares each input of the manifest m of a signing session
// with the session of that name, when it is given too, and the files of
// in/ with its results.
func (v *verifier) checkLinks(m *Manifest, all []*verifier) {
	var inputs []*verifier
	given := true
	for _, in := range m.Inputs {
		i := slices.IndexFunc(all, func(other *verifier) bool {
			return other != v && other.root != nil && filepath.Base(filepath.Clean(other.out.Dir)) == in.Session
		})
		if i < 0 {
			given = false
			v.out.note("the input %s was not given: its link is not checked", in.Session)
			continue
		}
		other := all[i]
		inputs = append(inputs, other)
		switch {
		case other.out.Seal.ManifestDigest != in.ManifestSHA256:
			v.out.fail(VerifyLinks, "the manifest of the input %s has the digest %s, and %s was recorded",
				in.Session, other.out.Seal.ManifestDigest, in.ManifestSHA256)
		case other.manifest.Type != in.Type:
			v.out.fail(VerifyLinks, "the input %s is a %s session, and a %s session was recorded", in.Session, other.manifest.Type, in.Type)
		case in.Head != "" && other.manifest.Transcript.Head != in.Head:
			v.out.fail(VerifyLinks, "the transcript of the input %s has the head %s, and %s was recorded",
				in.Session, other.manifest.Transcript.Head, in.Head)
		case other.manifest.Name != v.s.opts.Name:
			v.out.fail(VerifyLinks, "the input %s is of the plan %s", in.Session, other.manifest.Name)
		}
	}
	// a request session takes no file: checkRecords has one in in/
	if !given || v.s.opts.Type != SessionSigning {
		return
	}
	for _, f := range m.Files {
		name, ok := cutFolder(f.Path, InFolder)
		if !ok {
			continue
		}
		from := path.Join(OutFolder, name)
		if !slices.ContainsFunc(inputs, func(in *verifier) bool {
			return slices.ContainsFunc(in.manifest.Files, func(o FileInfo) bool {
				return o.Path == from && o.SHA256 == f.SHA256
			})
		}) {
			v.out.fail(VerifyLinks, "%s is not %s of an input", f.Path, from)
		}
	}
}

// checkKeys reads the key of every result back from its provider and
// compares it with the public key of the request or the certificate.
func (v *verifier) checkKeys(ctx context.Context, opts VerifyOptions) {
	if opts.PublicKey == nil {
		v.out.note("the keys were not read back from their providers")
		return
	}
	v.out.KeysChecked = true
	for _, step := range v.s.opts.Steps {
		f, ok := v.s.finished(step)
		if !ok || f.SHA256 == "" || f.CRL != nil {
			// a CRL is of no key: its CA is checked with its signature
			continue
		}
		if f.Key.URI == "" {
			// a key in plain, or one of the provider in memory, which is
			// gone with the program that made it
			v.out.note("the key of the step %s has no URI: it is not read back", step)
			continue
		}
		result, ok := v.resultOf(step, f.SHA256)
		if !ok {
			// checkResults has it
			continue
		}
		pub, err := opts.PublicKey(ctx, f.Key)
		if err != nil {
			v.out.fail(VerifyKeys, "the key of the step %s: %s", step, err.Error())
			continue
		}
		if !result.isKeyOf(pub) {
			v.out.fail(VerifyKeys, "the key of the step %s in its provider is not the key of %s", step, result.file)
			continue
		}
		v.out.KeysRead++
	}
}

// isKeyOf reports whether pub is the public key of the request or the
// certificate.
func (p parsed) isKeyOf(pub crypto.PublicKey) bool {
	spki, key := p.spki()
	if eq, ok := pub.(interface{ Equal(crypto.PublicKey) bool }); ok && eq.Equal(key) {
		return true
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	return err == nil && bytes.Equal(der, spki)
}

// spki returns the public key of the request or the certificate, in DER
// and parsed.
func (p parsed) spki() ([]byte, crypto.PublicKey) {
	if p.req != nil {
		return p.req.RawSubjectPublicKeyInfo, p.req.PublicKey
	}
	return p.cert.RawSubjectPublicKeyInfo, p.cert.PublicKey
}

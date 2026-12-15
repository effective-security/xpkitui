package ceremony

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"go.yaml.in/yaml/v3"

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
)

const (
	// dirMode is the mode of the folder of a plan and of the folders in
	// it. The files have pkiconf.FileMode.
	dirMode fs.FileMode = 0o700

	// notShown stands for the content of a file a screen does not draw.
	notShown = "(not shown: the file can have a PIN)\n"

	// backdate is how far before the signature the validity of a
	// certificate of a template starts, as in the profiles of trustyca.
	backdate = "30m"
)

// ErrNotCopied is the cause when a file a new plan needs is not taken
// into it: it is not what the request says it is.
var ErrNotCopied = errors.New("the file is not copied into the plan")

// DraftFile is a file of a plan that is not written yet.
type DraftFile struct {
	// Path is its path in the folder of the plan, with "/".
	Path string
	// Content is what it gets. The content of a token configuration can
	// have a PIN, and so can a key reference: Shown is drawn, and Content
	// is not.
	Content []byte
	// Shown is the content a screen may draw: Content without a PIN. It
	// is the text of a file all the same, with whatever characters the
	// answers and the copied files have, and a screen sanitizes it as it
	// sanitizes every text from outside (kit.Sanitize) before it is
	// drawn.
	Shown []byte
	// Secret says that Content can have a PIN.
	Secret bool
	// Source is the file it is a copy of; empty for a file the template
	// wrote.
	Source string

	// token marks the copy of a token configuration.
	token bool
}

// Draft is a new plan that is not written yet: the files a template makes
// of a request, and the check of the plan they are.
type Draft struct {
	// Request is the request with every value the plan has: what the
	// caller left empty is filled in.
	Request NewPlanRequest
	// Dir is the folder the plan gets, and Path its plan file.
	Dir  string
	Path string
	// Files are the files of the plan, the plan file first.
	Files []DraftFile
	// Report is the check of the plan as it will be. Its digest is the
	// one the written plan has.
	Report *Report

	// checked is the seal of the folder and the files the report is of:
	// Save writes these and no others.
	checked string
}

// seal returns a digest of what a draft writes and where: the folder, and
// the path and the content of every file, in their order.
func (d *Draft) seal() string {
	h := sha256.New()
	part := func(data []byte) {
		// the length first, so that no two lists of parts are one text
		_, _ = fmt.Fprintf(h, "%d:", len(data))
		_, _ = h.Write(data)
	}
	part([]byte(filepath.Clean(d.Dir)))
	for _, f := range d.Files {
		part([]byte(f.Path))
		part(f.Content)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// NewDraft makes the plan of a request and checks it (Lint) without
// writing anything. The files the request names are read and copied: a
// crypto configuration with its token configurations, and the certificate
// and the key reference of a CA that is not made by the plan. A file that
// is not what the request takes it for is not copied (ErrNotCopied): the
// copy of a plan is read by others, and a key in plain never gets into
// one.
//
// The folder of the plan is new: one that exists is an error with the
// cause pkiconf.ErrFileExists. What is wrong with the plan is in the
// report, and Save writes a plan only when a rehearsal would take it.
func NewDraft(req *NewPlanRequest, opts LintOptions) (*Draft, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	spec, _ := specOf(req.Template)
	full := req.complete(spec)
	dir := full.Dir()
	if stat, err := os.Stat(full.Folder); err != nil || !stat.IsDir() {
		return nil, errors.Errorf("%s is not a folder: the folder of the plan is created in it", full.Folder)
	}
	switch _, err := os.Lstat(dir); {
	case err == nil:
		return nil, errors.Wrapf(pkiconf.ErrFileExists, "%s: a new plan gets a folder of its own", dir)
	case !errors.Is(err, fs.ErrNotExist):
		return nil, errors.Wrapf(err, "look at %s", dir)
	}

	b := &builder{
		req:    full,
		spec:   spec,
		redact: opts.Redact,
	}
	crypto, err := b.crypto()
	if err != nil {
		return nil, err
	}
	issuer, err := b.issuer()
	if err != nil {
		return nil, err
	}
	var generated []DraftFile
	if spec.example {
		generated, err = b.example(crypto)
	} else {
		generated, err = b.render(crypto, issuer)
	}
	if err != nil {
		return nil, err
	}

	d := &Draft{
		Request: *full,
		Dir:     dir,
		Path:    filepath.Join(dir, PlanFile),
		Files:   append(generated, b.copies...),
	}
	planned := make(map[string][]byte, len(d.Files))
	for _, f := range d.Files {
		planned[f.Path] = f.Content
	}
	// the check gives a PIN that is written in a token configuration to
	// the redactor before anything else is done with the file
	d.Report, err = lintFiles(d.Path, planned, opts)
	if err != nil {
		return nil, err
	}
	d.show()
	d.checked = d.seal()
	return d, nil
}

// Save writes the plan: its folder, with mode 0700, and its files, with
// pkiconf.FileMode. It returns the path of the plan file.
//
// Nothing is written when the check of the draft has an error a rehearsal
// meets too (pkiconf.ErrHasErrors; Report.BlocksRehearsal), when the
// folder or a file of the draft is not the one that was checked
// (pkiconf.ErrChanged: Files can be changed, and what is written is what
// the report is of), or when the folder is there by now
// (pkiconf.ErrFileExists). When a file cannot be written, the ones before
// it and the folder are removed again.
//
// The files are created through the folder that was made (os.Root), and
// nothing that is there is used: a folder or a link that appears in it is
// refused, and no path leads out of it.
func (d *Draft) Save() (_ string, err error) {
	if d == nil || len(d.Files) == 0 {
		return "", errors.New("nothing to save: the draft has no file")
	}
	if d.Report == nil || d.Report.BlocksRehearsal() {
		return "", errors.WithStack(pkiconf.ErrHasErrors)
	}
	if d.checked == "" || d.seal() != d.checked {
		return "", errors.Wrap(pkiconf.ErrChanged, "the draft was changed after it was checked")
	}
	dir := filepath.Clean(d.Dir)
	if err := os.Mkdir(dir, dirMode); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return "", errors.Wrapf(pkiconf.ErrFileExists, "%s", dir)
		}
		return "", errors.Wrapf(err, "create the folder of the plan")
	}
	// what was made is taken back in the other order: a folder is removed
	// only when it is empty, so nothing of another is lost
	var made []string
	root, err := openMade(dir)
	defer func() {
		if root != nil {
			if err != nil {
				err = takeBack(root, made, err)
			}
			_ = root.Close()
		}
		if err != nil {
			if rerr := os.Remove(dir); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
				err = errors.WithSecondaryError(err, rerr)
			}
		}
	}()
	if err != nil {
		return "", err
	}
	made, err = writeInto(root, d.Files)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, PlanFile), nil
}

// openMade opens the folder Save has just made, as the place every file
// is written through. What is at its path has to be that folder still: a
// link, or a folder that was put in its place, is refused.
func openMade(dir string) (*os.Root, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.Wrapf(err, "open the folder of the plan")
	}
	at, err := os.Lstat(dir)
	if err == nil {
		var opened fs.FileInfo
		if opened, err = root.Stat("."); err == nil && (!at.IsDir() || !os.SameFile(at, opened)) {
			err = errors.New("it is not the folder that was made")
		}
	}
	if err != nil {
		_ = root.Close()
		return nil, errors.Wrapf(err, "open the folder of the plan %s", dir)
	}
	return root, nil
}

// writeInto creates the files in a folder, with the folders they are in,
// and returns what it made, in the order it was made, also with an error.
// The folder is taken to be empty: nothing in it is used or replaced, so a
// folder or a link that is there where a folder of the plan goes is an
// error, and so is a file. A path that leads out of the folder is refused,
// by its text and by the system.
func writeInto(root *os.Root, files []DraftFile) (made []string, err error) {
	folders := make(map[string]bool)
	for _, f := range files {
		name := filepath.FromSlash(f.Path)
		if !filepath.IsLocal(name) {
			return made, errors.Errorf("%q is not a file of the folder of the plan", f.Path)
		}
		parts := strings.Split(filepath.Dir(name), string(filepath.Separator))
		for i := range parts {
			folder := filepath.Join(parts[:i+1]...)
			if folder == "." || folders[folder] {
				continue
			}
			if err := root.Mkdir(folder, dirMode); err != nil {
				return made, errors.Wrapf(err, "create a folder of the plan")
			}
			folders[folder] = true
			made = append(made, folder)
		}
		if err := createFile(root, name, f.Content); err != nil {
			return made, err
		}
		made = append(made, name)
	}
	return made, nil
}

// takeBack removes what writeInto made, the last first, and returns cause
// with what could not be removed.
func takeBack(root *os.Root, made []string, cause error) error {
	for _, name := range slices.Backward(made) {
		if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			cause = errors.WithSecondaryError(cause, err)
		}
	}
	return cause
}

// createFile writes a new file of a folder with pkiconf.FileMode. A file
// that is there is not replaced, and a file that is not written whole is
// removed again.
func createFile(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, pkiconf.FileMode)
	if err != nil {
		return errors.Wrapf(err, "create a file of the plan")
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = root.Remove(name)
		return errors.Wrapf(err, "write %s", name)
	}
	return nil
}

// builder makes the files of a plan from a request.
type builder struct {
	req  *NewPlanRequest
	spec *templateSpec
	// copies are the files that are taken from other places.
	copies []DraftFile
	// redact gets a PIN that is found in a file, or is nil.
	redact func(secret string)
}

// source reads a file a request names and says what it is.
func source(name string) ([]byte, filekind.Kind, error) {
	data, err := pkiconf.ReadFile(name)
	if err != nil {
		return nil, filekind.Unknown, err
	}
	return data, filekind.DescribeContent(data, true).Kind, nil
}

// refuse returns the error for a file that is not what the request takes
// it for: want says what that is. A key in plain that was read is cleared;
// nothing of a file is in the error but what kind of file it is.
func refuse(name string, data []byte, kind filekind.Kind, want string) error {
	is := "not recognized"
	switch kind {
	case filekind.PlainKey:
		clear(data)
		return errors.Wrapf(ErrNotCopied, "%s holds a private key in plain and is not %s: a plan is copied for others to read, and has no key",
			name, want)
	case filekind.Unknown:
	default:
		is = kind.String()
	}
	return errors.Wrapf(ErrNotCopied, "%s (%s) is not %s", name, is, want)
}

// take adds the copy of a file to the plan, in a folder of it, under its
// own name. Two files of one folder with one name are refused, unless they
// are one file.
func (b *builder) take(folder, from string, data []byte, secret bool) (string, error) {
	base := filepath.Base(from)
	if err := checkText("the name of "+from, base, true); err != nil {
		return "", err
	}
	name := path.Join(folder, base)
	for _, c := range b.copies {
		switch {
		case c.Path != name:
		case c.Source == from:
			return name, nil
		default:
			return "", errors.Wrapf(ErrNotCopied, "%s and %s have one name, and the plan keeps both in %s", c.Source, from, folder)
		}
	}
	f := DraftFile{
		Path:    name,
		Content: data,
		Shown:   data,
		Secret:  secret,
		Source:  from,
	}
	if secret {
		f.Shown = []byte(notShown)
	}
	b.copies = append(b.copies, f)
	return name, nil
}

// token adds the copy of a token configuration and returns its path in
// the plan. Nothing of it is drawn until the check of the plan has given
// its PIN to the redactor (Draft.show).
func (b *builder) token(from string, data []byte) (string, error) {
	name, err := b.take(TokenFolder, from, data, true)
	if err != nil {
		return "", err
	}
	for i := range b.copies {
		if b.copies[i].Path == name {
			b.copies[i].token = true
		}
	}
	return name, nil
}

// show gives every token configuration of the draft the content a screen
// draws: the file with pkiconf.PINRedacted in the place of a PIN that is
// written in it. One whose PIN cannot be taken out for sure is not shown;
// the check of the plan has an error for it.
func (d *Draft) show() {
	for i := range d.Files {
		f := &d.Files[i]
		if !f.token {
			continue
		}
		if shown, _, err := pkiconf.RedactPIN(f.Source, f.Content); err == nil {
			f.Shown = shown
		}
	}
}

// crypto copies the configuration of the providers into the plan and
// returns what the plan names as its crypto: the copy of a token
// configuration, the copy of a crypto configuration, whose token
// configurations are copied too and named where the copies are, or
// provider.InMemory.
func (b *builder) crypto() (string, error) {
	from := b.req.Crypto
	if from == provider.InMemory {
		return provider.InMemory, nil
	}
	const want = "a crypto configuration or a token configuration"
	data, kind, err := source(from)
	if err != nil {
		return "", err
	}
	switch kind {
	case filekind.Token:
		return b.token(from, data)
	case filekind.Crypto:
	default:
		return "", refuse(from, data, kind, want)
	}

	tree, findings := pkiconf.ParseTree(from, data)
	if len(findings) > 0 {
		return "", errors.Wrapf(ErrNotCopied, "%s is not read: %s", from, findings[0].Message)
	}
	var cfg loader.CryptoConfig
	if err := tree.Decode(&cfg); err != nil {
		return "", errors.Wrapf(ErrNotCopied, "%s is not read as a crypto configuration", from)
	}
	// the token configurations get their place in the plan, and the
	// configuration names them there
	var edits []pkiconf.Edit
	move := func(location string, at ...string) error {
		if location == "" || location == provider.InMemory {
			return nil
		}
		file := location
		if !filepath.IsAbs(file) {
			// as the library resolves it
			file = filepath.Join(filepath.Dir(from), file)
		}
		content, kind, err := source(file)
		if err != nil {
			return errors.WithMessagef(err, "the token configuration that %s names", from)
		}
		if kind != filekind.Token {
			return refuse(file, content, kind, "a token configuration, which "+from+" names it as")
		}
		name, err := b.token(file, content)
		if err != nil {
			return err
		}
		edits = append(edits, pkiconf.Set(name, at...))
		return nil
	}
	if err := move(cfg.Default, keyDefault); err != nil {
		return "", err
	}
	for i, location := range cfg.Providers {
		if err := move(location, keyProviders, strconv.Itoa(i)); err != nil {
			return "", err
		}
	}

	name := cryptoName + yamlExt
	if pkiconf.IsJSON(from) {
		name = cryptoName + jsonExt
	}
	edited, err := pkiconf.EditFile(name, data, edits...)
	if err != nil {
		return "", errors.WithMessagef(err, "name the token configurations of %s where the plan has them", from)
	}
	b.copies = append(b.copies, DraftFile{
		Path:    name,
		Content: edited.Content,
		Shown:   edited.Content,
		Source:  from,
	})
	return name, nil
}

// The keys of a crypto configuration that name token configurations.
const (
	keyDefault   = "default"
	keyProviders = "providers"
)

// externalFiles are the files of a CA that is not made by the plan, as
// the plan names them: its certificate and its key reference, and, for the
// signature of a request from another machine, the CA configuration it
// signs with and the request.
type externalFiles struct {
	cert   string
	key    string
	config string
	csr    string
}

// externalFile is a file of externalFiles to copy.
type externalFile struct {
	from   string
	folder string
	kind   filekind.Kind
	want   string
	secret bool
	to     *string
}

// issuer copies the certificate and the key reference of the CA that
// signs and is not made by the plan, and what else a signature of a
// request from another machine needs. The file of the key holds a pkcs11:
// URI: a file with a key is not copied.
func (b *builder) issuer() (*externalFiles, error) {
	if !b.spec.sign && !slices.ContainsFunc(b.spec.slots, func(sl slot) bool { return sl.external }) {
		return nil, nil
	}
	var out externalFiles
	files := []externalFile{
		{
			from:   b.req.IssuerCert,
			folder: IssuerFolder,
			kind:   filekind.Certificate,
			want:   "the certificate of the CA that signs",
			to:     &out.cert,
		},
		{
			from:   b.req.IssuerKey,
			folder: IssuerFolder,
			kind:   filekind.KeyRef,
			want:   "a file with the pkcs11: URI of the key of the CA that signs",
			secret: true,
			to:     &out.key,
		},
	}
	if b.spec.sign {
		files = append(files,
			externalFile{
				from:   b.req.IssuerConfig,
				folder: IssuerFolder,
				kind:   filekind.CAConfig,
				want:   "the CA configuration of the CA that signs",
				to:     &out.config,
			},
			externalFile{
				from:   b.req.CSR,
				folder: RequestFolder,
				kind:   filekind.Request,
				want:   "a certificate request",
				to:     &out.csr,
			},
		)
	}
	for _, file := range files {
		data, kind, err := source(file.from)
		if err != nil {
			return nil, err
		}
		if kind != file.kind {
			return nil, refuse(file.from, data, kind, file.want)
		}
		if pins := uriPINs(string(data)); kind == filekind.KeyRef && len(pins) > 0 {
			// a session copies the plan, and no copy of it has a PIN
			if b.redact != nil {
				for _, pin := range pins {
					b.redact(pin)
				}
			}
			clear(data)
			return nil, errors.Wrapf(ErrNotCopied, "the URI in %s has a PIN (%s): a plan is copied for others to read, and has none",
				file.from, uriPINValue)
		}
		name, err := b.take(file.folder, file.from, data, file.secret)
		if err != nil {
			return nil, err
		}
		*file.to = name
	}
	return &out, nil
}

// lines is a file that is written line by line.
type lines struct {
	bytes.Buffer
	err error
}

// line adds a line. A value of an argument is given with scalar.
func (t *lines) line(format string, args ...any) {
	for i, arg := range args {
		if s, ok := arg.(scalar); ok {
			value, err := s.yaml()
			if err != nil && t.err == nil {
				t.err = err
			}
			args[i] = value
		}
	}
	fmt.Fprintf(&t.Buffer, format+"\n", args...)
}

// scalar is a text that is written as a value of a YAML file.
type scalar string

// yaml returns the text as YAML reads it back: with quotes where a plain
// text would be read as something else, a number, a comment or an alias.
func (s scalar) yaml() (string, error) {
	out, err := yaml.Marshal(string(s))
	if err != nil {
		return "", errors.Wrapf(err, "write a value")
	}
	value := strings.TrimSuffix(string(out), "\n")
	if strings.Contains(value, "\n") {
		// the encoder gives a text with a line end a block of its own
		return "", errors.New("a value of the plan cannot be written on one line")
	}
	return value, nil
}

// hours returns a validity as a profile has it.
func hours(d time.Duration) string {
	return strconv.FormatInt(int64(d/time.Hour), 10) + "h"
}

// csrProfileOf returns the path of the CSR profile of a CA in the plan.
func csrProfileOf(sl slot) string {
	return path.Join(CSRProfileFolder, sl.id+yamlExt)
}

// render writes the files of the template: the plan, the CA configuration
// of the template, and a CSR profile for every key.
// crypto is what the plan names as its providers, and issuer the files of
// a CA that is not in the plan.
func (b *builder) render(crypto string, issuer *externalFiles) ([]DraftFile, error) {
	var files []DraftFile
	add := func(name string, t *lines) error {
		if t.err != nil {
			return t.err
		}
		files = append(files, DraftFile{
			Path:    name,
			Content: t.Bytes(),
			Shown:   t.Bytes(),
		})
		return nil
	}

	config := b.spec.config
	if b.spec.sign {
		config = issuer.config
	}
	if err := add(PlanFile, b.plan(crypto, config, issuer)); err != nil {
		return nil, err
	}
	if b.spec.config != "" {
		if err := add(b.spec.config, b.caConfig()); err != nil {
			return nil, err
		}
	}
	for i, sl := range b.spec.slots {
		if err := add(csrProfileOf(sl), b.csrProfile(sl, b.req.CAs[i])); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// The comments of the plan on its certificate profiles.
const (
	profilesUsed   = "The certificate profiles the roots and the signings name."
	profilesIssuer = "The certificate profiles of the CA that signs, as it keeps them."
	profilesLater  = "What the CA of this plan signs later, in ceremonies of their own: no entry here uses it."
)

// plan writes the plan file. config is the CA configuration it names.
func (b *builder) plan(crypto, config string, issuer *externalFiles) *lines {
	req, spec := b.req, b.spec
	t := &lines{}
	t.line("# The plan of a key ceremony (xpkitui), made from the template")
	t.line("# %q: %s.", string(spec.name), strings.ToLower(spec.title[:1])+spec.title[1:])
	t.line("# The paths are relative to this file, and every file is in this folder.")
	t.line("%s: %d", keyVersion, Version)
	t.line("%s: %s", keyName, scalar(req.Name))
	t.line("%s: %s", keyDescription, scalar(req.Description))
	t.line("")
	t.line("# Where the keys are: a crypto configuration, a token configuration, or %s.", provider.InMemory)
	t.line("%s: %s", keyCrypto, scalar(crypto))
	about := profilesUsed
	makes := spec.sign || slices.ContainsFunc(spec.slots, slot.signed)
	switch {
	case spec.sign:
		about = profilesIssuer
	case !makes:
		about = profilesLater
	}
	t.line("")
	t.line("# %s", about)
	t.line("%s: %s", keyCAConfig, scalar(config))
	t.line("")
	if spec.sign {
		t.line("# A session writes <prefix><id>.pem.")
	} else {
		t.line("# A session writes <prefix><id>.csr, .key and .pem.")
	}
	t.line("%s:", keyOutput)
	t.line("  %s: %s", keyPrefix, scalar(req.Prefix))
	t.line("")
	t.line("options:")
	t.line("  # no request for a CRL, an OCSP response or a certificate during a session")
	t.line("  network: false")

	outside := func() {
		t.line("    # a CA that is not made by this plan: its certificate, and the pkcs11: URI of its key")
		t.line("    %s:", keyIssuer)
		t.line("      %s: %s", issuerCert, scalar(issuer.cert))
		t.line("      %s: %s", issuerKey, scalar(issuer.key))
	}
	if spec.sign {
		t.line("")
		t.line("# A signing session signs the request with the key of its issuer. It makes no key.")
		t.line("%s:", listSignings)
		t.line("  - %s: %s", keyID, signID)
		t.line("    # the request, whose key was made on another machine: compare its digest with the one it came with")
		t.line("    %s: %s", keyCSR, scalar(issuer.csr))
		outside()
		t.line("    # a profile of the CA configuration")
		t.line("    %s: %s", keyProfile, scalar(req.Profile))
		t.line("    # the issuers follow the certificate in its file, without the root")
		t.line("    %s: true", keyChain)
		return t
	}

	key := func(sl slot, ca NewCA) {
		t.line("  - %s: %s", keyID, sl.id)
		t.line("    %s: %s", keyProvider, scalar(ca.Provider))
		t.line("    %s: %s", keyCSRProfile, scalar(csrProfileOf(sl)))
		t.line("    %s: %s", keyKeyLabel, scalar(ca.KeyLabel))
	}
	section := func(list, comment string, keep func(slot) bool, entry func(slot, NewCA)) {
		first := true
		for i, sl := range spec.slots {
			if !keep(sl) {
				continue
			}
			if first {
				t.line("")
				t.line("# %s", comment)
				t.line("%s:", list)
			} else {
				t.line("")
			}
			first = false
			entry(sl, req.CAs[i])
		}
	}

	section(listRoots, "A request session makes a root in one approved step: its key and its self-signed certificate.",
		func(sl slot) bool { return sl.root },
		func(sl slot, ca NewCA) {
			key(sl, ca)
			t.line("    %s: %s", keyProfile, sl.profile)
		})
	section(listRequests, "A request session makes each key and the certificate request the key signs.",
		func(sl slot) bool { return !sl.root },
		key)
	section(listSignings, "A signing session, in another run, signs each request with the key of its issuer.",
		func(sl slot) bool { return !sl.root && sl.signed() },
		func(sl slot, _ NewCA) {
			t.line("  - %s: %s", keyID, sl.id)
			if sl.external {
				outside()
			} else {
				t.line("    %s: %s", keyIssuer, sl.issuer)
			}
			t.line("    %s: %s", keyProfile, sl.profile)
		})
	if !makes {
		t.line("")
		t.line("# No signing: the CA that signs these requests is not in this plan.")
	}

	if len(spec.bundle) > 0 {
		t.line("")
		t.line("# A signing session writes the certificates of the CAs into one file, in this order.")
		t.line("%s:", listBundles)
		t.line("  - %s: %s", keyID, bundleID)
		t.line("    %s: [%s]", keyCerts, strings.Join(spec.bundle, ", "))
	}
	return t
}

// caConfig writes the CA configuration: a certificate profile for every
// CA whose certificate the plan makes, and for the CAs its CA signs later.
func (b *builder) caConfig() *lines {
	t := &lines{}
	if len(b.spec.later) > 0 {
		// the configuration of one CA, which it keeps and signs with
		t.line("# What the %s of the plan %s signs, and nothing else.", b.spec.slots[0].title, b.req.Name)
	} else {
		t.line("# The certificate profiles of the plan %s.", b.req.Name)
	}
	t.line("profiles:")
	first := true
	profile := func(sl slot, about string, expiry time.Duration) {
		if !first {
			t.line("")
		}
		first = false
		t.line("  # %s%s", sl.title, about)
		t.line("  %s:", sl.profile)
		t.line("    expiry: %s", hours(expiry))
		t.line("    backdate: %s", backdate)
		t.line("    usages:")
		t.line("      - cert sign")
		t.line("      - crl sign")
		t.line("    ca_constraint:")
		t.line("      is_ca: true")
		t.line("      max_path_len: %d", sl.pathLen)
	}
	own := ""
	if len(b.spec.later) > 0 {
		own = ": its own certificate, once"
	}
	for i, sl := range b.spec.slots {
		if sl.signed() {
			profile(sl, own, b.req.CAs[i].Expiry)
		}
	}
	for _, sl := range b.spec.later {
		profile(sl, ", signed in a ceremony of its own", sl.expiry)
	}
	return t
}

// csrProfile writes the CSR profile of a CA: its subject and its key.
func (b *builder) csrProfile(sl slot, ca NewCA) *lines {
	t := &lines{}
	t.line("# The subject and the key of the %s of the plan %s.", sl.title, b.req.Name)
	t.line("common_name: %s", scalar(ca.CommonName))
	t.line("names:")
	if b.req.Country != "" {
		t.line("  - c: %s", scalar(b.req.Country))
		t.line("    o: %s", scalar(b.req.Organization))
	} else {
		t.line("  - o: %s", scalar(b.req.Organization))
	}
	t.line("key:")
	t.line("  algo: %s", scalar(ca.KeyAlgo))
	t.line("  size: %d", ca.KeySize)
	return t
}

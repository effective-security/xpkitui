package ceremony

import (
	"context"
	"crypto/x509"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
)

// update writes the golden files of the templates in place of comparing
// them: go test ./internal/ceremony -update.
var update = flag.Bool("update", false, "write the golden files")

// testNow is the time of the checks of the template tests.
var testNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// externalKeyURI is the key reference of the CA that is not in the plan:
// a key of the SoftHSM token of the tests.
const externalKeyURI = "pkcs11:manufacturer=SoftHSM;model=xpki_ceremony;serial=5d2c;id=0102;type=private\n"

// site are the files a new plan is made from, outside of its folder.
type site struct {
	t *testing.T
	// root has the folders of the test, and plans is where a plan is
	// created.
	root  string
	plans string
	// redacted are the secrets the check gave to its redactor.
	redacted []string
}

func newSite(t *testing.T) *site {
	t.Helper()
	s := &site{
		t:    t,
		root: t.TempDir(),
	}
	s.plans = s.write("plans/.keep", "")
	s.plans = filepath.Dir(s.plans)
	return s
}

// write writes a file of the site and returns its path.
func (s *site) write(name, content string) string {
	s.t.Helper()
	path := filepath.Join(s.root, filepath.FromSlash(name))
	require.NoError(s.t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(s.t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// softHSM writes the configuration of a token, with a module that is a
// file, and returns its path. pin is a line of the file, or nothing.
func (s *site) softHSM(name, pin string) string {
	s.t.Helper()
	module := filepath.Join(s.root, "libtoken.so")
	require.NoError(s.t, os.WriteFile(module, []byte("not a module\n"), 0o755))
	return s.write(name, "manufacturer: SoftHSM\nmodel: xpki_ceremony\npath: "+module+"\ntoken_label: ceremony\n"+pin)
}

// crypto writes a crypto configuration with a token as its default
// provider, named by its absolute path, and AWS KMS, named from the folder
// of the configuration. It returns the path of the configuration.
func (s *site) crypto() string {
	s.t.Helper()
	token := s.softHSM("hsm/softhsm.yaml", "")
	s.write("conf/kms/awskms.yaml", "manufacturer: AWSKMS\nmodel: trustyca\nattributes: Region=us-west-2\n")
	return s.write("conf/crypto.yaml", "# the providers of the site\ndefault: "+token+"\nproviders:\n  - kms/awskms.yaml\n")
}

// request returns the request of a template with the names of the tests
// and the keys in memory.
func (s *site) request(name Template) *NewPlanRequest {
	s.t.Helper()
	req, err := NewPlan(name)
	require.NoError(s.t, err)
	req.Folder = s.plans
	req.Name = "acme-prod"
	req.Organization = "Acme"
	req.Country = "US"
	req.Crypto = provider.InMemory
	return req
}

// external gives a request the files of a CA that is not in the plan.
func (s *site) external(req *NewPlanRequest) {
	s.t.Helper()
	req.IssuerCert = s.write("outside/root.pem", certificate(s.t, "Outside Root", true, 1, testNow.AddDate(20, 0, 0)))
	req.IssuerKey = s.write("outside/root.key", externalKeyURI)
}

// options are the options of the checks of the tests.
func (s *site) options() LintOptions {
	return LintOptions{
		Now: testNow,
		Redact: func(secret string) {
			s.redacted = append(s.redacted, secret)
		},
	}
}

// draft makes the draft of a request.
func (s *site) draft(req *NewPlanRequest) *Draft {
	s.t.Helper()
	d, err := NewDraft(req, s.options())
	require.NoError(s.t, err)
	require.NotNil(s.t, d.Report)
	return d
}

// file returns a file of a draft.
func file(t *testing.T, d *Draft, name string) DraftFile {
	t.Helper()
	for _, f := range d.Files {
		if f.Path == name {
			return f
		}
	}
	require.Fail(t, "the draft has no file "+name)
	return DraftFile{}
}

// names returns the paths of the files of a draft.
func names(d *Draft) []string {
	list := make([]string, len(d.Files))
	for i, f := range d.Files {
		list[i] = f.Path
	}
	return list
}

// golden compares a file a template wrote with its golden file.
func golden(t *testing.T, name string, content []byte) {
	t.Helper()
	path := filepath.Join("testdata", "templates", filepath.FromSlash(name)+".golden")
	if *update {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, content, 0o644))
		return
	}
	want, err := os.ReadFile(path)
	require.NoError(t, err, "run the test with -update to create the golden file")
	assert.Equal(t, string(want), string(content), "%s differs; run the test with -update when the change is intended", path)
}

func TestTemplates(t *testing.T) {
	t.Parallel()
	list := Templates()
	require.Len(t, list, 6)
	var got []Template
	for _, info := range list {
		got = append(got, info.Template)
		assert.NotEmpty(t, info.Title)
		assert.NotEmpty(t, info.Description)
		assert.Equal(t, info.Sign, len(info.CAs) == 0, "only a signature makes no key")

		req, err := NewPlan(info.Template)
		require.NoError(t, err)
		assert.Equal(t, info.Template, req.Template)
		require.Len(t, req.CAs, len(info.CAs))
		for i, ca := range req.CAs {
			assert.Equal(t, ProviderDefault, ca.Provider)
			assert.NotEmpty(t, ca.KeyAlgo)
			assert.Positive(t, ca.KeySize)
			// the example has the validities of its CA configuration
			assert.Equal(t, info.CAs[i].Signed && !info.Example, ca.Expiry > 0, "%s", info.CAs[i].ID)
		}
	}
	// the order of ceremony.md, section 4
	assert.Equal(t, []Template{TemplateHierarchy, TemplateIssuingCA, TemplateRoot, TemplateRequest, TemplateSign, TemplateExample}, got)

	hierarchy := list[0]
	assert.Equal(t, []TemplateCA{
		{
			ID:     "root",
			Title:  "Root CA",
			Root:   true,
			Signed: true,
		},
		{
			ID:     "l1_ca",
			Title:  "Level 1 CA",
			Signed: true,
		},
		{
			ID:     "l2_ca",
			Title:  "Level 2 CA",
			Signed: true,
		},
	}, hierarchy.CAs)
	assert.False(t, hierarchy.ExistingIssuer)
	assert.True(t, list[1].ExistingIssuer)
	assert.Equal(t, []TemplateCA{
		{
			ID:    "ca",
			Title: "CA",
		},
	}, list[3].CAs)
	assert.True(t, list[4].Sign)
	assert.True(t, list[4].ExistingIssuer)

	_, err := NewPlan("no-such")
	require.ErrorIs(t, err, ErrNoTemplate)
}

// made is what a template is expected to make.
type made struct {
	template Template
	// files are the files the template writes.
	files []string
	// roots, requests and signings are the IDs of the entries, and bundle
	// the certificates of the CA bundle.
	roots    []string
	requests []string
	signings []string
	bundle   []string
	// pathLen is the path length of each certificate; -1 is none.
	pathLen map[string]int
}

var templates = []made{
	{
		template: TemplateHierarchy,
		files: []string{
			"ceremony.yaml", "ca-config.yaml",
			"csr_profile/root.yaml", "csr_profile/l1_ca.yaml", "csr_profile/l2_ca.yaml",
		},
		roots:    []string{"root"},
		requests: []string{"l1_ca", "l2_ca"},
		signings: []string{"l1_ca", "l2_ca"},
		bundle:   []string{"l2_ca", "l1_ca"},
		pathLen: map[string]int{
			"root":  -1,
			"l1_ca": 1,
			"l2_ca": 0,
		},
	},
	{
		template: TemplateIssuingCA,
		files:    []string{"ceremony.yaml", "ca-config.yaml", "csr_profile/issuing_ca.yaml"},
		requests: []string{"issuing_ca"},
		signings: []string{"issuing_ca"},
		bundle:   []string{"issuing_ca"},
		pathLen: map[string]int{
			"issuing_ca": 0,
		},
	},
	{
		template: TemplateRoot,
		files:    []string{"ceremony.yaml", "ca-config.root.yaml", "csr_profile/root.yaml"},
		roots:    []string{"root"},
		pathLen: map[string]int{
			"root": -1,
		},
	},
	{
		template: TemplateRequest,
		files:    []string{"ceremony.yaml", "ca-config.l1.yaml", "csr_profile/ca.yaml"},
		requests: []string{"ca"},
	},
}

// ids returns the IDs of entries.
func ids[T any](list []T, id func(T) string) []string {
	var out []string
	for _, e := range list {
		out = append(out, id(e))
	}
	return out
}

// TestTemplatePlans is the first half of the acceptance check of the
// templates (PLAN.md, M5.2): each template gives a plan that passes the
// check, as a draft and as the files it writes. The rehearsal is not
// built yet (M5.5); issue stands for it.
func TestTemplatePlans(t *testing.T) {
	t.Parallel()
	for _, want := range templates {
		t.Run(string(want.template), func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			req := s.request(want.template)
			req.Crypto = s.crypto()
			if want.template == TemplateIssuingCA {
				s.external(req)
			}
			d := s.draft(req)

			// the plan passes the check: nothing is wrong with it
			assert.Empty(t, d.Report.Findings, text(d.Report.Findings))
			assert.False(t, d.Report.BlocksRehearsal())
			assert.False(t, d.Report.BlocksSession())
			assert.NotEmpty(t, d.Report.Digest)
			assert.Equal(t, filepath.Join(s.plans, "acme-prod"), d.Dir)
			assert.Equal(t, filepath.Join(d.Dir, PlanFile), d.Path)

			copies := []string{"tokens/softhsm.yaml", "tokens/awskms.yaml", "crypto.yaml"}
			if want.template == TemplateIssuingCA {
				copies = append(copies, "issuer/root.pem", "issuer/root.key")
			}
			assert.Equal(t, append(want.files, copies...), names(d))
			for _, name := range want.files {
				f := file(t, d, name)
				assert.Empty(t, f.Source, name)
				assert.False(t, f.Secret, name)
				golden(t, string(want.template)+"/"+name, f.Content)
			}

			plan := d.Report.Plan
			require.NotNil(t, plan)
			assert.Equal(t, "acme-prod", plan.Name)
			assert.Equal(t, "acme-prod_", plan.Output.Prefix)
			assert.False(t, plan.Options.Network)
			assert.Equal(t, "crypto.yaml", plan.Crypto)
			assert.Equal(t, want.roots, ids(plan.Roots, func(r Root) string { return r.ID }))
			assert.Equal(t, want.requests, ids(plan.Requests, func(r Request) string { return r.ID }))
			assert.Equal(t, want.signings, ids(plan.Signings, func(s Signing) string { return s.ID }))
			if want.bundle == nil {
				assert.Empty(t, plan.Bundles)
			} else {
				require.Len(t, plan.Bundles, 1)
				assert.Equal(t, want.bundle, plan.Bundles[0].Certs)
			}
			for _, r := range plan.Requests {
				assert.False(t, r.PlainKey, "the key of a CA is never asked for in plain")
				assert.Equal(t, "acme-prod_"+r.ID+"*", r.KeyLabel)
			}

			// nothing is written before Save
			_, err := os.Lstat(d.Dir)
			require.ErrorIs(t, err, fs.ErrNotExist)

			path, err := d.Save()
			require.NoError(t, err)
			assert.Equal(t, d.Path, path)
			assertModes(t, d)

			// the plan that was written is the plan that was checked
			report, err := Lint(d.Dir, s.options())
			require.NoError(t, err)
			assert.Empty(t, report.Findings, text(report.Findings))
			assert.Equal(t, d.Report.Digest, report.Digest)
			assert.Equal(t, d.Report.Files, report.Files)
			assert.Equal(t, d.Report.Plan, report.Plan)

			certs := issue(t, d.Dir)
			assert.Len(t, certs, len(want.pathLen))
			for id, pathLen := range want.pathLen {
				cert := certs[id]
				require.NotNil(t, cert, id)
				assert.True(t, cert.IsCA, id)
				assert.Equal(t, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, cert.KeyUsage, id)
				assert.Equal(t, []string{"Acme"}, cert.Subject.Organization, id)
				assert.Equal(t, []string{"US"}, cert.Subject.Country, id)
				assert.True(t, strings.HasPrefix(cert.Subject.CommonName, "Acme "), cert.Subject.CommonName)
				if pathLen < 0 {
					assert.Equal(t, -1, cert.MaxPathLen, id)
				} else {
					assert.Equal(t, pathLen, cert.MaxPathLen, id)
					assert.Equal(t, pathLen == 0, cert.MaxPathLenZero, id)
				}
			}

			// the plan is rehearsed: the sessions make its CAs in memory
			output := t.TempDir()
			rehearsal, err := Rehearse(context.Background(), report, RehearseOptions{
				Output:   output,
				Folder:   t.TempDir(),
				Redactor: &logcapture.Redactor{},
				Clock:    func() time.Time { return testNow },
			})
			require.NoError(t, err)
			rehearsed := map[string]*CertShape{}
			for _, x := range rehearsal.Expect.Entries {
				if x.Certificate != nil {
					rehearsed[x.ID] = x.Certificate
				}
			}
			assert.Len(t, rehearsed, len(want.pathLen))
			for id, pathLen := range want.pathLen {
				crt := rehearsed[id]
				require.NotNil(t, crt, id)
				assert.True(t, crt.CA, id)
				assert.Equal(t, certutil.NameToString(&certs[id].Subject), crt.Subject, id)
				if pathLen < 0 {
					assert.Nil(t, crt.PathLength, id)
				} else {
					require.NotNil(t, crt.PathLength, id)
					assert.Equal(t, pathLen, *crt.PathLength, id)
				}
			}
			_, err = ReadRehearsal(report, output)
			require.NoError(t, err)
		})
	}
}

// assertModes checks that a plan that was written is for its owner only.
func assertModes(t *testing.T, d *Draft) {
	t.Helper()
	var found []string
	require.NoError(t, filepath.WalkDir(d.Dir, func(path string, entry fs.DirEntry, err error) error {
		require.NoError(t, err)
		info, err := entry.Info()
		require.NoError(t, err)
		if entry.IsDir() {
			assert.Equal(t, dirMode, info.Mode().Perm(), path)
			return nil
		}
		assert.Equal(t, pkiconf.FileMode, info.Mode().Perm(), path)
		rel, err := filepath.Rel(d.Dir, path)
		require.NoError(t, err)
		found = append(found, filepath.ToSlash(rel))
		return nil
	}))
	assert.ElementsMatch(t, names(d), found, "the folder has the files of the draft and no other")
	for _, f := range d.Files {
		data, err := os.ReadFile(filepath.Join(d.Dir, filepath.FromSlash(f.Path)))
		require.NoError(t, err)
		assert.Equal(t, string(f.Content), string(data), f.Path)
	}
}

// issue makes every certificate of a plan in memory, as a rehearsal will
// (PLAN.md, M5.5): the roots, then the signings in their order, each with
// the key of its issuer, and for a CA that is not in the plan with a key
// that stands in for it. It returns the certificates by the IDs of their
// entries, each checked against the certificate of its issuer.
func issue(t *testing.T, dir string) map[string]*x509.Certificate {
	t.Helper()
	ctx := context.Background()
	report, err := Lint(dir, LintOptions{
		Now: testNow,
	})
	require.NoError(t, err)
	plan := report.Plan
	require.NotNil(t, plan)

	profile := func(name string) *pkiconf.CSRProfileReport {
		r, err := pkiconf.LintCSRProfile(filepath.Join(dir, filepath.FromSlash(name)), pkiconf.CSROptions{})
		require.NoError(t, err)
		require.NotNil(t, r.Request, name)
		require.NoError(t, r.Request.KeyRequest.Validate(), name)
		return r
	}
	certs := make(map[string]*x509.Certificate)
	if plan.CAConfig == "" {
		// requests only: no certificate is made, and each request has a
		// subject and a key the library takes
		for _, r := range plan.Requests {
			assert.NotEmpty(t, profile(r.CSRProfile).Request.CommonName)
		}
		return certs
	}

	ca, err := pkiconf.LintCAConfig(filepath.Join(dir, filepath.FromSlash(plan.CAConfig)), pkiconf.CAOptions{})
	require.NoError(t, err)
	require.NotNil(t, ca.Config)
	p := pkiconf.NewPreview()
	issuers := make(map[string]*pkiconf.PreviewCert)
	for _, r := range plan.Roots {
		root, err := p.Root(ctx, pkiconf.PreviewRequest{
			Config:  ca.Config,
			Profile: r.Profile,
			Request: profile(r.CSRProfile).Request,
		})
		require.NoError(t, err, r.ID)
		require.NoError(t, root.Certificate.CheckSignatureFrom(root.Certificate), r.ID)
		issuers[r.ID], certs[r.ID] = root, root.Certificate
	}
	for _, s := range plan.Signings {
		issuer := issuers[s.Issuer.ID]
		if s.Issuer.External() {
			data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(s.Issuer.Cert)))
			require.NoError(t, err)
			cert, err := certutil.ParseFromPEM(data)
			require.NoError(t, err)
			issuer, err = p.StandIn(ctx, cert, x509.UnknownSignatureAlgorithm)
			require.NoError(t, err)
		}
		require.NotNil(t, issuer, "the issuer of %s is made before it", s.ID)
		var csrProfile string
		for _, r := range plan.Requests {
			if r.ID == s.ID {
				csrProfile = r.CSRProfile
			}
		}
		require.NotEmpty(t, csrProfile, s.ID)
		cert, err := p.Sign(ctx, issuer, pkiconf.PreviewRequest{
			Config:  ca.Config,
			Profile: s.Profile,
			Request: profile(csrProfile).Request,
		})
		require.NoError(t, err, s.ID)
		require.NoError(t, cert.Certificate.CheckSignatureFrom(issuer.Certificate), s.ID)
		assert.Equal(t, issuer.Certificate.Subject.String(), cert.Certificate.Issuer.String(), s.ID)
		assert.False(t, cert.Certificate.NotAfter.After(issuer.Certificate.NotAfter), "%s outlives its issuer", s.ID)
		issuers[s.ID], certs[s.ID] = cert, cert.Certificate
	}
	return certs
}

// TestTemplateInMemory: with the keys in memory every template gives the
// plan of a development hierarchy. It is taken, and the warnings say that
// the key of each CA is written to a file.
func TestTemplateInMemory(t *testing.T) {
	t.Parallel()
	for _, want := range templates {
		if want.template == TemplateIssuingCA {
			// the key of the CA that signs is in a provider
			continue
		}
		t.Run(string(want.template), func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			d := s.draft(s.request(want.template))
			assert.Equal(t, want.files, names(d))
			assert.Equal(t, provider.InMemory, d.Report.Plan.Crypto)

			keys := len(want.roots) + len(want.requests)
			warnings := d.Report.Findings.Of(RulePlainKey)
			if want.template == TemplateRequest {
				// nothing in the plan says that the request is one of a CA
				keys = 0
			}
			assert.Len(t, warnings, keys, text(d.Report.Findings))
			assert.Len(t, d.Report.Findings, keys, text(d.Report.Findings))
			assert.False(t, d.Report.Findings.HasErrors())

			_, err := d.Save()
			require.NoError(t, err)
			assertModes(t, d)
			issue(t, d.Dir)

			// the rehearsal writes no key, though the plan keeps its keys
			// in plain
			output := t.TempDir()
			rehearsal, err := Rehearse(context.Background(), d.Report, RehearseOptions{
				Output:   output,
				Folder:   t.TempDir(),
				Redactor: &logcapture.Redactor{},
				Clock:    func() time.Time { return testNow },
			})
			require.NoError(t, err)
			assert.Len(t, rehearsal.Expect.Entries, len(want.roots)+len(want.requests)+len(want.signings))
			list, err := os.ReadDir(rehearsal.Dir)
			require.NoError(t, err)
			for _, f := range list {
				assert.False(t, strings.HasSuffix(f.Name(), ".key"), f.Name())
			}
		})
	}
}

// TestTemplateValidity: the certificates of a ceremony are signed on
// different days, and the library ends a validity with the one of the
// issuer. So each level of a template is valid for a shorter time than the
// one above it, and a certificate that is signed later is not shorter than
// it was rehearsed.
func TestTemplateValidity(t *testing.T) {
	t.Parallel()
	for i := range specs {
		spec := &specs[i]
		if spec.example {
			// its validities and path lengths are those of the CA
			// configuration of the example, which TestExampleTemplate checks
			continue
		}
		byID := make(map[string]slot)
		for _, sl := range spec.slots {
			byID[sl.id] = sl
		}
		for _, sl := range spec.slots {
			issuer, ok := byID[sl.issuer]
			if !ok {
				continue
			}
			assert.Less(t, sl.expiry, issuer.expiry, "%s: %s and its issuer", spec.name, sl.id)
			if issuer.pathLen != noPathLimit {
				assert.Less(t, sl.pathLen, issuer.pathLen, "%s: %s is a CA below its issuer", spec.name, sl.id)
			}
		}
	}
}

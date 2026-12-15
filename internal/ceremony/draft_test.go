package ceremony

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/pkiconf"
	"github.com/effective-security/xpkitui/internal/provider"
)

// plainKey makes a private key in PEM, as a file has it that is never
// copied into a plan.
func plainKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}))
}

// TestDraftValues: an answer is written so that the file reads back as
// the answer, whatever YAML would take its characters for.
func TestDraftValues(t *testing.T) {
	t.Parallel()
	values := []string{
		`Acme: "R&D" #1, 'x' \ {y} [z]`,
		"*alias & !tag | > % @ `",
		"- item",
		"? key",
		"~",
		"null",
		"true",
		"1e3",
		"0x10",
		"012",
		"2026-12-10",
		"a: b",
		"a #b",
		"\U000000dc\U000000f1\U000000ef \U00006839",
		"left\U0000202eright",
		"one\U00002028two",
		"no\U000000a0break\U0000feff",
		strings.Repeat("a long name ", 20) + "end",
	}
	for _, value := range values {
		t.Run(value, func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			req := s.request(TemplateHierarchy)
			req.Description = value
			req.Organization = value
			// a country YAML of an older version reads as "false"
			req.Country = "NO"
			for i := range req.CAs {
				req.CAs[i].CommonName = value
				req.CAs[i].KeyLabel = value
				req.CAs[i].Provider = value
				req.CAs[i].KeyAlgo = value
			}
			d := s.draft(req)

			plan := d.Report.Plan
			require.NotNil(t, plan, text(d.Report.Findings))
			assert.Equal(t, value, plan.Description)
			require.Len(t, plan.Roots, 1)
			assert.Equal(t, value, plan.Roots[0].KeyLabel)
			assert.Equal(t, value, plan.Roots[0].Provider)
			require.Len(t, plan.Requests, 2)
			for _, r := range plan.Requests {
				assert.Equal(t, value, r.KeyLabel)
				assert.Equal(t, value, r.Provider)
			}

			for _, name := range []string{"csr_profile/root.yaml", "csr_profile/l1_ca.yaml", "csr_profile/l2_ca.yaml"} {
				f := file(t, d, name)
				report := pkiconf.LintCSRProfileData(filepath.Join(d.Dir, name), f.Content, pkiconf.CSROptions{})
				require.NotNil(t, report.Request, "%s:\n%s\n%s", name, f.Content, text(report.Findings))
				assert.Equal(t, value, report.Request.CommonName)
				require.Len(t, report.Request.Names, 1)
				assert.Equal(t, value, report.Request.Names[0].Organization)
				assert.Equal(t, "NO", report.Request.Names[0].Country)
				require.NotNil(t, report.Request.KeyRequest)
				assert.Equal(t, value, report.Request.KeyRequest.Algo())
			}
			// a file has as many lines as the same file with a plain value
			plainReq := s.request(TemplateHierarchy)
			plainReq.Name = "other"
			plain := s.draft(plainReq)
			for _, f := range plain.Files {
				assert.Equal(t, strings.Count(string(f.Content), "\n"), strings.Count(string(file(t, d, f.Path).Content), "\n"), f.Path)
			}
		})
	}
}

// TestDraftDefaults: what a request leaves empty is worked out, and what
// it gives is taken.
func TestDraftDefaults(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	req := s.request(TemplateHierarchy)
	req.Country = ""
	d := s.draft(req)
	assert.Equal(t, "Root, Level 1 and Level 2 CAs of Acme", d.Request.Description)
	assert.Equal(t, "acme-prod_", d.Request.Prefix)
	assert.Equal(t, "Acme Root CA", d.Request.CAs[0].CommonName)
	assert.Equal(t, "Acme Level 2 CA", d.Request.CAs[2].CommonName)
	assert.Equal(t, "acme-prod_l1_ca*", d.Request.CAs[1].KeyLabel)
	// the request of the caller is not changed
	assert.Empty(t, req.Description)
	assert.Empty(t, req.CAs[0].CommonName)
	assert.NotContains(t, string(file(t, d, "csr_profile/root.yaml").Content), "c:")

	req.Name = "second"
	req.Description = "The CAs of the second site"
	req.Prefix = "site2."
	req.Country = "DE"
	req.CAs[0] = NewCA{
		CommonName: "Second Root",
		KeyAlgo:    "ECDSA",
		KeySize:    384,
		Provider:   provider.InMemory,
		KeyLabel:   "second-root",
		Expiry:     30 * hoursOfYear,
	}
	d = s.draft(req)
	plan := d.Report.Plan
	assert.Equal(t, "The CAs of the second site", plan.Description)
	assert.Equal(t, "site2.", plan.Output.Prefix)
	assert.Equal(t, "second-root", plan.Roots[0].KeyLabel)
	assert.Equal(t, provider.InMemory, plan.Roots[0].Provider)
	root := string(file(t, d, "csr_profile/root.yaml").Content)
	assert.Contains(t, root, "common_name: Second Root\n")
	assert.Contains(t, root, "  - c: DE\n    o: Acme\n")
	assert.Contains(t, root, "  algo: ECDSA\n  size: 384\n")
	assert.Contains(t, string(file(t, d, CAConfigFile).Content), "  ROOT:\n    expiry: 262800h\n")
	assert.False(t, d.Report.Findings.HasErrors(), text(d.Report.Findings))
}

func TestNewPlanRequestValidate(t *testing.T) {
	t.Parallel()
	var none *NewPlanRequest
	require.Error(t, none.Validate())

	s := newSite(t)
	cases := []struct {
		name   string
		change func(r *NewPlanRequest)
		want   string
	}{
		{"template", func(r *NewPlanRequest) { r.Template = "other" }, "no such template"},
		{"no folder", func(r *NewPlanRequest) { r.Folder = "" }, "the folder of the plan is required"},
		{"relative folder", func(r *NewPlanRequest) { r.Folder = "plans" }, "not an absolute path"},
		{"no name", func(r *NewPlanRequest) { r.Name = "" }, "the name of the plan is required"},
		{"name with a folder", func(r *NewPlanRequest) { r.Name = "a/b" }, "the name of the plan is a part of the names of folders"},
		{"name that leaves", func(r *NewPlanRequest) { r.Name = ".." }, "the name of the plan"},
		{"long name", func(r *NewPlanRequest) { r.Name = strings.Repeat("a", maxName+1) }, "at most 64"},
		{"prefix", func(r *NewPlanRequest) { r.Prefix = "a/b" }, "the prefix starts the names of files"},
		{"no organization", func(r *NewPlanRequest) { r.Organization = "" }, "the organization is required"},
		{"line end", func(r *NewPlanRequest) { r.Organization = "Acme\nversion: 2" }, "the organization has a control character"},
		{"escape", func(r *NewPlanRequest) { r.Description = "a\x1b[2Jb" }, "the description has a control character"},
		{"not text", func(r *NewPlanRequest) { r.Description = "\xff\xfe" }, "the description is not text"},
		{"country of three letters", func(r *NewPlanRequest) { r.Country = "USA" }, "the country is its two capital letters"},
		{"country of one letter", func(r *NewPlanRequest) { r.Country = "U" }, "the country is its two capital letters"},
		{"country with a digit", func(r *NewPlanRequest) { r.Country = "U1" }, "the country is its two capital letters"},
		{"country in small letters", func(r *NewPlanRequest) { r.Country = "us" }, "the country is its two capital letters"},
		{"country that is a name", func(r *NewPlanRequest) { r.Country = "United States" }, "the country is its two capital letters"},
		{"country with a line end", func(r *NewPlanRequest) { r.Country = "US\n" }, "the country is its two capital letters"},
		{"country with other letters", func(r *NewPlanRequest) { r.Country = "\U000000dc\U000000d1" }, "the country is its two capital letters"},
		{"space", func(r *NewPlanRequest) { r.Organization = " Acme" }, "starts or ends with a space"},
		{"long", func(r *NewPlanRequest) { r.Description = strings.Repeat("a", maxText+1) }, "longer than"},
		{"no crypto", func(r *NewPlanRequest) { r.Crypto = "" }, "where the keys are is required"},
		{"relative crypto", func(r *NewPlanRequest) { r.Crypto = "crypto.yaml" }, "not an absolute path"},
		{"fewer CAs", func(r *NewPlanRequest) { r.CAs = r.CAs[:2] }, "has 3 CAs, and the request 2"},
		{"common name", func(r *NewPlanRequest) { r.CAs[1].CommonName = "a\tb" }, "the common name of the Level 1 CA has a control character"},
		{"no algorithm", func(r *NewPlanRequest) { r.CAs[0].KeyAlgo = "" }, "the key algorithm of the Root CA is required"},
		{"no size", func(r *NewPlanRequest) { r.CAs[0].KeySize = 0 }, "the key size of the Root CA is required"},
		{"no provider", func(r *NewPlanRequest) { r.CAs[2].Provider = "" }, "the provider of the Level 2 CA is required"},
		{"key label", func(r *NewPlanRequest) { r.CAs[2].KeyLabel = "a\x00" }, "the key label of the Level 2 CA has a control character"},
		{"no validity", func(r *NewPlanRequest) { r.CAs[0].Expiry = 0 }, "the validity of the Root CA is required"},
		{"minutes", func(r *NewPlanRequest) { r.CAs[0].Expiry = 90 * time.Minute }, "in whole hours"},
		{"issuer of nothing", func(r *NewPlanRequest) { r.IssuerCert = "/tmp/root.pem" }, "has no CA that is not in the plan"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			req := s.request(TemplateHierarchy)
			require.NoError(t, req.Validate())
			c.change(req)
			err := req.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
			assert.NotContains(t, err.Error(), "\n")
			assert.NotContains(t, err.Error(), "\x1b")

			_, err = NewDraft(req, LintOptions{})
			require.Error(t, err, "no draft of a request that is not valid")
			_, err = os.Lstat(filepath.Join(s.plans, "acme-prod"))
			require.ErrorIs(t, err, fs.ErrNotExist)
		})
	}

	t.Run("issuer", func(t *testing.T) {
		t.Parallel()
		req := s.request(TemplateIssuingCA)
		req.Crypto = "/conf/crypto.yaml"
		assert.ErrorContains(t, req.Validate(), "the certificate of the CA that signs is required")
		req.IssuerCert = "/outside/root.pem"
		assert.ErrorContains(t, req.Validate(), "the file with the key reference of the CA that signs is required")
		req.IssuerKey = "root.key"
		assert.ErrorContains(t, req.Validate(), "not an absolute path")
		req.IssuerKey = "/other/root.pem"
		assert.ErrorContains(t, req.Validate(), "are both called")
		req.IssuerKey = "/outside/root.key"
		require.NoError(t, req.Validate())
	})

	t.Run("a request without a certificate has no validity", func(t *testing.T) {
		t.Parallel()
		req := s.request(TemplateRequest)
		require.NoError(t, req.Validate())
		req.CAs[0].Expiry = time.Hour
		assert.ErrorContains(t, req.Validate(), "the CA has no validity")
	})
}

// TestDraftCrypto: the configuration of the providers is copied into the
// plan, with the token configurations a crypto configuration names, and
// names them where the copies are.
func TestDraftCrypto(t *testing.T) {
	t.Parallel()

	t.Run("crypto configuration", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateRoot)
		req.Crypto = s.crypto()
		d := s.draft(req)
		assert.Empty(t, d.Report.Findings, text(d.Report.Findings))

		crypto := file(t, d, "crypto.yaml")
		assert.Equal(t, req.Crypto, crypto.Source)
		assert.False(t, crypto.Secret)
		// the lines of the configuration but the two paths, the comment
		// included
		assert.Equal(t, "# the providers of the site\ndefault: tokens/softhsm.yaml\nproviders:\n  - tokens/awskms.yaml\n",
			string(crypto.Content))
		token := file(t, d, "tokens/softhsm.yaml")
		assert.True(t, token.Secret)
		assert.Equal(t, filepath.Join(s.root, "hsm", "softhsm.yaml"), token.Source)
		source, err := os.ReadFile(token.Source)
		require.NoError(t, err)
		assert.Equal(t, string(source), string(token.Content))
		assert.Equal(t, string(source), string(token.Shown), "a configuration without a PIN is shown as it is")
		assert.Equal(t, filepath.Join(s.root, "conf", "kms", "awskms.yaml"), file(t, d, "tokens/awskms.yaml").Source)

		// the sources are as they were
		after, err := os.ReadFile(req.Crypto)
		require.NoError(t, err)
		assert.Contains(t, string(after), "default: "+token.Source)
	})

	t.Run("token configuration", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateRoot)
		req.Crypto = s.softHSM("hsm/softhsm.yaml", "")
		d := s.draft(req)
		assert.Empty(t, d.Report.Findings, text(d.Report.Findings))
		assert.Equal(t, "tokens/softhsm.yaml", d.Report.Plan.Crypto)
		assert.Equal(t, []string{"ceremony.yaml", "ca-config.root.yaml", "csr_profile/root.yaml", "tokens/softhsm.yaml"}, names(d))
	})

	t.Run("JSON, in memory and one file twice", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		s.write("conf/aws.json", `{"Manufacturer": "AWSKMS", "Model": "trustyca", "Attributes": "Region=us-west-2"}`+"\n")
		req := s.request(TemplateRoot)
		req.Crypto = s.write("conf/site.json", `{
  "default": "inmem",
  "providers": ["aws.json", "./aws.json"]
}
`)
		d := s.draft(req)
		assert.Equal(t, "crypto.json", d.Report.Plan.Crypto)
		assert.JSONEq(t, `{"default": "inmem", "providers": ["tokens/aws.json", "tokens/aws.json"]}`,
			string(file(t, d, "crypto.json").Content))
		assert.Equal(t, []string{"ceremony.yaml", "ca-config.root.yaml", "csr_profile/root.yaml", "tokens/aws.json", "crypto.json"}, names(d))
	})

	t.Run("a PIN", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateRoot)
		req.Crypto = s.softHSM("hsm/softhsm.yaml", "pin: "+literalPIN+"\n")
		d := s.draft(req)

		token := file(t, d, "tokens/softhsm.yaml")
		assert.True(t, token.Secret)
		assert.Contains(t, string(token.Content), literalPIN, "the copy is the configuration")
		assert.NotContains(t, string(token.Shown), literalPIN)
		assert.Contains(t, string(token.Shown), "pin: "+pkiconf.PINRedacted)
		assert.Contains(t, s.redacted, literalPIN, "the redactor has the PIN")
		for _, f := range d.Report.Findings {
			assert.NotContains(t, f.String(), literalPIN)
		}
		for _, f := range d.Report.Files {
			assert.NotContains(t, string(f.Data), literalPIN, f.Path)
		}
		for _, f := range d.Files {
			if !f.Secret {
				assert.NotContains(t, string(f.Shown)+string(f.Content), literalPIN, f.Path)
			}
		}

		// the digest is the one of the plan without the PIN
		require.NotEmpty(t, d.Report.Digest)
		without := newSite(t)
		other := without.request(TemplateRoot)
		other.Crypto = without.softHSM("hsm/softhsm.yaml", "pin: "+pkiconf.PINRedacted+"\n")
		// the module of the other site has another path
		data, err := os.ReadFile(other.Crypto)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(other.Crypto,
			[]byte(strings.ReplaceAll(string(data), without.root, s.root)), 0o600))
		assert.Equal(t, d.Report.Digest, without.draft(other).Report.Digest)

		_, err = d.Save()
		require.NoError(t, err)
		assertModes(t, d)
	})

	t.Run("a PIN that is not taken out", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateRoot)
		req.Crypto = s.softHSM("hsm/softhsm.yaml", "pin: &pin "+literalPIN+"\ntoken_serial: *pin\n")
		d := s.draft(req)
		token := file(t, d, "tokens/softhsm.yaml")
		assert.Equal(t, notShown, string(token.Shown))
		assert.Empty(t, d.Report.Digest)
		assert.True(t, d.Report.BlocksRehearsal(), text(d.Report.Findings))
		for _, f := range d.Report.Findings {
			assert.NotContains(t, f.String(), literalPIN)
		}
		_, err := d.Save()
		require.ErrorIs(t, err, pkiconf.ErrHasErrors)
		_, err = os.Lstat(d.Dir)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	t.Run("a module that is not on this machine", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateRoot)
		req.Crypto = s.write("hsm/token.yaml", "manufacturer: SoftHSM\nmodel: xpki_ceremony\npath: /nowhere/libtoken.so\ntoken_label: ceremony\n")
		d := s.draft(req)
		// a plan is written on any machine: the error is one of a session
		assert.True(t, d.Report.BlocksSession(), text(d.Report.Findings))
		assert.False(t, d.Report.BlocksRehearsal(), text(d.Report.Findings))
		_, err := d.Save()
		require.NoError(t, err)
	})
}

// TestDraftNotCopied: a file that is not what the request takes it for is
// not copied, and a key in plain least of all.
func TestDraftNotCopied(t *testing.T) {
	t.Parallel()
	key := plainKey(t)
	body := strings.Split(key, "\n")[1]

	refused := func(t *testing.T, s *site, req *NewPlanRequest, want string) {
		t.Helper()
		d, err := NewDraft(req, s.options())
		require.ErrorIs(t, err, ErrNotCopied)
		assert.Nil(t, d)
		assert.Contains(t, err.Error(), want)
		assert.NotContains(t, err.Error(), body, "the error has nothing of the key")
		assert.NotContains(t, err.Error(), "\n")
		_, err = os.Lstat(req.Dir())
		require.ErrorIs(t, err, fs.ErrNotExist)
	}

	t.Run("crypto is a certificate", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateRoot)
		req.Crypto = s.write("conf/crypto.yaml", certificate(t, "A CA", true, 0, testNow.AddDate(1, 0, 0)))
		refused(t, s, req, "(certificate) is not a crypto configuration or a token configuration")
	})
	t.Run("crypto is a key", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateRoot)
		req.Crypto = s.write("conf/crypto.yaml", key)
		refused(t, s, req, "holds a private key in plain")
	})
	t.Run("crypto is another file", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateRoot)
		req.Crypto = s.write("conf/crypto.yaml", "some: text\n")
		refused(t, s, req, "(not recognized) is not")
	})
	t.Run("a token configuration that is a key", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		s.write("conf/token.yaml", key)
		req := s.request(TemplateRoot)
		req.Crypto = s.write("conf/crypto.yaml", "default: token.yaml\n")
		refused(t, s, req, "holds a private key in plain")
	})
	t.Run("a token configuration that is a CA configuration", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		s.write("conf/token.yaml", baseCA)
		req := s.request(TemplateRoot)
		req.Crypto = s.write("conf/crypto.yaml", "default: token.yaml\n")
		refused(t, s, req, "(CA config) is not a token configuration")
	})
	t.Run("two token configurations with one name", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		s.softHSM("a/token.yaml", "")
		s.write("b/token.yaml", "manufacturer: AWSKMS\nmodel: trustyca\nattributes: Region=us-west-2\n")
		req := s.request(TemplateRoot)
		req.Crypto = s.write("conf/crypto.yaml", "default: ../a/token.yaml\nproviders:\n  - ../b/token.yaml\n")
		refused(t, s, req, "have one name")
	})
	t.Run("the key of the issuer is a key", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateIssuingCA)
		req.Crypto = s.crypto()
		s.external(req)
		req.IssuerKey = s.write("outside/root-key.pem", key)
		refused(t, s, req, "holds a private key in plain")
	})
	t.Run("the key reference of the issuer has a PIN", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateIssuingCA)
		req.Crypto = s.crypto()
		s.external(req)
		req.IssuerKey = s.write("outside/root.key", strings.TrimSpace(externalKeyURI)+"?pin-value="+literalPIN+"\n")
		d, err := NewDraft(req, s.options())
		require.ErrorIs(t, err, ErrNotCopied)
		assert.Nil(t, d)
		assert.Contains(t, err.Error(), "has a PIN (pin-value)")
		assert.NotContains(t, err.Error(), literalPIN)
		assert.NotContains(t, err.Error(), "5d2c", "nothing of the URI is in the error")
		assert.Contains(t, s.redacted, literalPIN, "the redactor has the PIN")
	})
	t.Run("the certificate of the issuer is a key", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateIssuingCA)
		req.Crypto = s.crypto()
		s.external(req)
		req.IssuerCert = s.write("outside/root.pem", key)
		refused(t, s, req, "holds a private key in plain")
	})
	t.Run("the certificate of the issuer is a request", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateIssuingCA)
		req.Crypto = s.crypto()
		s.external(req)
		req.IssuerCert = s.write("outside/root.pem", request(t, "A request"))
		refused(t, s, req, "(request) is not the certificate of the CA that signs")
	})

	t.Run("a file that is not there", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateRoot)
		req.Crypto = filepath.Join(s.root, "conf", "none.yaml")
		_, err := NewDraft(req, s.options())
		require.ErrorIs(t, err, fs.ErrNotExist)

		req.Crypto = s.write("conf/crypto.yaml", "default: none.yaml\n")
		_, err = NewDraft(req, s.options())
		require.ErrorIs(t, err, fs.ErrNotExist)
		assert.Contains(t, err.Error(), "the token configuration that")
	})
}

// TestDraftIssuer: the plan of an issuing CA has the files of the CA that
// signs it, and what is wrong with them stops the plan.
func TestDraftIssuer(t *testing.T) {
	t.Parallel()

	t.Run("as it should be", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateIssuingCA)
		req.Crypto = s.crypto()
		s.external(req)
		d := s.draft(req)
		assert.Empty(t, d.Report.Findings, text(d.Report.Findings))
		require.Len(t, d.Report.Plan.Signings, 1)
		assert.Equal(t, Issuer{
			Cert: "issuer/root.pem",
			Key:  "issuer/root.key",
		}, d.Report.Plan.Signings[0].Issuer)

		cert := file(t, d, "issuer/root.pem")
		assert.False(t, cert.Secret)
		assert.Equal(t, req.IssuerCert, cert.Source)
		key := file(t, d, "issuer/root.key")
		assert.True(t, key.Secret, "the URI of a key can have a PIN")
		assert.Equal(t, externalKeyURI, string(key.Content))
		assert.Equal(t, notShown, string(key.Shown))
	})

	t.Run("an expired root", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateIssuingCA)
		req.Crypto = s.crypto()
		s.external(req)
		req.IssuerCert = s.write("outside/old.pem", certificate(t, "Old Root", true, 1, testNow.AddDate(0, 0, -1)))
		d := s.draft(req)
		finding := only(t, d.Report.Findings, RuleIssuer)
		assert.Equal(t, pkiconf.Error, finding.Severity)
		assert.Equal(t, d.Path, finding.File)
		assert.Contains(t, finding.Message, "expired")

		_, err := d.Save()
		require.ErrorIs(t, err, pkiconf.ErrHasErrors)
		_, err = os.Lstat(d.Dir)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	t.Run("a key of another provider", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateIssuingCA)
		// the key of the CA that signs is in a token, and the plan has
		// its keys in memory
		s.external(req)
		d := s.draft(req)
		finding := only(t, d.Report.Findings.Of(RuleProvider), RuleProvider)
		assert.Equal(t, pkiconf.Error, finding.Severity)
		assert.NotContains(t, finding.String(), "5d2c", "nothing of the URI but its provider")
	})
}

func TestDraftSave(t *testing.T) {
	t.Parallel()

	t.Run("a folder that is there", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateRoot)
		kept := s.write("plans/acme-prod/notes.txt", "kept\n")
		_, err := NewDraft(req, s.options())
		require.ErrorIs(t, err, pkiconf.ErrFileExists)
		data, err := os.ReadFile(kept)
		require.NoError(t, err)
		assert.Equal(t, "kept\n", string(data))
	})

	t.Run("a link that is there", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateRoot)
		require.NoError(t, os.Symlink(filepath.Join(s.root, "nowhere"), req.Dir()))
		_, err := NewDraft(req, s.options())
		require.ErrorIs(t, err, pkiconf.ErrFileExists)
	})

	t.Run("no folder to create it in", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.request(TemplateRoot)
		req.Folder = filepath.Join(s.root, "none")
		_, err := NewDraft(req, s.options())
		require.ErrorContains(t, err, "is not a folder")
		req.Folder = s.write("plans/file", "a file\n")
		_, err = NewDraft(req, s.options())
		require.ErrorContains(t, err, "is not a folder")
	})

	t.Run("a folder that appeared", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		d := s.draft(s.request(TemplateRoot))
		kept := s.write("plans/acme-prod/notes.txt", "kept\n")
		_, err := d.Save()
		require.ErrorIs(t, err, pkiconf.ErrFileExists)
		entries, err := os.ReadDir(d.Dir)
		require.NoError(t, err)
		require.Len(t, entries, 1, "nothing is written into the folder of another")
		data, err := os.ReadFile(kept)
		require.NoError(t, err)
		assert.Equal(t, "kept\n", string(data))
	})

	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		d := s.draft(s.request(TemplateRoot))
		_, err := d.Save()
		require.NoError(t, err)
		_, err = d.Save()
		require.ErrorIs(t, err, pkiconf.ErrFileExists)
		assertModes(t, d)
	})

	t.Run("a file that cannot be written", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		d := s.draft(s.request(TemplateHierarchy))
		// the same file a second time is not created
		d.Files = append(d.Files, DraftFile{
			Path:    "csr_profile/root.yaml",
			Content: []byte("common_name: other\n"),
		})
		d.checked = d.seal()
		_, err := d.Save()
		require.ErrorIs(t, err, fs.ErrExist)
		_, err = os.Lstat(d.Dir)
		require.ErrorIs(t, err, fs.ErrNotExist, "the folder and what was written are removed again")
		entries, err := os.ReadDir(s.plans)
		require.NoError(t, err)
		require.Len(t, entries, 1, "only the file of the test is in the folder")
	})

	t.Run("a file of another place", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		d := s.draft(s.request(TemplateRoot))
		d.Files = append(d.Files, DraftFile{
			Path:    "../outside.yaml",
			Content: []byte("outside\n"),
		})
		d.checked = d.seal()
		_, err := d.Save()
		require.ErrorContains(t, err, "is not a file of the folder of the plan")
		_, err = os.Lstat(d.Dir)
		require.ErrorIs(t, err, fs.ErrNotExist)
		_, err = os.Lstat(filepath.Join(s.plans, "outside.yaml"))
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	t.Run("a path that is not clean", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		d := s.draft(s.request(TemplateHierarchy))
		clean := d.Dir
		d.Dir += string(filepath.Separator) + "."
		_, err := d.Save()
		require.NoError(t, err)
		d.Dir = clean
		assertModes(t, d)
	})

	// Files and Dir can be changed by whoever has the draft: what is
	// written is what was checked, or nothing
	changes := map[string]func(d *Draft){
		"the plan": func(d *Draft) {
			d.Files[0].Content = []byte("version: 2\n")
		},
		"a byte of a profile": func(d *Draft) {
			content := slices.Clone(d.Files[2].Content)
			content[len(content)-2]++
			d.Files[2].Content = content
		},
		"another name": func(d *Draft) {
			d.Files[1].Path = "ca.yaml"
		},
		"a file more": func(d *Draft) {
			d.Files = append(d.Files, DraftFile{
				Path:    "notes.txt",
				Content: []byte("more\n"),
			})
		},
		"a file less": func(d *Draft) {
			d.Files = d.Files[:len(d.Files)-1]
		},
		"another order": func(d *Draft) {
			d.Files[1], d.Files[2] = d.Files[2], d.Files[1]
		},
		"another folder": func(d *Draft) {
			d.Dir = filepath.Join(filepath.Dir(d.Dir), "other")
		},
	}
	for name, change := range changes {
		t.Run("changed after the check: "+name, func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			d := s.draft(s.request(TemplateRoot))
			d.Files = slices.Clone(d.Files)
			change(d)
			_, err := d.Save()
			require.ErrorIs(t, err, pkiconf.ErrChanged)
			entries, err := os.ReadDir(s.plans)
			require.NoError(t, err)
			require.Len(t, entries, 1, "nothing is written")
		})
	}

	t.Run("a draft that was not checked", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		checked := s.draft(s.request(TemplateRoot))
		d := &Draft{
			Dir:    checked.Dir,
			Path:   checked.Path,
			Files:  checked.Files,
			Report: checked.Report,
		}
		_, err := d.Save()
		require.ErrorIs(t, err, pkiconf.ErrChanged)
		_, err = os.Lstat(d.Dir)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	t.Run("nothing", func(t *testing.T) {
		t.Parallel()
		var none *Draft
		_, err := none.Save()
		require.Error(t, err)
		_, err = (&Draft{}).Save()
		require.Error(t, err)
		s := newSite(t)
		d := s.draft(s.request(TemplateRoot))
		d.Report = nil
		_, err = d.Save()
		require.ErrorIs(t, err, pkiconf.ErrHasErrors)
	})
}

// TestWriteInto: the files of a plan are created in its folder and in no
// other place, whatever is in the folder by then.
func TestWriteInto(t *testing.T) {
	t.Parallel()
	files := []DraftFile{
		{
			Path:    PlanFile,
			Content: []byte("version: 1\n"),
		},
		{
			Path:    "csr_profile/root.yaml",
			Content: []byte("common_name: root\n"),
		},
		{
			Path:    "csr_profile/deep/ca.yaml",
			Content: []byte("common_name: ca\n"),
		},
	}
	// folder returns a folder of a plan and a folder next to it
	folder := func(t *testing.T) (dir, outside string, root *os.Root) {
		t.Helper()
		top := t.TempDir()
		dir, outside = filepath.Join(top, "plan"), filepath.Join(top, "outside")
		require.NoError(t, os.Mkdir(dir, dirMode))
		require.NoError(t, os.Mkdir(outside, dirMode))
		root, err := openMade(dir)
		require.NoError(t, err)
		t.Cleanup(func() { _ = root.Close() })
		return dir, outside, root
	}
	empty := func(t *testing.T, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, entries, dir)
	}

	t.Run("an empty folder", func(t *testing.T) {
		t.Parallel()
		dir, _, root := folder(t)
		made, err := writeInto(root, files)
		require.NoError(t, err)
		assert.Equal(t, []string{
			PlanFile,
			"csr_profile",
			filepath.Join("csr_profile", "root.yaml"),
			filepath.Join("csr_profile", "deep"),
			filepath.Join("csr_profile", "deep", "ca.yaml"),
		}, made)
		data, err := os.ReadFile(filepath.Join(dir, "csr_profile", "deep", "ca.yaml"))
		require.NoError(t, err)
		assert.Equal(t, "common_name: ca\n", string(data))

		require.NoError(t, takeBack(root, made, nil))
		empty(t, dir)
	})

	t.Run("a link where a folder goes", func(t *testing.T) {
		t.Parallel()
		dir, outside, root := folder(t)
		require.NoError(t, os.Symlink(outside, filepath.Join(dir, "csr_profile")))
		made, err := writeInto(root, files)
		require.ErrorIs(t, err, fs.ErrExist)
		assert.Equal(t, []string{PlanFile}, made)
		empty(t, outside)

		// what was made is removed, and the link of another is not
		require.Error(t, takeBack(root, made, err))
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		assert.Equal(t, "csr_profile", entries[0].Name())
	})

	t.Run("a link in a folder that was made", func(t *testing.T) {
		t.Parallel()
		dir, outside, root := folder(t)
		_, err := writeInto(root, files[:2])
		require.NoError(t, err)
		// the folder is put aside and a link takes its place
		require.NoError(t, os.Rename(filepath.Join(dir, "csr_profile"), filepath.Join(dir, "aside")))
		require.NoError(t, os.Symlink(outside, filepath.Join(dir, "csr_profile")))
		require.Error(t, createFile(root, filepath.Join("csr_profile", "other.yaml"), []byte("outside\n")),
			"a path that leaves the folder is not opened")
		empty(t, outside)
	})

	t.Run("a folder that is there", func(t *testing.T) {
		t.Parallel()
		dir, _, root := folder(t)
		require.NoError(t, os.Mkdir(filepath.Join(dir, "csr_profile"), 0o777))
		_, err := writeInto(root, files)
		require.ErrorIs(t, err, fs.ErrExist, "a folder of another is not written into")
		empty(t, filepath.Join(dir, "csr_profile"))
	})

	t.Run("a file that is there", func(t *testing.T) {
		t.Parallel()
		dir, _, root := folder(t)
		kept := filepath.Join(dir, PlanFile)
		require.NoError(t, os.WriteFile(kept, []byte("kept\n"), 0o600))
		made, err := writeInto(root, files)
		require.ErrorIs(t, err, fs.ErrExist)
		assert.Empty(t, made)
		data, err := os.ReadFile(kept)
		require.NoError(t, err)
		assert.Equal(t, "kept\n", string(data))
	})

	t.Run("a path that leaves", func(t *testing.T) {
		t.Parallel()
		_, outside, root := folder(t)
		for _, name := range []string{"../outside/x.yaml", "/abs/x.yaml", "a/../../outside/x.yaml", ""} {
			_, err := writeInto(root, []DraftFile{
				{
					Path:    name,
					Content: []byte("outside\n"),
				},
			})
			require.ErrorContains(t, err, "is not a file of the folder of the plan", name)
		}
		empty(t, outside)
	})
}

// TestOpenMade: the folder a plan is written through is the folder that
// was made, and not what a link at its path leads to.
func TestOpenMade(t *testing.T) {
	t.Parallel()
	top := t.TempDir()
	target := filepath.Join(top, "target")
	require.NoError(t, os.Mkdir(target, dirMode))
	link := filepath.Join(top, "plan")
	require.NoError(t, os.Symlink(target, link))
	_, err := openMade(link)
	require.ErrorContains(t, err, "is not the folder that was made")
	_, err = openMade(filepath.Join(top, "none"))
	require.ErrorIs(t, err, fs.ErrNotExist)

	root, err := openMade(target)
	require.NoError(t, err)
	require.NoError(t, root.Close())
}

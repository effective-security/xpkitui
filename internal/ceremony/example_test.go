package ceremony

import (
	"context"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/logcapture"
	"github.com/effective-security/xpkitui/internal/provider"
)

// exampleProviders are the files of etc/dev/ceremony that the program
// does not have: the providers, which are of the machine.
var exampleProviders = []string{"aws-kms1.yaml", "crypto.yaml", "softhsm.json"}

// exampleCopied are the files of etc/dev/ceremony that the program has.
var exampleCopied = []string{
	"ca-config.yaml",
	"ceremony.yaml",
	"csr/l1_ca.yaml",
	"csr/l2_ca.yaml",
	"csr/root.yaml",
}

// TestExampleFiles: the example in the program is etc/dev/ceremony, which
// the end-to-end tests run. After a change of etc/dev/ceremony, copy its
// files to internal/ceremony/example.
func TestExampleFiles(t *testing.T) {
	t.Parallel()
	var embedded []string
	require.NoError(t, fs.WalkDir(exampleFiles, exampleDir, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		embedded = append(embedded, strings.TrimPrefix(name, exampleRoot))
		return nil
	}))
	assert.Equal(t, exampleCopied, embedded)
	// and every file of etc/dev/ceremony is in it, but the providers
	var dev []string
	require.NoError(t, filepath.WalkDir(devPlan, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(devPlan, name)
		if err == nil && !slices.Contains(exampleProviders, rel) {
			dev = append(dev, filepath.ToSlash(rel))
		}
		return err
	}))
	assert.Equal(t, exampleCopied, dev, "a file of etc/dev/ceremony that the program does not have")
	for _, name := range exampleCopied {
		want, err := os.ReadFile(filepath.Join(devPlan, filepath.FromSlash(name)))
		require.NoError(t, err)
		got, err := exampleFiles.ReadFile(path.Join(exampleDir, name))
		require.NoError(t, err)
		assert.Equal(t, string(want), string(got), "copy %s of etc/dev/ceremony to internal/ceremony/example", name)
	}
}

// fieldOf returns a field of the help.
func fieldOf(t *testing.T, h *PlanHelp, at string) PlanField {
	t.Helper()
	i := slices.IndexFunc(h.Fields, func(f PlanField) bool { return f.Path == at })
	require.GreaterOrEqual(t, i, 0, at)
	return h.Fields[i]
}

func TestHelp(t *testing.T) {
	t.Parallel()
	h, err := Help()
	require.NoError(t, err)

	// the top of the example without the paragraph about the example
	assert.True(t, strings.HasPrefix(h.About, "A plan is a folder: this file, ceremony.yaml,"), h.About)
	assert.NotContains(t, h.About, "etc/dev/README.md")
	assert.Contains(t, h.About, "\n- the request session makes the root", "an item of a list is a line")
	assert.Contains(t, h.About, "It creates no key.\nEach session is a folder of evidence", "the text after a list is a line")
	assert.NotContains(t, h.About, "Every field has a comment above it", "the first paragraph is about the example")

	for _, f := range h.Fields {
		assert.NotEmpty(t, f.About, f.Path)
		assert.NotContains(t, f.About, "#", f.Path)
		assert.NotContains(t, f.About, "\n", f.Path)
	}
	assert.Equal(t, PlanField{
		Path:    "version",
		About:   "The version of the schema of the plan: 1.",
		Example: "1",
	}, fieldOf(t, h, "version"))
	assert.Equal(t, PlanField{
		Path:  "output",
		About: "How the files a session writes are named.",
	}, fieldOf(t, h, "output"))
	assert.Equal(t, "dev_", fieldOf(t, h, "output.prefix").Example)

	// the comment above the item of a list is the one of its first key
	id := fieldOf(t, h, "roots[].id")
	assert.Equal(t, "root", id.Example)
	assert.Contains(t, id.About, "The ID of the entry")
	provider := fieldOf(t, h, "roots[].provider")
	assert.Equal(t, "default", provider.Example)
	assert.Contains(t, provider.About, `the manufacturer and the model with a "/" (AWSKMS/kms1).`)
	assert.Equal(t, "[l2, l1]", fieldOf(t, h, "bundles[].certs").Example)

	// a field of a later entry, and one the example does not use
	chain := fieldOf(t, h, "signings[].chain")
	assert.Equal(t, "true", chain.Example)
	assert.False(t, chain.Unused)
	plain := fieldOf(t, h, "requests[].plain_key")
	assert.True(t, plain.Unused)
	assert.Empty(t, plain.Example)
	assert.Equal(t, "true makes the key in memory and writes it in plain to its file; it is refused for the key of a CA.", plain.About)
	assert.True(t, fieldOf(t, h, "signings[].csr").Unused)
}

// schemaPaths returns the fields of a type of the plan as the help names
// them.
func schemaPaths(typ reflect.Type, at string) []string {
	var paths []string
	for f := range typ.Fields() {
		tag, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if tag == "" || tag == "-" {
			continue
		}
		name := join(at, tag)
		paths = append(paths, name)
		switch {
		case f.Type.Kind() == reflect.Struct && f.Type != reflect.TypeFor[Issuer]():
			paths = append(paths, schemaPaths(f.Type, name)...)
		case f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Struct:
			paths = append(paths, schemaPaths(f.Type.Elem(), name+listMark)...)
		}
	}
	return paths
}

// TestHelpCoversThePlan: the example says what every field of a plan is,
// and names no field a plan does not have.
func TestHelpCoversThePlan(t *testing.T) {
	t.Parallel()
	h, err := Help()
	require.NoError(t, err)
	var got []string
	for _, f := range h.Fields {
		got = append(got, f.Path)
	}
	want := schemaPaths(reflect.TypeFor[Plan](), "")
	assert.ElementsMatch(t, want, got)
	assert.Contains(t, want, "requests[].plain_key", "the schema is read")
}

func TestCommentText(t *testing.T) {
	t.Parallel()
	assert.Empty(t, commentText(""))
	assert.Equal(t, "one line, and its end", commentText("# one line,\n#   and its end"))
	assert.Equal(t, "a list:\n- one\n- two, on two lines\n\nafter", commentText("# a list:\n#   - one\n#   - two,\n#     on two lines\n#\n#\n# after"))
	assert.Equal(t, "a list:\n- one\nthen the rest of it", commentText("# a list:\n#   - one\n# then the rest\n# of it"))
	intro, rest := cutIntro("first\n\nsecond\n\nthird")
	assert.Equal(t, "first", intro)
	assert.Equal(t, "second\n\nthird", rest)

	_, err := replaceIntro("# no paragraph after\nversion: 1\n")
	assert.Error(t, err)
	// a "#" line in the comment of a field is not the end of the first
	_, err = replaceIntro("# one paragraph\nversion: 1\n# a field\n#\n# more\nname: x\n")
	assert.Error(t, err)
	text, err := replaceIntro("# the first\n# paragraph\n#\n# the rest\nversion: 1\n")
	require.NoError(t, err)
	assert.Equal(t, strings.Join(exampleIntro, "\n")+"\n#\n# the rest\nversion: 1\n", text)
}

// exampleRequest returns a request of the template of the example.
func (s *site) exampleRequest(name string) *NewPlanRequest {
	s.t.Helper()
	req, err := NewPlan(TemplateExample)
	require.NoError(s.t, err)
	req.Folder = s.plans
	req.Name = name
	req.Crypto = provider.InMemory
	return req
}

// TestExampleTemplate: a plan made from the example passes the check, is
// rehearsed, and is the example with the answers in it.
func TestExampleTemplate(t *testing.T) {
	t.Parallel()
	info := Templates()[len(specs)-1]
	require.Equal(t, TemplateExample, info.Template)
	assert.True(t, info.Example)
	assert.False(t, info.ExistingIssuer)
	assert.Equal(t, []string{"root", "l1", "l2"}, ids(info.CAs, func(ca TemplateCA) string { return ca.ID }))

	t.Run("in memory", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		req := s.exampleRequest("acme-example")
		req.Description = "The CAs of Acme, to try"
		d := s.draft(req)
		// the plan file first, as in every draft
		assert.Equal(t, []string{PlanFile, "ca-config.yaml", "csr/l1_ca.yaml", "csr/l2_ca.yaml", "csr/root.yaml"}, names(d))
		plan := string(file(t, d, PlanFile).Content)
		assert.True(t, strings.HasPrefix(plan, strings.Join(exampleIntro, "\n")+"\n#\n# A plan is a folder"), plan)
		assert.Contains(t, plan, "\nname: acme-example\n")
		assert.Contains(t, plan, "\ndescription: The CAs of Acme, to try\n")
		assert.Contains(t, plan, "\ncrypto: inmem\n")
		assert.Contains(t, plan, "    # plain_key: true makes the key in memory")
		assert.Equal(t, 3, strings.Count(plan, "provider: default"))

		// the keys in memory are written in plain: a warning for each
		assert.Len(t, d.Report.Findings.Of(RulePlainKey), 3, text(d.Report.Findings))
		assert.Len(t, d.Report.Findings, 3, text(d.Report.Findings))
		assert.Equal(t, "acme-example", d.Report.Plan.Name)

		_, err := d.Save()
		require.NoError(t, err)
		assertModes(t, d)
		report, err := Lint(d.Path, s.options())
		require.NoError(t, err)
		assert.Equal(t, d.Report.Digest, report.Digest)
		rehearsal, err := Rehearse(context.Background(), report, RehearseOptions{
			Folder:   t.TempDir(),
			Redactor: &logcapture.Redactor{},
			Clock:    func() time.Time { return testNow },
		})
		require.NoError(t, err)
		assert.Len(t, rehearsal.Expect.Entries, 5)
	})

	t.Run("the providers of the example", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		module := filepath.Join(s.root, "libtoken.so")
		require.NoError(t, os.WriteFile(module, []byte("not a module\n"), 0o755))
		s.write("conf/softhsm.json", `{"Manufacturer":"SoftHSM","Path":"`+module+`","TokenLabel":"ceremony"}`)
		kms, err := os.ReadFile(filepath.Join(devPlan, "aws-kms1.yaml"))
		require.NoError(t, err)
		s.write("conf/aws-kms1.yaml", string(kms))
		crypto, err := os.ReadFile(filepath.Join(devPlan, "crypto.yaml"))
		require.NoError(t, err)

		req := s.exampleRequest("dev-ca")
		req.Crypto = s.write("conf/crypto.yaml", string(crypto))
		req.CAs[1].Provider = "AWSKMS/kms1"
		req.CAs[2].Provider = "AWSKMS/kms1"
		d := s.draft(req)
		assert.False(t, d.Report.Findings.HasErrors(), text(d.Report.Findings))

		// the example as it is, but for its first paragraph
		want, err := os.ReadFile(filepath.Join(devPlan, PlanFile))
		require.NoError(t, err)
		_, wantRest, ok := strings.Cut(string(want), "\n#\n")
		require.True(t, ok)
		_, gotRest, ok := strings.Cut(string(file(t, d, PlanFile).Content), "\n#\n")
		require.True(t, ok)
		assert.Equal(t, wantRest, gotRest)
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		for name, change := range map[string]func(*NewPlanRequest){
			"prefix":       func(r *NewPlanRequest) { r.Prefix = "acme_" },
			"organization": func(r *NewPlanRequest) { r.Organization = "Acme" },
			"country":      func(r *NewPlanRequest) { r.Country = "US" },
			"common name":  func(r *NewPlanRequest) { r.CAs[0].CommonName = "Acme Root" },
			"label":        func(r *NewPlanRequest) { r.CAs[1].KeyLabel = "acme*" },
			"key":          func(r *NewPlanRequest) { r.CAs[2].KeySize = 87 },
			"validity":     func(r *NewPlanRequest) { r.CAs[2].Expiry = time.Hour },
		} {
			req := s.exampleRequest("acme")
			change(req)
			err := req.Validate()
			require.Error(t, err, name)
			assert.Contains(t, err.Error(), "the example has its own", name)
		}
		for name, change := range map[string]func(*NewPlanRequest){
			"issuer":      func(r *NewPlanRequest) { r.IssuerCert = "/outside/root.pem" },
			"provider":    func(r *NewPlanRequest) { r.CAs[0].Provider = "" },
			"crypto":      func(r *NewPlanRequest) { r.Crypto = "" },
			"CAs":         func(r *NewPlanRequest) { r.CAs = r.CAs[:1] },
			"description": func(r *NewPlanRequest) { r.Description = "two\nlines" },
		} {
			req := s.exampleRequest("acme")
			change(req)
			assert.Error(t, req.Validate(), name)
		}
		assert.NoError(t, s.exampleRequest("acme").Validate())
	})
}

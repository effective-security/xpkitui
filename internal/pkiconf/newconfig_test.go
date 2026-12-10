package pkiconf

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/provider"
	"github.com/effective-security/xpkitui/internal/provider/providertest"
)

// pkcs11Spec is the description of a token of the module at module.
func pkcs11Spec(module string) TokenSpec {
	return TokenSpec{
		Type:         cryptoprov.ProviderTypePKCS11,
		Manufacturer: softHSM,
		Model:        "root",
		Module:       module,
		TokenLabel:   "ceremony",
		TokenSerial:  "0001",
	}
}

func TestFormat(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "a.yaml", YAML.FileName("a"))
	assert.Equal(t, "a.yaml", YAML.FileName("a.yaml"))
	assert.Equal(t, "a.yml", YAML.FileName("a.yml"))
	assert.Equal(t, "a.conf.yaml", YAML.FileName("a.conf"))
	assert.Equal(t, "a.json", JSON.FileName("a"))
	assert.Equal(t, "a.json", JSON.FileName("a.json"))
	assert.Equal(t, "a.yaml.json", JSON.FileName("a.yaml"))
	assert.Empty(t, YAML.FileName(""))
	assert.Equal(t, JSON, FormatOf("/x/a.json"))
	assert.Equal(t, YAML, FormatOf("/x/a.conf"))
}

// TestRenderIsWhatTheLibraryReads writes a configuration of every kind in
// both formats and reads it with the library.
func TestRenderIsWhatTheLibraryReads(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mod := module(t, dir)
	specs := map[string]TokenSpec{
		"pkcs11": pkcs11Spec(mod),
		"pkcs11-pinfile": {
			Type:         cryptoprov.ProviderTypePKCS11,
			Manufacturer: "Utimaco",
			Model:        "CryptoServer: \"Se\" #2",
			Module:       mod,
			TokenSerial:  "0x10",
			PINFile:      "/secure/pin file.txt",
		},
		"aws": {
			Type:                cryptoprov.ProviderTypeAWS,
			Model:               "KMS",
			Region:              "eu-west-1",
			Endpoint:            "http://localhost:14556",
			TagSearch:           "true",
			TaggingEndpoint:     "http://localhost:14557",
			LabelSearch:         LabelSearchScan,
			DescribeConcurrency: "4",
			MetadataCacheSize:   "0",
		},
		"aws-bare": {
			Type:  cryptoprov.ProviderTypeAWS,
			Model: "KMS",
		},
		"gcp": {
			Type:     cryptoprov.ProviderTypeGCP,
			Model:    "KMS",
			Keyring:  "projects/p/locations/us-east1/keyRings/ring",
			Endpoint: "localhost:9000",
		},
		"inmem": {
			Type: cryptoprov.ProviderTypeInMemory,
			// what belongs to another kind is not written
			Module:  mod,
			Region:  "eu-west-1",
			Keyring: "projects/p/locations/l/keyRings/r",
		},
	}
	for name, spec := range specs {
		for _, format := range []Format{YAML, JSON} {
			label := name + "." + string(format)
			content, err := spec.Render(format)
			require.NoError(t, err, label)
			assert.True(t, strings.HasSuffix(string(content), "\n"), label)
			path := write(t, dir, format.FileName(name), string(content), 0o600)

			cfg, err := cryptoprov.LoadTokenConfig(path)
			if spec.PINFile != "" {
				// the library reads the PIN file, which is not there
				require.Error(t, err, label)
				cfg = nil
			} else {
				require.NoError(t, err, label)
			}

			want := spec.file()
			report, err := LintToken(path, Options{})
			require.NoError(t, err, label)
			require.Len(t, report.Tokens, 1, label)
			assert.Empty(t, report.Findings.Of(RuleUnknownKey), label)
			assert.Empty(t, report.Findings.Of(RuleRejected), label)
			got := report.Tokens[0]
			assert.Equal(t, want.Manufacturer, got.Manufacturer, label)
			assert.Equal(t, want.Model, got.Model, label)
			assert.Equal(t, spec.Type, got.Type, label)
			assert.Equal(t, spec.PINFile, got.PINFile, label)

			if cfg != nil {
				assert.Equal(t, want.Manufacturer, cfg.Manufacturer(), label)
				assert.Equal(t, want.Model, cfg.Model(), label)
				assert.Equal(t, want.Path, cfg.Path(), label)
				assert.Equal(t, want.TokenSerial, cfg.TokenSerial(), label)
				assert.Equal(t, want.TokenLabel, cfg.TokenLabel(), label)
				assert.Equal(t, want.Attributes, cfg.Attributes(), label)
				assert.Empty(t, cfg.Pin(), label)
			}
		}
	}

	// the file of an in-memory provider has its name and nothing else
	content, err := (&TokenSpec{Type: cryptoprov.ProviderTypeInMemory}).Render(YAML)
	require.NoError(t, err)
	assert.Equal(t, "manufacturer: inmem\n", string(content))

	// a serial number of digits stays a text
	spec := pkcs11Spec(mod)
	content, err = spec.Render(YAML)
	require.NoError(t, err)
	assert.Contains(t, string(content), `token_serial: "0001"`)
	assert.Equal(t, "manufacturer: SoftHSM\nmodel: root\npath: "+mod+"\ntoken_serial: \"0001\"\ntoken_label: ceremony\n", string(content))
	content, err = spec.Render(JSON)
	require.NoError(t, err)
	assert.Equal(t, "{\n  \"Manufacturer\": \"SoftHSM\",\n  \"Model\": \"root\",\n  \"Path\": \""+mod+
		"\",\n  \"TokenSerial\": \"0001\",\n  \"TokenLabel\": \"ceremony\"\n}\n", string(content))
}

func TestTokenSpecValidate(t *testing.T) {
	t.Parallel()
	mod := "/usr/lib/softhsm/libsofthsm2.so"
	valid := pkcs11Spec(mod)
	require.NoError(t, valid.Validate())

	change := func(f func(*TokenSpec)) *TokenSpec {
		s := valid
		f(&s)
		return &s
	}
	tests := map[string]struct {
		spec *TokenSpec
		say  string
	}{
		"nil":             {spec: nil, say: "nil"},
		"no type":         {spec: change(func(s *TokenSpec) { s.Type = "" }), say: "unsupported kind of provider"},
		"no manufacturer": {spec: change(func(s *TokenSpec) { s.Manufacturer = "" }), say: "manufacturer name is required"},
		"name of another": {spec: change(func(s *TokenSpec) { s.Manufacturer = "AWSKMS" }), say: "not a PKCS#11 token"},
		"no model":        {spec: change(func(s *TokenSpec) { s.Model = "" }), say: "model name is required"},
		"no module":       {spec: change(func(s *TokenSpec) { s.Module = "" }), say: "module is required"},
		"relative module": {spec: change(func(s *TokenSpec) { s.Module = "libsofthsm2.so" }), say: "not absolute"},
		"no selector": {spec: change(func(s *TokenSpec) { s.TokenLabel, s.TokenSerial = "", "" }),
			say: "label of the token, its serial number, or both"},
		"relative PIN file": {spec: change(func(s *TokenSpec) { s.PINFile = "pin.txt" }), say: "PIN file is not absolute"},
		"a line feed":       {spec: change(func(s *TokenSpec) { s.Model = "a\nb: c" }), say: "the model has a character that cannot be written"},
		"an escape":         {spec: change(func(s *TokenSpec) { s.TokenLabel = "a\x1b[2J" }), say: "token label has a character"},
		"not UTF-8":         {spec: change(func(s *TokenSpec) { s.TokenSerial = "\xff" }), say: "token serial is not valid text"},
		"aws no model":      {spec: &TokenSpec{Type: cryptoprov.ProviderTypeAWS}, say: "model name is required"},
		"aws comma": {spec: &TokenSpec{Type: cryptoprov.ProviderTypeAWS, Model: "KMS", Region: "us-west-2,TagSearch=true"},
			say: "Region cannot have a comma"},
		"aws blank": {spec: &TokenSpec{Type: cryptoprov.ProviderTypeAWS, Model: "KMS", Endpoint: " http://x"},
			say: "Endpoint cannot have a comma or a blank"},
		"aws tag search": {spec: &TokenSpec{Type: cryptoprov.ProviderTypeAWS, Model: "KMS", TagSearch: "perhaps"},
			say: "the provider refuses TagSearch=perhaps"},
		"aws concurrency": {spec: &TokenSpec{Type: cryptoprov.ProviderTypeAWS, Model: "KMS", DescribeConcurrency: "100"},
			say: "the provider refuses DescribeConcurrency=100"},
		"gcp no keyring": {spec: &TokenSpec{Type: cryptoprov.ProviderTypeGCP, Model: "KMS"}, say: "no Keyring attribute"},
		"gcp keyring": {spec: &TokenSpec{Type: cryptoprov.ProviderTypeGCP, Model: "KMS", Keyring: "ring"},
			say: "not the resource name of a key ring"},
	}
	for name, tc := range tests {
		err := tc.spec.Validate()
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), tc.say, name)
		_, err = tc.spec.Render(YAML)
		require.Error(t, err, name)
	}

	// a token that is chosen from the module later: the description is
	// valid without it, and is not written without it
	later := change(func(s *TokenSpec) {
		s.TokenLabel, s.TokenSerial, s.TokenChosenLater = "", "", true
	})
	require.NoError(t, later.Validate())
	_, err := later.Render(YAML)
	require.ErrorIs(t, err, ErrNoToken)
	_, err = later.RenderShown(YAML)
	require.ErrorIs(t, err, ErrNoToken)
	_, err = PlanConfig(&NewConfigRequest{
		Token:  *later,
		Format: YAML,
		Folder: t.TempDir(),
		Name:   "token",
	}, Options{})
	require.ErrorIs(t, err, ErrNoToken)
	require.ErrorIs(t, change(func(s *TokenSpec) { s.TokenLabel, s.TokenSerial = "", "" }).Validate(), ErrNoToken)
	later.TokenSerial = "01"
	_, err = later.Render(YAML)
	require.NoError(t, err)

	// a vendor of its own, and a provider in memory, need no more
	require.NoError(t, change(func(s *TokenSpec) { s.Manufacturer = "Thales" }).Validate())
	require.NoError(t, (&TokenSpec{Type: cryptoprov.ProviderTypeInMemory}).Validate())
	require.NoError(t, (&TokenSpec{Type: cryptoprov.ProviderTypeAWS, Model: "KMS"}).Validate(),
		"AWS KMS without a region is a note of the check, not an error")
}

func TestNewConfigRequestValidate(t *testing.T) {
	t.Parallel()
	valid := NewConfigRequest{
		Token:  TokenSpec{Type: cryptoprov.ProviderTypeInMemory},
		Format: YAML,
		Folder: "/etc/pki",
		Name:   "token",
	}
	require.NoError(t, valid.Validate())
	assert.Equal(t, "/etc/pki/token.yaml", valid.Path())

	change := func(f func(*NewConfigRequest)) *NewConfigRequest {
		r := valid
		f(&r)
		return &r
	}
	tests := map[string]struct {
		req *NewConfigRequest
		say string
	}{
		"nil":             {req: nil, say: "nil"},
		"token":           {req: change(func(r *NewConfigRequest) { r.Token.Type = "x" }), say: "unsupported kind of provider"},
		"format":          {req: change(func(r *NewConfigRequest) { r.Format = "toml" }), say: "unsupported format"},
		"no folder":       {req: change(func(r *NewConfigRequest) { r.Folder = "" }), say: "folder of the configuration is required"},
		"relative folder": {req: change(func(r *NewConfigRequest) { r.Folder = "etc" }), say: "not absolute"},
		"no name":         {req: change(func(r *NewConfigRequest) { r.Name = "" }), say: "name of the configuration is required"},
		"a path":          {req: change(func(r *NewConfigRequest) { r.Name = "a/b" }), say: "a name without a folder"},
		"dots":            {req: change(func(r *NewConfigRequest) { r.Name = ".." }), say: "a name without a folder"},
		"yaml as json":    {req: change(func(r *NewConfigRequest) { r.Name = "token.json" }), say: "reads token.json as JSON"},
		"relative crypto": {req: change(func(r *NewConfigRequest) { r.Crypto = "crypto.yaml" }), say: "crypto configuration is not absolute"},
		"hostile name":    {req: change(func(r *NewConfigRequest) { r.Name = "a\x1b[31m" }), say: "the name has a character"},
	}
	for name, tc := range tests {
		err := tc.req.Validate()
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), tc.say, name)
		_, err = PlanConfig(tc.req, Options{})
		require.Error(t, err, name)
	}
	assert.Empty(t, (&NewConfigRequest{Folder: "/x"}).Path())
}

// TestWizardConfigurationLoads is the acceptance check of the wizard: a
// configuration it writes loads with cryptoprov/loader.
func TestWizardConfigurationLoads(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	crypto := filepath.Join(dir, "crypto.yaml")

	plan, err := PlanConfig(&NewConfigRequest{
		Token:   TokenSpec{Type: cryptoprov.ProviderTypeInMemory},
		Format:  YAML,
		Folder:  filepath.Join(dir),
		Name:    "memory",
		Crypto:  crypto,
		Default: true,
	}, Options{})
	require.NoError(t, err)
	assert.Empty(t, plan.Report.Findings, text(plan.Report.Findings))
	assert.Equal(t, crypto, plan.Selection)
	require.Len(t, plan.Files, 2)
	assert.Equal(t, filepath.Join(dir, "memory.yaml"), plan.Files[0].Path)
	assert.False(t, plan.Files[0].Exists)
	assert.Equal(t, "default: memory.yaml\n", string(plan.Files[1].Content))

	// nothing is written by the plan
	_, err = os.Stat(plan.Files[0].Path)
	require.ErrorIs(t, err, os.ErrNotExist)

	written, err := plan.Save()
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Join(dir, "memory.yaml"), crypto}, written)
	for _, path := range written {
		stat, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, FileMode, stat.Mode().Perm(), path)
	}

	loaded, err := loader.Load(crypto)
	require.NoError(t, err)
	assert.Equal(t, cryptoprov.ProviderTypeInMemory, loaded.Default().Type())

	// the saved configuration is the one the plan checked
	report := lint(t, crypto)
	assert.Empty(t, report.Findings)
}

// TestWizardTokenOpens writes the configuration of a PKCS#11 token and
// opens it as the program does, with a module that is not loaded.
func TestWizardTokenOpens(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mod, err := providertest.WriteModule(dir)
	require.NoError(t, err)
	require.NoError(t, os.Chmod(mod, 0o755))

	for _, format := range []Format{YAML, JSON} {
		spec := pkcs11Spec(mod)
		spec.Model = "model-" + string(format)
		plan, err := PlanConfig(&NewConfigRequest{
			Token:  spec,
			Format: format,
			Folder: dir,
			Name:   "token",
		}, Options{})
		require.NoError(t, err)
		assert.Empty(t, plan.Report.Findings, text(plan.Report.Findings))
		assert.Len(t, plan.Files, 1)
		_, err = plan.Save()
		require.NoError(t, err)

		hsm := &providertest.HSM{PIN: livePIN}
		manager := provider.New(provider.Options{Loaders: hsm.Loaders()})
		ctx := context.Background()
		opened, err := manager.Inspect(ctx, provider.Source{Config: plan.Selection})
		require.NoError(t, err)
		require.Len(t, opened.Tokens, 1)
		assert.True(t, opened.Tokens[0].AsksPIN, "a configuration of the wizard has no PIN")
		assert.Equal(t, "ceremony", opened.Tokens[0].TokenLabel)
		assert.Equal(t, "0001", opened.Tokens[0].TokenSerial)

		answers := opened.Confirm()
		answers.PINs[0] = livePIN
		session, err := manager.Open(ctx, opened, answers)
		require.NoError(t, err)
		live, err := CheckLive(ctx, session)
		require.NoError(t, err)
		assert.Empty(t, live.Findings)
		require.NoError(t, manager.Close())
	}
}

func TestPlanConfigTokenFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	req := &NewConfigRequest{
		Token:  TokenSpec{Type: cryptoprov.ProviderTypeInMemory},
		Format: JSON,
		Folder: dir,
		Name:   "token",
	}
	path := write(t, dir, "token.json", `{"Manufacturer": "old"}`, 0o644)

	// a file that is there is not replaced unasked
	_, err := PlanConfig(req, Options{})
	require.ErrorIs(t, err, ErrFileExists)

	req.Force = true
	plan, err := PlanConfig(req, Options{})
	require.NoError(t, err)
	require.Len(t, plan.Files, 1)
	assert.True(t, plan.Files[0].Exists)
	assert.JSONEq(t, `{"Manufacturer": "old"}`, string(plan.Files[0].Before))

	// a file that changed after the plan is not replaced
	require.NoError(t, os.WriteFile(path, []byte(`{"Manufacturer": "newer"}`), 0o644))
	_, err = plan.Save()
	require.ErrorIs(t, err, ErrChanged)
	require.NoError(t, os.Remove(path))
	_, err = plan.Save()
	require.ErrorIs(t, err, ErrChanged)

	// and one that is replaced is kept, with the mode of a configuration
	// for the new one
	require.NoError(t, os.WriteFile(path, []byte(`{"Manufacturer": "old"}`), 0o644))
	written, err := plan.Save()
	require.NoError(t, err)
	assert.Equal(t, []string{path}, written)
	backup, err := os.ReadFile(path + BackupSuffix)
	require.NoError(t, err)
	assert.JSONEq(t, `{"Manufacturer": "old"}`, string(backup))
	stat, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, FileMode, stat.Mode().Perm())
	saved, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "{\n  \"Manufacturer\": \"inmem\"\n}\n", string(saved))

	// a second backup replaces the first
	plan, err = PlanConfig(req, Options{})
	require.NoError(t, err)
	_, err = plan.Save()
	require.NoError(t, err)
	backup, err = os.ReadFile(path + BackupSuffix)
	require.NoError(t, err)
	assert.Contains(t, string(backup), "inmem")

	// a file that appears between the plan and the save
	req.Force, req.Name = false, "fresh"
	plan, err = PlanConfig(req, Options{})
	require.NoError(t, err)
	write(t, dir, "fresh.json", "{}", 0o600)
	_, err = plan.Save()
	require.ErrorIs(t, err, ErrFileExists)

	// a folder that is not there
	req.Folder, req.Name = filepath.Join(dir, "nowhere"), "token"
	plan, err = PlanConfig(req, Options{})
	require.NoError(t, err)
	_, err = plan.Save()
	require.ErrorContains(t, err, "is not there")

	// a path that is not a file
	req.Folder, req.Name = dir, "folder"
	require.NoError(t, os.Mkdir(filepath.Join(dir, "folder.json"), 0o700))
	_, err = PlanConfig(req, Options{})
	require.ErrorIs(t, err, ErrNotRegular)

	_, err = (*ConfigPlan)(nil).Save()
	require.Error(t, err)
	_, err = (&ConfigPlan{}).Save()
	require.Error(t, err)
}

// TestPlanWithErrorsIsNotSaved shows that a configuration whose check has
// an error is not written.
func TestPlanWithErrorsIsNotSaved(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// a module others can write
	mod := write(t, dir, "open.so", "x", 0o777)
	plan, err := PlanConfig(&NewConfigRequest{
		Token:  pkcs11Spec(mod),
		Format: YAML,
		Folder: dir,
		Name:   "token",
	}, Options{})
	require.NoError(t, err)
	only(t, plan.Report.Findings, RuleModuleWritable)

	written, err := plan.Save()
	require.ErrorIs(t, err, ErrHasErrors)
	assert.Empty(t, written)
	_, err = os.Stat(filepath.Join(dir, "token.yaml"))
	require.ErrorIs(t, err, os.ErrNotExist)

	// a note and a warning do not keep a configuration from its file
	plan, err = PlanConfig(&NewConfigRequest{
		Token:  TokenSpec{Type: cryptoprov.ProviderTypeAWS, Model: "KMS"},
		Format: YAML,
		Folder: dir,
		Name:   "aws",
	}, Options{})
	require.NoError(t, err)
	only(t, plan.Report.Findings, RuleRegion)
	_, err = plan.Save()
	require.NoError(t, err)
}

func TestPlanConfigCrypto(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mod := module(t, dir)
	write(t, dir, "tokens/first.yaml", "manufacturer: inmem\nmodel: first\n", 0o600)

	original := `# the providers of the service
default: tokens/first.yaml   # the one every key is in

# more of them
providers:
  - inmem

`
	crypto := write(t, dir, "crypto.yaml", original, 0o600)
	vendor := pkcs11Spec(mod)
	vendor.Manufacturer = "Utimaco"

	// as one of the other providers: one line for the token, and the list
	// of the manufacturers at the end
	plan, err := PlanConfig(&NewConfigRequest{
		Token:  vendor,
		Format: YAML,
		Folder: filepath.Join(dir, "tokens"),
		Name:   "hsm",
		Crypto: crypto,
	}, Options{})
	require.NoError(t, err)
	require.Len(t, plan.Files, 2)
	file := plan.Files[1]
	assert.True(t, file.Exists)
	assert.False(t, file.Rewritten)
	assert.Equal(t, original, string(file.Before))
	assert.Equal(t, `# the providers of the service
default: tokens/first.yaml   # the one every key is in

# more of them
providers:
  - inmem
  - tokens/hsm.yaml

pkcs11_manufacturers:
  - Utimaco
`, string(file.Content))
	assert.Empty(t, plan.Report.Findings, text(plan.Report.Findings))
	require.Len(t, plan.Report.Tokens, 3)
	assert.Equal(t, cryptoprov.ProviderTypePKCS11, plan.Report.Tokens[2].Type,
		"the token configuration is checked as it will be, with the manufacturer listed")
	removed, added := Changed(Diff(file.Before, file.Content))
	assert.Equal(t, 0, removed)
	assert.Equal(t, 3, added)

	written, err := plan.Save()
	require.NoError(t, err)
	assert.Len(t, written, 2)
	kept, err := os.ReadFile(crypto + BackupSuffix)
	require.NoError(t, err)
	assert.Equal(t, original, string(kept))
	cfg, err := loader.LoadConfig(crypto)
	require.NoError(t, err)
	assert.Equal(t, []string{"inmem", filepath.Join(dir, "tokens/hsm.yaml")}, cfg.Providers)
	assert.Equal(t, []string{"Utimaco"}, cfg.PKCS11Manufacturers)

	// the same token configuration a second time
	_, err = PlanConfig(&NewConfigRequest{
		Token:  vendor,
		Format: YAML,
		Folder: filepath.Join(dir, "tokens"),
		Name:   "hsm",
		Force:  true,
		Crypto: crypto,
	}, Options{})
	require.ErrorContains(t, err, "already")

	// as the default provider: the one before stays a provider, and a
	// manufacturer that is listed is not listed twice
	second := vendor
	second.Model = "second"
	plan, err = PlanConfig(&NewConfigRequest{
		Token:   second,
		Format:  JSON,
		Folder:  t.TempDir(),
		Name:    "elsewhere",
		Crypto:  crypto,
		Default: true,
	}, Options{})
	require.NoError(t, err)
	file = plan.Files[1]
	assert.False(t, file.Rewritten)
	elsewhere := plan.Files[0].Path
	assert.Equal(t, `# the providers of the service
default: `+elsewhere+`   # the one every key is in

# more of them
providers:
  - inmem
  - tokens/hsm.yaml
  - tokens/first.yaml

pkcs11_manufacturers:
  - Utimaco
`, string(file.Content), "a token configuration outside the folder has its whole path")
	assert.Empty(t, plan.Report.Findings, text(plan.Report.Findings))
	assert.True(t, plan.Report.Tokens[0].Default)
	assert.Equal(t, "second", plan.Report.Tokens[0].Model)
}

func TestPlanConfigCryptoRewritten(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	spec := TokenSpec{Type: cryptoprov.ProviderTypeInMemory, Model: "new"}
	request := func(crypto string, def bool) *NewConfigRequest {
		return &NewConfigRequest{
			Token:   spec,
			Format:  YAML,
			Folder:  dir,
			Name:    "new",
			Crypto:  crypto,
			Default: def,
		}
	}

	// a list in brackets has no line to add one after: the file is
	// written from its values, and the plan says so
	flow := write(t, dir, "flow.yaml", "# a comment that is lost\nproviders: [inmem]\n", 0o600)
	plan, err := PlanConfig(request(flow, false), Options{})
	require.NoError(t, err)
	assert.True(t, plan.Files[1].Rewritten)
	assert.Equal(t, "providers:\n  - inmem\n  - new.yaml\n", string(plan.Files[1].Content))

	// so has an empty list, and a default without a text
	for name, content := range map[string]string{
		"empty.yaml":  "providers: []\n",
		"null.yaml":   "default:\nproviders:\n",
		"anchor.yaml": "default: &d inmem\nproviders:\n  - *d\n",
	} {
		path := write(t, dir, name, content, 0o600)
		for _, def := range []bool{false, true} {
			plan, err := PlanConfig(request(path, def), Options{})
			require.NoError(t, err, name)
			got := string(plan.Files[1].Content)
			var cfg loader.CryptoConfig
			require.NoError(t, decodeStrict(path, plan.Files[1].Content, &cfg), "%s: %s", name, got)
			if def {
				assert.Equal(t, "new.yaml", cfg.Default, name)
			} else {
				assert.Contains(t, cfg.Providers, "new.yaml", name)
			}
		}
	}

	// JSON has no comments to lose: it is written from its values
	asJSON := write(t, dir, "crypto.json", `{"default": "inmem"}`, 0o600)
	plan, err = PlanConfig(request(asJSON, false), Options{})
	require.NoError(t, err)
	assert.False(t, plan.Files[1].Rewritten)
	assert.Equal(t, "{\n  \"default\": \"inmem\",\n  \"providers\": [\n    \"new.yaml\"\n  ]\n}\n", string(plan.Files[1].Content))

	// a new crypto configuration, in the format of its name
	plan, err = PlanConfig(request(filepath.Join(dir, "fresh.json"), true), Options{})
	require.NoError(t, err)
	assert.False(t, plan.Files[1].Exists)
	assert.Equal(t, "{\n  \"default\": \"new.yaml\"\n}\n", string(plan.Files[1].Content))

	// what cannot be changed: a file that is something else, one the
	// library refuses, the token configuration itself
	other := write(t, dir, "profile.yaml", "common_name: x\nkey:\n  algo: RSA\n", 0o600)
	_, err = PlanConfig(request(other, false), Options{})
	require.ErrorIs(t, err, provider.ErrNotConfiguration)
	broken := write(t, dir, "broken.yaml", "default: inmem\nProviders: []\nproviders: []\n", 0o600)
	_, err = PlanConfig(request(broken, false), Options{})
	require.ErrorContains(t, err, "cannot be changed")
	_, err = PlanConfig(request(filepath.Join(dir, "new.yaml"), false), Options{})
	require.ErrorContains(t, err, "cannot be the token configuration and the crypto configuration")
	_, err = PlanConfig(request(dir, false), Options{})
	require.ErrorIs(t, err, ErrNotRegular)
}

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

	"github.com/effective-security/xpkitui/internal/filekind"
	"github.com/effective-security/xpkitui/internal/provider"
)

const (
	// literalPIN is a PIN no finding may show.
	literalPIN = "4711-secret-pin"
	moduleFile = "libtoken.so"
)

// module makes the file of a PKCS#11 module that nobody but its owner can
// change, and returns its path.
func module(t *testing.T, dir string) string {
	t.Helper()
	return write(t, dir, moduleFile, "not a module\n", 0o755)
}

// lint checks a token or crypto configuration of a test.
func lint(t *testing.T, path string) *ProviderReport {
	t.Helper()
	report, err := LintProviderConfig(path, Options{})
	require.NoError(t, err)
	require.NotNil(t, report)
	assert.Equal(t, path, report.Path)
	for _, f := range report.Findings {
		assert.NotEmpty(t, f.File, "%s", f)
		assert.NotEmpty(t, f.Message, "%s", f)
		assert.NotContains(t, f.Message, "\n", "%s", f)
		assert.NotContains(t, f.String(), literalPIN, "a finding shows a PIN")
	}
	return report
}

// only returns the one finding of a rule.
func only(t *testing.T, findings Findings, rule Rule) Finding {
	t.Helper()
	list := findings.Of(rule)
	require.Len(t, list, 1, "findings of %s in:\n%s", rule, text(findings))
	return list[0]
}

func text(findings Findings) string {
	var lines []string
	for _, f := range findings {
		lines = append(lines, f.String())
	}
	return strings.Join(lines, "\n")
}

func TestTokenWithoutFindings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := write(t, dir, "token.yaml", "manufacturer: SoftHSM\nmodel: SoftHSM v2\npath: "+module(t, dir)+
		"\ntoken_serial: \"0001\"\ntoken_label: ceremony\n", 0o600)

	report := lint(t, path)
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.Equal(t, filekind.Token, report.Kind)
	require.Len(t, report.Tokens, 1)
	assert.Equal(t, TokenInfo{
		Location:     path,
		Default:      true,
		Manufacturer: "SoftHSM",
		Model:        "SoftHSM v2",
		Type:         cryptoprov.ProviderTypePKCS11,
		Module:       filepath.Join(dir, moduleFile),
		TokenLabel:   "ceremony",
		TokenSerial:  "0001",
		PIN:          PINAsked,
	}, report.Tokens[0])

	// the same as JSON, with the keys of the JSON form
	path = write(t, dir, "token.json", `{"Manufacturer": "SoftHSM", "Model": "SoftHSM v2", "Path": "`+module(t, dir)+
		`", "TokenSerial": "0001"}`, 0o600)
	report = lint(t, path)
	assert.Empty(t, report.Findings, text(report.Findings))
	require.Len(t, report.Tokens, 1)
	assert.Equal(t, "0001", report.Tokens[0].TokenSerial)

	// and the in-memory provider, which needs nothing
	path = write(t, dir, "inmem.yaml", "manufacturer: inmem\n", 0o600)
	report = lint(t, path)
	assert.Empty(t, report.Findings)
	assert.Equal(t, cryptoprov.ProviderTypeInMemory, report.Tokens[0].Type)
}

// TestTokenAsTheLibraryReadsIt compares what the checks look at with what
// the library loads.
func TestTokenAsTheLibraryReadsIt(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	files := map[string]string{
		"a.yaml": "manufacturer: SoftHSM\nmodel: m\npath: /lib/x.so\ntoken_serial: 0012\ntoken_label: l\nattributes: a=b\n",
		"b.json": `{"Manufacturer": "AWSKMS", "Model": "KMS", "Attributes": "Region=eu-west-1", "TokenSerial": "7"}`,
		// the keys of JSON are matched without their case
		"c.json": `{"manufacturer": "GCPKMS", "MODEL": "KMS", "attributes": "Keyring=projects/p/locations/l/keyRings/r"}`,
		// the keys of YAML are not: the library reads nothing here
		"d.yaml": "Manufacturer: SoftHSM\nModel: m\n",
		// JSON in a file that is read as YAML
		"e.conf": `{"Manufacturer": "SoftHSM", "model": "m"}`,
		// the first of two documents
		"f.yaml": "manufacturer: one\n---\nmanufacturer: two\n",
	}
	for name, content := range files {
		path := write(t, dir, name, content, 0o600)
		want, err := cryptoprov.LoadTokenConfig(path)
		require.NoError(t, err, name)

		report, err := LintToken(path, Options{})
		require.NoError(t, err, name)
		require.Len(t, report.Tokens, 1, name)
		got := report.Tokens[0]
		assert.Equal(t, want.Manufacturer(), got.Manufacturer, name)
		assert.Equal(t, want.Model(), got.Model, name)
		assert.Equal(t, want.Path(), got.Module, name)
		assert.Equal(t, want.TokenSerial(), got.TokenSerial, name)
		assert.Equal(t, want.TokenLabel(), got.TokenLabel, name)
		assert.Equal(t, parseAttributes(want.Attributes()), got.Attributes, name)
	}
}

func TestTokenUnknownKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mod := module(t, dir)

	tests := []struct {
		name    string
		file    string
		content string
		key     string
		line    int
		suggest string
	}{
		{
			name:    "a key of YAML with a capital",
			file:    "a.yaml",
			content: "manufacturer: SoftHSM\npath: " + mod + "\ntoken_label: x\nModel: m\n",
			key:     "Model",
			line:    4,
			suggest: `write "model": the keys of a YAML file are matched with their case`,
		},
		{
			name:    "the key of the JSON form in a YAML file",
			file:    "b.yaml",
			content: "manufacturer: SoftHSM\npath: " + mod + "\ntoken_label: x\nTokenSerial: 1\n",
			key:     "TokenSerial",
			line:    4,
			suggest: `write "token_serial"`,
		},
		{
			name:    "the key of the YAML form in a JSON file",
			file:    "c.json",
			content: "{\"Manufacturer\": \"SoftHSM\", \"Path\": \"" + mod + "\", \"TokenLabel\": \"x\",\n\"token_serial\": \"1\"}",
			key:     "token_serial",
			line:    2,
			suggest: `write "TokenSerial"`,
		},
		{
			name:    "a key that is misspelled",
			file:    "d.yaml",
			content: "manufacturer: SoftHSM\npath: " + mod + "\ntoken_label: x\natributes: a=b\n",
			key:     "atributes",
			line:    4,
			suggest: `write "attributes"`,
		},
		{
			name:    "a key of something else",
			file:    "e.yaml",
			content: "manufacturer: SoftHSM\npath: " + mod + "\ntoken_label: x\nslot: 3\n",
			key:     "slot",
			line:    4,
			suggest: "the keys are: attributes, manufacturer, model, path, pin, token_label, token_serial",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			report := lint(t, write(t, dir, tc.file, tc.content, 0o600))
			f := only(t, report.Findings, RuleUnknownKey)
			assert.Equal(t, Error, f.Severity)
			assert.Equal(t, tc.line, f.Line)
			assert.Equal(t, `unknown key "`+tc.key+`": the library ignores it`, f.Message)
			assert.Equal(t, tc.suggest, f.Suggestion)
			assert.Len(t, report.Findings, 1, text(report.Findings))
		})
	}

	// a file of JSON that the library reads as YAML: no key of it counts
	report, err := LintToken(write(t, dir, "token.conf", `{"Manufacturer": "SoftHSM", "Path": "`+mod+`", "TokenLabel": "x"}`, 0o600), Options{})
	require.NoError(t, err)
	assert.Len(t, report.Findings.Of(RuleUnknownKey), 3)
	only(t, report.Findings, RuleManufacturer)

	// a key that is set twice in JSON: the last one counts
	report = lint(t, write(t, dir, "twice.json",
		"{\"Manufacturer\": \"inmem\",\n\"Model\": \"a\",\n\"model\": \"b\"}", 0o600))
	f := only(t, report.Findings, RuleDuplicateKey)
	assert.Equal(t, Warning, f.Severity)
	assert.Equal(t, 3, f.Line)
	assert.Equal(t, "b", report.Tokens[0].Model)
}

func TestTokenSyntaxAndRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// a file that is not YAML has no kind; its finding has the line
	report := lint(t, write(t, dir, "broken.yaml", "manufacturer: SoftHSM\n  model: x: y\n", 0o600))
	assert.Equal(t, filekind.Unknown, report.Kind)
	assert.Empty(t, report.Tokens)
	f := only(t, report.Findings, RuleSyntax)
	assert.Equal(t, 2, f.Line)

	report, err := LintToken(write(t, dir, "broken.json", "{\"Manufacturer\": \"SoftHSM\",\n", 0o600), Options{})
	require.NoError(t, err)
	assert.Equal(t, filekind.Unknown, report.Kind)
	only(t, report.Findings, RuleSyntax)

	report, err = LintToken(write(t, dir, "empty.yaml", "# nothing\n", 0o600), Options{})
	require.NoError(t, err)
	f = only(t, report.Findings, RuleSyntax)
	assert.Equal(t, "the file is empty", f.Message)

	// what the decoder of the library refuses: a list where a text is,
	// and a key that is set twice
	tests := map[string]struct {
		content string
		line    int
		say     string
	}{
		"list.yaml": {
			content: "manufacturer: SoftHSM\nmodel: [a, b]\n",
			line:    2,
			say:     "the library refuses the file: line 2: cannot unmarshal !!seq into string",
		},
		"twice.yaml": {
			content: "manufacturer: SoftHSM\nmodel: a\nmodel: b\n",
			line:    3,
			say:     `mapping key "model" already defined at line 2`,
		},
		"number.json": {
			content: "{\"Manufacturer\": \"SoftHSM\",\n\"TokenSerial\": 12}",
			line:    2,
			say:     "cannot unmarshal number",
		},
		"list.json": {
			content: "[1, 2]",
			line:    1,
			say:     "cannot unmarshal array",
		},
	}
	for name, tc := range tests {
		report, err := LintToken(write(t, dir, name, tc.content, 0o600), Options{})
		require.NoError(t, err, name)
		f := only(t, report.Findings, RuleRejected)
		assert.Equal(t, Error, f.Severity, name)
		assert.Equal(t, tc.line, f.Line, name)
		assert.Contains(t, f.Message, tc.say, name)
		assert.Empty(t, report.Tokens, name)
	}
}

func TestPKCS11Module(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	config := func(name, path string) string {
		return write(t, dir, name, "manufacturer: SoftHSM\nmodel: m\npath: "+path+"\ntoken_label: x\n", 0o600)
	}

	// the file is not there
	report := lint(t, config("missing.yaml", filepath.Join(dir, "nothing.so")))
	f := only(t, report.Findings, RuleModuleMissing)
	assert.Equal(t, Error, f.Severity)
	assert.Equal(t, 3, f.Line)
	assert.Contains(t, f.Message, "does not exist")

	// it is a folder
	report = lint(t, config("folder.yaml", dir))
	f = only(t, report.Findings, RuleModuleMissing)
	assert.Contains(t, f.Message, "not a regular file")

	// no path at all
	report = lint(t, write(t, dir, "nopath.yaml", "manufacturer: SoftHSM\nmodel: m\ntoken_label: x\n", 0o600))
	f = only(t, report.Findings, RuleModuleMissing)
	assert.Contains(t, f.Message, "names no PKCS#11 module")
	assert.Zero(t, f.Line, "a key that is not there has no line")

	// the group or everybody may write it
	for name, mode := range map[string]os.FileMode{"group.so": 0o775, "world.so": 0o757} {
		mod := write(t, dir, name, "x", mode)
		report = lint(t, config(name+".yaml", mod))
		f = only(t, report.Findings, RuleModuleWritable)
		assert.Equal(t, Error, f.Severity)
		assert.Equal(t, 3, f.Line)
		assert.Contains(t, f.Message, mod)
		assert.Equal(t, "chmod go-w the file", f.Suggestion)
	}

	// a link to a file is the file
	link := filepath.Join(dir, "link.so")
	require.NoError(t, os.Symlink(module(t, dir), link))
	report = lint(t, config("link.yaml", link))
	assert.Empty(t, report.Findings, text(report.Findings))

	// a path that is not absolute is a warning, and no file is looked for
	report = lint(t, config("relative.yaml", "libsofthsm2.so"))
	f = only(t, report.Findings, RuleModulePath)
	assert.Equal(t, Warning, f.Severity)
	assert.Equal(t, 3, f.Line)
	assert.Len(t, report.Findings, 1, text(report.Findings))

	// what the lint warns about, the program refuses to open
	_, err := provider.New(provider.Options{}).Inspect(context.Background(), provider.Source{
		Config: filepath.Join(dir, "relative.yaml"),
	})
	require.ErrorIs(t, err, provider.ErrModulePath)
}

func TestPKCS11TokenSelector(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mod := module(t, dir)

	report := lint(t, write(t, dir, "none.yaml", "manufacturer: SoftHSM\nmodel: m\npath: "+mod+"\n", 0o600))
	f := only(t, report.Findings, RuleTokenSelector)
	assert.Equal(t, Error, f.Severity)

	for name, line := range map[string]string{
		"serial.yaml": "token_serial: 12",
		"label.yaml":  "token_label: x",
	} {
		report = lint(t, write(t, dir, name, "manufacturer: SoftHSM\nmodel: m\npath: "+mod+"\n"+line+"\n", 0o600))
		assert.Empty(t, report.Findings, name)
	}
}

func TestPKCS11PIN(t *testing.T) {
	dir := t.TempDir()
	mod := module(t, dir)
	config := func(name, pin string) string {
		return write(t, dir, name, "manufacturer: SoftHSM\nmodel: m\npath: "+mod+"\ntoken_label: x\npin: "+pin+"\n", 0o600)
	}

	// a PIN in the file is a warning, and is given to the redactor
	var redacted []string
	report, err := LintProviderConfig(config("literal.yaml", literalPIN), Options{
		Redact: func(secret string) { redacted = append(redacted, secret) },
	})
	require.NoError(t, err)
	f := only(t, report.Findings, RulePINLiteral)
	assert.Equal(t, Warning, f.Severity)
	assert.Equal(t, 5, f.Line)
	assert.Equal(t, []string{literalPIN}, redacted)
	assert.Equal(t, PINLiteral, report.Tokens[0].PIN)
	assert.NotContains(t, text(report.Findings), literalPIN)
	for _, token := range report.Tokens {
		assert.NotContains(t, token.PINFile, literalPIN)
	}

	// a PIN file that is there and is its owner's
	pinFile := write(t, dir, "pin.txt", literalPIN+"\n", 0o600)
	report = lint(t, config("file.yaml", "file:"+pinFile))
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.Equal(t, PINFile, report.Tokens[0].PIN)
	assert.Equal(t, pinFile, report.Tokens[0].PINFile)

	// a file only its owner can read is as good
	readOnly := write(t, dir, "readonly.txt", literalPIN, 0o400)
	report = lint(t, config("readonly.yaml", "file:"+readOnly))
	assert.Empty(t, report.Findings, text(report.Findings))

	// others can read it
	for name, mode := range map[string]os.FileMode{"group.txt": 0o640, "world.txt": 0o604} {
		open := write(t, dir, name, literalPIN, mode)
		report = lint(t, config(name+".yaml", "file:"+open))
		f = only(t, report.Findings, RulePINFileMode)
		assert.Equal(t, Error, f.Severity)
		assert.Equal(t, 5, f.Line)
		assert.Equal(t, "chmod 600 the file", f.Suggestion)
	}

	// it is not there, it is a folder, it has no name
	report = lint(t, config("missing.yaml", "file:"+filepath.Join(dir, "no-pin.txt")))
	f = only(t, report.Findings, RulePINFile)
	assert.Contains(t, f.Message, "does not exist")
	report = lint(t, config("folder.yaml", "file:"+dir))
	f = only(t, report.Findings, RulePINFile)
	assert.Contains(t, f.Message, "not a regular file")
	report = lint(t, config("noname.yaml", "\"file:\""))
	f = only(t, report.Findings, RulePINFile)
	assert.Equal(t, "file: names no file", f.Message)

	// a path that is not absolute is looked for next to the configuration,
	// as the library does after the working directory
	report = lint(t, config("beside.yaml", "file:pin.txt"))
	assert.Empty(t, report.Findings, text(report.Findings))
	loaded, err := cryptoprov.LoadTokenConfig(filepath.Join(dir, "beside.yaml"))
	require.NoError(t, err)
	assert.Equal(t, literalPIN, loaded.Pin(), "the library finds the same file")

	// and in the working directory first
	work := t.TempDir()
	write(t, work, "cwd-pin.txt", literalPIN, 0o644)
	t.Chdir(work)
	report = lint(t, config("cwd.yaml", "file:cwd-pin.txt"))
	f = only(t, report.Findings, RulePINFileMode)
	assert.Contains(t, f.Message, filepath.Join(work, "cwd-pin.txt"))

	// no PIN is asked for at the load: nothing to find
	report = lint(t, write(t, dir, "asked.yaml", "manufacturer: SoftHSM\nmodel: m\npath: "+mod+"\ntoken_label: x\n", 0o600))
	assert.Empty(t, report.Findings)
	assert.Equal(t, PINAsked, report.Tokens[0].PIN)
}

// TestNoPINInAFinding gives the checks a PIN in every place a message
// could take it from.
func TestNoPINInAFinding(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mod := module(t, dir)
	files := map[string]string{
		// a PIN that is not a text
		"list.yaml": "manufacturer: SoftHSM\npath: " + mod + "\ntoken_label: x\npin: [" + literalPIN + "]\n",
		"map.yaml":  "manufacturer: SoftHSM\npath: " + mod + "\ntoken_label: x\npin:\n  value: " + literalPIN + "\n",
		"num.json":  `{"Manufacturer": "SoftHSM", "Pin": ["` + literalPIN + `"]}`,
		// a PIN next to what is wrong
		"keys.yaml":  "Manufacturer: SoftHSM\npin: " + literalPIN + "\nPath: x\n",
		"attrs.yaml": "manufacturer: AWSKMS\npin: " + literalPIN + "\nattributes: TagSearch=perhaps,bogus\n",
		"twice.yaml": "manufacturer: SoftHSM\npin: " + literalPIN + "\npin: " + literalPIN + "\n",
	}
	for name, content := range files {
		report, err := LintToken(write(t, dir, name, content, 0o600), Options{})
		require.NoError(t, err, name)
		require.NotEmpty(t, report.Findings, name)
		// the folder of the test is random, and can have the digits of
		// the PIN in its name
		said := strings.ReplaceAll(text(report.Findings), dir, "<dir>")
		assert.NotContains(t, said, literalPIN, name)
		assert.NotContains(t, said, "4711", name)
		for _, token := range report.Tokens {
			assert.NotContains(t, token.PINFile, literalPIN, name)
			for _, value := range token.Attributes {
				assert.NotContains(t, value, literalPIN, name)
			}
		}
	}
}

func TestAWSRules(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	config := func(name, attributes string) string {
		return write(t, dir, name, "manufacturer: AWSKMS\nmodel: KMS\nattributes: "+attributes+"\n", 0o600)
	}

	// a configuration with its region and every attribute
	report := lint(t, config("full.yaml",
		"Region=eu-west-1, Endpoint=http://localhost:14556,TagSearch=true,TaggingEndpoint=http://localhost:14557,"+
			"LabelSearch=scan,DescribeConcurrency=64,MetadataCacheSize=0"))
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.Equal(t, cryptoprov.ProviderTypeAWS, report.Tokens[0].Type)
	assert.Equal(t, "eu-west-1", report.Tokens[0].Attributes[AttrRegion])
	assert.Equal(t, "http://localhost:14556", report.Tokens[0].Attributes[AttrEndpoint])

	// without a region the SDK decides: a note
	for name, attributes := range map[string]string{
		"noregion.yaml":    "Endpoint=http://localhost:14556",
		"emptyregion.yaml": "Region=",
		"none.yaml":        "\"\"",
	} {
		report = lint(t, config(name, attributes))
		f := only(t, report.Findings, RuleRegion)
		assert.Equal(t, Note, f.Severity, name)
		assert.Len(t, report.Findings, 1, name)
		assert.False(t, report.Findings.HasErrors())
	}
	// also when the file has no attributes at all: the note is about the
	// file
	report = lint(t, write(t, dir, "bare.yaml", "manufacturer: AWSKMS\nmodel: KMS\n", 0o600))
	f := only(t, report.Findings, RuleRegion)
	assert.Zero(t, f.Line)

	// what the provider refuses
	for _, tc := range refusedByAWS {
		report = lint(t, config(tc.name+".yaml", "Region=us-west-2,"+tc.attributes))
		f = only(t, report.Findings, RuleAttributes)
		assert.Equal(t, Error, f.Severity, tc.name)
		assert.Equal(t, 3, f.Line, tc.name)
		assert.Contains(t, f.Message, "the provider refuses "+tc.attributes, tc.name)
	}

	// what the provider ignores
	report = lint(t, config("unknown.yaml", "Region=us-west-2,Regoin=eu-west-1,tagsearch=true,Flag,Zone=1,Region=us-east-1"))
	list := report.Findings.Of(RuleAttributes)
	require.Len(t, list, 5, text(report.Findings))
	for _, f := range list {
		assert.Equal(t, Warning, f.Severity)
	}
	assert.Contains(t, list[0].Message, `"Regoin"`)
	assert.Equal(t, `write "Region"`, list[0].Suggestion)
	assert.Contains(t, list[1].Message, `"tagsearch"`)
	assert.Equal(t, `write "TagSearch"`, list[1].Suggestion)
	assert.Equal(t, `attribute "Flag" has no value: the provider ignores it`, list[2].Message)
	assert.Contains(t, list[3].Message, `"Zone"`)
	assert.Contains(t, list[3].Suggestion, "the attributes are: DescribeConcurrency, Endpoint")
	assert.Equal(t, `attribute "Region" is given more than once: the last one counts`, list[4].Message)
	assert.Equal(t, "us-east-1", report.Tokens[0].Attributes[AttrRegion])
}

// refusedByAWS are attributes the provider of AWS KMS refuses. The test of
// the build that has the provider gives each to its loader.
var refusedByAWS = []struct {
	name       string
	attributes string
}{
	{name: "tagsearch", attributes: "TagSearch=perhaps"},
	{name: "labelsearch", attributes: "LabelSearch=all"},
	{name: "concurrency-zero", attributes: "DescribeConcurrency=0"},
	{name: "concurrency-large", attributes: "DescribeConcurrency=65"},
	{name: "concurrency-text", attributes: "DescribeConcurrency=many"},
	{name: "cache-negative", attributes: "MetadataCacheSize=-1"},
	{name: "cache-text", attributes: "MetadataCacheSize=all"},
}

func TestGCPRules(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	config := func(name, attributes string) string {
		return write(t, dir, name, "manufacturer: GCPKMS\nmodel: KMS\nattributes: "+attributes+"\n", 0o600)
	}

	report := lint(t, config("good.yaml", "Keyring=projects/p1/locations/us-east1/keyRings/ring,Endpoint=localhost:9000"))
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.Equal(t, cryptoprov.ProviderTypeGCP, report.Tokens[0].Type)

	for name, attributes := range map[string]string{
		"none.yaml":  "Endpoint=localhost:9000",
		"empty.yaml": "Keyring=",
	} {
		report = lint(t, config(name, attributes))
		f := only(t, report.Findings, RuleKeyring)
		assert.Equal(t, Error, f.Severity, name)
		assert.Contains(t, f.Message, "no Keyring attribute", name)
		assert.Equal(t, "write Keyring=projects/P/locations/L/keyRings/R", f.Suggestion, name)
	}

	for name, keyring := range map[string]string{
		"short.yaml":    "ring",
		"segments.yaml": "projects/p/locations/l/keyrings/r",
		"more.yaml":     "projects/p/locations/l/keyRings/r/cryptoKeys/k",
		"gap.yaml":      "projects//locations/l/keyRings/r",
	} {
		report = lint(t, config(name, "Keyring="+keyring))
		f := only(t, report.Findings, RuleKeyring)
		assert.Equal(t, Error, f.Severity, name)
		assert.Contains(t, f.Message, "is not the resource name of a key ring", name)
		assert.Equal(t, 3, f.Line, name)
	}

	report = lint(t, config("unknown.yaml", "Keyring=projects/p/locations/l/keyRings/r,Region=us"))
	f := only(t, report.Findings, RuleAttributes)
	assert.Equal(t, Warning, f.Severity)

	assert.True(t, IsKeyring("projects/p/locations/global/keyRings/r"))
	assert.False(t, IsKeyring(""))
}

func TestManufacturer(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mod := module(t, dir)

	// by itself: a name no provider has, and no module
	report := lint(t, write(t, dir, "unknown.yaml", "manufacturer: Acme\nmodel: m\n", 0o600))
	f := only(t, report.Findings, RuleManufacturer)
	assert.Equal(t, Error, f.Severity)
	assert.Equal(t, 1, f.Line)
	assert.Empty(t, report.Tokens[0].Type)

	// by itself with a module: it is opened as PKCS#11, and the note says
	// what an application needs
	report = lint(t, write(t, dir, "vendor.yaml", "manufacturer: Acme\nmodel: m\npath: "+mod+"\ntoken_label: x\n", 0o600))
	f = only(t, report.Findings, RuleManufacturer)
	assert.Equal(t, Note, f.Severity)
	assert.Contains(t, f.Suggestion, "pkcs11_manufacturers")
	assert.Equal(t, cryptoprov.ProviderTypePKCS11, report.Tokens[0].Type)
	assert.False(t, report.Findings.HasErrors())

	// no manufacturer
	report, err := LintToken(write(t, dir, "none.yaml", "model: m\npath: "+mod+"\n", 0o600), Options{})
	require.NoError(t, err)
	f = only(t, report.Findings, RuleManufacturer)
	assert.Equal(t, Error, f.Severity)
	assert.Contains(t, f.Message, "no manufacturer")

	// in a crypto configuration the name has to be listed
	write(t, dir, "tokens/vendor.yaml", "manufacturer: Acme\nmodel: m\npath: "+mod+"\ntoken_label: x\n", 0o600)
	crypto := write(t, dir, "crypto.yaml", "default: tokens/vendor.yaml\n", 0o600)
	report = lint(t, crypto)
	f = only(t, report.Findings, RuleManufacturer)
	assert.Equal(t, Error, f.Severity)
	assert.Equal(t, filepath.Join(dir, "tokens/vendor.yaml"), f.File, "the finding is in the token configuration")
	assert.Equal(t, 1, f.Line)
	assert.Contains(t, f.Suggestion, "pkcs11_manufacturers")

	// what the lint says, the program says when it opens the file
	_, err = provider.New(provider.Options{}).Inspect(context.Background(), provider.Source{Config: crypto})
	require.ErrorIs(t, err, provider.ErrUnknownManufacturer)

	crypto = write(t, dir, "listed.yaml", "default: tokens/vendor.yaml\npkcs11_manufacturers: [Acme]\n", 0o600)
	report = lint(t, crypto)
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.Equal(t, filekind.Crypto, report.Kind)
	require.Len(t, report.Tokens, 1)
	assert.Equal(t, cryptoprov.ProviderTypePKCS11, report.Tokens[0].Type)
	assert.True(t, report.Tokens[0].Default)
}

func TestCryptoConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mod := module(t, dir)
	write(t, dir, "tokens/hsm.yaml", "manufacturer: SoftHSM\nmodel: root\npath: "+mod+"\ntoken_label: x\n", 0o600)
	write(t, dir, "tokens/kms.json", `{"Manufacturer": "AWSKMS", "Model": "KMS", "Attributes": "Region=us-west-2"}`, 0o600)
	absolute := write(t, t.TempDir(), "elsewhere.yaml", "manufacturer: GCPKMS\nmodel: KMS\nattributes: Keyring=projects/p/locations/l/keyRings/r\n", 0o600)

	crypto := write(t, dir, "crypto.yaml",
		"default: tokens/hsm.yaml\nproviders:\n  - tokens/kms.json\n  - "+absolute+"\n  - inmem\n", 0o600)
	report := lint(t, crypto)
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.Equal(t, filekind.Crypto, report.Kind)
	require.Len(t, report.Tokens, 4)

	// the locations are the ones the library resolves
	cfg, err := loader.LoadConfig(crypto)
	require.NoError(t, err)
	want := append([]string{cfg.Default}, cfg.Providers...)
	for i, token := range report.Tokens {
		assert.Equal(t, want[i], token.Location)
		assert.Equal(t, i == 0, token.Default)
	}
	assert.Equal(t, cryptoprov.ProviderTypePKCS11, report.Tokens[0].Type)
	assert.Equal(t, cryptoprov.ProviderTypeAWS, report.Tokens[1].Type)
	assert.Equal(t, cryptoprov.ProviderTypeGCP, report.Tokens[2].Type)
	assert.Equal(t, cryptoprov.ProviderTypeInMemory, report.Tokens[3].Type)
	assert.Equal(t, provider.InMemory, report.Tokens[3].Location)

	// the same as JSON
	report = lint(t, write(t, dir, "crypto.json", `{"default": "tokens/hsm.yaml", "providers": ["tokens/kms.json"]}`, 0o600))
	assert.Empty(t, report.Findings, text(report.Findings))
	assert.Len(t, report.Tokens, 2)

	// without a default the default provider keeps its keys in memory
	report, err = LintCrypto(write(t, dir, "nodefault.yaml", "providers:\n  - tokens/hsm.yaml\n", 0o600), Options{})
	require.NoError(t, err)
	assert.Empty(t, report.Findings)
	require.Len(t, report.Tokens, 2)
	assert.Equal(t, provider.InMemory, report.Tokens[0].Location)
	assert.True(t, report.Tokens[0].Default)

	// a finding of a token configuration has the file of the token
	write(t, dir, "tokens/bad.yaml", "manufacturer: AWSKMS\nmodel: other\nattributes: TagSearch=perhaps\n", 0o600)
	report = lint(t, write(t, dir, "withbad.yaml", "default: tokens/hsm.yaml\nproviders:\n  - tokens/bad.yaml\n", 0o600))
	f := only(t, report.Findings, RuleAttributes)
	assert.Equal(t, filepath.Join(dir, "tokens/bad.yaml"), f.File)
	assert.Equal(t, 3, f.Line)
	assert.Len(t, report.Tokens, 2)
}

func TestCryptoUnknownKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "inmem.yaml", "manufacturer: inmem\n", 0o600)

	tests := map[string]struct {
		content string
		key     string
		line    int
		suggest string
	}{
		"case.yaml": {
			content: "default: inmem.yaml\nProviders: []\n",
			key:     "Providers",
			line:    2,
			suggest: `write "providers": the keys of a YAML file are matched with their case`,
		},
		"typo.yaml": {
			content: "default: inmem.yaml\npkcs11_manufacturer:\n  - Acme\n",
			key:     "pkcs11_manufacturer",
			line:    2,
			suggest: `write "pkcs11_manufacturers"`,
		},
		"typo.json": {
			content: "{\"default\": \"inmem.yaml\",\n \"provider\": []}",
			key:     "provider",
			line:    2,
			suggest: `write "providers"`,
		},
	}
	for name, tc := range tests {
		path := write(t, dir, name, tc.content, 0o600)
		report, err := LintCrypto(path, Options{})
		require.NoError(t, err, name)
		f := only(t, report.Findings, RuleUnknownKey)
		assert.Equal(t, Error, f.Severity, name)
		assert.Equal(t, tc.line, f.Line, name)
		assert.Equal(t, `unknown key "`+tc.key+`": the library refuses the file`, f.Message, name)
		assert.Equal(t, tc.suggest, f.Suggestion, name)
		// the rest of the file is still checked
		assert.Len(t, report.Tokens, 1, name)

		// the library does refuse it
		_, err = loader.LoadConfig(path)
		require.Error(t, err, name)
	}

	// JSON keys without their case are the keys: the library takes them
	path := write(t, dir, "fold.json", `{"Default": "inmem.yaml", "PROVIDERS": []}`, 0o600)
	report, err := LintCrypto(path, Options{})
	require.NoError(t, err)
	assert.Empty(t, report.Findings, text(report.Findings))
	_, err = loader.LoadConfig(path)
	require.NoError(t, err)

	// what the decoder refuses
	report, err = LintCrypto(write(t, dir, "shape.yaml", "default: inmem.yaml\nproviders: one\n", 0o600), Options{})
	require.NoError(t, err)
	f := only(t, report.Findings, RuleRejected)
	assert.Equal(t, 2, f.Line)
	assert.Empty(t, report.Tokens)

	report, err = LintCrypto(write(t, dir, "broken.yaml", "default: [\n", 0o600), Options{})
	require.NoError(t, err)
	only(t, report.Findings, RuleSyntax)
	assert.Equal(t, filekind.Unknown, report.Kind)

	report, err = LintCrypto(write(t, dir, "empty.yaml", "\n", 0o600), Options{})
	require.NoError(t, err)
	only(t, report.Findings, RuleSyntax)
}

func TestCryptoPKCS11Manufacturers(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "inmem.yaml", "manufacturer: inmem\n", 0o600)

	path := write(t, dir, "crypto.yaml",
		"default: inmem.yaml\npkcs11_manufacturers:\n  - Utimaco\n  - AWSKMS\n  - \"\"\n  - inmem\n", 0o600)
	report := lint(t, path)
	list := report.Findings.Of(RulePKCS11Manufacturers)
	require.Len(t, list, 3, text(report.Findings))
	lines := []int{list[0].Line, list[1].Line, list[2].Line}
	assert.Equal(t, []int{4, 5, 6}, lines)
	for _, f := range list {
		assert.Equal(t, Error, f.Severity)
	}
	assert.Contains(t, list[0].Message, "AWSKMS is not a PKCS#11 provider")
	assert.Contains(t, list[1].Message, "name is empty")

	// the library refuses such a list when it loads the providers
	cfg, err := loader.LoadConfig(path)
	require.NoError(t, err)
	require.Error(t, loader.RegisterPKCS11(cfg.PKCS11Manufacturers[1]))
	require.Error(t, loader.RegisterPKCS11(cfg.PKCS11Manufacturers[2]))
}

func TestCryptoTokenConfigs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "a.yaml", "manufacturer: inmem\nmodel: one\n", 0o600)
	write(t, dir, "b.yaml", "manufacturer: inmem\nmodel: one\n", 0o600)
	write(t, dir, "broken.yaml", "manufacturer: [\n", 0o600)

	// a token configuration that is not there, is a folder, or is broken
	path := write(t, dir, "crypto.yaml",
		"default: a.yaml\nproviders:\n  - missing.yaml\n  - .\n  - broken.yaml\n", 0o600)
	report := lint(t, path)
	list := report.Findings.Of(RuleTokenConfig)
	require.Len(t, list, 2, text(report.Findings))
	assert.Equal(t, 3, list[0].Line)
	assert.Equal(t, path, list[0].File)
	assert.Contains(t, list[0].Message, "missing.yaml: the file does not exist")
	assert.Equal(t, 4, list[1].Line)
	assert.Contains(t, list[1].Message, "it is not a regular file")
	f := only(t, report.Findings, RuleSyntax)
	assert.Equal(t, filepath.Join(dir, "broken.yaml"), f.File)
	assert.Len(t, report.Tokens, 1)

	// two configurations with one manufacturer and model
	path = write(t, dir, "twice.yaml", "default: a.yaml\nproviders:\n  - b.yaml\n", 0o600)
	report = lint(t, path)
	f = only(t, report.Findings, RuleDuplicateProvider)
	assert.Equal(t, Error, f.Severity)
	assert.Equal(t, 3, f.Line)
	assert.Equal(t, path, f.File)
	assert.Contains(t, f.Message, `both "inmem" with model "one"`)

	// the program refuses them with the error of the library
	_, err := provider.New(provider.Options{}).Inspect(context.Background(), provider.Source{Config: path})
	require.ErrorIs(t, err, cryptoprov.ErrDuplicateProvider)

	// the provider in memory twice: the default that is not set, and one
	// that is named
	report, err = LintCrypto(write(t, dir, "inmem2.yaml", "providers:\n  - inmem\n", 0o600), Options{})
	require.NoError(t, err)
	f = only(t, report.Findings, RuleDuplicateProvider)
	assert.Equal(t, 2, f.Line)
}

func TestLintProviderConfigErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	_, err := LintProviderConfig(filepath.Join(dir, "missing.yaml"), Options{})
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = LintToken(filepath.Join(dir, "missing.yaml"), Options{})
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = LintCrypto(dir, Options{})
	require.ErrorIs(t, err, ErrNotRegular)

	// a file that is something else
	other := write(t, dir, "profile.yaml", "common_name: a\nkey:\n  algo: ECDSA\n", 0o600)
	_, err = LintProviderConfig(other, Options{})
	require.ErrorIs(t, err, provider.ErrNotConfiguration)
	assert.Contains(t, err.Error(), other)

	// a file that is nothing at all, with the reason
	report, err := LintProviderConfig(write(t, dir, "broken.json", "{", 0o600), Options{})
	require.NoError(t, err)
	assert.Equal(t, filekind.Unknown, report.Kind)
	only(t, report.Findings, RuleSyntax)
}

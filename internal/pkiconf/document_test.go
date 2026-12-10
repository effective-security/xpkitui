package pkiconf

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// write makes a file of a test folder and returns its path.
func write(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), mode))
	// the mode of a new file is cut by the mask of the process
	require.NoError(t, os.Chmod(path, mode))
	return path
}

func TestReadFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	path := write(t, dir, "a.yaml", "a: 1\n", 0o600)
	data, err := ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "a: 1\n", string(data))

	_, err = ReadFile(filepath.Join(dir, "missing.yaml"))
	require.ErrorIs(t, err, os.ErrNotExist)

	_, err = ReadFile(dir)
	require.ErrorIs(t, err, ErrNotRegular)

	large := write(t, dir, "large.yaml", strings.Repeat("#", MaxFile+1), 0o600)
	_, err = ReadFile(large)
	require.ErrorIs(t, err, ErrTooLarge)

	whole := write(t, dir, "whole.yaml", strings.Repeat("#", MaxFile), 0o600)
	_, err = ReadFile(whole)
	require.NoError(t, err)
}

// TestReadFileIn: a file of a folder is read with the rules of ReadFile,
// and never from another place.
func TestReadFileIn(t *testing.T) {
	t.Parallel()
	top := t.TempDir()
	dir := filepath.Join(top, "in")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o700))
	write(t, dir, "a.yaml", "a: 1\n", 0o600)
	write(t, filepath.Join(dir, "sub"), "b.yaml", "b: 2\n", 0o600)
	write(t, dir, "large.yaml", strings.Repeat("#", MaxFile+1), 0o600)
	const secret = "of another place"
	outside := write(t, top, "out.yaml", secret, 0o600)

	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })

	data, err := ReadFileIn(root, "a.yaml")
	require.NoError(t, err)
	assert.Equal(t, "a: 1\n", string(data))
	data, err = ReadFileIn(root, filepath.Join("sub", "..", "sub", "b.yaml"))
	require.NoError(t, err)
	assert.Equal(t, "b: 2\n", string(data))

	_, err = ReadFileIn(root, "missing.yaml")
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Contains(t, err.Error(), filepath.Join(dir, "missing.yaml"))
	_, err = ReadFileIn(root, "sub")
	require.ErrorIs(t, err, ErrNotRegular)
	_, err = ReadFileIn(root, "large.yaml")
	require.ErrorIs(t, err, ErrTooLarge)

	// a link that stays in the folder is followed
	require.NoError(t, os.Symlink(filepath.Join("sub", "b.yaml"), filepath.Join(dir, "b.yaml")))
	require.NoError(t, os.Symlink("sub", filepath.Join(dir, "other")))
	for _, name := range []string{"b.yaml", filepath.Join("other", "b.yaml")} {
		data, err = ReadFileIn(root, name)
		require.NoError(t, err, name)
		assert.Equal(t, "b: 2\n", string(data), name)
	}

	// one that leaves it is not: a file, a folder on the way, a link to a
	// link, a whole path, also one into the folder, and a link to nothing
	links := map[string]string{
		"out.yaml":     filepath.Join("..", "out.yaml"),
		"up":           "..",
		"twice.yaml":   "out.yaml",
		"whole.yaml":   outside,
		"inside.yaml":  filepath.Join(dir, "a.yaml"),
		"nothing.yaml": filepath.Join("..", "nothing.yaml"),
	}
	for name, target := range links {
		require.NoError(t, os.Symlink(target, filepath.Join(dir, name)))
	}
	for _, name := range []string{
		"out.yaml", filepath.Join("up", "out.yaml"), "twice.yaml", "whole.yaml", "inside.yaml", "nothing.yaml",
	} {
		data, err = ReadFileIn(root, name)
		require.ErrorIs(t, err, ErrOutside, name)
		assert.Nil(t, data, name)
		assert.NotContains(t, err.Error(), secret, name)
	}

	// a name that leaves the folder without a link is refused too, and is
	// not said to be a link
	_, err = ReadFileIn(root, filepath.Join("..", "out.yaml"))
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrOutside)

	// a link to a file that is missing in the folder is a missing file
	require.NoError(t, os.Symlink("gone.yaml", filepath.Join(dir, "dangling.yaml")))
	_, err = ReadFileIn(root, "dangling.yaml")
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.NotErrorIs(t, err, ErrOutside)
}

func TestJSONTree(t *testing.T) {
	t.Parallel()
	text := `{
  "name": "a",
  "list": [1, 2.5, true,
    {"inner": null}],
  "last": "z"
}`
	root, err := jsonTree([]byte(text))
	require.NoError(t, err)
	require.Equal(t, yaml.MappingNode, root.Kind)
	assert.Equal(t, 1, root.Line)

	list := entries(root)
	require.Len(t, list, 3)
	assert.Equal(t, "name", list[0].key.Value)
	assert.Equal(t, 2, list[0].key.Line)
	assert.Equal(t, "a", list[0].value.Value)
	assert.Equal(t, tagString, list[0].value.Tag)
	assert.Equal(t, 5, list[2].key.Line)

	items := list[1].value
	require.Equal(t, yaml.SequenceNode, items.Kind)
	require.Len(t, items.Content, 4)
	assert.Equal(t, tagInt, items.Content[0].Tag)
	assert.Equal(t, tagFloat, items.Content[1].Tag)
	assert.Equal(t, "2.5", items.Content[1].Value)
	assert.Equal(t, tagBool, items.Content[2].Tag)
	assert.Equal(t, jsonTrue, items.Content[2].Value)
	inner := entries(items.Content[3])
	require.Len(t, inner, 1)
	assert.Equal(t, 4, inner[0].key.Line)
	assert.Equal(t, tagNull, inner[0].value.Tag)

	root, err = jsonTree([]byte("  \n"))
	require.NoError(t, err)
	assert.Nil(t, root, "a file without a value has no tree")

	root, err = jsonTree([]byte(`"only"`))
	require.NoError(t, err)
	assert.Equal(t, "only", root.Value)

	root, err = jsonTree([]byte(`false`))
	require.NoError(t, err)
	assert.Equal(t, jsonFalse, root.Value)
}

func TestSyntaxFindings(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		file string
		text string
		line int
		say  string
	}{
		{
			name: "a key without its colon",
			file: "a.json",
			text: "{\n \"a\": 1,\n \"d\" 5}",
			line: 3,
			say:  "not valid JSON: invalid character '5' after object key",
		},
		{
			name: "text after the value",
			file: "a.json",
			text: "{\n \"a\": 1\n}\n{}",
			line: 4,
			say:  "not valid JSON: unexpected data after the value",
		},
		{
			name: "a value that does not end",
			file: "a.json",
			text: "{\n \"a\": [1,\n",
			line: 3,
			say:  "not valid JSON",
		},
		{
			name: "a closing bracket of the other kind",
			file: "a.json",
			text: "{\n \"a\": [1}\n",
			line: 2,
			say:  "not valid JSON",
		},
		{
			name: "nested too deeply",
			file: "a.json",
			text: strings.Repeat("[", maxDepth+2),
			line: 1,
			say:  "nested too deeply",
		},
		{
			name: "a value where a key is",
			file: "a.yaml",
			text: "a: b\n  c: d: e\n",
			line: 2,
			say:  "not valid YAML: line 2: mapping values are not allowed in this context",
		},
		{
			name: "a tab that indents",
			file: "a.yml",
			text: "a:\n\tb: 1\n",
			line: 2,
			say:  "not valid YAML",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc, findings := parse(tc.file, []byte(tc.text))
			require.Len(t, findings, 1)
			assert.Nil(t, doc.root)
			f := findings[0]
			assert.Equal(t, Error, f.Severity)
			assert.Equal(t, RuleSyntax, f.Rule)
			assert.Equal(t, tc.file, f.File)
			assert.Equal(t, tc.line, f.Line)
			assert.Contains(t, f.Message, tc.say)
			assert.NotContains(t, f.Message, "\n")
		})
	}
}

func TestParseYAML(t *testing.T) {
	t.Parallel()
	doc, findings := parse("a.conf", []byte("# a comment\nfirst: 1\nsecond:\n  - x\n"))
	require.Empty(t, findings)
	assert.False(t, doc.json, "a name without .json is YAML")
	list := entries(doc.root)
	require.Len(t, list, 2)
	assert.Equal(t, 2, list[0].key.Line)
	assert.Equal(t, 3, list[1].key.Line)

	doc, findings = parse("empty.yaml", []byte("# nothing but a comment\n"))
	require.Empty(t, findings)
	assert.Nil(t, doc.root)

	// JSON is read as YAML when the name does not end with .json, as the
	// library reads it
	doc, findings = parse("a.conf", []byte(`{"Manufacturer": "x"}`))
	require.Empty(t, findings)
	assert.False(t, doc.json)
	require.Len(t, entries(doc.root), 1)
}

func TestEntriesWithMerge(t *testing.T) {
	t.Parallel()
	text := `base: &base
  a: 1
  b: 2
other: &other
  c: 3
one:
  <<: *base
  b: 20
two:
  <<: [*base, *other]
alias: *base
`
	var top yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(text), &top))
	root := top.Content[0]

	values := func(n *yaml.Node) map[string]string {
		m := make(map[string]string)
		for _, e := range entries(n) {
			m[e.key.Value] = e.value.Value
		}
		return m
	}
	byName := make(map[string]*yaml.Node)
	for _, e := range entries(root) {
		byName[e.key.Value] = e.value
	}
	assert.Equal(t, map[string]string{"a": "1", "b": "20"}, values(byName["one"]),
		"a key of the mapping counts before the one that is merged in")
	assert.Equal(t, map[string]string{"a": "1", "b": "2", "c": "3"}, values(byName["two"]))
	assert.Equal(t, map[string]string{"a": "1", "b": "2"}, values(byName["alias"]),
		"an alias is the mapping it stands for")

	assert.Nil(t, entries(nil))
	assert.Nil(t, entries(&yaml.Node{Kind: yaml.ScalarNode}))

	// an alias that leads to itself ends
	loop := &yaml.Node{Kind: yaml.AliasNode}
	loop.Alias = loop
	assert.Nil(t, resolve(loop))
	assert.Nil(t, entries(loop))
}

func TestNearest(t *testing.T) {
	t.Parallel()
	known := []string{"manufacturer", "model", "path", "token_serial", "token_label", "pin", "attributes", "c", "o"}
	tests := map[string]string{
		"Manufacturer": "manufacturer",
		"TokenSerial":  "token_serial",
		"token-label":  "token_label",
		"C":            "c",
		"O":            "o",
		"manufactuer":  "manufacturer",
		"atributes":    "attributes",
		"pim":          "",
		"x":            "",
		"something":    "",
		"":             "",
	}
	for key, want := range tests {
		assert.Equal(t, want, nearest(key, known), "key %q", key)
	}
	assert.Equal(t, 0, distance("", ""))
	assert.Equal(t, 3, distance("", "abc"))
	assert.Equal(t, 1, distance("abc", "abd"))
	assert.Equal(t, 2, distance("abc", "c"))
}

type inlined struct {
	Deep string `yaml:"deep" json:"deep"`
}

type Embedded struct {
	Shared string `yaml:"shared" json:"shared"`
}

type selfDecoding struct {
	Anything string
}

// UnmarshalYAML makes the type decode itself.
func (s *selfDecoding) UnmarshalYAML(*yaml.Node) error { return nil }

// UnmarshalJSON makes the type decode itself.
func (s *selfDecoding) UnmarshalJSON([]byte) error { return nil }

type sample struct {
	Embedded
	Name    string             `yaml:"name" json:"Name"`
	Plain   int                // no tag
	Skipped string             `yaml:"-" json:"-"`
	Inline  inlined            `yaml:",inline" json:"inline"`
	List    []inlined          `yaml:"list,omitempty" json:"list,omitempty"`
	ByName  map[string]inlined `yaml:"by_name" json:"by_name"`
	Pointer *inlined           `yaml:"pointer" json:"pointer"`
	Self    selfDecoding       `yaml:"self" json:"self"`
	hidden  string
}

type openSample struct {
	Name string         `yaml:"name"`
	Rest map[string]any `yaml:",inline"`
}

func TestSchemaOf(t *testing.T) {
	t.Parallel()
	_ = sample{}.hidden

	y := schemaOf(reflect.TypeFor[sample](), false)
	assert.ElementsMatch(t,
		[]string{"embedded", "name", "plain", "deep", "list", "by_name", "pointer", "self"},
		y.names(),
		"YAML: an embedded struct is a key of its own, a field without a tag has its name in small letters, an inlined struct gives its keys")
	assert.False(t, y.open)

	j := schemaOf(reflect.TypeFor[sample](), true)
	assert.ElementsMatch(t,
		[]string{"shared", "Name", "Plain", "inline", "list", "by_name", "pointer", "self"},
		j.names(),
		"JSON: an embedded struct gives its fields, a field without a tag has its name")

	_, ok := y.find("Name", false)
	assert.False(t, ok, "YAML matches a key with its case")
	f, ok := j.find("name", true)
	require.True(t, ok, "JSON matches a key without its case")
	assert.Equal(t, "Name", f.name)

	assert.True(t, schemaOf(reflect.TypeFor[openSample](), false).open)

	// the schema of the two files of this milestone
	assert.Equal(t,
		[]string{"manufacturer", "model", "path", "token_serial", "token_label", "pin", "attributes"},
		schemaOf(reflect.TypeFor[tokenFile](), false).names())
	assert.Equal(t,
		[]string{"Manufacturer", "Model", "Path", "TokenSerial", "TokenLabel", "Pin", "Attributes"},
		schemaOf(reflect.TypeFor[tokenFile](), true).names())
}

func TestUnknownKeys(t *testing.T) {
	t.Parallel()
	how := strictness{
		severity: Error,
		effect:   "the library refuses the file",
	}
	text := `name: a
Name: b
plain: 1
skipped: no
deep: d
list:
  - deep: x
  - shallow: y
by_name:
  one:
    deep: x
    depe: y
pointer:
  deeep: z
self:
  whatever: is fine
embedded:
  shared: s
  other: t
`
	doc, findings := parse("a.yaml", []byte(text))
	require.Empty(t, findings)
	findings = doc.unknownKeys(reflect.TypeFor[sample](), how)

	type found struct {
		line int
		key  string
	}
	var got []found
	for _, f := range findings {
		assert.Equal(t, RuleUnknownKey, f.Rule)
		assert.Equal(t, Error, f.Severity)
		assert.Contains(t, f.Message, "the library refuses the file")
		key := strings.SplitN(f.Message, `"`, 3)[1]
		got = append(got, found{line: f.Line, key: key})
	}
	assert.Equal(t, []found{
		{line: 2, key: "Name"},
		{line: 4, key: "skipped"},
		{line: 8, key: "shallow"},
		{line: 12, key: "depe"},
		{line: 14, key: "deeep"},
		{line: 19, key: "other"},
	}, got)
	assert.Equal(t, `write "name": the keys of a YAML file are matched with their case`, findings[0].Suggestion)
	assert.Equal(t, `write "deep"`, findings[3].Suggestion)
	assert.Equal(t, "the keys are: shared", findings[5].Suggestion)

	// JSON: the case of a key does not matter, and a key that is set
	// twice is a warning
	doc, findings = parse("a.json", []byte("{\n\"name\": \"a\",\n\"NAME\": \"b\",\n\"list\": [{\"Deep\": 1, \"x\": 2}],\n\"shared\": \"s\"\n}"))
	require.Empty(t, findings)
	findings = doc.unknownKeys(reflect.TypeFor[sample](), how)
	require.Len(t, findings, 2)
	assert.Equal(t, RuleDuplicateKey, findings[0].Rule)
	assert.Equal(t, Warning, findings[0].Severity)
	assert.Equal(t, 3, findings[0].Line)
	assert.Equal(t, RuleUnknownKey, findings[1].Rule)
	assert.Equal(t, 4, findings[1].Line)

	// a structure that takes every key has no unknown one
	doc, _ = parse("a.yaml", []byte("name: a\nanything: b\n"))
	assert.Empty(t, doc.unknownKeys(reflect.TypeFor[openSample](), how))

	// a value of another shape is left to the decoder
	doc, _ = parse("a.yaml", []byte("list: text\nby_name: [1]\npointer: 5\n"))
	assert.Empty(t, doc.unknownKeys(reflect.TypeFor[sample](), how))
	doc, _ = parse("a.yaml", []byte("- a\n"))
	assert.Empty(t, doc.unknownKeys(reflect.TypeFor[sample](), how))
}

func TestFindings(t *testing.T) {
	t.Parallel()
	list := Findings{
		{Severity: Warning, Rule: RulePINLiteral, File: "b", Line: 3, Message: "w"},
		{Severity: Error, Rule: RuleSyntax, File: "a", Line: 9, Message: "late"},
		{Severity: Note, Rule: RuleRegion, File: "a", Line: 2, Message: "n", Suggestion: "do this"},
		{Severity: Error, Rule: RuleUnknownKey, File: "b", Line: 3, Message: "e"},
		{Severity: Error, Rule: RuleRejected, File: "b", Message: "whole file"},
	}
	assert.Equal(t, 3, list.Count(Error))
	assert.True(t, list.HasErrors())
	assert.False(t, Findings{list[0]}.HasErrors())
	assert.Equal(t, "3 errors, 1 warning, 1 note", list.Summary())
	assert.Equal(t, "no findings", Findings(nil).Summary())
	assert.Len(t, list.Of(RuleSyntax), 1)

	var order []string
	for _, f := range sorted(list) {
		order = append(order, f.Message)
	}
	assert.Equal(t, []string{"whole file", "e", "w", "n", "late"}, order,
		"the files in the order they were named, then the lines, the errors first on a line")

	assert.Equal(t, "a:2: note: n (do this)", list[2].String())
	assert.Equal(t, "b: error: whole file", list[4].String())
	assert.Equal(t, "error: x", Finding{Severity: Error, Message: "x"}.String())
	assert.Equal(t, "severity(9)", Severity(9).String())
	assert.Equal(t, "warning", Warning.String())
}

// loadToken reads a token configuration with the library.
func loadToken(path string) (cryptoprov.TokenConfig, error) {
	return cryptoprov.LoadTokenConfig(path)
}

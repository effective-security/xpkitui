package pkiconf

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The file of a kind of its own, for the tests of a Tree.
type treeFile struct {
	Name  string     `yaml:"name" json:"name"`
	Items []treeItem `yaml:"items" json:"items"`
	Notes yamlNotes  `yaml:"notes" json:"notes"`
}

type treeItem struct {
	ID    string `yaml:"id" json:"id"`
	Count int    `yaml:"count" json:"count"`
}

const treeText = `# a file
name: one
items:
  - id: a
    count: 1
  - id: b
    Count: 2
    extra: true
base: &base
  id: c
more:
  <<: *base
  count: 3
`

func TestTree(t *testing.T) {
	t.Parallel()
	tree, findings := ParseTree("file.yaml", []byte(treeText))
	require.Empty(t, findings, text(findings))

	assert.Equal(t, 2, tree.Line("name"))
	assert.Equal(t, 3, tree.Line("items"))
	assert.Equal(t, 4, tree.Line("items", "0"))
	assert.Equal(t, 5, tree.Line("items", "0", "count"))
	assert.Equal(t, 6, tree.Line("items", "1"))
	assert.Equal(t, 8, tree.Line("items", "1", "extra"))
	// a key that is merged in is where it is written
	assert.Equal(t, 10, tree.Line("more", "id"))
	assert.Equal(t, 13, tree.Line("more", "count"))

	// what is not there has the line of what is above it
	assert.Equal(t, 6, tree.Line("items", "1", "count"), "the keys of YAML are matched with their case")
	assert.Equal(t, 3, tree.Line("items", "2"))
	assert.Equal(t, 3, tree.Line("items", "-1"))
	assert.Equal(t, 3, tree.Line("items", "first"))
	assert.Equal(t, 2, tree.Line("name", "below a text"))
	assert.Zero(t, tree.Line("missing"))
	assert.Zero(t, tree.Line("missing", "below"))
	assert.Zero(t, tree.Line())

	assert.True(t, tree.Has("name"))
	assert.True(t, tree.Has("items", "1", "extra"))
	assert.True(t, tree.Has("more", "id"))
	assert.True(t, tree.Has())
	assert.False(t, tree.Has("items", "2"))
	assert.False(t, tree.Has("items", "1", "count"))
	assert.False(t, tree.Has("name", "below a text"))
	assert.False(t, tree.Has("missing"))
}

func TestTreeUnknownKeys(t *testing.T) {
	t.Parallel()
	tree, findings := ParseTree("file.yaml", []byte(treeText))
	require.Empty(t, findings, text(findings))

	unknown := tree.UnknownKeys(treeFile{}, "the file is not used")
	require.Len(t, unknown, 4, text(unknown))
	for _, f := range unknown {
		assert.Equal(t, Error, f.Severity)
		assert.Equal(t, RuleUnknownKey, f.Rule)
		assert.Equal(t, "file.yaml", f.File)
		assert.Contains(t, f.Message, "the file is not used")
	}
	assert.Equal(t, 7, unknown[0].Line)
	assert.Contains(t, unknown[0].Message, `unknown key "Count"`)
	assert.Contains(t, unknown[0].Suggestion, `write "count"`)
	assert.Equal(t, 8, unknown[1].Line)
	assert.Contains(t, unknown[1].Suggestion, "count, id")
	assert.Equal(t, 9, unknown[2].Line)
	assert.Equal(t, 11, unknown[3].Line)

	assert.Empty(t, tree.UnknownKeys(nil, ""))

	// a type that reads itself says what its keys are
	tree, findings = ParseTree("file.yaml", []byte("name: one\nnotes: {anything: goes}\n"))
	require.Empty(t, findings)
	assert.Empty(t, tree.UnknownKeys(&treeFile{}, ""))
}

// yamlNotes is a type that decodes itself.
type yamlNotes struct {
	text string
}

func (n *yamlNotes) UnmarshalYAML(func(any) error) error {
	n.text = "read"
	return nil
}

func TestTreeDecode(t *testing.T) {
	t.Parallel()
	tree, findings := ParseTree("file.yaml", []byte(treeText))
	require.Empty(t, findings, text(findings))
	var file treeFile
	require.NoError(t, tree.Decode(&file))
	assert.Equal(t, "one", file.Name)
	assert.Equal(t, []treeItem{
		{
			ID:    "a",
			Count: 1,
		},
		{
			ID: "b",
		},
	}, file.Items)

	tree, findings = ParseTree("file.yaml", []byte("name: one\nitems:\n  - id: a\n    count: many\n"))
	require.Empty(t, findings)
	err := tree.Decode(&file)
	require.Error(t, err)
	refused := tree.Refused(err, "the file is not read: ")
	assert.Equal(t, Error, refused.Severity)
	assert.Equal(t, RuleRejected, refused.Rule)
	assert.Equal(t, "file.yaml", refused.File)
	assert.Equal(t, 4, refused.Line)
	assert.Contains(t, refused.Message, "the file is not read: ")
	assert.Contains(t, refused.Message, "many")
	assert.NotContains(t, refused.Message, "\n")

	// JSON by the name of the file
	tree, findings = ParseTree("file.json", []byte("{\n  \"name\": \"one\",\n  \"items\": [\n    {\"id\": \"a\", \"other\": 1}\n  ]\n}\n"))
	require.Empty(t, findings)
	require.NoError(t, tree.Decode(&file))
	assert.Equal(t, "a", file.Items[0].ID)
	assert.Equal(t, 4, tree.Line("items", "0", "other"))
	unknown := tree.UnknownKeys(treeFile{}, "it is ignored")
	require.Len(t, unknown, 1)
	assert.Equal(t, 4, unknown[0].Line)
}

func TestTreeOfNothing(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"empty":    "",
		"comment":  "# nothing\n",
		"not YAML": "name: [\n",
	} {
		tree, findings := ParseTree("file.yaml", []byte(content))
		require.Len(t, findings, 1, name)
		assert.Equal(t, RuleSyntax, findings[0].Rule, name)
		assert.Equal(t, Error, findings[0].Severity, name)
		require.NotNil(t, tree, name)
		assert.Zero(t, tree.Line("name"), name)
		assert.False(t, tree.Has("name"), name)
		assert.False(t, tree.Has(), name)
		assert.Empty(t, tree.UnknownKeys(treeFile{}, ""), name)
	}
}

func TestFindingsSorted(t *testing.T) {
	t.Parallel()
	list := Findings{
		{File: "b", Line: 2, Severity: Note},
		{File: "a", Line: 9, Severity: Error},
		{File: "b", Line: 2, Severity: Error},
		{File: "b", Line: 1, Severity: Warning},
	}
	got := list.Sorted()
	assert.Equal(t, Findings{
		{File: "b", Line: 1, Severity: Warning},
		{File: "b", Line: 2, Severity: Error},
		{File: "b", Line: 2, Severity: Note},
		{File: "a", Line: 9, Severity: Error},
	}, got)
	assert.Equal(t, "a", list[1].File, "the list of the caller stays as it is")
}

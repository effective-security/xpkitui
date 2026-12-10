package pkiconf

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetScalar(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		before string
		value  string
		after  string
	}{
		"plain": {
			before: "default: old.yaml\n",
			value:  "new.yaml",
			after:  "default: new.yaml\n",
		},
		"plain with a comment": {
			before: "default: old.yaml   # why\nproviders: []\n",
			value:  "new.yaml",
			after:  "default: new.yaml   # why\nproviders: []\n",
		},
		"double quoted": {
			before: "default: \"old \\\" # not a comment\" # a comment\n",
			value:  "new.yaml",
			after:  "default: new.yaml # a comment\n",
		},
		"single quoted": {
			before: "default: 'it''s old'\n",
			value:  "it's new",
			after:  "default: it's new\n",
		},
		"a value that needs quotes": {
			before: "default: old\n",
			value:  "0001",
			after:  "default: \"0001\"\n",
		},
		"wide characters before the value": {
			before: "\"d\u00e9faut\": x\ndefault: \u00fcber # \u00e4\n",
			value:  "new",
			after:  "\"d\u00e9faut\": x\ndefault: new # \u00e4\n",
		},
		"no line end": {
			before: "default: old",
			value:  "new",
			after:  "default: new",
		},
		"carriage returns": {
			before: "default: old\r\nproviders: []\r\n",
			value:  "new",
			after:  "default: new\r\nproviders: []\r\n",
		},
		"a key that is not there": {
			before: "providers: []",
			value:  "new",
			after:  "providers: []\ndefault: new\n",
		},
	}
	for name, tc := range tests {
		got, ok := apply("a.yaml", []byte(tc.before), []change{setKey(keyDefault, tc.value)})
		require.True(t, ok, name)
		assert.Equal(t, tc.after, string(got), name)
	}

	// what is not changed in the text
	for name, before := range map[string]string{
		"no value":        "default:\n",
		"a block":         "default: |\n  old\n",
		"folded":          "default: >\n  old\n",
		"an anchor":       "default: &a old\n",
		"a tag":           "default: !!str old\n",
		"two lines":       "default: \"old\n  more\"\n",
		"in brackets":     "{default: old, providers: []}\n",
		"a list":          "default: [a]\n",
		"not a mapping":   "- default\n",
		"no value at all": "# nothing\n",
		"not YAML":        "default: [\n",
	} {
		_, ok := apply("a.yaml", []byte(before), []change{setKey(keyDefault, "new")})
		assert.False(t, ok, name)
	}

	// a text of two lines is no scalar on one
	_, ok := apply("a.yaml", []byte("default: old\n"), []change{setKey(keyDefault, "a\nb")})
	assert.False(t, ok)
	_, ok = apply("a.yaml", []byte("providers:\n  - a\n"), []change{addToList(keyProviders, "a\nb")})
	assert.False(t, ok)
}

func TestAddToList(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		before string
		after  string
	}{
		"indented": {
			before: "providers:\n  - a\n  - b # last\ndefault: x\n",
			after:  "providers:\n  - a\n  - b # last\n  - new\ndefault: x\n",
		},
		"not indented": {
			before: "providers:\n- a\n",
			after:  "providers:\n- a\n- new\n",
		},
		"wide": {
			before: "providers:\n    -   a\n",
			after:  "providers:\n    -   a\n    -   new\n",
		},
		"no key": {
			before: "default: x\n",
			after:  "default: x\nproviders:\n  - new\n",
		},
		"quoted item": {
			before: "providers:\n  - \"a b\"\n",
			after:  "providers:\n  - \"a b\"\n  - new\n",
		},
	}
	for name, tc := range tests {
		got, ok := apply("a.yaml", []byte(tc.before), []change{addToList(keyProviders, "new")})
		require.True(t, ok, name)
		assert.Equal(t, tc.after, string(got), name)
	}

	for name, before := range map[string]string{
		"in brackets":      "providers: [a]\n",
		"empty":            "providers: []\n",
		"no list":          "providers:\n",
		"a text":           "providers: a\n",
		"an item of items": "providers:\n  - - a\n",
		"a mapping item":   "providers:\n  - a: b\n",
		"a block item":     "providers:\n  - |\n    a\n",
	} {
		_, ok := apply("a.yaml", []byte(before), []change{addToList(keyProviders, "new")})
		assert.False(t, ok, name)
	}

	// several changes, each on the text the one before left
	got, ok := apply("a.yaml", []byte("default: a\n"), []change{
		addToList(keyProviders, "one"),
		addToList(keyProviders, "two"),
		setKey(keyDefault, "b"),
		addToList(keyPKCS11, "Acme"),
	})
	require.True(t, ok)
	assert.Equal(t, "default: b\nproviders:\n  - one\n  - two\npkcs11_manufacturers:\n  - Acme\n", string(got))
}

func TestSource(t *testing.T) {
	t.Parallel()
	s := newSource(nil)
	assert.Empty(t, s.bytes())
	s.add("a: 1")
	assert.Equal(t, "a: 1\n", string(s.bytes()))
	s.insert(0, "# first")
	s.insert(99, "# last")
	s.insert(-1, "# before")
	assert.Equal(t, "# before\n# first\na: 1\n# last\n", string(s.bytes()))

	_, _, _, ok := s.span(nil)
	assert.False(t, ok)
}

func TestDiff(t *testing.T) {
	t.Parallel()
	before := "a\nb\nc\nd\n"
	after := "a\nB\nc\nd\ne\n"
	var got []string
	for _, line := range Diff([]byte(before), []byte(after)) {
		got = append(got, string(rune(line.Op))+line.Text)
	}
	assert.Equal(t, []string{" a", "-b", "+B", " c", " d", "+e"}, got)

	diff := Diff([]byte(before), []byte(after))
	assert.Equal(t, DiffLine{Op: DiffRemoved, Text: "b", Before: 2}, diff[1])
	assert.Equal(t, DiffLine{Op: DiffAdded, Text: "B", After: 2}, diff[2])
	assert.Equal(t, DiffLine{Op: DiffSame, Text: "d", Before: 4, After: 4}, diff[4])
	assert.Equal(t, DiffLine{Op: DiffAdded, Text: "e", After: 5}, diff[5])
	removed, added := Changed(diff)
	assert.Equal(t, 1, removed)
	assert.Equal(t, 2, added)

	// equal texts, an empty one, a line end that differs
	removed, added = Changed(Diff([]byte(before), []byte(before)))
	assert.Zero(t, removed+added)
	assert.Empty(t, Diff(nil, nil))
	assert.Len(t, Diff(nil, []byte("a\nb")), 2)
	removed, added = Changed(Diff([]byte("a\r\nb\r\n"), []byte("a\nb\n")))
	assert.Zero(t, removed+added, "the end of a line is not a part of the line")

	// lines in the middle, with the same ones around them
	got = nil
	for _, line := range Diff([]byte("x\n1\n2\n3\ny\n"), []byte("x\n2\ny\n")) {
		got = append(got, string(rune(line.Op))+line.Text)
	}
	assert.Equal(t, []string{" x", "-1", " 2", "-3", " y"}, got)

	// texts that are too large to compare line by line
	var large, other []byte
	for range 2100 {
		large = append(large, "left\n"...)
		other = append(other, "right\n"...)
	}
	removed, added = Changed(Diff(large, other))
	assert.Equal(t, 2100, removed)
	assert.Equal(t, 2100, added)
}

func TestWriteFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "a.yaml")

	require.NoError(t, writeFile(path, []byte("one"), false))
	stat, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, FileMode, stat.Mode().Perm())

	// not replaced unasked, and the file is as it was
	err = writeFile(path, []byte("two"), false)
	require.ErrorIs(t, err, ErrFileExists)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "one", string(data))

	// replaced, with the one before kept
	require.NoError(t, os.Chmod(path, 0o644))
	require.NoError(t, writeFile(path, []byte("three"), true))
	data, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "three", string(data))
	data, err = os.ReadFile(path + BackupSuffix)
	require.NoError(t, err)
	assert.Equal(t, "one", string(data))
	stat, err = os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, FileMode, stat.Mode().Perm(), "the new file has the mode of a configuration, whatever the old one had")

	// replace of a file that is not there creates it, without a backup
	fresh := filepath.Join(dir, "fresh.yaml")
	require.NoError(t, writeFile(fresh, []byte("x"), true))
	_, err = os.Stat(fresh + BackupSuffix)
	require.ErrorIs(t, err, os.ErrNotExist)

	// no temporary file is left, also after a failure
	require.Error(t, writeFile(filepath.Join(dir, "nowhere", "a.yaml"), []byte("x"), false))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	assert.ElementsMatch(t, []string{"a.yaml", "a.yaml.bak", "fresh.yaml"}, names)

	// two names of one file
	link := filepath.Join(dir, "link.yaml")
	require.NoError(t, os.Symlink(path, link))
	assert.True(t, sameFile(path, link))
	assert.True(t, sameFile(path, filepath.Join(dir, ".", "a.yaml")))
	assert.False(t, sameFile(path, fresh))
	assert.False(t, sameFile(filepath.Join(dir, "no"), fresh))
	assert.False(t, sameFile(fresh, filepath.Join(dir, "no")))
}

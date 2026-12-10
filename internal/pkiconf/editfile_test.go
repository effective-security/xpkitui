package pkiconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// oneLine checks that an edit changed one line of a file and nothing
// else: one line removed and one added, at the same place.
func oneLine(t *testing.T, name string, e *Edited) (before, after string) {
	t.Helper()
	assert.False(t, e.Rewritten, name)
	removed, added := Changed(e.Diff)
	require.Equal(t, []int{1, 1}, []int{removed, added}, "%s:\n%s", name, e.Content)
	var was, is DiffLine
	for _, line := range e.Diff {
		switch line.Op {
		case DiffRemoved:
			was = line
		case DiffAdded:
			is = line
		}
	}
	assert.Equal(t, was.Before, is.After, "%s: the line is where it was", name)
	assert.Equal(t, strings.Count(string(e.Before), "\n"), strings.Count(string(e.Content), "\n"), name)
	return was.Text, is.Text
}

// TestEditTrustyCAProfiles is the acceptance check of editing (PLAN.md,
// M4.5): every profile of trustyca, with one field changed, differs in
// one line, and reads back with the new value.
func TestEditTrustyCAProfiles(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join(trustyProfiles, "*.yaml"))
	require.NoError(t, err)
	require.Len(t, files, 11)
	for _, file := range files {
		data, err := os.ReadFile(file)
		require.NoError(t, err)

		// a text
		res, err := EditFile(file, data, Set("Another Name", "common_name"))
		require.NoError(t, err, file)
		_, after := oneLine(t, file, res)
		assert.Equal(t, "common_name: Another Name", after)
		var req csr.CertificateRequest
		require.NoError(t, yaml.Unmarshal(res.Content, &req))
		assert.Equal(t, "Another Name", req.CommonName)

		// a number, two levels down
		res, err = EditFile(file, data, Set(87, "key", "size"))
		require.NoError(t, err, file)
		_, after = oneLine(t, file, res)
		assert.Equal(t, "  size: 87", after)

		// a value in a list of mappings, behind the dash of its item
		res, err = EditFile(file, data, Set("DE", "names", "0", "C"))
		require.NoError(t, err, file)
		_, after = oneLine(t, file, res)
		assert.Equal(t, "  - C: DE", after)

		// the correction the lint asks for, key by key: three lines, and
		// the library takes the file
		fixed := data
		for _, key := range []string{"C", "L", "O"} {
			lower := strings.ToLower(key)
			lines := strings.Split(string(fixed), "\n")
			for i, line := range lines {
				if m := capitalKey.FindStringSubmatch(line); m != nil && m[1] == key {
					lines[i] = strings.Replace(line, key+":", lower+":", 1)
				}
			}
			fixed = []byte(strings.Join(lines, "\n"))
		}
		report := LintCSRProfileData(file, fixed, CSROptions{})
		require.False(t, report.Refused, file)
		res, err = EditFile(file, fixed, Set("Acme", "names", "0", "o"))
		require.NoError(t, err, file)
		oneLine(t, file, res)
		report = LintCSRProfileData(file, res.Content, CSROptions{})
		assert.Empty(t, report.Findings, file)
		assert.Equal(t, "Acme", report.Request.Names[0].Organization)

		// the comments and the first line are where they were
		assert.True(t, strings.HasPrefix(string(res.Content), "---\n"), file)
		assert.Equal(t, strings.Count(string(data), "#"), strings.Count(string(res.Content), "#"), file)
	}

	// the CA configuration: the expiry of every profile
	data, err := os.ReadFile(trustyCAConfig)
	require.NoError(t, err)
	var cfg authority.Config
	require.NoError(t, yaml.Unmarshal(data, &cfg))
	require.Len(t, cfg.Profiles, 7)
	for name := range cfg.Profiles {
		res, err := EditFile(trustyCAConfig, data, Set("100h", "profiles", name, "expiry"))
		require.NoError(t, err, name)
		_, after := oneLine(t, name, res)
		assert.Equal(t, "    expiry: 100h", after)
		report := LintCAConfigData(trustyCAConfig, res.Content, CAOptions{})
		assert.Empty(t, report.Findings, name)
		p, ok := report.Profile(name)
		require.True(t, ok)
		assert.Equal(t, "100h0m0s", p.Profile.Expiry.TimeDuration().String())
	}
}

const editedProfile = `# a profile
common_name: "Root CA"   # the name
names:
  - c: US
    o: 'Acme'

  # where it is
  - l: WA
san:
  - a.example.com
  - b.example.com # the second
key:
  algo: ECDSA
  size: 384
`

// editText makes edits to the text and returns the result.
func editText(t *testing.T, name, content string, edits ...Edit) *Edited {
	t.Helper()
	e, err := EditFile(name, []byte(content), edits...)
	require.NoError(t, err)
	return e
}

func TestEditInText(t *testing.T) {
	t.Parallel()

	// a value in quotes keeps its comment; the new text is quoted where
	// it has to be
	e := editText(t, "p.yaml", editedProfile, Set("Other: CA", "common_name"))
	_, after := oneLine(t, "quoted", e)
	assert.Equal(t, `common_name: 'Other: CA'   # the name`, after)
	e = editText(t, "p.yaml", editedProfile, Set("Corp", "names", "0", "o"))
	_, after = oneLine(t, "single quotes", e)
	assert.Equal(t, "    o: Corp", after)
	e = editText(t, "p.yaml", editedProfile, Set("0001", "key", "label"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, []int{0, 1}, counts(e))
	assert.Contains(t, string(e.Content), "  size: 384\n  label: \"0001\"\n")

	// a key that is not there is added after the last line of its mapping
	e = editText(t, "p.yaml", editedProfile, Set("Seattle", "names", "0", "l"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, []int{0, 1}, counts(e))
	assert.Contains(t, string(e.Content), "    o: 'Acme'\n    l: Seattle\n\n  # where it is\n")
	e = editText(t, "p.yaml", editedProfile, Set("0102", "serial_number"))
	assert.False(t, e.Rewritten)
	assert.True(t, strings.HasSuffix(string(e.Content), "  size: 384\nserial_number: \"0102\"\n"))
	e = editText(t, "p.yaml", editedProfile, Set(true, "key", "exportable"))
	assert.Contains(t, string(e.Content), "  size: 384\n  exportable: true\n")

	// a key is removed with its line; a mapping in a list with all of it
	e = editText(t, "p.yaml", editedProfile, Remove("names", "0", "o"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, []int{1, 0}, counts(e))
	assert.NotContains(t, string(e.Content), "Acme")
	e = editText(t, "p.yaml", editedProfile, Remove("key"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, []int{3, 0}, counts(e))
	assert.True(t, strings.HasSuffix(string(e.Content), "the second\n"))
	e = editText(t, "p.yaml", editedProfile, Remove("names", "1"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, []int{1, 0}, counts(e))
	assert.NotContains(t, string(e.Content), "l: WA")
	assert.Contains(t, string(e.Content), "# where it is")
	// what is not there is not removed
	e = editText(t, "p.yaml", editedProfile, Remove("names", "0", "ou"), Remove("extensions"), Remove("key", "label", "x"))
	assert.False(t, e.Changed())
	assert.Empty(t, counts(e)[0]+counts(e)[1])

	// a list: an item changed, one added, one removed, all of it new
	e = editText(t, "p.yaml", editedProfile, SetList([]string{"a.example.com", "c.example.com"}, "san"))
	_, after = oneLine(t, "list", e)
	assert.Equal(t, "  - c.example.com # the second", after)
	e = editText(t, "p.yaml", editedProfile, SetList([]string{"a.example.com", "b.example.com", "10.0.0.1", "d.example.com"}, "san"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, []int{0, 2}, counts(e))
	assert.Contains(t, string(e.Content), "  - b.example.com # the second\n  - 10.0.0.1\n  - d.example.com\nkey:\n")
	e = editText(t, "p.yaml", editedProfile, SetList([]string{"z.example.com"}, "san"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, []int{2, 1}, counts(e))
	assert.Contains(t, string(e.Content), "san:\n  - z.example.com\nkey:\n")
	e = editText(t, "p.yaml", editedProfile, SetList(nil, "san"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, []int{3, 0}, counts(e))
	assert.NotContains(t, string(e.Content), "san")
	e = editText(t, "p.yaml", editedProfile, SetList([]string{"1.2.3.4", "true"}, "key", "tags"))
	assert.False(t, e.Rewritten)
	assert.True(t, strings.HasSuffix(string(e.Content), "  size: 384\n  tags:\n    - 1.2.3.4\n    - \"true\"\n"))
	e = editText(t, "p.yaml", editedProfile, SetList([]string{"a.example.com", "b.example.com"}, "san"))
	assert.False(t, e.Changed())

	// several edits, one after the other
	e = editText(t, "p.yaml", editedProfile,
		Set("X", "common_name"), Set(521, "key", "size"), Remove("names", "1"), SetList([]string{"x.example.com"}, "san"))
	assert.False(t, e.Rewritten)
	var req csr.CertificateRequest
	require.NoError(t, csr.DecodeProfile("p.yaml", e.Content, &req))
	assert.Equal(t, "X", req.CommonName)
	assert.Equal(t, 521, req.KeyRequest.Size())
	assert.Len(t, req.Names, 1)
	assert.Equal(t, []string{"x.example.com"}, req.SAN)
	assert.Contains(t, string(e.Content), "# a profile\n")
	assert.Equal(t, editedProfile, string(e.Before))

	// the line ends of the file are kept, and a file without a last one
	crlf := strings.ReplaceAll(editedProfile, "\n", "\r\n")
	e = editText(t, "p.yaml", crlf, Set(256, "key", "size"), Set("x", "key", "label"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, strings.Count(crlf, "\r\n")+1, strings.Count(string(e.Content), "\r\n"))
	assert.NotContains(t, strings.ReplaceAll(string(e.Content), "\r\n", ""), "\n")
	e = editText(t, "p.yaml", strings.TrimSuffix(editedProfile, "\n"), Set(256, "key", "size"))
	assert.True(t, strings.HasSuffix(string(e.Content), "  size: 256"))

	// what the operator types is a text of the file and nothing else
	hostile := "a: b\n\x1b[2J# not a comment"
	e = editText(t, "p.yaml", editedProfile, Set(hostile, "common_name"))
	require.NoError(t, yaml.Unmarshal(e.Content, &req))
	assert.Equal(t, hostile, req.CommonName)
	assert.NotContains(t, string(e.Content), "\x1b")
	assert.Equal(t, strings.Count(editedProfile, "\n"), strings.Count(string(e.Content), "\n"))
}

// counts returns the lines an edit removed and added.
func counts(e *Edited) []int {
	removed, added := Changed(e.Diff)
	return []int{removed, added}
}

func TestEditInTree(t *testing.T) {
	t.Parallel()
	flow := `# the profiles
profiles:
  server:
    # how long
    expiry: 720h
    usages: [signing, server auth] # in brackets
    ca_constraint: {is_ca: false}
  ca:
    expiry: |-
      8760h
    usages:
      - cert sign
`
	for name, edit := range map[string]Edit{
		"an item in brackets":    Set("client auth", "profiles", "server", "usages", "1"),
		"a list in brackets":     SetList([]string{"signing"}, "profiles", "server", "usages"),
		"a key in brackets":      Set(true, "profiles", "server", "ca_constraint", "is_ca"),
		"a text of two lines":    Set("1h", "profiles", "ca", "expiry"),
		"the only item":          Remove("profiles", "ca", "usages", "0"),
		"mappings that are not":  Set("1h", "authority", "issuers", "0", "aia", "crl_expiry"),
		"a key in a new mapping": Set(0, "profiles", "ca", "ca_constraint", "max_path_len"),
	} {
		e := editText(t, "ca.yaml", flow, edit)
		assert.True(t, e.Rewritten, name)
		assert.True(t, e.Changed(), name)
		// the comments and the order are kept
		text := string(e.Content)
		assert.Contains(t, text, "# the profiles", name)
		assert.Contains(t, text, "# how long", name)
		assert.Less(t, strings.Index(text, "server:"), strings.Index(text, "ca:"), name)
		assert.Less(t, strings.Index(text, "expiry:"), strings.Index(text, "usages:"), name)
		var cfg authority.Config
		require.NoError(t, yaml.Unmarshal(e.Content, &cfg), name)
	}
	e := editText(t, "ca.yaml", flow, Set("client auth", "profiles", "server", "usages", "1"))
	assert.Contains(t, string(e.Content), "usages: [signing, client auth] # in brackets")
	e = editText(t, "ca.yaml", flow, Set("1h", "authority", "issuers", "0", "aia", "crl_expiry"), Set("two", "authority", "issuers", "1", "label"))
	assert.True(t, strings.HasSuffix(string(e.Content), "authority:\n  issuers:\n    - aia:\n        crl_expiry: 1h\n    - label: two\n"), string(e.Content))
	e = editText(t, "ca.yaml", flow, Set(0, "profiles", "ca", "ca_constraint", "max_path_len"))
	assert.Contains(t, string(e.Content), "    ca_constraint:\n      max_path_len: 0\n")

	// an empty file, and a key without a value
	e = editText(t, "p.yaml", "", Set("x", "common_name"), Set("ECDSA", "key", "algo"))
	assert.Equal(t, "common_name: x\nkey:\n  algo: ECDSA\n", string(e.Content))
	e = editText(t, "p.yaml", "common_name: x\nkey:\n", Set(256, "key", "size"))
	assert.Equal(t, "common_name: x\nkey:\n  size: 256\n", string(e.Content))
	e = editText(t, "p.yaml", "# nothing yet\n", SetList([]string{"a"}, "san"))
	assert.Contains(t, string(e.Content), "san:\n  - a\n")

	// a value that is taken from another place of the file
	aliased := "base: &b\n  expiry: 1h\nprofiles:\n  p: *b\n"
	_, err := EditFile("ca.yaml", []byte(aliased), Set("2h", "profiles", "p", "expiry"))
	require.ErrorIs(t, err, ErrEdit)
	assert.Contains(t, err.Error(), "an alias")
	// the anchor itself is changed in the tree, for both
	e = editText(t, "ca.yaml", aliased, Remove("profiles"))
	assert.Equal(t, "base: &b\n  expiry: 1h\n", string(e.Content))
}

func TestEditJSON(t *testing.T) {
	t.Parallel()
	content := `{
    "common_name": "Root CA",
    "names": [
        {
            "c": "US"
        }
    ],
    "san": [],
    "key": {
        "algo": "ECDSA",
        "size": 384
    }
}
`
	e := editText(t, "p.json", content, Set("Other \"CA\"", "common_name"))
	assert.True(t, e.Rewritten)
	assert.Equal(t, []int{1, 1}, counts(e), "the layout of the file is the one it had:\n%s", e.Content)
	assert.Contains(t, string(e.Content), `    "common_name": "Other \"CA\"",`)

	e = editText(t, "p.json", content,
		Set(521, "key", "size"), Set(true, "key", "exportable"), Set("Acme", "names", "0", "o"),
		SetList([]string{"a.example.com"}, "san"), Remove("names", "0", "c"), Set("WA", "names", "1", "l"))
	var req csr.CertificateRequest
	require.NoError(t, csr.DecodeProfile("p.json", []byte(strings.Replace(string(e.Content), `"exportable": true`, `"label": "x"`, 1)), &req))
	assert.Equal(t, 521, req.KeyRequest.Size())
	assert.Equal(t, []string{"a.example.com"}, req.SAN)
	require.Len(t, req.Names, 2)
	assert.Equal(t, "Acme", req.Names[0].Organization)
	assert.Empty(t, req.Names[0].Country)
	assert.Equal(t, "WA", req.Names[1].Locality)
	// the order of the keys is the one of the file
	text := string(e.Content)
	assert.Less(t, strings.Index(text, "common_name"), strings.Index(text, `"names"`))
	assert.Less(t, strings.Index(text, `"san"`), strings.Index(text, `"key"`))
	assert.Less(t, strings.Index(text, `"size"`), strings.Index(text, `"exportable"`))

	// other values of JSON stay what they are
	e = editText(t, "p.json", `{"a": null, "b": 1.5, "c": false, "d": [], "e": {}, "f": 12345678901234567890}`, Set("x", "g"))
	assert.Equal(t, "{\n  \"a\": null,\n  \"b\": 1.5,\n  \"c\": false,\n  \"d\": [],\n  \"e\": {},\n  \"f\": 12345678901234567890,\n  \"g\": \"x\"\n}\n", string(e.Content))
	// an empty file
	e = editText(t, "p.json", "", Set("x", "common_name"))
	assert.Equal(t, "{\n  \"common_name\": \"x\"\n}\n", string(e.Content))
	e = editText(t, "p.json", `{"a": 1}`, Remove("a"))
	assert.Equal(t, "{}\n", string(e.Content))

	_, err := EditFile("p.json", []byte("{"), Set("x", "a"))
	require.Error(t, err)
}

func TestEditRefused(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]Edit{
		"no path":                 Set("x"),
		"a value of another type": Set(1.5, "key", "size"),
		"a list as a value":       Set([]string{"a"}, "san"),
		"below a text":            Set("x", "common_name", "first"),
		"below a number":          Set("x", "key", "size", "bits"),
		"an item far away":        Set("x", "san", "5"),
		"an item with a name":     Set("x", "san", "first"),
		"an item with a sign":     Set("x", "san", "-1"),
		"an item written oddly":   Set("x", "san", "01"),
		"a list far away":         SetList([]string{"a"}, "names", "7", "tags"),
	} {
		_, err := EditFile("p.yaml", []byte(editedProfile), edit)
		require.ErrorIs(t, err, ErrEdit, name)
		_, err = EditFile("p.json", []byte(`{"common_name": "x", "san": ["a", "b"], "key": {"size": 1}, "names": []}`), edit)
		require.ErrorIs(t, err, ErrEdit, name)
	}
	// a file that is no YAML
	_, err := EditFile("p.yaml", []byte("a: [\n"), Set("x", "a"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "p.yaml cannot be changed")
	// keys that are no texts
	_, err = EditFile("p.yaml", []byte("1: a\n2: b\n"), Set("x", "a", "b"))
	require.Error(t, err)
}

func TestEditSave(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := write(t, dir, "p.yaml", editedProfile, 0o644)

	e := editText(t, path, editedProfile, Set("X", "common_name"))
	require.NoError(t, e.Save())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, string(e.Content), string(data))
	backup, err := os.ReadFile(path + BackupSuffix)
	require.NoError(t, err)
	assert.Equal(t, editedProfile, string(backup))
	stat, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), stat.Mode().Perm(), "the mode of the file that was there")
	left, err := filepath.Glob(filepath.Join(dir, ".*"))
	require.NoError(t, err)
	assert.Empty(t, left, "no temporary file is left")

	// the file is not the one that was changed
	err = e.Save()
	require.ErrorIs(t, err, ErrChanged)
	data, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, string(e.Content), string(data))

	// a second change keeps the one before as the copy
	next := editText(t, path, string(data), Set(256, "key", "size"))
	require.NoError(t, next.Save())
	backup, err = os.ReadFile(path + BackupSuffix)
	require.NoError(t, err)
	assert.Equal(t, string(e.Content), string(backup))

	// a file that is gone
	require.NoError(t, os.Remove(path))
	err = next.Save()
	require.ErrorIs(t, err, ErrChanged)
	assert.Contains(t, err.Error(), "is gone")
	_, err = os.Stat(path)
	require.ErrorIs(t, err, os.ErrNotExist)

	// a new file has the mode of a configuration; one that appeared is kept
	fresh := filepath.Join(dir, "new.yaml")
	made := editText(t, fresh, "", Set("x", "common_name"))
	made.New = true
	require.NoError(t, made.Save())
	stat, err = os.Stat(fresh)
	require.NoError(t, err)
	assert.Equal(t, FileMode, stat.Mode().Perm())
	_, err = os.Stat(fresh + BackupSuffix)
	require.ErrorIs(t, err, os.ErrNotExist)
	err = made.Save()
	require.ErrorIs(t, err, ErrChanged)

	// a content that an editor made
	typed := NewContent(fresh, made.Content, []byte("common_name: y\n"))
	assert.True(t, typed.Changed())
	assert.Equal(t, []int{1, 1}, counts(typed))
	assert.False(t, typed.Rewritten)
	require.NoError(t, typed.Save())
	data, err = os.ReadFile(fresh)
	require.NoError(t, err)
	assert.Equal(t, "common_name: y\n", string(data))
	assert.False(t, NewContent(fresh, data, data).Changed())

	// a folder that is not there, and something that is no file
	lost := editText(t, filepath.Join(dir, "none", "p.yaml"), "", Set("x", "common_name"))
	lost.New = true
	err = lost.Save()
	require.ErrorContains(t, err, "the folder of")
	require.NotErrorIs(t, err, ErrChanged)
	folder := editText(t, dir, "", Set("x", "common_name"))
	folder.New = true
	require.ErrorIs(t, folder.Save(), ErrNotRegular)
}

// TestEditSaveOfNothing: an empty content does not say whether its file
// was empty or missing. An edit says it (New), and a save tells the two
// apart: a file that appeared is not replaced, also an empty one, and a
// file that is gone is not made again, also one that was empty.
func TestEditSaveOfNothing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const profile = "common_name: x\n"

	// the file was not there, and an empty one is there now
	path := filepath.Join(dir, "appeared.yaml")
	made := editText(t, path, "", Set("x", "common_name"))
	made.New = true
	write(t, dir, "appeared.yaml", "", 0o644)
	err := made.Save()
	require.ErrorIs(t, err, ErrChanged)
	assert.Contains(t, err.Error(), "was not there")
	assert.Empty(t, content(t, path), "the file of another is as it was")
	assert.Equal(t, os.FileMode(0o644), mode(t, path))
	_, err = os.Stat(path + BackupSuffix)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.Empty(t, hidden(t, dir))

	// so is one with the content that is to be written
	require.NoError(t, os.WriteFile(path, []byte(profile), 0o644))
	require.ErrorIs(t, made.Save(), ErrChanged)
	require.NoError(t, os.Remove(path))
	require.NoError(t, made.Save())
	assert.Equal(t, profile, content(t, path))
	assert.Equal(t, FileMode, mode(t, path))

	// the same for the content an editor made
	typed := NewContent(filepath.Join(dir, "typed.yaml"), nil, []byte(profile))
	typed.New = true
	write(t, dir, "typed.yaml", "", 0o600)
	require.ErrorIs(t, typed.Save(), ErrChanged)
	assert.Empty(t, content(t, typed.Path))

	// the file was there and empty, and is gone: it is not made again
	path = write(t, dir, "empty.yaml", "", 0o640)
	empty := editText(t, path, "", Set("x", "common_name"))
	require.NoError(t, os.Remove(path))
	err = empty.Save()
	require.ErrorIs(t, err, ErrChanged)
	assert.Contains(t, err.Error(), "is gone")
	_, err = os.Stat(path)
	require.ErrorIs(t, err, os.ErrNotExist)

	// an empty file that is still there is changed as any other, and kept
	write(t, dir, "empty.yaml", "", 0o640)
	require.NoError(t, empty.Save())
	assert.Equal(t, profile, content(t, path))
	assert.Equal(t, os.FileMode(0o640), mode(t, path), "the mode of the file that was there")
	assert.Empty(t, content(t, path+BackupSuffix))
	assert.Empty(t, hidden(t, dir))
}

// TestEditNearBrackets changes the text next to a list or a mapping in
// brackets: such a value ends on its line, or the file is written from
// its tree.
func TestEditNearBrackets(t *testing.T) {
	t.Parallel()
	content := `profiles:
  server:
    expiry: 720h
    usages: [signing, server auth] # in brackets
  ca:
    expiry: 8760h
    ca_constraint: {is_ca: true}
  wide:
    expiry: 1h
    usages: [signing,
      server auth]
`
	// a key after a value in brackets that ends on its line
	e := editText(t, "ca.yaml", content, Set("30m", "profiles", "server", "backdate"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, []int{0, 1}, counts(e))
	assert.Contains(t, string(e.Content), "] # in brackets\n    backdate: 30m\n  ca:\n")
	e = editText(t, "ca.yaml", content, Set("ROOT", "profiles", "ca", "issuer_label"))
	assert.False(t, e.Rewritten)
	assert.Contains(t, string(e.Content), "{is_ca: true}\n    issuer_label: ROOT\n  wide:\n")

	// such a value is removed with its line
	e = editText(t, "ca.yaml", content, Remove("profiles", "server", "usages"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, []int{1, 0}, counts(e))
	e = editText(t, "ca.yaml", content, Remove("profiles", "ca"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, []int{3, 0}, counts(e))

	// brackets over two lines: the text does not say where the value ends
	for name, edit := range map[string]Edit{
		"a key after it": Set("30m", "profiles", "wide", "backdate"),
		"the value":      Remove("profiles", "wide", "usages"),
		"what holds it":  Remove("profiles", "wide"),
	} {
		e := editText(t, "ca.yaml", content, edit)
		assert.True(t, e.Rewritten, name)
		var cfg authority.Config
		require.NoError(t, yaml.Unmarshal(e.Content, &cfg), name)
	}

	// a key that is written twice is not changed in the text
	twice := "a: 1\nb: 2\na: 3\n"
	_, err := EditFile("p.yaml", []byte(twice), Set(4, "a"))
	require.Error(t, err, "the decoder of YAML refuses the file")

	// the first key of a mapping in a list has the dash of its item: the
	// line stays, the file is written from its tree
	e = editText(t, "p.yaml", editedProfile, Remove("names", "0", "c"))
	assert.True(t, e.Rewritten)
	assert.Contains(t, string(e.Content), "  - o: 'Acme'\n")
	assert.Contains(t, string(e.Content), "# where it is")
	// and so does the only item of a list, and the only key of a mapping
	e = editText(t, "p.yaml", editedProfile, Remove("names", "1", "l"))
	assert.True(t, e.Rewritten)
	e = editText(t, "p.yaml", "common_name: x\nsan:\n  - a\n", Remove("san", "0"))
	assert.True(t, e.Rewritten)
	assert.Equal(t, "common_name: x\nsan: []\n", string(e.Content))

	// a list with an item that is no text is set in the tree
	e = editText(t, "p.yaml", "san:\n  - a\n  - {b: c}\n", SetList([]string{"a", "b"}, "san"))
	assert.True(t, e.Rewritten)
	assert.Equal(t, "san:\n  - a\n  - b\n", string(e.Content))
	// an item that is a number becomes the text
	e = editText(t, "p.yaml", "san:\n  - a\n  - 10\n", SetList([]string{"a", "10"}, "san"))
	assert.False(t, e.Rewritten)
	assert.Equal(t, "san:\n  - a\n  - \"10\"\n", string(e.Content))
	// a text that needs more than one line
	e = editText(t, "p.yaml", "san:\n  - a\n", SetList([]string{strings.Repeat("long ", 40)}, "san"))
	var req csr.CertificateRequest
	require.NoError(t, yaml.Unmarshal(e.Content, &req))
	assert.Equal(t, []string{strings.Repeat("long ", 40)}, req.SAN)
}

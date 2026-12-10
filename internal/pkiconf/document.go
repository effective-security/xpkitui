package pkiconf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"go.yaml.in/yaml/v3"

	"github.com/effective-security/xpkitui/internal/filekind"
)

const (
	// MaxFile is the largest file that is checked.
	MaxFile = filekind.MaxRead

	// jsonExt is the end of the name of a file the library reads as JSON.
	// Every other file is read as YAML.
	jsonExt = ".json"

	// maxDepth is how deep a tree is walked. No file of the library is
	// deeper; one that is refers to itself.
	maxDepth = 64

	// The short tags of YAML the tree of a JSON file gets.
	tagString = "!!str"
	tagInt    = "!!int"
	tagFloat  = "!!float"
	tagBool   = "!!bool"
	tagNull   = "!!null"
	tagMap    = "!!map"
	tagSeq    = "!!seq"
	tagMerge  = "!!merge"

	jsonTrue  = "true"
	jsonFalse = "false"
	jsonNull  = "null"
)

var (
	// ErrOutside is the cause when a symbolic link leads from a file name
	// of a folder to a place outside the folder (ReadFileIn).
	ErrOutside = errors.New("a symbolic link leads out of the folder")
	// ErrTooLarge is the cause when a file is larger than MaxFile.
	ErrTooLarge = errors.New("file is too large for a configuration")

	// ErrNotRegular is the cause when a path is not a regular file.
	ErrNotRegular = errors.New("not a regular file")
)

// yamlLine finds the line in the text of an error of the YAML decoder.
var yamlLine = regexp.MustCompile(`line (\d+):`)

// ReadFile reads a file that is to be checked: a regular file of at most
// MaxFile bytes. A device or a pipe is not opened.
func ReadFile(path string) ([]byte, error) {
	return readFile(path, func() (fs.FileInfo, error) {
		return os.Stat(path)
	}, func() (*os.File, error) {
		return os.Open(path)
	})
}

// ReadFileIn is ReadFile for the file name of a folder that nothing
// outside the folder is read for: the name is a path in the folder, and
// a symbolic link on it leads to a file of the folder. One that leads out
// of it, or that is absolute, is not followed: the error has the cause
// ErrOutside. The check and the read are one (os.Root), so a link that
// is changed meanwhile does not get past it.
func ReadFileIn(root *os.Root, name string) ([]byte, error) {
	shown := filepath.Join(root.Name(), name)
	data, err := readFile(shown, func() (fs.FileInfo, error) {
		return root.Stat(name)
	}, func() (*os.File, error) {
		return root.Open(name)
	})
	if err != nil && leavesRoot(root, name, err) {
		return nil, errors.Wrapf(ErrOutside, "%s", shown)
	}
	return data, err
}

// leavesRoot reports whether a folder refused a name because of a link:
// the error is not about a file that is missing or may not be read, and
// the path has a symbolic link on it.
func leavesRoot(root *os.Root, name string, err error) bool {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) ||
		errors.Is(err, ErrNotRegular) || errors.Is(err, ErrTooLarge) {
		return false
	}
	prefix := ""
	for part := range strings.SplitSeq(filepath.ToSlash(filepath.Clean(name)), "/") {
		prefix = filepath.Join(prefix, part)
		stat, err := root.Lstat(prefix)
		if err != nil {
			return false
		}
		if stat.Mode()&fs.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

// readFile reads a file with the rules of ReadFile. shown is its path for
// an error.
func readFile(shown string, stat func() (fs.FileInfo, error), open func() (*os.File, error)) ([]byte, error) {
	info, err := stat()
	if err != nil {
		return nil, errors.Wrapf(err, "read %s", shown)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.Wrapf(ErrNotRegular, "%s", shown)
	}
	f, err := open()
	if err != nil {
		return nil, errors.Wrapf(err, "read %s", shown)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err != nil {
		return nil, errors.Wrapf(err, "read %s", shown)
	}
	if len(data) > MaxFile {
		return nil, errors.Wrapf(ErrTooLarge, "%s", shown)
	}
	return data, nil
}

// IsJSON reports whether the library reads a file with this name as JSON.
// It decides by the end of the name, for every kind of file.
func IsJSON(path string) bool {
	return strings.HasSuffix(path, jsonExt)
}

// document is a file as a tree with the line of every key.
type document struct {
	// path is the path of the file, for the findings.
	path string
	// data is the content.
	data []byte
	// json says that the library reads the file as JSON.
	json bool
	// root is the value of the file; nil when the file has none.
	root *yaml.Node
}

// parse reads data as the tree of a YAML or a JSON file. A file that is
// neither gives a finding and a document without a root.
func parse(path string, data []byte) (*document, Findings) {
	doc := &document{
		path: path,
		data: data,
		json: IsJSON(path),
	}
	if doc.json {
		root, err := jsonTree(data)
		if err != nil {
			return doc, Findings{doc.syntax(err)}
		}
		doc.root = root
		return doc, nil
	}

	var top yaml.Node
	if err := yaml.Unmarshal(data, &top); err != nil {
		return doc, Findings{doc.syntax(err)}
	}
	if top.Kind == yaml.DocumentNode && len(top.Content) > 0 {
		doc.root = top.Content[0]
	}
	return doc, nil
}

// syntax is the finding of a file that is not YAML or JSON.
func (d *document) syntax(err error) Finding {
	format := "YAML"
	if d.json {
		format = "JSON"
	}
	return Finding{
		Severity: Error,
		Rule:     RuleSyntax,
		File:     d.path,
		Line:     d.errorLine(err),
		Message:  fmt.Sprintf("not valid %s: %s", format, errorText(err)),
	}
}

// finding returns a finding about the file at the line of a node; a nil
// node is the file as a whole.
func (d *document) finding(s Severity, rule Rule, at *yaml.Node, message, suggestion string) Finding {
	f := Finding{
		Severity:   s,
		Rule:       rule,
		File:       d.path,
		Message:    message,
		Suggestion: suggestion,
	}
	if at != nil {
		f.Line = at.Line
	}
	return f
}

// errorLine returns the line an error of a decoder is about, or 0.
func (d *document) errorLine(err error) int {
	var (
		syntax *json.SyntaxError
		typed  *json.UnmarshalTypeError
		at     *positionError
	)
	switch {
	case errors.As(err, &at):
		return at.line
	case errors.As(err, &syntax):
		return lineAt(d.data, syntax.Offset)
	case errors.As(err, &typed):
		return lineAt(d.data, typed.Offset)
	}
	if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return n
		}
	}
	return 0
}

// errorText returns the text of an error of a decoder on one line,
// without the prefix of its package.
func errorText(err error) string {
	text := err.Error()
	for _, prefix := range []string{"yaml: ", "json: ", "unmarshal errors:"} {
		text = strings.TrimPrefix(text, prefix)
	}
	var parts []string
	for line := range strings.SplitSeq(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			parts = append(parts, line)
		}
	}
	return strings.Join(parts, "; ")
}

// lineAt returns the line of the byte at offset, from 1.
func lineAt(data []byte, offset int64) int {
	if offset < 0 {
		return 0
	}
	offset = min(offset, int64(len(data)))
	return 1 + bytes.Count(data[:offset], []byte{'\n'})
}

// positionError is an error of the JSON reader with its line.
type positionError struct {
	line int
	err  error
}

// Error returns the text of the error.
func (e *positionError) Error() string {
	return e.err.Error()
}

// Unwrap returns the error the line is of.
func (e *positionError) Unwrap() error {
	return e.err
}

// jsonTree reads a JSON value as a tree of YAML nodes with the line of
// every key and value, so that one walk serves both formats. The decoder
// of the library decides what is JSON: the tree is made of its tokens.
func jsonTree(data []byte) (*yaml.Node, error) {
	r := &jsonReader{
		dec:  json.NewDecoder(bytes.NewReader(data)),
		data: data,
	}
	r.dec.UseNumber()
	root, err := r.value(0)
	if errors.Is(err, io.EOF) {
		// no value at all
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := r.dec.Token(); !errors.Is(err, io.EOF) {
		return nil, &positionError{
			line: lineAt(data, r.dec.InputOffset()),
			err:  errors.New("unexpected data after the value"),
		}
	}
	return root, nil
}

type jsonReader struct {
	dec  *json.Decoder
	data []byte
}

// line returns the line of the token that was read last. A token of JSON
// is on one line, so the line of its last byte is its line.
func (r *jsonReader) line() int {
	return lineAt(r.data, r.dec.InputOffset()-1)
}

// fail gives an error of the decoder the line it stopped at, when the
// error does not have one.
func (r *jsonReader) fail(err error) error {
	var syntax *json.SyntaxError
	if errors.Is(err, io.EOF) || errors.As(err, &syntax) {
		return err
	}
	return &positionError{
		line: lineAt(r.data, r.dec.InputOffset()),
		err:  err,
	}
}

func (r *jsonReader) value(depth int) (*yaml.Node, error) {
	tok, err := r.dec.Token()
	if err != nil {
		return nil, r.fail(err)
	}
	node := &yaml.Node{
		Kind: yaml.ScalarNode,
		Line: r.line(),
	}
	switch v := tok.(type) {
	case json.Delim:
		if depth >= maxDepth {
			return nil, &positionError{
				line: node.Line,
				err:  errors.New("nested too deeply"),
			}
		}
		switch v {
		case '{':
			node.Kind, node.Tag = yaml.MappingNode, tagMap
			for r.dec.More() {
				key, err := r.value(depth + 1)
				if err != nil {
					return nil, err
				}
				value, err := r.value(depth + 1)
				if err != nil {
					return nil, err
				}
				node.Content = append(node.Content, key, value)
			}
		case '[':
			node.Kind, node.Tag = yaml.SequenceNode, tagSeq
			for r.dec.More() {
				item, err := r.value(depth + 1)
				if err != nil {
					return nil, err
				}
				node.Content = append(node.Content, item)
			}
		default:
			// the decoder gives a closing delimiter only where one fits
			return nil, &positionError{
				line: node.Line,
				err:  errors.Errorf("unexpected %q", rune(v)),
			}
		}
		// the closing delimiter
		if _, err := r.dec.Token(); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, r.fail(err)
		}
	case string:
		node.Tag, node.Value = tagString, v
	case json.Number:
		node.Tag, node.Value = tagInt, v.String()
		if strings.ContainsAny(node.Value, ".eE") {
			node.Tag = tagFloat
		}
	case bool:
		node.Tag, node.Value = tagBool, jsonFalse
		if v {
			node.Value = jsonTrue
		}
	case nil:
		node.Tag, node.Value = tagNull, jsonNull
	}
	return node, nil
}

// resolve returns the node an alias stands for, and the node itself when
// it is no alias.
func resolve(n *yaml.Node) *yaml.Node {
	for range maxDepth {
		if n == nil || n.Kind != yaml.AliasNode {
			return n
		}
		n = n.Alias
	}
	return nil
}

// entry is a key of a mapping with its value.
type entry struct {
	key   *yaml.Node
	value *yaml.Node
}

// entries returns the keys of a mapping with their values, in the order of
// the file. The keys of a mapping that is merged in ("<<") follow, without
// the ones the mapping sets itself, as the decoder of YAML takes them.
func entries(n *yaml.Node) []entry {
	return entriesAt(n, 0)
}

func entriesAt(n *yaml.Node, depth int) []entry {
	n = resolve(n)
	if n == nil || n.Kind != yaml.MappingNode || depth > maxDepth {
		return nil
	}
	var own, merged []entry
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], resolve(n.Content[i+1])
		if key.Kind == yaml.ScalarNode && key.ShortTag() == tagMerge {
			if value == nil {
				continue
			}
			if value.Kind == yaml.SequenceNode {
				for _, item := range value.Content {
					merged = append(merged, entriesAt(item, depth+1)...)
				}
				continue
			}
			merged = append(merged, entriesAt(value, depth+1)...)
			continue
		}
		own = append(own, entry{
			key:   key,
			value: value,
		})
	}
	for _, e := range merged {
		if !hasKey(own, e.key.Value) {
			own = append(own, e)
		}
	}
	return own
}

func hasKey(list []entry, name string) bool {
	for _, e := range list {
		if e.key.Value == name {
			return true
		}
	}
	return false
}

// key returns the node of a key of the top-level mapping, as the library
// finds it: by its exact name in YAML, without regard to case in JSON,
// where an exact name wins and the last of several counts. It returns nil
// for a key the file does not have.
func (d *document) key(names fieldNames) *yaml.Node {
	return d.keyOf(d.root, names)
}

// keyOf is key for the mapping n.
func (d *document) keyOf(n *yaml.Node, names fieldNames) *yaml.Node {
	name := names.yaml
	if d.json {
		name = names.json
	}
	var found *yaml.Node
	for _, e := range entries(n) {
		switch {
		case e.key.Value == name:
			found = e.key
		case d.json && strings.EqualFold(e.key.Value, name) && (found == nil || found.Value != name):
			found = e.key
		}
	}
	return found
}

// value returns the value of a key of the mapping n, or nil.
func (d *document) valueOf(n *yaml.Node, names fieldNames) *yaml.Node {
	key := d.keyOf(n, names)
	if key == nil {
		return nil
	}
	for _, e := range entries(n) {
		if e.key == key {
			return e.value
		}
	}
	return nil
}

// fieldNames are the names of one field in the two formats.
type fieldNames struct {
	yaml string
	json string
}

// nearest returns the known name a key was most likely meant to be, or "".
// A key that differs only by case or by its underscores is that name, as
// "C" is "c" and "TokenSerial" is "token_serial"; otherwise a name that is
// one or two changes away.
func nearest(key string, known []string) string {
	plain := normalize(key)
	for _, name := range known {
		if normalize(name) == plain {
			return name
		}
	}
	const (
		// a short key is close to everything
		minLength   = 4
		maxDistance = 2
	)
	if len(plain) < minLength {
		return ""
	}
	best, bestDistance := "", maxDistance+1
	for _, name := range known {
		if d := distance(plain, normalize(name)); d < bestDistance {
			best, bestDistance = name, d
		}
	}
	return best
}

// normalize returns a key in small letters without what separates words.
func normalize(key string) string {
	return strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(key))
}

// distance returns the number of single characters to insert, remove or
// replace to make b of a.
func distance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	row := make([]int, len(rb)+1)
	for j := range row {
		row[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		prev := row[0]
		row[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			next := min(row[j]+1, row[j-1]+1, prev+cost)
			prev, row[j] = row[j], next
		}
	}
	return row[len(rb)]
}

// quoteList returns names as a list for a message, sorted.
func quoteList(names []string) string {
	return strings.Join(slices.Sorted(slices.Values(names)), ", ")
}

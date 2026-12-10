package pkiconf

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"go.yaml.in/yaml/v3"
)

// EditOp is what an Edit does with the value at its path.
type EditOp int

// The operations of an Edit.
const (
	// EditSet gives a key a scalar value. A key that is not there is
	// added, with what is above it: a list where the path goes on with
	// "0", a mapping otherwise.
	EditSet EditOp = iota
	// EditRemove takes a key or an item of a list away, with everything
	// below it.
	EditRemove
	// EditList gives a key a list of texts. An empty list takes the key
	// away.
	EditList
)

// Edit is one change of a YAML or a JSON file: of the value at a path.
type Edit struct {
	// Path are the keys from the top of the file to the value, a list
	// item by its number from 0: "key", "algo"; "names", "0", "o";
	// "profiles", "server", "expiry".
	Path []string
	// Op is what is done there.
	Op EditOp
	// Value is the value of EditSet: a string, an int or a bool.
	Value any
	// List are the items of EditList.
	List []string
}

// Set returns the Edit that gives the key at path the value: a string, an
// int or a bool.
func Set(value any, path ...string) Edit {
	return Edit{
		Path:  path,
		Op:    EditSet,
		Value: value,
	}
}

// SetList returns the Edit that gives the key at path a list of texts.
func SetList(items []string, path ...string) Edit {
	return Edit{
		Path: path,
		Op:   EditList,
		List: items,
	}
}

// Remove returns the Edit that takes the key or the list item at path
// away.
func Remove(path ...string) Edit {
	return Edit{
		Path: path,
		Op:   EditRemove,
	}
}

// ErrEdit is the cause when an Edit cannot be made: it has no path, a
// value of a type a file does not have, or a path through something that
// is no mapping and no list.
var ErrEdit = errors.New("the change cannot be made")

// Edited is a file with changes that are not written yet.
type Edited struct {
	// Path is the file.
	Path string
	// Before is the content the changes were made to, and Content the
	// result.
	Before  []byte
	Content []byte
	// Diff are the lines of the two.
	Diff []DiffLine
	// Rewritten says that the file was written from its structure,
	// because a change could not be made in its text: the values and
	// the order of the keys are kept, and the comments of a YAML file,
	// but not its layout. The diff shows what that changes.
	Rewritten bool
	// New says that the file was not there when the content was made:
	// Save creates it, and a file that is there by then is not the one
	// that was changed, whatever it has, also nothing. Without New the
	// file was there, and Save does not create it again when it is gone.
	// The caller sets it: an empty content does not say whether a file
	// was empty or missing.
	New bool
	// mode is the mode the file is written with.
	mode fs.FileMode
}

// NewContent returns a file with a new content that is not written yet:
// what an editor made of it. Save writes it as it writes the result of
// EditFile. For a file that is not there yet the caller sets New.
func NewContent(path string, before, content []byte) *Edited {
	return &Edited{
		Path:    path,
		Before:  before,
		Content: content,
		Diff:    Diff(before, content),
		mode:    FileMode,
	}
}

// Changed reports whether the content is another than before.
func (e *Edited) Changed() bool {
	return !bytes.Equal(e.Before, e.Content)
}

// EditFile makes the edits to data, the content of the YAML or JSON file
// with the name path, one after the other, and writes nothing.
//
// A change of a YAML file is made in its text where that is possible: the
// line of the value changes, or a line is added or removed, and every
// other line stays as it is, with the comments, the order and the empty
// lines. Where it is not possible, and for JSON, the file is written from
// its tree, which keeps the order and the comments (Edited.Rewritten).
// Either way the result is taken only when it reads back as the values
// before with the change, and nothing else.
func EditFile(path string, data []byte, edits ...Edit) (*Edited, error) {
	out := &Edited{
		Path:    path,
		Before:  data,
		Content: data,
		mode:    FileMode,
	}
	isJSON := IsJSON(path)
	for _, edit := range edits {
		if err := edit.validate(); err != nil {
			return nil, err
		}
		before, err := valueOf(out.Content, isJSON)
		if err != nil {
			return nil, errors.WithMessagef(err, "%s cannot be changed", path)
		}
		want, err := edit.applyTo(before)
		if err != nil {
			return nil, err
		}
		if sameValue(before, want, isJSON) {
			// nothing to change: the file stays as it is
			continue
		}
		reads := func(content []byte) bool {
			got, err := valueOf(content, isJSON)
			return err == nil && sameValue(got, want, isJSON)
		}

		if !isJSON {
			if content, ok := edit.inText(path, out.Content); ok && reads(content) {
				out.Content = content
				continue
			}
		}
		content, err := edit.inTree(path, out.Content, isJSON)
		if err != nil {
			return nil, err
		}
		if !reads(content) {
			return nil, errors.Wrapf(ErrEdit, "%s: the file does not read back as it was changed", edit.name())
		}
		out.Content = content
		out.Rewritten = true
	}
	out.Diff = Diff(out.Before, out.Content)
	return out, nil
}

// Save writes the content to the file, through a file next to it. The
// file must still be the one that was changed: with another content, or
// gone, the error is ErrChanged and nothing is written. A file that is
// replaced is kept with the ending ".bak", and the new one has its mode.
//
// A file that was not there (New) is created with FileMode, and never in
// the place of another: one that has appeared, with any content or none,
// is ErrChanged, and one that appears while the file is written is
// ErrFileExists.
func (e *Edited) Save() error {
	current, err := ReadFile(e.Path)
	exists := !e.New
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if !e.New {
			return errors.Wrapf(ErrChanged, "%s is gone", e.Path)
		}
	case err != nil:
		return err
	case e.New:
		return errors.Wrapf(ErrChanged, "%s was not there, and is now", e.Path)
	case !bytes.Equal(current, e.Before):
		return errors.Wrapf(ErrChanged, "%s", e.Path)
	}
	mode := e.mode
	if exists {
		stat, err := os.Stat(e.Path)
		if err != nil {
			return errors.Wrapf(err, "look at %s", e.Path)
		}
		mode = stat.Mode().Perm()
	}
	if stat, err := os.Stat(filepath.Dir(e.Path)); err != nil || !stat.IsDir() {
		return errors.Errorf("the folder of %s is not there", e.Path)
	}
	return writeFileMode(e.Path, e.Content, exists, mode)
}

// name is the path of an edit for a message.
func (e Edit) name() string {
	return strings.Join(e.Path, ".")
}

func (e Edit) validate() error {
	if len(e.Path) == 0 {
		return errors.Wrap(ErrEdit, "no path")
	}
	if e.Op == EditSet {
		switch e.Value.(type) {
		case string, int, bool:
		default:
			return errors.Wrapf(ErrEdit, "%s: a value is a text, a number or true and false", e.name())
		}
	}
	return nil
}

// valueOf decodes a file into maps, lists and scalars.
func valueOf(data []byte, isJSON bool) (any, error) {
	var v any
	if isJSON {
		if len(bytes.TrimSpace(data)) == 0 {
			return nil, nil
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return nil, errors.WithStack(err)
		}
		return v, nil
	}
	if err := yaml.Unmarshal(data, &v); err != nil {
		return nil, errors.WithStack(err)
	}
	return v, nil
}

// sameValue compares two decoded files. The numbers of JSON are compared
// as they are written.
func sameValue(a, b any, isJSON bool) bool {
	if !isJSON {
		return reflect.DeepEqual(a, b)
	}
	first, err := json.Marshal(a)
	if err != nil {
		return false
	}
	second, err := json.Marshal(b)
	return err == nil && bytes.Equal(first, second)
}

// index returns the number of a list item a path element names.
func index(element string, length int) (int, bool) {
	i, err := strconv.Atoi(element)
	if err != nil || i < 0 || i > length || strconv.Itoa(i) != element {
		return 0, false
	}
	return i, true
}

// applyTo returns the decoded file with the edit made: what the changed
// file has to read back as. The value is not changed.
func (e Edit) applyTo(root any) (any, error) {
	return e.change(root, e.Path)
}

func (e Edit) change(node any, path []string) (any, error) {
	if len(path) == 0 {
		switch e.Op {
		case EditList:
			items := make([]any, len(e.List))
			for i, item := range e.List {
				items[i] = item
			}
			return items, nil
		default:
			return e.Value, nil
		}
	}
	last := len(path) == 1
	gone := last && (e.Op == EditRemove || (e.Op == EditList && len(e.List) == 0))

	switch v := node.(type) {
	case nil:
		if gone {
			return nil, nil
		}
		child, err := e.change(nil, path[1:])
		if err != nil {
			return nil, err
		}
		if path[0] == firstItem {
			return []any{child}, nil
		}
		return map[string]any{path[0]: child}, nil

	case map[string]any:
		out := make(map[string]any, len(v)+1)
		for key, value := range v {
			out[key] = value
		}
		if gone {
			delete(out, path[0])
			return out, nil
		}
		if _, ok := v[path[0]]; !ok && e.Op == EditRemove {
			// nothing below a key that is not there
			return out, nil
		}
		child, err := e.change(v[path[0]], path[1:])
		if err != nil {
			return nil, err
		}
		out[path[0]] = child
		return out, nil

	case []any:
		i, ok := index(path[0], len(v))
		if !ok {
			return nil, errors.Wrapf(ErrEdit, "%s: %q is no item of the list", e.name(), path[0])
		}
		out := slices.Clone(v)
		if i == len(v) {
			if e.Op == EditRemove {
				return out, nil
			}
			child, err := e.change(nil, path[1:])
			if err != nil {
				return nil, err
			}
			return append(out, child), nil
		}
		if gone {
			return slices.Delete(out, i, i+1), nil
		}
		child, err := e.change(v[i], path[1:])
		if err != nil {
			return nil, err
		}
		out[i] = child
		return out, nil
	}
	if gone {
		return node, nil
	}
	return nil, errors.Wrapf(ErrEdit, "%s: %q is below a value that is no mapping and no list", e.name(), path[0])
}

// scalar returns the value of an EditSet as a scalar of YAML on one line
// and its tag.
func scalarOf(value any) (text, tag string, ok bool) {
	switch v := value.(type) {
	case string:
		text, ok = scalarText(v)
		return text, tagString, ok
	case int:
		return strconv.Itoa(v), tagInt, true
	case bool:
		return strconv.FormatBool(v), tagBool, true
	}
	return "", "", false
}

// place is where a path leads in a tree.
type place struct {
	// parent is the mapping or the list the last element of the path is
	// looked for in.
	parent *yaml.Node
	// key and value are the key of a mapping and its value, or the item
	// of a list; nil when the last element is not there.
	key   *yaml.Node
	value *yaml.Node
	// at is the index of the key, or of the item, in the content of
	// parent.
	at int
}

// locate follows a path through a tree. It reports false when an element
// before the last is not there, when the path goes through an alias or an
// anchor, whose text is in another place, or through a scalar.
func locate(root *yaml.Node, path []string) (place, bool) {
	node := root
	for depth, element := range path {
		if node == nil || node.Kind == yaml.AliasNode || node.Anchor != "" {
			return place{}, false
		}
		p := place{
			parent: node,
			at:     -1,
		}
		switch node.Kind {
		case yaml.MappingNode:
			for i := 0; i+1 < len(node.Content); i += 2 {
				key := node.Content[i]
				if key.Kind == yaml.ScalarNode && key.Value == element {
					if p.key != nil {
						// a key that is there twice
						return place{}, false
					}
					p.key, p.value, p.at = key, node.Content[i+1], i
				}
				if key.Kind != yaml.ScalarNode || key.Value == mergeKey {
					return place{}, false
				}
			}
		case yaml.SequenceNode:
			i, ok := index(element, len(node.Content))
			if !ok {
				return place{}, false
			}
			if i < len(node.Content) {
				p.value, p.at = node.Content[i], i
			}
		default:
			return place{}, false
		}
		if depth == len(path)-1 {
			return p, true
		}
		node = p.value
	}
	return place{}, false
}

// firstItem is the path element of the first item of a list: where a path
// goes on below something that is not there, it makes a list for this
// element and a mapping for any other.
const firstItem = "0"

// mergeKey is the key of YAML that takes the keys of another mapping.
const mergeKey = "<<"

// endLine returns the last line of a node, from 1, or 0 when the text
// does not say it for sure: a scalar over several lines, a list or a
// mapping in brackets that does not end on its line.
func (s *source) endLine(n *yaml.Node) int {
	if n == nil || n.Line < 1 || n.Line > len(s.lines) {
		return 0
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if _, _, _, ok := s.span(n); !ok {
			return 0
		}
		return n.Line
	case yaml.MappingNode, yaml.SequenceNode:
		if n.Style&yaml.FlowStyle != 0 {
			return s.flowEnd(n)
		}
		if len(n.Content) == 0 {
			return 0
		}
		last := 0
		for i, child := range n.Content {
			if n.Kind == yaml.MappingNode && i%2 == 0 {
				// a key: its text ends at its colon, on its line
				if child.Kind != yaml.ScalarNode {
					return 0
				}
				last = max(last, child.Line)
				continue
			}
			end := s.endLine(child)
			if end == 0 {
				return 0
			}
			last = max(last, end)
		}
		return last
	}
	return 0
}

// flowEnd returns the line of a list or a mapping in brackets when all of
// it is on one line, and 0 otherwise.
func (s *source) flowEnd(n *yaml.Node) int {
	closer := "]"
	if n.Kind == yaml.MappingNode {
		closer = "}"
	}
	if !sameLine(n, n.Line) {
		return 0
	}
	text := s.lines[n.Line-1]
	if i := strings.Index(text, " #"); i >= 0 {
		text = text[:i]
	}
	if !strings.HasSuffix(strings.TrimRight(text, " \t"), closer) {
		return 0
	}
	return n.Line
}

// sameLine reports whether a node and everything below it is on a line.
func sameLine(n *yaml.Node, line int) bool {
	if n.Line != line {
		return false
	}
	for _, child := range n.Content {
		if !sameLine(child, line) {
			return false
		}
	}
	return true
}

// remove takes the lines from to, from 1 and inclusive, out of the text.
func (s *source) remove(from, to int) {
	s.lines = slices.Delete(s.lines, from-1, to)
}

// indentOf returns the spaces before the column of a node, when nothing
// but spaces is there.
func (s *source) indentOf(n *yaml.Node) (string, bool) {
	if n == nil || n.Line < 1 || n.Line > len(s.lines) {
		return "", false
	}
	line := []rune(s.lines[n.Line-1])
	if n.Column < 1 || n.Column-1 > len(line) {
		return "", false
	}
	prefix := string(line[:n.Column-1])
	return prefix, strings.Trim(prefix, " ") == ""
}

// step is one change of the text of a file, on the tree of the text as it
// is then. It reports whether it could be made.
type step func(root *yaml.Node, src *source) bool

// inText makes the edit in the text of a YAML file. It reports false when
// the text does not allow it.
func (e Edit) inText(path string, data []byte) ([]byte, bool) {
	for _, st := range e.steps(path, data) {
		doc, findings := parse(path, data)
		if len(findings) > 0 || doc.root == nil {
			return nil, false
		}
		src := newSource(data)
		if !st(doc.root, src) {
			return nil, false
		}
		data = src.bytes()
	}
	return data, true
}

// steps returns the changes of the text an edit is made of. An edit that
// the text does not allow has a step that fails.
func (e Edit) steps(path string, data []byte) []step {
	fail := []step{func(*yaml.Node, *source) bool { return false }}
	switch e.Op {
	case EditSet:
		text, _, ok := scalarOf(e.Value)
		if !ok {
			return fail
		}
		return []step{setAt(e.Path, text)}
	case EditRemove:
		return []step{removeAt(e.Path)}
	}

	// a list: the items that are there get their texts, more are added
	// after the last, and the ones too many go, the last first
	doc, findings := parse(path, data)
	if len(findings) > 0 || doc.root == nil {
		return fail
	}
	texts := make([]string, len(e.List))
	for i, item := range e.List {
		text, ok := scalarText(item)
		if !ok {
			return fail
		}
		texts[i] = text
	}
	p, ok := locate(doc.root, e.Path)
	if !ok {
		return fail
	}
	if len(texts) == 0 {
		if p.value == nil {
			return nil
		}
		return []step{removeAt(e.Path)}
	}
	if p.value == nil {
		return []step{addList(e.Path, texts)}
	}
	if p.value.Kind != yaml.SequenceNode || len(p.value.Content) == 0 {
		return fail
	}
	var steps []step
	have := len(p.value.Content)
	for i, text := range texts {
		item := append(slices.Clone(e.Path), strconv.Itoa(i))
		switch {
		case i >= have:
			steps = append(steps, addItemAt(e.Path, text))
		case p.value.Content[i].Kind != yaml.ScalarNode:
			return fail
		case p.value.Content[i].Value != e.List[i] || p.value.Content[i].Tag != tagString:
			steps = append(steps, setAt(item, text))
		}
	}
	for i := have - 1; i >= len(texts); i-- {
		steps = append(steps, removeAt(append(slices.Clone(e.Path), strconv.Itoa(i))))
	}
	return steps
}

// setAt gives the scalar at a path a text, or adds the key to the mapping
// that is to have it.
func setAt(path []string, text string) step {
	return func(root *yaml.Node, src *source) bool {
		p, ok := locate(root, path)
		if !ok {
			return false
		}
		if p.value != nil {
			return p.value.Kind == yaml.ScalarNode && src.setScalar(p.value, text)
		}
		return src.addKey(p.parent, path[len(path)-1], " "+text)
	}
}

// addKey adds a key after the last line of a mapping that is written as a
// block, with the indentation of its keys. The first of lines follows the
// colon of the key, the others are lines below it.
func (s *source) addKey(mapping *yaml.Node, key string, lines ...string) bool {
	if mapping.Kind != yaml.MappingNode || mapping.Style&yaml.FlowStyle != 0 || len(mapping.Content) == 0 {
		return false
	}
	name, ok := scalarText(key)
	if !ok {
		return false
	}
	end := s.endLine(mapping)
	if end == 0 {
		return false
	}
	// the first key of a mapping in a list is behind the dash of its item
	first := mapping.Content[0]
	if first.Column < 1 {
		return false
	}
	indent := strings.Repeat(" ", first.Column-1)
	added := make([]string, len(lines))
	for i, line := range lines {
		if i == 0 {
			added[i] = indent + name + ":" + line
			continue
		}
		added[i] = indent + line
	}
	s.insert(end, added...)
	return true
}

// addList adds a key with a list of texts to the mapping that is to have
// it.
func addList(path []string, texts []string) step {
	return func(root *yaml.Node, src *source) bool {
		p, ok := locate(root, path)
		if !ok || p.value != nil {
			return false
		}
		lines := []string{""}
		for _, text := range texts {
			lines = append(lines, itemIndent+itemMark+text)
		}
		return src.addKey(p.parent, path[len(path)-1], lines...)
	}
}

// addItemAt adds a text after the last item of the list at a path.
func addItemAt(path []string, text string) step {
	return func(root *yaml.Node, src *source) bool {
		p, ok := locate(root, path)
		return ok && p.value != nil && src.addItem(p.value, text)
	}
}

// removeAt takes the lines of a key and its value, or of a list item, out
// of the text. The last key of a mapping and the last item of a list stay
// for the tree: without them the text would say something else.
func removeAt(path []string) step {
	return func(root *yaml.Node, src *source) bool {
		p, ok := locate(root, path)
		if !ok {
			return false
		}
		if p.value == nil {
			// nothing to take away
			return true
		}
		if p.parent.Style&yaml.FlowStyle != 0 {
			return false
		}
		start := p.value
		entries := len(p.parent.Content)
		if p.parent.Kind == yaml.MappingNode {
			start = p.key
			entries /= 2
		}
		if entries < 2 {
			return false
		}
		end := src.endLine(p.value)
		if end == 0 || end < start.Line {
			return false
		}
		prefix, plain := src.indentOf(start)
		switch {
		case p.parent.Kind == yaml.SequenceNode:
			// the dash of the item and nothing else before it
			if strings.TrimLeft(prefix, " ") != itemMark {
				return false
			}
		case !plain:
			// the first key of a mapping in a list: its line has the dash
			return false
		}
		src.remove(start.Line, end)
		return true
	}
}

// inTree makes the edit in the tree of the file and writes the file from
// the tree: the order of the keys stays, and the comments of a YAML file.
func (e Edit) inTree(path string, data []byte, isJSON bool) ([]byte, error) {
	var top *yaml.Node
	if isJSON {
		root, err := jsonTree(data)
		if err != nil {
			return nil, errors.WithMessagef(err, "%s cannot be changed", path)
		}
		top = &yaml.Node{
			Kind: yaml.DocumentNode,
		}
		if root != nil {
			top.Content = []*yaml.Node{root}
		}
	} else {
		top = &yaml.Node{}
		if err := yaml.Unmarshal(data, top); err != nil {
			return nil, errors.Wrapf(err, "%s cannot be changed", path)
		}
		if top.Kind != yaml.DocumentNode {
			top.Kind = yaml.DocumentNode
		}
	}
	if len(top.Content) == 0 {
		top.Content = []*yaml.Node{{
			Kind: yaml.MappingNode,
			Tag:  tagMap,
		}}
	}
	root, err := e.patch(top.Content[0], e.Path, 0)
	if err != nil {
		return nil, err
	}
	if root == nil {
		root = &yaml.Node{
			Kind: yaml.MappingNode,
			Tag:  tagMap,
		}
	}
	top.Content[0] = root

	if isJSON {
		var out bytes.Buffer
		if err := writeJSON(&out, root, indentOfJSON(data), ""); err != nil {
			return nil, err
		}
		out.WriteString(lineFeed)
		return out.Bytes(), nil
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(len(itemIndent))
	if err := enc.Encode(top); err != nil {
		return nil, errors.Wrapf(err, "%s cannot be written from its tree", path)
	}
	if err := enc.Close(); err != nil {
		return nil, errors.Wrapf(err, "%s cannot be written from its tree", path)
	}
	return out.Bytes(), nil
}

// patch returns the node with the edit made below it; nil for a node that
// is taken away.
func (e Edit) patch(node *yaml.Node, path []string, depth int) (*yaml.Node, error) {
	if depth > maxDepth {
		return nil, errors.Wrapf(ErrEdit, "%s: nested too deeply", e.name())
	}
	if len(path) == 0 {
		switch e.Op {
		case EditRemove:
			return nil, nil
		case EditList:
			if len(e.List) == 0 {
				return nil, nil
			}
			list := &yaml.Node{
				Kind: yaml.SequenceNode,
				Tag:  tagSeq,
			}
			for _, item := range e.List {
				list.Content = append(list.Content, &yaml.Node{
					Kind:  yaml.ScalarNode,
					Tag:   tagString,
					Value: item,
				})
			}
			return list, nil
		}
		scalar := &yaml.Node{
			Kind: yaml.ScalarNode,
		}
		switch v := e.Value.(type) {
		case string:
			scalar.Tag, scalar.Value = tagString, v
		case int:
			scalar.Tag, scalar.Value = tagInt, strconv.Itoa(v)
		case bool:
			scalar.Tag, scalar.Value = tagBool, strconv.FormatBool(v)
		}
		if node != nil {
			// the comments of the value that was there
			scalar.HeadComment, scalar.LineComment, scalar.FootComment = node.HeadComment, node.LineComment, node.FootComment
		}
		return scalar, nil
	}

	gone := e.Op == EditRemove || (e.Op == EditList && len(e.List) == 0)
	if node == nil || (node.Kind == yaml.ScalarNode && node.Tag == tagNull) {
		if gone {
			return node, nil
		}
		node = &yaml.Node{
			Kind: yaml.MappingNode,
			Tag:  tagMap,
		}
		if path[0] == firstItem {
			node.Kind, node.Tag = yaml.SequenceNode, tagSeq
		}
	}
	if node.Kind == yaml.AliasNode {
		return nil, errors.Wrapf(ErrEdit, "%s: the value is taken from another place of the file (an alias)", e.name())
	}

	switch node.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value != path[0] {
				continue
			}
			child, err := e.patch(node.Content[i+1], path[1:], depth+1)
			if err != nil {
				return nil, err
			}
			if child == nil {
				node.Content = slices.Delete(node.Content, i, i+2)
			} else {
				node.Content[i+1] = child
			}
			return node, nil
		}
		if gone {
			return node, nil
		}
		child, err := e.patch(nil, path[1:], depth+1)
		if err != nil {
			return nil, err
		}
		node.Content = append(node.Content, &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   tagString,
			Value: path[0],
		}, child)
		return node, nil

	case yaml.SequenceNode:
		i, ok := index(path[0], len(node.Content))
		if !ok {
			return nil, errors.Wrapf(ErrEdit, "%s: %q is no item of the list", e.name(), path[0])
		}
		if i == len(node.Content) {
			if gone {
				return node, nil
			}
			child, err := e.patch(nil, path[1:], depth+1)
			if err != nil {
				return nil, err
			}
			node.Content = append(node.Content, child)
			return node, nil
		}
		child, err := e.patch(node.Content[i], path[1:], depth+1)
		if err != nil {
			return nil, err
		}
		if child == nil {
			node.Content = slices.Delete(node.Content, i, i+1)
		} else {
			node.Content[i] = child
		}
		return node, nil
	}
	if gone {
		return node, nil
	}
	return nil, errors.Wrapf(ErrEdit, "%s: %q is below a value that is no mapping and no list", e.name(), path[0])
}

// defaultJSONIndent is the indentation of a JSON file that shows none.
const defaultJSONIndent = "  "

// indentOfJSON returns the indentation of a JSON text: the white space
// before its first key.
func indentOfJSON(data []byte) string {
	for line := range strings.SplitSeq(string(data), lineFeed) {
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed != line && strings.HasPrefix(trimmed, `"`) {
			return line[:len(line)-len(trimmed)]
		}
	}
	return defaultJSONIndent
}

// writeJSON writes a tree as JSON, with the keys in their order.
func writeJSON(out *bytes.Buffer, n *yaml.Node, indent, prefix string) error {
	n = resolve(n)
	if n == nil {
		out.WriteString(jsonNull)
		return nil
	}
	inner := prefix + indent
	switch n.Kind {
	case yaml.MappingNode:
		if len(n.Content) < 2 {
			out.WriteString("{}")
			return nil
		}
		out.WriteString("{" + lineFeed)
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, err := json.Marshal(n.Content[i].Value)
			if err != nil {
				return errors.WithStack(err)
			}
			out.WriteString(inner)
			out.Write(key)
			out.WriteString(": ")
			if err := writeJSON(out, n.Content[i+1], indent, inner); err != nil {
				return err
			}
			if i+2 < len(n.Content) {
				out.WriteString(",")
			}
			out.WriteString(lineFeed)
		}
		out.WriteString(prefix + "}")
	case yaml.SequenceNode:
		if len(n.Content) == 0 {
			out.WriteString("[]")
			return nil
		}
		out.WriteString("[" + lineFeed)
		for i, item := range n.Content {
			out.WriteString(inner)
			if err := writeJSON(out, item, indent, inner); err != nil {
				return err
			}
			if i+1 < len(n.Content) {
				out.WriteString(",")
			}
			out.WriteString(lineFeed)
		}
		out.WriteString(prefix + "]")
	default:
		switch n.Tag {
		case tagInt, tagFloat, tagBool, tagNull:
			out.WriteString(n.Value)
		default:
			text, err := json.Marshal(n.Value)
			if err != nil {
				return errors.WithStack(err)
			}
			out.Write(text)
		}
	}
	return nil
}

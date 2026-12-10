package pkiconf

import (
	"reflect"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// Tree is a YAML or a JSON file as a tree with the line of every key: what
// the checks of this package work on, for a package that checks a file of
// its own kind, as the plan of a ceremony is.
type Tree struct {
	doc *document
}

// ParseTree reads data as the file with the name path: JSON when the name
// ends with ".json", YAML otherwise. A file that is neither, and one
// without a value, gives a finding, and a tree in which nothing is found.
func ParseTree(path string, data []byte) (*Tree, Findings) {
	doc, findings := parse(path, data)
	if len(findings) == 0 && doc.root == nil {
		findings = Findings{doc.finding(Error, RuleSyntax, nil, "the file is empty", "")}
	}
	return &Tree{doc: doc}, findings
}

// UnknownKeys returns a finding, an error, for every key of the file that
// the type of v does not have, at every depth, with the line of the key
// and the key that was most likely meant. The keys of the type are the
// ones its yaml and json tags name. effect says in the message what such a
// key means for the file: "the plan is not run with it". A type that
// decodes itself is not looked into.
func (t *Tree) UnknownKeys(v any, effect string) Findings {
	typ := reflect.TypeOf(v)
	if typ == nil {
		return nil
	}
	return t.doc.unknownKeys(typ, strictness{
		severity: Error,
		effect:   effect,
	})
}

// Decode reads the values of the file into v, as the library reads a file
// with this name.
func (t *Tree) Decode(v any) error {
	return decode(t.doc.path, t.doc.data, v)
}

// Refused returns the finding of an error of Decode: an error at the line
// the decoder names, with message before the text of the error.
func (t *Tree) Refused(err error, message string) Finding {
	return Finding{
		Severity: Error,
		Rule:     RuleRejected,
		File:     t.doc.path,
		Line:     t.doc.errorLine(err),
		Message:  message + errorText(err),
	}
}

// Line returns the line of what a path leads to, from 1: the keys from the
// top of the file, a list item by its number from 0, as "signings", "1",
// "profile". The line of a key is the line it is written on, and the line
// of a list item the one it starts on. Where the path goes on below
// something that is not there, the line is the one of the last element
// that is; it is 0, the file as a whole, when the first is not there.
func (t *Tree) Line(path ...string) int {
	node, line := resolve(t.doc.root), 0
	for _, element := range path {
		if node == nil {
			break
		}
		next, at := child(node, element)
		if next == nil {
			break
		}
		node, line = resolve(next), at
	}
	return line
}

// Has reports whether the file has what a path leads to: a key, or a list
// item.
func (t *Tree) Has(path ...string) bool {
	node := resolve(t.doc.root)
	for _, element := range path {
		if node == nil {
			return false
		}
		next, _ := child(node, element)
		if next == nil {
			return false
		}
		node = resolve(next)
	}
	return node != nil
}

// child returns the value of a key of a mapping, or the item of a list
// with a number, and the line it is at: of the key, or of the item.
func child(n *yaml.Node, element string) (*yaml.Node, int) {
	switch n.Kind {
	case yaml.MappingNode:
		for _, e := range entries(n) {
			if e.key.Value == element && e.value != nil {
				return e.value, e.key.Line
			}
		}
	case yaml.SequenceNode:
		i, err := strconv.Atoi(element)
		if err != nil || i < 0 || i >= len(n.Content) {
			return nil, 0
		}
		return n.Content[i], n.Content[i].Line
	}
	return nil, 0
}

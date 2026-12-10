package pkiconf

import (
	"fmt"
	"reflect"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	// The struct tags the decoders of the library read.
	yamlTag = "yaml"
	jsonTag = "json"

	// The options of a tag the walk has to know.
	tagSkip   = "-"
	tagInline = "inline"

	// The methods that make a type decode itself.
	yamlUnmarshal = "UnmarshalYAML"
	jsonUnmarshal = "UnmarshalJSON"
	textUnmarshal = "UnmarshalText"
)

// strictness says what an unknown key of a kind of file means.
type strictness struct {
	// severity of an unknown key.
	severity Severity
	// effect says what the library does with the key, for the message:
	// "the library ignores it".
	effect string
}

// field is a key a structure of the library takes.
type field struct {
	name string
	typ  reflect.Type
}

// schema are the keys of a structure.
type schema struct {
	fields []field
	// open reports a structure that takes every key (a map that is
	// inlined in YAML).
	open bool
}

func (s schema) names() []string {
	names := make([]string, len(s.fields))
	for i, f := range s.fields {
		names[i] = f.name
	}
	return names
}

// find returns the field a key of the file sets: by its exact name in
// YAML, and without regard to case in JSON, as encoding/json matches.
func (s schema) find(key string, isJSON bool) (field, bool) {
	for _, f := range s.fields {
		if f.name == key {
			return f, true
		}
	}
	if isJSON {
		for _, f := range s.fields {
			if strings.EqualFold(f.name, key) {
				return f, true
			}
		}
	}
	return field{}, false
}

// schemaOf returns the keys the decoder of the library takes for a struct
// type, in YAML or in JSON. It repeats the rules of the two decoders for
// the tags the library uses: a name, "-", and the inlined field of YAML.
func schemaOf(t reflect.Type, isJSON bool) schema {
	var s schema
	for f := range t.Fields() {
		if !f.IsExported() && !f.Anonymous {
			continue
		}
		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}

		if isJSON {
			tag, tagged := f.Tag.Lookup(jsonTag)
			name, _, _ := strings.Cut(tag, ",")
			if tag == tagSkip {
				continue
			}
			if f.Anonymous && ft.Kind() == reflect.Struct && (!tagged || name == "") {
				// an embedded struct gives its fields to the outer one
				inner := schemaOf(ft, isJSON)
				s.fields = append(s.fields, inner.fields...)
				continue
			}
			if !f.IsExported() {
				continue
			}
			if name == "" {
				name = f.Name
			}
			s.fields = append(s.fields, field{
				name: name,
				typ:  f.Type,
			})
			continue
		}

		tag := f.Tag.Get(yamlTag)
		if tag == tagSkip {
			continue
		}
		name, options, _ := strings.Cut(tag, ",")
		if hasOption(options, tagInline) {
			switch ft.Kind() {
			case reflect.Struct:
				inner := schemaOf(ft, isJSON)
				s.fields = append(s.fields, inner.fields...)
				s.open = s.open || inner.open
			case reflect.Map:
				s.open = true
			}
			continue
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		s.fields = append(s.fields, field{
			name: name,
			typ:  f.Type,
		})
	}
	return s
}

func hasOption(options, name string) bool {
	for option := range strings.SplitSeq(options, ",") {
		if option == name {
			return true
		}
	}
	return false
}

// decodesItself reports a type with a decoder of its own: what its keys
// are is not in its fields.
func decodesItself(t reflect.Type, isJSON bool) bool {
	methods := []string{yamlUnmarshal, textUnmarshal}
	if isJSON {
		methods = []string{jsonUnmarshal, textUnmarshal}
	}
	ptr := reflect.PointerTo(t)
	for _, name := range methods {
		if _, ok := ptr.MethodByName(name); ok {
			return true
		}
	}
	return false
}

// unknownKeys walks the tree of the file next to the type the library
// decodes it into and returns a finding for every key the type does not
// have, at every depth, with the line of the key and the name that was
// most likely meant. A key that is set twice in JSON, where the last one
// counts, is a warning; the decoder of YAML refuses such a file itself.
//
// It stops at a type that decodes itself: the library says what that
// takes.
func (d *document) unknownKeys(t reflect.Type, how strictness) Findings {
	var list Findings
	d.walk(d.root, t, how, 0, &list)
	return list
}

func (d *document) walk(n *yaml.Node, t reflect.Type, how strictness, depth int, list *Findings) {
	n = resolve(n)
	if n == nil || depth > maxDepth {
		return
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if decodesItself(t, d.json) {
		return
	}

	switch t.Kind() {
	case reflect.Struct:
		if n.Kind != yaml.MappingNode {
			return
		}
		s := schemaOf(t, d.json)
		seen := make(map[string]bool)
		for _, e := range entries(n) {
			if e.key.Kind != yaml.ScalarNode {
				continue
			}
			f, ok := s.find(e.key.Value, d.json)
			if !ok {
				if !s.open {
					*list = append(*list, d.unknownKey(e.key, s.names(), how))
				}
				continue
			}
			if d.json {
				if seen[f.name] {
					*list = append(*list, d.finding(Warning, RuleDuplicateKey, e.key,
						fmt.Sprintf("key %q is set more than once: the last one counts", e.key.Value), ""))
				}
				seen[f.name] = true
			}
			d.walk(e.value, f.typ, how, depth+1, list)
		}
	case reflect.Slice, reflect.Array:
		if n.Kind != yaml.SequenceNode {
			return
		}
		for _, item := range n.Content {
			d.walk(item, t.Elem(), how, depth+1, list)
		}
	case reflect.Map:
		if n.Kind != yaml.MappingNode {
			return
		}
		for _, e := range entries(n) {
			d.walk(e.value, t.Elem(), how, depth+1, list)
		}
	}
}

// unknownKey is the finding of a key the library does not know.
func (d *document) unknownKey(key *yaml.Node, known []string, how strictness) Finding {
	message := fmt.Sprintf("unknown key %q: %s", key.Value, how.effect)
	suggestion := "the keys are: " + quoteList(known)
	if name := nearest(key.Value, known); name != "" {
		suggestion = fmt.Sprintf("write %q", name)
		if !d.json && strings.EqualFold(name, key.Value) {
			suggestion += ": the keys of a YAML file are matched with their case"
		}
	}
	return d.finding(how.severity, RuleUnknownKey, key, message, suggestion)
}

package ceremony

import (
	"embed"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"go.yaml.in/yaml/v3"

	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// exampleFiles is the example plan of etc/dev/ceremony, without its
// providers: the plan file, the CA configuration and the CSR profiles.
// TestExampleFiles keeps it the same as etc/dev/ceremony.
//
//go:embed example
var exampleFiles embed.FS

// exampleDir is the folder of exampleFiles, and exampleRoot what starts
// the name of each of its files.
const (
	exampleDir  = "example"
	exampleRoot = exampleDir + "/"
)

// The parts of a comment of the example.
const (
	// commentMark starts a line of a comment.
	commentMark = "#"
	// listMark makes a field name a list: "roots[]".
	listMark = "[]"
	// pathSep separates the keys of the path of a field.
	pathSep = "."
)

// optionalField starts a line of a comment after an entry that says what a
// field the example does not use is: "san: replaces the ...". A field of a
// field has the path from the entry: "addresses.crl", "revoke[].cert".
var optionalField = regexp.MustCompile(`^([a-z_]+(?:(?:\[\])?\.[a-z_]+)*): (.*)$`)

// PlanField is a field of a plan, as the comment above it in the example
// says what it is.
type PlanField struct {
	// Path is where the field is: its keys from the top of the plan, with
	// "[]" after a list of entries: "options.network", "roots[].provider".
	Path string
	// About is what the field is: the comment of the example, its lines
	// joined, with a line for each item of a list in it.
	About string
	// Example is the value of the field in the example; empty for a
	// section, a list of entries, and a field the example does not use.
	Example string
	// Unused says that the example does not use the field: its comment
	// is after the entry it belongs to.
	Unused bool
}

// PlanHelp is what a plan is, field by field, from the comments of the
// example (etc/dev/ceremony/ceremony.yaml).
type PlanHelp struct {
	// About is what a plan is: the comment at the top of the example
	// without its first paragraph, which is about the example itself.
	About string
	// Fields are the fields, in the order of the example.
	Fields []PlanField
}

// Help returns what a plan is, field by field, from the comments of the
// example. It reads no file: the example is in the program.
func Help() (*PlanHelp, error) {
	data, err := exampleFiles.ReadFile(path.Join(exampleDir, PlanFile))
	if err != nil {
		return nil, errors.WithMessage(err, readExampleText)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, errors.WithMessage(err, readExampleText)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the example plan is not a mapping")
	}
	h := &helpReader{seen: make(map[string]int)}
	h.mapping(doc.Content[0], "", "")
	_, about := cutIntro(commentText(doc.HeadComment))
	return &PlanHelp{
		About:  about,
		Fields: h.fields,
	}, nil
}

// helpReader collects the fields of the example.
type helpReader struct {
	fields []PlanField
	// seen is the index of a path in fields: the entries of a list have
	// one field for a key, which the first comment of it describes.
	seen map[string]int
}

// add adds a field, or gives one that is there the comment and the value
// it has not got yet.
func (h *helpReader) add(f PlanField) {
	i, ok := h.seen[f.Path]
	if !ok {
		h.seen[f.Path] = len(h.fields)
		h.fields = append(h.fields, f)
		return
	}
	g := &h.fields[i]
	if g.About == "" {
		g.About = f.About
	}
	if g.Example == "" {
		g.Example = f.Example
	}
	g.Unused = g.Unused && f.Unused
}

// mapping reads the keys of a mapping at a path. first is the comment of
// the first key when the comment is above the item of a list.
func (h *helpReader) mapping(n *yaml.Node, at, first string) {
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		about := commentText(k.HeadComment)
		if i == 0 && about == "" {
			about = first
		}
		name := join(at, k.Value)
		switch {
		case v.Kind == yaml.MappingNode:
			h.add(PlanField{Path: name, About: about})
			h.mapping(v, name, "")
		case v.Kind == yaml.SequenceNode && slices.ContainsFunc(v.Content, func(c *yaml.Node) bool { return c.Kind == yaml.MappingNode }):
			h.add(PlanField{Path: name, About: about})
			for _, item := range v.Content {
				if item.Kind == yaml.MappingNode {
					h.mapping(item, name+listMark, commentText(item.HeadComment))
				}
			}
		default:
			h.add(PlanField{Path: name, About: about, Example: scalarText(v)})
		}
		h.unused(at, k.FootComment)
		h.unused(at, v.FootComment)
	}
}

// unused adds the fields a comment after an entry describes: "field: what
// it does", on as many lines as it needs.
func (h *helpReader) unused(at, comment string) {
	var f *PlanField
	flush := func() {
		if f != nil {
			h.add(*f)
		}
	}
	for _, line := range commentLines(comment) {
		if m := optionalField.FindStringSubmatch(line); m != nil {
			flush()
			f = &PlanField{Path: join(at, m[1]), About: m[2], Unused: true}
			continue
		}
		if f != nil {
			f.About += " " + strings.TrimSpace(line)
		}
	}
	flush()
}

// join returns the path of a key below another.
func join(at, key string) string {
	if at == "" {
		return key
	}
	return at + pathSep + key
}

// scalarText returns a value as the example writes it: a text, or a list
// of texts in brackets.
func scalarText(n *yaml.Node) string {
	if n.Kind != yaml.SequenceNode {
		return n.Value
	}
	items := make([]string, len(n.Content))
	for i, c := range n.Content {
		items[i] = c.Value
	}
	return "[" + strings.Join(items, ", ") + "]"
}

// commentLines returns the lines of a comment without their "#" and the
// space after it; the indent of a line is kept.
func commentLines(comment string) []string {
	if comment == "" {
		return nil
	}
	var lines []string
	for line := range strings.SplitSeq(comment, "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), commentMark)
		lines = append(lines, strings.TrimPrefix(line, " "))
	}
	return lines
}

// commentText returns a comment as text: the lines of a paragraph joined,
// a line for each item of a list ("- "), and an empty line between two
// paragraphs.
func commentText(comment string) string {
	var b strings.Builder
	// empty says that nothing of a paragraph is written yet, and item that
	// the last line was of an item of a list
	empty, item := true, false
	for _, line := range commentLines(comment) {
		trimmed := strings.TrimSpace(line)
		indented := trimmed != line
		switch {
		case trimmed == "":
			if !empty {
				b.WriteString("\n\n")
			}
			empty, item = true, false
			continue
		case strings.HasPrefix(trimmed, "- "):
			if !empty {
				b.WriteString("\n")
			}
			item = true
		case item && !indented:
			// the text after a list, in its paragraph
			b.WriteString("\n")
			item = false
		case !empty:
			b.WriteString(" ")
		}
		b.WriteString(trimmed)
		empty = false
	}
	return strings.TrimSpace(b.String())
}

// readExampleText says what failed when the example plan cannot be read.
const readExampleText = "read the example plan"

// cutIntro returns the first paragraph of a text and the rest.
func cutIntro(text string) (intro, rest string) {
	intro, rest, _ = strings.Cut(text, "\n\n")
	return intro, strings.TrimSpace(rest)
}

// exampleIntro is the first paragraph of the plan the template of the
// example writes, in the place of the one about etc/dev/ceremony.
var exampleIntro = []string{
	"# The plan of a key ceremony (xpkitui), made from the template",
	`# "` + string(TemplateExample) + `": the example of xpkitui, with a comment on each field.`,
	"# A field this plan does not use is in a comment after the entry it",
	`# belongs to, as "field: what it does". The rules of a plan are in`,
	"# Documentation/design/ceremony.md of xpkitui, section 4.",
}

// replaceIntro returns the plan file of the example with exampleIntro in
// the place of its first paragraph: the lines of its first comment before
// the first line that is only "#".
func replaceIntro(text string) (string, error) {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		switch {
		case line == commentMark:
			return strings.Join(append(slices.Clone(exampleIntro), lines[i:]...), "\n"), nil
		case !strings.HasPrefix(line, commentMark):
			// the first comment ended: it has one paragraph
			return "", errors.New("the example plan has no paragraph after its first")
		}
	}
	return "", errors.New("the example plan has no paragraph after its first")
}

// example writes the files of the template of the example: its plan, with
// the name, the description, the providers and the provider of each key of
// the request, and its CA configuration and CSR profiles as they are.
// crypto is what the plan names as its providers.
func (b *builder) example(crypto string) ([]DraftFile, error) {
	data, err := exampleFiles.ReadFile(path.Join(exampleDir, PlanFile))
	if err != nil {
		return nil, errors.WithMessage(err, readExampleText)
	}
	text, err := replaceIntro(string(data))
	if err != nil {
		return nil, err
	}
	var p Plan
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, errors.WithMessage(err, readExampleText)
	}
	edits := []pkiconf.Edit{
		pkiconf.Set(b.req.Name, keyName),
		pkiconf.Set(crypto, keyCrypto),
	}
	if b.req.Description != "" {
		edits = append(edits, pkiconf.Set(b.req.Description, keyDescription))
	}
	for i, sl := range b.spec.slots {
		list, at := listRequests, slices.IndexFunc(p.Requests, func(r Request) bool { return r.ID == sl.id })
		if sl.root {
			list, at = listRoots, slices.IndexFunc(p.Roots, func(r Root) bool { return r.ID == sl.id })
		}
		if at < 0 {
			return nil, errors.Errorf("the example plan has no entry %q", sl.id)
		}
		edits = append(edits, pkiconf.Set(b.req.CAs[i].Provider, list, strconv.Itoa(at), keyProvider))
	}
	edited, err := pkiconf.EditFile(PlanFile, []byte(text), edits...)
	if err != nil {
		return nil, errors.WithMessage(err, "write the plan of the example")
	}
	files := []DraftFile{{
		Path:    PlanFile,
		Content: edited.Content,
		Shown:   edited.Content,
	}}
	err = fs.WalkDir(exampleFiles, exampleDir, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || name == path.Join(exampleDir, PlanFile) {
			return err
		}
		content, err := exampleFiles.ReadFile(name)
		if err != nil {
			return err
		}
		files = append(files, DraftFile{
			Path:    strings.TrimPrefix(name, exampleRoot),
			Content: content,
			Shown:   content,
		})
		return nil
	})
	if err != nil {
		return nil, errors.WithMessage(err, "read the example")
	}
	return files, nil
}

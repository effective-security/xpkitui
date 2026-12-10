package pkiconf

import (
	"bytes"
	"strings"

	"go.yaml.in/yaml/v3"
)

// source is the text of a YAML file by line, for a change that leaves
// every other line as it is: the comments, the order and the empty lines
// of a file are not in its tree.
type source struct {
	// lines are the lines without their ends.
	lines []string
	// crlf says that the lines of the file end with a carriage return and
	// a line feed, and final that the last line has its end.
	crlf  bool
	final bool
}

const (
	lineFeed       = "\n"
	carriageReturn = "\r"
	// itemIndent is how far the items of a new list are indented.
	itemIndent = "  "
	itemMark   = "- "
)

func newSource(data []byte) *source {
	s := &source{
		final: bytes.HasSuffix(data, []byte(lineFeed)),
		crlf:  bytes.Contains(data, []byte(carriageReturn+lineFeed)),
	}
	if len(data) == 0 {
		return s
	}
	s.lines = strings.Split(string(bytes.TrimSuffix(data, []byte(lineFeed))), lineFeed)
	if s.crlf {
		for i, line := range s.lines {
			s.lines[i] = strings.TrimSuffix(line, carriageReturn)
		}
	}
	return s
}

// bytes returns the text. A text that got lines ends with a line end.
func (s *source) bytes() []byte {
	end := lineFeed
	if s.crlf {
		end = carriageReturn + lineFeed
	}
	text := strings.Join(s.lines, end)
	if s.final && len(s.lines) > 0 {
		text += end
	}
	return []byte(text)
}

// insert puts lines before the line with the index at, from 0.
func (s *source) insert(at int, lines ...string) {
	at = max(min(at, len(s.lines)), 0)
	s.lines = append(s.lines[:at:at], append(lines, s.lines[at:]...)...)
}

// add puts lines at the end of the text.
func (s *source) add(lines ...string) {
	s.insert(len(s.lines), lines...)
	s.final = true
}

// span returns where the text of a scalar is on its line: the index of
// its first character and the one after its last, in characters. It
// reports false for a scalar whose text is not on one line or is not
// found for sure: one with an anchor or a tag, a block of text, a value
// without a text.
func (s *source) span(n *yaml.Node) (line []rune, from, to int, ok bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Anchor != "" || n.Line < 1 || n.Line > len(s.lines) {
		return nil, 0, 0, false
	}
	if n.Style&(yaml.TaggedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return nil, 0, 0, false
	}
	line = []rune(s.lines[n.Line-1])
	from = n.Column - 1
	if from < 0 || from >= len(line) {
		return nil, 0, 0, false
	}

	switch {
	case n.Style&yaml.DoubleQuotedStyle != 0:
		if line[from] != '"' {
			return nil, 0, 0, false
		}
		for i := from + 1; i < len(line); i++ {
			switch line[i] {
			case '\\':
				i++
			case '"':
				return line, from, i + 1, true
			}
		}
		return nil, 0, 0, false

	case n.Style&yaml.SingleQuotedStyle != 0:
		if line[from] != '\'' {
			return nil, 0, 0, false
		}
		for i := from + 1; i < len(line); i++ {
			if line[i] != '\'' {
				continue
			}
			if i+1 < len(line) && line[i+1] == '\'' {
				// two of them are one in the text
				i++
				continue
			}
			return line, from, i + 1, true
		}
		return nil, 0, 0, false
	}

	// a plain scalar ends where a comment starts, or with its line
	to = len(line)
	for i := from; i < len(line)-1; i++ {
		if (line[i] == ' ' || line[i] == '\t') && line[i+1] == '#' {
			to = i
			break
		}
	}
	for to > from && (line[to-1] == ' ' || line[to-1] == '\t') {
		to--
	}
	// in a list or a mapping in brackets the scalar ends earlier: the
	// text that was found is then not its value
	if string(line[from:to]) != n.Value {
		return nil, 0, 0, false
	}
	return line, from, to, true
}

// setScalar replaces the text of a scalar by text, which is a scalar of
// YAML already. It reports whether the scalar was found.
func (s *source) setScalar(n *yaml.Node, text string) bool {
	line, from, to, ok := s.span(n)
	if !ok {
		return false
	}
	s.lines[n.Line-1] = string(line[:from]) + text + string(line[to:])
	return true
}

// addItem adds an item after the last one of a list that is written as a
// block, with the indentation of that item. It reports false for a list
// in brackets, an empty one, and one whose last item is not a scalar on
// its own line.
func (s *source) addItem(list *yaml.Node, text string) bool {
	if list == nil || list.Kind != yaml.SequenceNode || list.Style&yaml.FlowStyle != 0 || len(list.Content) == 0 {
		return false
	}
	last := list.Content[len(list.Content)-1]
	if _, _, _, ok := s.span(last); !ok {
		return false
	}
	line := []rune(s.lines[last.Line-1])
	prefix := string(line[:last.Column-1])
	if !strings.HasSuffix(strings.TrimRight(prefix, " "), strings.TrimSpace(itemMark)) ||
		strings.Trim(prefix, " -") != "" || strings.Count(prefix, "-") != 1 {
		// the item is not the only thing its dash starts
		return false
	}
	s.insert(last.Line, prefix+text)
	return true
}

// scalarText returns a text as a scalar of YAML on one line, quoted where
// it has to be: "0001" stays a text and does not become a number. It
// reports false for a text that needs more than one line.
func scalarText(value string) (string, bool) {
	out, err := yaml.Marshal(value)
	if err != nil {
		return "", false
	}
	text := strings.TrimSuffix(string(out), lineFeed)
	if strings.Contains(text, lineFeed) {
		return "", false
	}
	return text, true
}

// change is one change of the text of a YAML file. It gets the tree of
// the text as it is now and reports whether it could be made.
type change func(doc *document, src *source) bool

// apply makes the changes to the text of a YAML file, one after the
// other, each on the tree of the text the one before left. It reports
// false when a change could not be made on the text: the caller writes
// the file from its structure then.
func apply(path string, data []byte, changes []change) ([]byte, bool) {
	for _, change := range changes {
		doc, findings := parse(path, data)
		if len(findings) > 0 || doc.root == nil || resolve(doc.root).Kind != yaml.MappingNode {
			return nil, false
		}
		src := newSource(data)
		if !change(doc, src) {
			return nil, false
		}
		data = src.bytes()
	}
	return data, true
}

// setKey returns the change that gives a key of the top-level mapping a
// scalar value: the text of the value that is there is replaced, and a
// key that is not there is added at the end.
func setKey(names fieldNames, value string) change {
	return func(doc *document, src *source) bool {
		text, ok := scalarText(value)
		if !ok {
			return false
		}
		if doc.key(names) == nil {
			src.add(names.yaml + ": " + text)
			return true
		}
		return src.setScalar(doc.valueOf(doc.root, names), text)
	}
}

// addToList returns the change that adds a scalar to a list of the
// top-level mapping: after its last item, or as a new list at the end
// when the key is not there.
func addToList(names fieldNames, value string) change {
	return func(doc *document, src *source) bool {
		text, ok := scalarText(value)
		if !ok {
			return false
		}
		if doc.key(names) == nil {
			src.add(names.yaml+":", itemIndent+itemMark+text)
			return true
		}
		return src.addItem(doc.valueOf(doc.root, names), text)
	}
}

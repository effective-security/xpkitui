package pkiconf

import (
	"bytes"
	"strings"
)

// DiffOp says what a line of a diff is.
type DiffOp byte

// The kinds of line of a diff.
const (
	// DiffSame is a line both texts have.
	DiffSame DiffOp = ' '
	// DiffRemoved is a line only the text before has.
	DiffRemoved DiffOp = '-'
	// DiffAdded is a line only the text after has.
	DiffAdded DiffOp = '+'
)

// DiffLine is one line of a diff. The text is of a file and is sanitized
// before it is drawn.
type DiffLine struct {
	// Op says whether the line was kept, removed or added.
	Op DiffOp
	// Text is the line, without its end.
	Text string
	// Before and After are the numbers of the line in the two texts, from
	// 1; 0 in the text that does not have it.
	Before int
	After  int
}

// maxDiffCells bounds the work of a diff: the product of the numbers of
// lines of the two texts. Texts that are larger are shown as one removed
// and one added.
const maxDiffCells = 4 << 20

// Diff returns the lines of before and after, in order, each marked as
// kept, removed or added: the shortest such list. Texts that are equal
// give lines that are all kept.
func Diff(before, after []byte) []DiffLine {
	a, b := splitLines(before), splitLines(after)

	// what the two have at their start and at their end is not compared
	start := 0
	for start < len(a) && start < len(b) && a[start] == b[start] {
		start++
	}
	end := 0
	for end < len(a)-start && end < len(b)-start && a[len(a)-1-end] == b[len(b)-1-end] {
		end++
	}
	midA, midB := a[start:len(a)-end], b[start:len(b)-end]

	var out []DiffLine
	add := func(op DiffOp, text string, i, j int) {
		out = append(out, DiffLine{
			Op:     op,
			Text:   text,
			Before: i,
			After:  j,
		})
	}
	for i := range start {
		add(DiffSame, a[i], i+1, i+1)
	}

	if len(midA)*len(midB) > maxDiffCells {
		for i, line := range midA {
			add(DiffRemoved, line, start+i+1, 0)
		}
		for j, line := range midB {
			add(DiffAdded, line, 0, start+j+1)
		}
	} else {
		// common[i][j] is the length of the longest list of lines that
		// midA[i:] and midB[j:] share
		common := make([][]int, len(midA)+1)
		for i := range common {
			common[i] = make([]int, len(midB)+1)
		}
		for i := len(midA) - 1; i >= 0; i-- {
			for j := len(midB) - 1; j >= 0; j-- {
				if midA[i] == midB[j] {
					common[i][j] = common[i+1][j+1] + 1
				} else {
					common[i][j] = max(common[i+1][j], common[i][j+1])
				}
			}
		}
		i, j := 0, 0
		for i < len(midA) || j < len(midB) {
			switch {
			case i < len(midA) && j < len(midB) && midA[i] == midB[j]:
				add(DiffSame, midA[i], start+i+1, start+j+1)
				i++
				j++
			case j == len(midB) || (i < len(midA) && common[i+1][j] >= common[i][j+1]):
				add(DiffRemoved, midA[i], start+i+1, 0)
				i++
			default:
				add(DiffAdded, midB[j], 0, start+j+1)
				j++
			}
		}
	}

	for k := range end {
		i, j := len(a)-end+k, len(b)-end+k
		add(DiffSame, a[i], i+1, j+1)
	}
	return out
}

// Changed returns the numbers of the lines a diff removed and added.
func Changed(diff []DiffLine) (removed, added int) {
	for _, line := range diff {
		switch line.Op {
		case DiffRemoved:
			removed++
		case DiffAdded:
			added++
		}
	}
	return removed, added
}

// splitLines returns the lines of a text without their ends. The end of
// the last line makes no line of its own.
func splitLines(text []byte) []string {
	if len(text) == 0 {
		return nil
	}
	text = bytes.TrimSuffix(text, []byte{'\n'})
	lines := strings.Split(string(text), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	return lines
}

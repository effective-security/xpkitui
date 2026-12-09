package logcapture

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// messages returns the messages of the entries.
func messages(entries []Entry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Message
	}
	return out
}

// TestCaptureXlog checks the capture behind the formatter the program
// gives to xlog.
func TestCaptureXlog(t *testing.T) {
	t.Parallel()
	var file bytes.Buffer
	redactor := &Redactor{}
	require.True(t, redactor.Add("4321-the-pin"))
	c := NewCapture(&file, redactor, DefaultLines)
	f := xlog.NewJSONFormatter(c)

	f.FormatKV("pkcs11", xlog.INFO, 1, "status", "login", "slot", 3, "pin", "4321-the-pin", "ok", true)
	f.Format("pkcs11", xlog.ERROR, 1, "C_Login failed for 4321-the-pin")
	f.Flush()

	entries := c.Since(0)
	require.Len(t, entries, 2)

	first := entries[0]
	assert.Equal(t, uint64(1), first.Seq)
	assert.Equal(t, "I", first.Level)
	assert.Equal(t, "pkcs11", first.Package)
	assert.Empty(t, first.Message)
	_, err := time.Parse(time.RFC3339, first.Time)
	require.NoError(t, err, "the time is as xlog wrote it")
	assert.Equal(t, []Field{
		{Key: "ok", Value: "true"},
		{Key: "pin", Value: Mark},
		{Key: "slot", Value: "3"},
		{Key: "status", Value: "login"},
	}, first.Fields)
	assert.Contains(t, first.Func, "TestCaptureXlog")

	second := entries[1]
	assert.Equal(t, uint64(2), second.Seq)
	assert.Equal(t, "E", second.Level)
	assert.Equal(t, "C_Login failed for "+Mark, second.Message)
	require.Len(t, second.Fields, 1, "an error has the place it was logged at")
	assert.Equal(t, "src", second.Fields[0].Key)
	assert.Contains(t, second.Fields[0].Value, "capture_test.go:")

	// the file has the same lines, each one JSON, and no PIN
	assert.NotContains(t, file.String(), "4321-the-pin")
	lines := strings.Split(strings.TrimSuffix(file.String(), "\n"), "\n")
	require.Len(t, lines, 2)
	for _, line := range lines {
		var record map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &record), line)
		assert.Contains(t, record, "time")
	}
	assert.NoError(t, c.Err())
}

func TestCaptureLines(t *testing.T) {
	t.Parallel()
	var file bytes.Buffer
	c := NewCapture(&file, nil, 10)

	// a piece of a line is kept until its end arrives
	n, err := c.Write([]byte("first "))
	require.NoError(t, err)
	assert.Equal(t, 6, n)
	assert.Empty(t, c.Since(0))
	assert.Empty(t, file.String())

	_, _ = c.Write([]byte("line\nsecond line\nthi"))
	assert.Equal(t, []string{"first line", "second line"}, messages(c.Since(0)))
	_, _ = c.Write([]byte("rd\n"))
	assert.Equal(t, []string{"first line", "second line", "third"}, messages(c.Since(0)))
	assert.Equal(t, "first line\nsecond line\nthird\n", file.String())

	// a line that is not a record of xlog is its own message
	_, _ = c.Write([]byte("[1, 2]\nnull\n\"text\"\n{\"msg\": 7, \"n\": null, \"list\": [1, \"a\"]}\n"))
	entries := c.Since(3)
	require.Len(t, entries, 4)
	assert.Equal(t, []string{"[1, 2]", "null", `"text"`, "7"}, messages(entries))
	assert.Equal(t, []Field{{Key: "list", Value: `[1, "a"]`}, {Key: "n", Value: "null"}}, entries[3].Fields)
	assert.Equal(t, uint64(7), entries[3].Seq)
}

func TestCaptureRing(t *testing.T) {
	t.Parallel()
	c := NewCapture(nil, nil, 3)
	_, _ = c.Write([]byte("1\n2\n3\n4\n5\n"))

	entries := c.Since(0)
	assert.Equal(t, []string{"3", "4", "5"}, messages(entries), "the oldest lines are dropped")
	assert.Equal(t, uint64(3), entries[0].Seq)
	assert.Equal(t, []string{"5"}, messages(c.Since(4)))
	assert.Empty(t, c.Since(5))

	// a size that makes no sense keeps one line
	c = NewCapture(nil, nil, 0)
	_, _ = c.Write([]byte("1\n2\n"))
	assert.Equal(t, []string{"2"}, messages(c.Since(0)))
}

func TestCaptureLongLine(t *testing.T) {
	t.Parallel()
	c := NewCapture(nil, nil, 3)
	_, _ = c.Write(bytes.Repeat([]byte("a"), maxLine+10))
	entries := c.Since(0)
	require.Len(t, entries, 1, "a line without an end is cut")
	assert.Equal(t, maxLine, len(entries[0].Message))
	_, _ = c.Write([]byte("\n"))
	assert.Equal(t, strings.Repeat("a", 10), c.Since(1)[0].Message)

	// a line that is too long and has an end is cut too
	c = NewCapture(nil, nil, 3)
	_, _ = c.Write(append(bytes.Repeat([]byte("b"), maxLine+5), '\n'))
	entries = c.Since(0)
	require.Len(t, entries, 2)
	assert.Equal(t, maxLine, len(entries[0].Message))
	assert.Equal(t, "bbbbb", entries[1].Message)
}

// TestCaptureLongLineWithSecret checks that a secret is replaced when it
// is where a line that is too long is cut.
func TestCaptureLongLineWithSecret(t *testing.T) {
	t.Parallel()
	const secret = "4321-the-pin"
	// no half of the secret, however the line is cut
	leaked := func(t *testing.T, file *bytes.Buffer, c *Capture) {
		t.Helper()
		assert.NotContains(t, file.String(), "4321")
		assert.NotContains(t, file.String(), "the-pin")
		for _, entry := range c.Since(0) {
			assert.NotContains(t, entry.Message, "4321")
			assert.NotContains(t, entry.Message, "the-pin")
			assert.LessOrEqual(t, len(entry.Message), maxLine)
		}
		// the mark itself may be where a line that is too long is cut
		assert.Contains(t, strings.ReplaceAll(file.String(), "\n", ""), Mark)
	}

	// every place of the secret around the cut
	for _, before := range []int{maxLine - len(secret) - 1, maxLine - len(secret), maxLine - 8, maxLine - 4, maxLine - 1, maxLine, maxLine + 1} {
		t.Run(fmt.Sprintf("one write, %d before", before-maxLine), func(t *testing.T) {
			t.Parallel()
			var file bytes.Buffer
			redactor := &Redactor{}
			require.True(t, redactor.Add(secret))
			c := NewCapture(&file, redactor, 8)
			line := append(bytes.Repeat([]byte("a"), before), secret...)
			line = append(line, bytes.Repeat([]byte("b"), 40)...)
			_, _ = c.Write(line)
			_, _ = c.Write([]byte("\n"))
			leaked(t, &file, c)
			// nothing else is lost. A secret that lies across the cut is
			// marked in the piece before it and in the piece after
			marks := Mark
			if before < maxLine && before+len(secret) > maxLine {
				marks += Mark
			}
			all := strings.ReplaceAll(file.String(), "\n", "")
			assert.Equal(t, strings.Repeat("a", before)+marks+strings.Repeat("b", 40), all)
		})

		t.Run(fmt.Sprintf("with an end, %d before", before-maxLine), func(t *testing.T) {
			t.Parallel()
			var file bytes.Buffer
			redactor := &Redactor{}
			require.True(t, redactor.Add(secret))
			c := NewCapture(&file, redactor, 8)
			line := append(bytes.Repeat([]byte("a"), before), secret...)
			line = append(line, "bb\n"...)
			_, _ = c.Write(line)
			leaked(t, &file, c)
		})
	}

	// the secret arrives in two writes, its first half where the line
	// would be cut
	for _, half := range []int{1, 4, len(secret) - 1} {
		t.Run(fmt.Sprintf("two writes, %d first", half), func(t *testing.T) {
			t.Parallel()
			var file bytes.Buffer
			redactor := &Redactor{}
			require.True(t, redactor.Add(secret))
			c := NewCapture(&file, redactor, 8)
			_, _ = c.Write(append(bytes.Repeat([]byte("a"), maxLine-half), secret[:half]...))
			assert.NotContains(t, file.String(), secret[:half], "the start of a secret waits for its rest")
			_, _ = c.Write([]byte(secret[half:] + " rest\n"))
			leaked(t, &file, c)
			all := strings.ReplaceAll(file.String(), "\n", "")
			assert.Equal(t, strings.Repeat("a", maxLine-half)+Mark+" rest", all)
		})
	}

	// two secrets that overlap at the cut: no part of either is written
	for _, before := range []int{maxLine - 10, maxLine - 6, maxLine - 2} {
		t.Run(fmt.Sprintf("overlap, %d before", before-maxLine), func(t *testing.T) {
			t.Parallel()
			var file bytes.Buffer
			redactor := &Redactor{}
			require.True(t, redactor.Add("abcdEFGH"))
			require.True(t, redactor.Add("EFGHijkl"))
			c := NewCapture(&file, redactor, 8)
			line := append(bytes.Repeat([]byte("-"), before), "abcdEFGHijkl"...)
			_, _ = c.Write(append(line, bytes.Repeat([]byte("-"), 30)...))
			_, _ = c.Write([]byte("\n"))
			all := strings.ReplaceAll(strings.ReplaceAll(file.String(), "\n", ""), Mark, "")
			assert.Equal(t, strings.Repeat("-", before+30), all, "what is left is what was around the secrets")
		})
	}

	// A line in which every byte is a part of a secret, from its start
	// on: there is no place to cut it that is outside a secret. Nothing
	// of it is written but marks.
	for name, tc := range map[string]struct {
		secrets []string
		line    []byte
	}{
		"one secret that overlaps itself": {
			secrets: []string{"zzzz"},
			line:    bytes.Repeat([]byte("z"), 2*maxLine+7),
		},
		"two secrets that overlap": {
			secrets: []string{"zzzz", "zyzz"},
			line: slices.Concat(
				bytes.Repeat([]byte("z"), maxLine-2),
				[]byte("yzz"),
				bytes.Repeat([]byte("z"), 40),
			),
		},
		"a secret that ends where the line is cut, in a row of them": {
			secrets: []string{"zyzy"},
			line:    bytes.Repeat([]byte("zy"), maxLine),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var file bytes.Buffer
			redactor := &Redactor{}
			for _, secret := range tc.secrets {
				require.True(t, redactor.Add(secret))
			}
			c := NewCapture(&file, redactor, 8)
			_, _ = c.Write(tc.line)
			assert.NotContains(t, file.String(), "z", "a piece is written before the line ends")
			_, _ = c.Write([]byte("\n"))
			assert.NotContains(t, file.String(), "z")
			assert.NotContains(t, file.String(), "y")
			for line := range strings.SplitSeq(strings.TrimSuffix(file.String(), "\n"), "\n") {
				assert.Empty(t, strings.ReplaceAll(line, Mark, ""), "a line has marks and nothing else")
			}
			entries := c.Since(0)
			require.NotEmpty(t, entries)
			for _, entry := range entries {
				assert.LessOrEqual(t, len(entry.Message), maxLine)
			}
			// the memory of the line is given back
			_, _ = c.Write([]byte("after\n"))
			assert.Equal(t, "after", c.Since(0)[len(c.Since(0))-1].Message)
		})
	}

	// a secret that is registered while a long line arrives: the bytes
	// that were kept for a shorter one are not counted as more
	t.Run("a longer secret in the middle of a line", func(t *testing.T) {
		t.Parallel()
		var file bytes.Buffer
		redactor := &Redactor{}
		require.True(t, redactor.Add("abcd"))
		c := NewCapture(&file, redactor, 8)
		_, _ = c.Write(bytes.Repeat([]byte("-"), maxLine+10))
		require.True(t, redactor.Add("a-much-longer-secret-than-the-first"))
		_, _ = c.Write([]byte("a-much-longer-secret-than-the-first abcd\n"))
		all := strings.ReplaceAll(file.String(), "\n", "")
		assert.Equal(t, strings.Repeat("-", maxLine+10)+Mark+" "+Mark, all)
	})
}

// TestRedactPieces checks the redaction of a text that is returned in
// pieces: every way to cut it gives the same as the whole, except that a
// secret across a cut is marked on both sides.
func TestRedactPieces(t *testing.T) {
	t.Parallel()
	r := &Redactor{}
	data := []byte("0123456789")
	assert.Zero(t, r.hold())
	assert.Equal(t, "01234", string(r.redact(data, 0, 5)), "no secret")
	assert.Equal(t, "56789", string(r.redact(data, 5, 10)))
	assert.Empty(t, r.redact(data, 5, 5))

	require.True(t, r.Add("3456"))
	assert.Equal(t, 3, r.hold())
	assert.Equal(t, "012"+Mark+"789", string(r.Redact(data)))
	for cut, want := range map[int][2]string{
		2: {"01", "2" + Mark + "789"},
		3: {"012", Mark + "789"}, // at its start
		4: {"012" + Mark, Mark + "789"},
		6: {"012" + Mark, Mark + "789"},
		7: {"012" + Mark, "789"}, // at its end
		8: {"012" + Mark + "7", "89"},
	} {
		assert.Equal(t, want[0], string(r.redact(data, 0, cut)), "before %d", cut)
		assert.Equal(t, want[1], string(r.redact(data, cut, len(data))), "after %d", cut)
	}

	// secrets that overlap, and one that only touches them
	require.True(t, r.Add("1234"))
	require.True(t, r.Add("7890"))
	assert.Equal(t, []span{{start: 1, end: 7}}, r.cover(data))
	assert.Equal(t, "0"+Mark+"789", string(r.Redact(data)))
	longer := []byte("01234567890")
	assert.Equal(t, []span{{start: 1, end: 7}, {start: 7, end: 11}}, r.cover(longer), "two that touch are two")
	assert.Equal(t, "0"+Mark+Mark, string(r.Redact(longer)))
	for cut := range len(longer) + 1 {
		got := string(r.redact(longer, 0, cut)) + string(r.redact(longer, cut, len(longer)))
		assert.NotContains(t, strings.ReplaceAll(got, Mark, ""), "1", "cut at %d", cut)
		assert.Equal(t, "0", strings.ReplaceAll(got, Mark, ""), "cut at %d", cut)
	}

	// a secret that overlaps itself
	r = &Redactor{}
	require.True(t, r.Add("zzzz"))
	assert.Equal(t, Mark, string(r.Redact([]byte("zzzzzz"))))
	assert.Equal(t, "zzz", string(r.Redact([]byte("zzz"))), "three are not the secret")
	assert.Equal(t, "-"+Mark+"-"+Mark, string(r.Redact([]byte("-zzzzz-zzzz"))))
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestCaptureWriteError(t *testing.T) {
	t.Parallel()
	c := NewCapture(failingWriter{}, nil, 3)
	n, err := c.Write([]byte("one\ntwo\n"))
	require.NoError(t, err, "what is logged goes on")
	assert.Equal(t, 8, n)
	assert.Equal(t, []string{"one", "two"}, messages(c.Since(0)), "the lines are kept in memory")
	require.Error(t, c.Err())
	assert.Equal(t, "write the log: disk full", c.Err().Error())
}

func TestCaptureNext(t *testing.T) {
	t.Parallel()
	c := NewCapture(nil, nil, 10)
	_, _ = c.Write([]byte("one\n"))

	// what is there is returned at once
	assert.Equal(t, []string{"one"}, messages(c.Next(context.Background(), 0)))

	// otherwise Next waits for a line
	got := make(chan []Entry)
	go func() { got <- c.Next(context.Background(), 1) }()
	select {
	case entries := <-got:
		t.Fatalf("Next returned %v before a line arrived", entries)
	case <-time.After(20 * time.Millisecond):
	}
	_, _ = c.Write([]byte("tw"))
	_, _ = c.Write([]byte("o\nthree\n"))
	select {
	case entries := <-got:
		assert.Equal(t, []string{"two", "three"}, messages(entries))
	case <-time.After(5 * time.Second):
		t.Fatal("Next did not return")
	}

	// or for the end of the context
	ctx, cancel := context.WithCancel(context.Background())
	go func() { got <- c.Next(ctx, 3) }()
	cancel()
	select {
	case entries := <-got:
		assert.Nil(t, entries)
	case <-time.After(5 * time.Second):
		t.Fatal("Next did not return")
	}
}

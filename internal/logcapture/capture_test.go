package logcapture

import (
	"bytes"
	"context"
	"encoding/json"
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

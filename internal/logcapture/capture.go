package logcapture

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"slices"
	"sync"

	"github.com/cockroachdb/errors"
)

// DefaultLines is the number of lines a Capture keeps in memory.
const DefaultLines = 2000

// maxLine is the length at which a line that has no end is cut, and the
// most a stored line has: a longer one is stored in pieces.
const maxLine = 1 << 20

// The fields of a record of the xlog JSON formatter that have a place of
// their own in an Entry.
const (
	fieldTime    = "time"
	fieldLevel   = "level"
	fieldPackage = "pkg"
	fieldFunc    = "func"
	fieldMessage = "msg"
)

// Field is a field of a log record that has no place of its own in an
// Entry.
type Field struct {
	Key   string
	Value string
}

// Entry is one line of the log.
type Entry struct {
	// Seq numbers the lines of a Capture from 1, without gaps.
	Seq uint64
	// Time is the time as xlog wrote it: RFC 3339, UTC.
	Time string
	// Level is the letter of the level: C, E, W, N, I, T or D.
	Level string
	// Package is the package that logged.
	Package string
	// Func is the function that logged, when xlog recorded it.
	Func string
	// Message is the text of the record, or the whole line when the line
	// is not a record of xlog.
	Message string
	// Fields are the other fields, sorted by key.
	Fields []Field
}

// Capture takes lines of a log. It replaces the registered secrets in a
// line, writes the line to a file and keeps the last lines in memory.
//
// It is the io.Writer of the xlog JSON formatter. It is safe for use by
// several goroutines.
type Capture struct {
	redactor *Redactor

	mu  sync.Mutex
	out io.Writer
	err error
	// partial is the line that has no end yet. Its first stored bytes
	// were stored already, in a piece of a line that was too long: they
	// stay only so that a secret that started in them is found.
	partial []byte
	stored  int
	// ring has the last lines; first is the index of the oldest.
	ring  []Entry
	first int
	seq   uint64
	// changed is closed when a line arrives, and replaced.
	changed chan struct{}
}

// NewCapture returns a Capture that writes to out, which may be nil, and
// keeps the last size lines.
func NewCapture(out io.Writer, redactor *Redactor, size int) *Capture {
	if redactor == nil {
		redactor = &Redactor{}
	}
	return &Capture{
		redactor: redactor,
		out:      out,
		ring:     make([]Entry, 0, max(size, 1)),
		changed:  make(chan struct{}),
	}
}

// Write takes a part of the log: one line, several lines or a piece of a
// line. It always reports that everything was taken: a log that cannot be
// written does not stop what is logged. Err has the reason.
func (c *Capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	before := c.seq
	c.partial = append(c.partial, p...)
	for {
		// the bytes that were stored are of a line without an end
		if end := bytes.IndexByte(c.partial[c.stored:], '\n'); end >= 0 {
			end += c.stored
			c.line(c.partial[:end], c.stored, end)
			c.partial, c.stored = c.partial[end+1:], 0
			continue
		}
		// A line without an end is stored in pieces when it is too long.
		// A piece ends where the bytes after it show whether a secret
		// crosses the place, and the last bytes of the piece stay: a
		// secret that started in them is found with the piece after.
		// So no piece has a part of a secret, wherever the line is cut.
		hold := c.redactor.hold()
		if len(c.partial)-c.stored < maxLine+hold {
			break
		}
		cut := c.stored + maxLine
		// no secret of the piece reaches further than hold after it:
		// the rest of a write that is much longer is not read again
		// for every piece
		c.line(c.partial[:cut+hold], c.stored, cut)
		keep := max(cut-hold, 0)
		c.partial, c.stored = c.partial[keep:], cut-keep
	}
	if len(c.partial) == 0 {
		// do not keep the memory of a long line
		c.partial = nil
	}
	if c.seq != before {
		close(c.changed)
		c.changed = make(chan struct{})
	}
	return len(p), nil
}

// line takes the bytes of data from from up to to, a line or a piece of
// one: the secrets in it are replaced, and it is stored, in pieces when it
// is too long. The secrets are looked for in all of data and replaced
// before anything is cut, so no piece has a part of a secret. The caller
// holds the lock.
func (c *Capture) line(data []byte, from, to int) {
	line := c.redactor.redact(data, from, to)
	for len(line) > maxLine {
		c.store(line[:maxLine])
		line = line[maxLine:]
	}
	c.store(line)
}

// store writes a line that was redacted to the file and keeps it in
// memory. The caller holds the lock.
func (c *Capture) store(line []byte) {
	if c.out != nil {
		if _, err := c.out.Write(append(slices.Clone(line), '\n')); err != nil && c.err == nil {
			c.err = errors.WithMessage(err, "write the log")
		}
	}

	c.seq++
	entry := parse(line)
	entry.Seq = c.seq
	if len(c.ring) < cap(c.ring) {
		c.ring = append(c.ring, entry)
		return
	}
	c.ring[c.first] = entry
	c.first = (c.first + 1) % len(c.ring)
}

// Err returns the first error of writing to the file, or nil.
func (c *Capture) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Since returns the lines after the line with the given number that are
// still in memory, the oldest first.
func (c *Capture) Since(after uint64) []Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.since(after)
}

func (c *Capture) since(after uint64) []Entry {
	var out []Entry
	for i := range c.ring {
		if entry := c.ring[(c.first+i)%len(c.ring)]; entry.Seq > after {
			out = append(out, entry)
		}
	}
	return out
}

// Next waits until there is a line after the line with the given number,
// and returns what Since returns then. It returns nil when the context
// ends first.
func (c *Capture) Next(ctx context.Context, after uint64) []Entry {
	for {
		c.mu.Lock()
		if c.seq > after {
			entries := c.since(after)
			c.mu.Unlock()
			return entries
		}
		changed := c.changed
		c.mu.Unlock()

		select {
		case <-changed:
		case <-ctx.Done():
			return nil
		}
	}
}

// parse reads a line as a record of the xlog JSON formatter. A line that
// is not one becomes the message of the entry.
func parse(line []byte) Entry {
	var record map[string]json.RawMessage
	if err := json.Unmarshal(line, &record); err != nil || record == nil {
		return Entry{Message: string(line)}
	}
	var entry Entry
	for key, raw := range record {
		value := text(raw)
		switch key {
		case fieldTime:
			entry.Time = value
		case fieldLevel:
			entry.Level = value
		case fieldPackage:
			entry.Package = value
		case fieldFunc:
			entry.Func = value
		case fieldMessage:
			entry.Message = value
		default:
			entry.Fields = append(entry.Fields, Field{Key: key, Value: value})
		}
	}
	slices.SortFunc(entry.Fields, func(a, b Field) int { return cmp.Compare(a.Key, b.Key) })
	return entry
}

// text returns a JSON value as text: a string without its quotes, and
// everything else as it is written.
func text(raw json.RawMessage) string {
	if len(raw) > 0 && raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return s
		}
	}
	return string(raw)
}

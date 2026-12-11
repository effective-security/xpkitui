package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"
	"time"

	"github.com/cockroachdb/errors"
)

// timeFormat is the time of a record.
const timeFormat = "2006-01-02T15:04:05.000Z07:00"

// file is what the transcript needs of a file. A test gives one that
// fails.
type file interface {
	io.WriteCloser
	Sync() error
	Truncate(size int64) error
}

// transcript writes the records of a session, each with the digest of the
// one before it.
type transcript struct {
	file file
	// head is the digest of the last line; before the first one, the plan
	// digest.
	head string
	next int
	// size and sum are of the whole file.
	size int64
	sum  hash.Hash
	// broken is why nothing can be added any more.
	broken error
}

func newTranscript(f file, planDigest string) *transcript {
	return &transcript{
		file: f,
		head: planDigest,
		sum:  sha256.New(),
	}
}

// append adds a record, and returns when it is on the disk. A record that
// could not be written whole is taken out of the file again, so the next
// one can be added; when it cannot be taken out, none can.
func (t *transcript) append(now time.Time, step string, e Entry) error {
	if t.broken != nil {
		return t.broken
	}
	data, err := marshal(e, "")
	if err != nil {
		return err
	}
	line, err := marshal(Record{
		Seq:  t.next,
		Time: now.UTC().Format(timeFormat),
		Type: e.recordType(),
		Step: step,
		Data: data,
		Prev: t.head,
	}, "")
	if err != nil {
		return err
	}

	ended := append(bytes.Clone(line), '\n')
	n, err := t.file.Write(ended)
	if err == nil && n != len(ended) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = t.file.Sync()
	}
	if err != nil {
		err = errors.Wrapf(err, "write the record %s", e.recordType())
		if undo := t.file.Truncate(t.size); undo != nil {
			t.broken = errors.WithSecondaryError(
				errors.WithMessage(err, "the transcript has a part of a record"), undo)
			return t.broken
		}
		return err
	}
	_, _ = t.sum.Write(ended)
	t.size += int64(len(ended))
	t.head = hexSum(line)
	t.next++
	return nil
}

// marshal returns v as JSON, without the escapes that are for a page of
// HTML, and without a line feed at its end.
func marshal(v any, indent string) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", indent)
	if err := enc.Encode(v); err != nil {
		return nil, errors.WithMessage(err, "write JSON")
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// hexSum returns the SHA-256 of data in hex.
func hexSum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// digest returns the SHA-256 of the whole file, in hex.
func (t *transcript) digest() string {
	return hex.EncodeToString(t.sum.Sum(nil))
}

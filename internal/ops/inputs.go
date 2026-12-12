package ops

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/authority"

	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// maxInput is the largest input file of an operation: a profile, a
// configuration, a request, a certificate or the reference of a key.
const maxInput = 1 << 20

var (
	// ErrNotReviewed is the cause when an operation in which a key signs
	// is called with a request that was not reviewed: the label of the
	// new key is not decided, or the request does not say which content
	// of an input file was shown to the operator.
	ErrNotReviewed = errors.New("the request was not reviewed")

	// ErrInputChanged is the cause when an input file is not the one the
	// operator was shown any more.
	ErrInputChanged = errors.New("an input file changed after the request was reviewed")
	// ErrOffline is an operation that reaches a network, of a runner that
	// reaches none (Options.Offline).
	ErrOffline = errors.New("the network is off for this session")
)

// inputs reads the files a request names. In a review it notes the SHA-256
// of what it read. In the run it returns a file only when the file has the
// digest the review noted, so what is signed is what was shown.
type inputs struct {
	// pins has the digest of the review for each file, by its path. It is
	// nil in a review.
	pins map[string]string
	// review says that the files are read to be shown.
	review bool
	// seen has the digest of every file that was read.
	seen map[string]string
}

// reviewing returns the inputs of a review.
func reviewing() *inputs {
	return &inputs{
		review: true,
		seen:   make(map[string]string),
	}
}

// pinned returns the inputs of a run: the files with the digests a review
// noted.
func pinned(pins map[string]string) *inputs {
	return &inputs{
		pins: pins,
		seen: make(map[string]string),
	}
}

// sha256Hex returns the SHA-256 of data in hex.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ErrTooLarge is the cause when a file has more bytes than the operation
// reads.
var ErrTooLarge = errors.New("the file is too large")

// readInput reads a regular file of at most maxInput bytes, as readFile
// does.
func readInput(path string) ([]byte, error) {
	return readFile(path, maxInput)
}

// readFile reads a regular file of at most limit bytes. A pipe or a device
// is not opened for reading: it may never end. What is opened is looked at
// again, since the name may stand for another file by then.
//
// The content is read into one buffer of the size of the file, so that the
// caller that clears it, for a key, clears the only copy.
func readFile(path string, limit int64) ([]byte, error) {
	stat, err := os.Stat(path)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	if !stat.Mode().IsRegular() {
		return nil, errors.Errorf("%s is not a file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	defer func() { _ = f.Close() }()

	if stat, err = f.Stat(); err != nil {
		return nil, errors.Wrapf(err, "read %s", path)
	}
	if !stat.Mode().IsRegular() {
		return nil, errors.Errorf("%s is not a file", path)
	}
	if stat.Size() > limit {
		return nil, errors.Wrapf(ErrTooLarge, "%s is larger than %d bytes", path, limit)
	}
	// one byte more than the file has: a file that grew meanwhile fills it
	data := make([]byte, stat.Size()+1)
	n, err := io.ReadFull(f, data)
	switch {
	case err == nil:
		clear(data)
		return nil, errors.Errorf("%s changed while it was read", path)
	case !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF):
		clear(data)
		return nil, errors.Wrapf(err, "read %s", path)
	}
	return data[:n], nil
}

// read returns the content of a file of the request.
func (in *inputs) read(path string) ([]byte, error) {
	data, err := readInput(path)
	if err != nil {
		return nil, err
	}
	digest := sha256Hex(data)
	if !in.review {
		pin, ok := in.pins[path]
		if !ok {
			return nil, errors.Wrapf(ErrNotReviewed, "%s has no digest", path)
		}
		if pin != digest {
			return nil, errors.Wrapf(ErrInputChanged, "%s", path)
		}
	}
	in.seen[path] = digest
	return data, nil
}

// config reads a CA configuration and gives its content to the library
// (pkiconf.ParseCAConfig), so that the file is read once and only the file
// decides what the configuration is: the digest of the file stands for it.
// A value the library would take from another place, a file the value
// names (file://) or a store of secrets (secret://), is refused. A variable
// of the environment in a value is replaced, as the library does it: the
// environment is the one of this run, for the review and for the
// operation.
func (in *inputs) config(path string) (*authority.Config, error) {
	data, err := in.read(path)
	if err != nil {
		return nil, errors.WithMessage(err, "CA configuration")
	}
	cfg, err := pkiconf.ParseCAConfig(path, data)
	if err != nil {
		return nil, errors.WithMessagef(err, "CA configuration %s", path)
	}
	return cfg, nil
}

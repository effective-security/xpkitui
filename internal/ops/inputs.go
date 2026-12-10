package ops

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/x/configloader"
	libpath "github.com/effective-security/x/fileutil/resolve"
	"github.com/effective-security/xpki/v2/authority"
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

// outside returns a value of a configuration that the loader of the
// library would take from another place than the file: from a file the
// value names (file://) or from a store of secrets. It is empty when there
// is none. The loader replaces the variables of the environment first, so
// the value is looked at before and after that.
func outside(node any) string {
	switch v := node.(type) {
	case string:
		for _, source := range []string{configloader.FileSource, configloader.SecretSource} {
			if strings.Contains(v, source) || strings.Contains(os.ExpandEnv(v), source) {
				return v
			}
		}
	case []any:
		for _, item := range v {
			if found := outside(item); found != "" {
				return found
			}
		}
	case map[string]any:
		for key, item := range v {
			if found := cmp.Or(outside(key), outside(item)); found != "" {
				return found
			}
		}
	case map[any]any:
		for key, item := range v {
			if found := cmp.Or(outside(key), outside(item)); found != "" {
				return found
			}
		}
	}
	return ""
}

// loadConfig calls the loader of the library, which fails on some files
// with a panic: a profile that is null in the file is one.
func loadConfig(path string) (cfg *authority.Config, err error) {
	defer func() {
		if p := recover(); p != nil {
			cfg, err = nil, errors.Errorf("the library can not load it: %v", p)
		}
	}()
	return authority.LoadConfig(path)
}

// config loads a CA configuration as the library does, which reads the
// file itself. The file is read before and after that: the configuration
// is taken only when the file had the same content both times. A file that
// is changed and changed back in between is not noticed; the library has
// no call that takes the content.
//
// Only the file decides what the configuration is, so that the digest of
// the file stands for it. The loader of the library would read another
// file for a path with a variable or a ~ in it, and would take a value
// that starts with file:// or secret:// from another place: such a path
// and such a configuration are refused. A variable of the environment in a
// value is replaced, as the library does it: the environment is the one of
// this run, for the review and for the operation.
func (in *inputs) config(path string) (*authority.Config, error) {
	if libpath.ExpandPath(path) != path {
		return nil, errors.Errorf("CA configuration %s: the path has a variable or a ~, which the library replaces: it would read another file", path)
	}
	if _, err := in.read(path); err != nil {
		return nil, errors.WithMessage(err, "CA configuration")
	}
	before := in.seen[path]

	var tree any
	if err := configloader.Unmarshal(path, &tree); err != nil {
		return nil, errors.WithMessagef(err, "CA configuration %s", path)
	}
	if value := outside(tree); value != "" {
		return nil, errors.Errorf("CA configuration %s: the value %q is taken from another place than this file, which was not reviewed with it", path, value)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return nil, errors.WithMessagef(err, "CA configuration %s", path)
	}
	if _, err := in.read(path); err != nil {
		return nil, errors.WithMessage(err, "CA configuration")
	}
	if in.seen[path] != before {
		return nil, errors.Wrapf(ErrInputChanged, "%s", path)
	}
	for name, profile := range cfg.Profiles {
		if profile == nil {
			return nil, errors.Errorf("CA configuration %s: the profile %q is empty", path, name)
		}
	}
	return cfg, nil
}

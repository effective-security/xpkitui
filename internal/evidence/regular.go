package evidence

import (
	"io"
	"os"

	"github.com/cockroachdb/errors"
)

// readRegular reads the file name of root, which must be a regular file:
// it is opened without waiting (openFlags), so that a FIFO in its place is
// refused and does not hold the program until a writer comes.
func readRegular(root *os.Root, name string) ([]byte, error) {
	f, err := root.OpenFile(name, openFlags, 0)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, errors.WithStack(err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.Newf("%s is not a file", name)
	}
	data, err := io.ReadAll(f)
	return data, errors.WithStack(err)
}

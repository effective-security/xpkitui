package ops

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/cockroachdb/errors"
)

// SaveRequest writes what an operation of Inspect returned to files: the
// --out and --output of xpki-tool. The operation that made the documents
// is not run again, so what is written is what was shown.
type SaveRequest struct {
	// Folder is the folder the files are written to.
	Folder string
	// Files are the documents, each with the name of its file in Folder.
	Files []Document
	// Force replaces a file that exists.
	Force bool
}

// Validate reports what is wrong with the request, without looking at the
// folder: no folder, no file, a name that is not the name of a file in
// the folder, or two files with one name.
func (req *SaveRequest) Validate() error {
	if req.Folder == "" {
		return errors.New("a folder is required")
	}
	if len(req.Files) == 0 {
		return errors.New("there is nothing to save")
	}
	seen := make(map[string]bool, len(req.Files))
	for _, f := range req.Files {
		if err := CheckFileName(f.Name); err != nil {
			return err
		}
		if seen[f.Name] {
			return errors.Errorf("two files have the name %s", f.Name)
		}
		seen[f.Name] = true
	}
	return nil
}

// CheckFileName reports a name that is not the name of a file in a
// folder: an empty one, one with a separator, and the names of the folder
// itself and the one above.
func CheckFileName(name string) error {
	switch {
	case name == "":
		return errors.New("a name of the file is required")
	case name == "." || name == ".." || strings.ContainsAny(name, `/\`) || name != filepath.Base(name):
		return errors.Errorf("%q is not the name of a file in the folder", name)
	}
	return nil
}

// Paths returns the files the request writes.
func (req *SaveRequest) Paths() []string {
	out := make([]string, len(req.Files))
	for i, f := range req.Files {
		out[i] = filepath.Join(req.Folder, f.Name)
	}
	return out
}

// SaveResult names the files that were written.
type SaveResult struct {
	// Files are the paths, in the order of the request.
	Files []string
}

// Save writes the documents of the request with mode 0644: none of them
// is a secret. A file that exists is not replaced without Force
// (ErrOutputExists), which is found out for every file before one is
// written. When a file cannot be written, the result names the ones that
// were, and comes with the error.
func (r *Runner) Save(ctx context.Context, req *SaveRequest) (*SaveResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	paths := req.Paths()
	for _, path := range paths {
		if err := checkOutput(path, req.Force); err != nil {
			return nil, err
		}
	}
	result := &SaveResult{}
	for i, path := range paths {
		if err := ctx.Err(); err != nil {
			return result, errors.WithStack(err)
		}
		if err := writePublic(path, req.Files[i].Data, req.Force); err != nil {
			return result, err
		}
		result.Files = append(result.Files, path)
	}
	return result, nil
}

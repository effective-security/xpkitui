package ceremony

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// A rehearsal is in RehearsalFolder of an output folder, in a folder with
// the name of its plan: the folder of a plan is not written to. It is
// replaced as a whole, so a folder there is only replaced when it has
// nothing but what a rehearsal writes.
var (
	// ErrRehearsalThere is a rehearsal that is there and that the caller
	// did not say to replace (RehearseOptions.Replace).
	ErrRehearsalThere = errors.New("there is a rehearsal already")
	// ErrNotRehearsal is a folder in the place of a rehearsal with
	// something else in it: it is never replaced.
	ErrNotRehearsal = errors.New("the folder is not one of a rehearsal")
)

// Place is the folder of the rehearsal of a plan, before one is written.
type Place struct {
	// Dir is the folder.
	Dir string
	// There says that the folder has a rehearsal, which a new one
	// replaces: of the plan Plan, made at Made. Plan is empty when its
	// ExpectFile cannot be read.
	There bool
	Plan  string
	Made  time.Time
}

// RehearsalPath returns the folder of the rehearsal of the plan of a
// report in an output folder; empty without an output folder, or for a
// plan whose name is not the name of a folder.
func RehearsalPath(output string, r *Report) string {
	dir := rehearsalDir(r)
	if output == "" || dir == "" {
		return ""
	}
	return filepath.Join(output, filepath.FromSlash(dir))
}

// rehearsalDir is RehearsalPath in the output folder, with "/".
func rehearsalDir(r *Report) string {
	if r == nil || r.Plan == nil || !idPattern.MatchString(r.Plan.Name) || len(r.Plan.Name) > maxName {
		return ""
	}
	return path.Join(RehearsalFolder, r.Plan.Name)
}

// The names the folder of a rehearsal has while it is replaced: no plan has
// a name that starts with a dot.
func newDir(dir string) string { return path.Join(path.Dir(dir), "."+path.Base(dir)+"-new") }
func oldDir(dir string) string { return path.Join(path.Dir(dir), "."+path.Base(dir)+"-old") }

// FindPlace looks at the folder the rehearsal of a plan is written to in an
// output folder, and changes nothing. It is ErrNotRehearsal for a folder
// that has something else: a rehearsal of the plan cannot be written there.
func FindPlace(output string, r *Report) (*Place, error) {
	dir := rehearsalDir(r)
	if dir == "" {
		return nil, errors.Wrap(ErrPlanBlocked, "the plan has no name a folder can have")
	}
	root, err := openOutput(output)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return placeIn(root, dir)
}

// openOutput opens an output folder. What is in it is reached through it: a
// link that leads out of it is not followed.
func openOutput(output string) (*os.Root, error) {
	if output == "" {
		return nil, errors.New("there is no output folder to write the rehearsal to")
	}
	root, err := os.OpenRoot(output)
	return root, errors.WithMessage(err, "open the output folder")
}

// placeIn looks at the folder of a rehearsal, and at what a replacement that
// was interrupted left next to it: a rehearsal that it moved aside is still
// there, and the next one puts it back first; the rest is removed, so it has
// to be of a rehearsal as well.
func placeIn(root *os.Root, dir string) (*Place, error) {
	place := &Place{Dir: filepath.Join(root.Name(), filepath.FromSlash(dir))}
	for _, left := range []string{newDir(dir), oldDir(dir)} {
		if _, err := leftIn(root, left); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	for _, at := range []string{dir, oldDir(dir)} {
		names, err := filesOf(root, at)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(names) == 0 {
			return place, nil
		}
		if !marked(names) {
			return nil, errors.Wrapf(ErrNotRehearsal, "%s is not empty, and has no %s and %s",
				filepath.Join(root.Name(), filepath.FromSlash(at)), ExpectFile, DigestFile)
		}
		place.There = true
		if info, err := root.Stat(path.Join(at, ExpectFile)); err == nil {
			place.Made = info.ModTime()
		}
		if expect, err := readExpect(root, at); err == nil {
			place.Plan = expect.Plan
		}
		return place, nil
	}
	return place, nil
}

// filesOf returns the names of the files in a folder that a
// rehearsal may replace: it has files only, with names a rehearsal writes.
// Any other folder is ErrNotRehearsal.
func filesOf(root *os.Root, dir string) ([]string, error) {
	shown := filepath.Join(root.Name(), filepath.FromSlash(dir))
	info, err := root.Lstat(dir)
	if err != nil {
		return nil, errors.WithMessagef(err, "find %s", shown)
	}
	if !info.IsDir() {
		return nil, errors.Wrapf(ErrNotRehearsal, "%s is not a folder", shown)
	}
	list, err := fs.ReadDir(root.FS(), dir)
	if err != nil {
		return nil, errors.WithMessagef(err, "read %s", shown)
	}
	names := make([]string, 0, len(list))
	for _, f := range list {
		name := f.Name()
		if !f.Type().IsRegular() || (name != ExpectFile && name != DigestFile && !isResult(name)) {
			return nil, errors.Wrapf(ErrNotRehearsal, "%s has %q, which no rehearsal writes", shown, name)
		}
		names = append(names, name)
	}
	return names, nil
}

// marked reports the two files that tell a rehearsal from a folder of
// certificates.
func marked(names []string) bool {
	return slices.Contains(names, ExpectFile) && slices.Contains(names, DigestFile)
}

// leftIn returns the names of the files in a folder that an interrupted
// replacement left. It may have less than a rehearsal has, but no
// certificate or CRL without the files that mark it: they are written first
// (write) and removed last (removeFiles). Any other folder is
// ErrNotRehearsal.
func leftIn(root *os.Root, dir string) ([]string, error) {
	names, err := filesOf(root, dir)
	if err != nil {
		return nil, err
	}
	if !marked(names) && slices.ContainsFunc(names, isResult) {
		return nil, errors.Wrapf(ErrNotRehearsal, "%s has certificates or CRLs, and no %s and %s",
			filepath.Join(root.Name(), filepath.FromSlash(dir)), ExpectFile, DigestFile)
	}
	return names, nil
}

// isResult reports the name of a certificate or a CRL of a rehearsal.
func isResult(name string) bool {
	return strings.HasSuffix(name, ops.ExtCertificate) || strings.HasSuffix(name, ops.ExtCRL)
}

// readExpect reads ExpectFile in a folder, of any plan.
func readExpect(root *os.Root, dir string) (*Expect, error) {
	data, err := pkiconf.ReadFileIn(root, path.Join(dir, ExpectFile))
	if err != nil {
		return nil, errors.WithMessagef(err, "read %s", ExpectFile)
	}
	return decodeExpect(data)
}

// removeFiles removes a folder of a rehearsal, and nothing that a rehearsal
// does not write. The certificates and the CRLs go first: when it is
// interrupted, what is left is still known as one of a rehearsal (leftIn).
func removeFiles(root *os.Root, dir string) error {
	names, err := leftIn(root, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	slices.SortStableFunc(names, func(a, b string) int {
		switch ca, cb := isResult(a), isResult(b); {
		case ca == cb:
			return 0
		case ca:
			return -1
		}
		return 1
	})
	for _, name := range names {
		if err := root.Remove(path.Join(dir, name)); err != nil {
			return errors.WithMessagef(err, "remove %s", path.Join(dir, name))
		}
	}
	return errors.WithMessagef(root.Remove(dir), "remove %s", dir)
}

// outsideOf checks that no file of a plan is in a folder a rehearsal
// replaces or removes, by its path or by a link that leads there.
func outsideOf(dir string, r *Report) error {
	dir, err := filepath.EvalSymlinks(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.WithMessage(err, "find the folder of the rehearsal")
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return errors.WithMessage(err, "find the folder of the rehearsal")
	}
	for _, f := range r.Files {
		at, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(r.Path), filepath.FromSlash(f.Path)))
		if err != nil {
			return errors.WithMessagef(err, "find %s", f.Path)
		}
		if at, err = filepath.Abs(at); err != nil {
			return errors.WithMessagef(err, "find %s", f.Path)
		}
		if rel, err := filepath.Rel(dir, at); err == nil && filepath.IsLocal(rel) {
			return errors.Wrapf(ErrPlanBlocked, "%s is in %s, which the rehearsal replaces", f.Path, dir)
		}
	}
	return nil
}

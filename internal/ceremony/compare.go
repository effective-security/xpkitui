package ceremony

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/oid"

	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/pkiconf"
)

// Found is the rehearsal of a plan in an output folder, as it is found there:
// of the plan as it is, or of an earlier version of it.
type Found struct {
	// Dir is its folder (RehearsalPath).
	Dir string
	// Expect is its ExpectFile; nil when the file cannot be read.
	Expect *Expect
	// Current says that it is the rehearsal of the plan as it is: a
	// session takes it (ReadRehearsal).
	Current bool
	// Stale says that it is of another version of the plan: the plan
	// changed since.
	Stale bool
	// Problem says why it does not apply to the plan as it is; empty when
	// it is current.
	Problem string
	// Certificates are the files of the certificates it has, by the ID of
	// their root, signing or bundle in the plan as it is, and CRLs the ones
	// of its CRLs, by the ID of their entry.
	Certificates map[string]string
	CRLs         map[string]string
}

// FindRehearsal reads the rehearsal of the plan of a report in an output
// folder (RehearsalPath), of whatever version of the plan it is, through the
// output folder: a link that leads out of it is not followed. It is nil when
// the plan has no rehearsal there, or when there is no output folder. A
// rehearsal that does not apply to the plan says why (Found.Problem); an
// error is a folder or a file that cannot be read.
func FindRehearsal(r *Report, output string) (*Found, error) {
	dir := rehearsalDir(r)
	if dir == "" || output == "" {
		return nil, nil
	}
	root, err := openOutput(output)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	name := path.Join(dir, ExpectFile)
	data, err := pkiconf.ReadFileIn(root, name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.WithMessagef(err, "read %s", name)
	}

	found := &Found{
		Dir:          RehearsalPath(output, r),
		Certificates: map[string]string{},
		CRLs:         map[string]string{},
	}
	expect, decodeErr := decodeExpect(data)
	// the certificates of the entries of the plan as it is, and of the
	// ones only the rehearsal has, with the prefix it was written with
	ids, crls := map[string]bool{}, map[string]bool{}
	for _, e := range r.Plan.entries() {
		switch e.kind {
		case kindRequest:
		case kindCRL:
			crls[e.id] = true
		default:
			ids[e.id] = true
		}
	}
	if expect != nil {
		for _, x := range expect.Entries {
			if x.Certificate != nil {
				ids[x.ID] = true
			}
			if x.CRL != nil {
				crls[x.ID] = true
			}
		}
	}
	prefix := rehearsedPrefix(root, dir, expect, r.Plan.Output.Prefix)
	for id := range ids {
		name := path.Join(dir, prefix+id+ops.ExtCertificate)
		if regularIn(root, name) {
			found.Certificates[id] = filepath.Join(root.Name(), filepath.FromSlash(name))
		}
	}
	for id := range crls {
		name := path.Join(dir, prefix+id+ops.ExtCRL)
		if regularIn(root, name) {
			found.CRLs[id] = filepath.Join(root.Name(), filepath.FromSlash(name))
		}
	}
	if decodeErr != nil {
		found.Problem = decodeErr.Error()
		return found, nil
	}
	found.Expect = expect
	if _, err := ReadRehearsal(r, output); err != nil {
		if !errors.Is(err, ErrNotRehearsed) && !errors.Is(err, ErrPlanBlocked) {
			return nil, err
		}
		found.Problem = err.Error()
		found.Stale = r.Digest != "" && found.Expect.PlanDigest != r.Digest
		return found, nil
	}
	found.Current = true
	return found, nil
}

// rehearsedPrefix returns the prefix of the files of the certificates and
// the CRLs of a rehearsal: the one of the plan as it is when every file the
// rehearsal made is there with it, or else the one they all have in the
// folder of the rehearsal, since a rehearsal of an earlier version of the
// plan was written with the prefix the plan had then. The prefix of the
// plan when no other fits.
func rehearsedPrefix(root *os.Root, dir string, e *Expect, current string) string {
	// the names of the files, without their prefix
	var files []string
	if e != nil {
		for _, x := range e.Entries {
			if x.Certificate != nil {
				files = append(files, x.ID+ops.ExtCertificate)
			}
			if x.CRL != nil {
				files = append(files, x.ID+ops.ExtCRL)
			}
		}
	}
	if len(files) == 0 {
		return current
	}
	fits := func(prefix string) bool {
		return !slices.ContainsFunc(files, func(file string) bool {
			return !regularIn(root, path.Join(dir, prefix+file))
		})
	}
	if fits(current) {
		return current
	}
	list, err := fs.ReadDir(root.FS(), dir)
	if err != nil {
		return current
	}
	for _, f := range list {
		if prefix, ok := strings.CutSuffix(f.Name(), files[0]); ok && fits(prefix) {
			return prefix
		}
	}
	return current
}

// regularIn reports a regular file in a folder, not followed out of it.
func regularIn(root *os.Root, name string) bool {
	info, err := root.Stat(name)
	return err == nil && info.Mode().IsRegular()
}

// The states of an entry in the comparison of two rehearsals.
const (
	// ChangeNew is an entry the earlier rehearsal does not have.
	ChangeNew = "new"
	// ChangeGone is an entry of the earlier rehearsal the later one does
	// not have.
	ChangeGone = "gone"
	// ChangeChanged is an entry whose request, certificate or CRL differs.
	ChangeChanged = "changed"
)

// Change is an entry that differs between two rehearsals.
type Change struct {
	// ID and Kind are the ID and the kind of the entry.
	ID   string
	Kind string
	// State is ChangeNew, ChangeGone or ChangeChanged.
	State string
	// Differences are the fields that differ, for ChangeChanged:
	// "certificate lifetime: was `a`, is `b`".
	Differences []string
}

// CompareRehearsals returns the entries whose request, certificate or CRL
// differs between an earlier rehearsal and a later one, field by field,
// in the order of the later one, then the entries only the earlier one
// has. It is empty when the two made the same: keys, serial numbers and
// dates are not a part of a rehearsal. Without an earlier rehearsal it
// is nil.
func CompareRehearsals(before, after *Expect) []Change {
	if before == nil || after == nil {
		return nil
	}
	var out []Change
	for _, x := range after.Entries {
		was := expected(before, x.ID, x.Kind)
		if was == nil {
			out = append(out, Change{
				ID:    x.ID,
				Kind:  x.Kind,
				State: ChangeNew,
			})
			continue
		}
		var diff []string
		for _, d := range changes(was.Request, x.Request, "was", "is") {
			diff = append(diff, "request "+d)
		}
		for _, d := range changes(was.Certificate, x.Certificate, "was", "is") {
			diff = append(diff, "certificate "+d)
		}
		for _, d := range changes(was.CRL, x.CRL, "was", "is") {
			diff = append(diff, "CRL "+d)
		}
		if len(diff) > 0 {
			out = append(out, Change{
				ID:          x.ID,
				Kind:        x.Kind,
				State:       ChangeChanged,
				Differences: diff,
			})
		}
	}
	for _, x := range before.Entries {
		if !slices.ContainsFunc(after.Entries, func(y Expectation) bool { return y.ID == x.ID && y.Kind == x.Kind }) {
			out = append(out, Change{
				ID:    x.ID,
				Kind:  x.Kind,
				State: ChangeGone,
			})
		}
	}
	return out
}

// Name is the name of an extension, as the library registers it: "key
// usage"; its identifier when it has none.
func (x ExtensionShape) Name() string {
	id, err := oid.Parse(x.ID)
	if err != nil {
		return x.ID
	}
	if name := oid.Name(id); name != "" {
		return name
	}
	return x.ID
}

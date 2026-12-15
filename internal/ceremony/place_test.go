package ceremony

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRehearsalPath: the folder has the name of the plan, and a name that is
// not the name of a folder gives none.
func TestRehearsalPath(t *testing.T) {
	t.Parallel()
	named := func(name string) *Report { return &Report{Plan: &Plan{Name: name}} }
	assert.Equal(t, filepath.Join("out", "rehearsal", "l1-ca"), RehearsalPath("out", named("l1-ca")))
	assert.Empty(t, RehearsalPath("", named("l1-ca")))
	assert.Empty(t, RehearsalPath("out", nil))
	assert.Empty(t, RehearsalPath("out", &Report{}))
	for _, name := range []string{"", ".", "..", "../other", "a/b", ".a-new", "a b"} {
		assert.Empty(t, RehearsalPath("out", named(name)), name)
		_, err := FindPlace(t.TempDir(), named(name))
		assert.ErrorIs(t, err, ErrPlanBlocked, name)
	}
}

// TestFindPlace looks at a folder that is missing, that is empty, that has a
// rehearsal, and that has something else, and rehearses into each.
func TestFindPlace(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	dir := RehearsalPath(e.output, e.report)
	opts := e.rehearseOptions()
	opts.Replace = false

	// missing: it is made
	place, err := FindPlace(e.output, e.report)
	require.NoError(t, err)
	assert.Equal(t, &Place{Dir: dir}, place)
	assert.NoDirExists(t, filepath.Join(e.output, RehearsalFolder), "nothing is made by looking")
	_, err = Rehearse(e.ctx, e.report, opts)
	require.NoError(t, err)

	// a rehearsal: it is replaced when the caller says so
	made := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	expect := filepath.Join(dir, ExpectFile)
	require.NoError(t, os.Chtimes(expect, made, made))
	place, err = FindPlace(e.output, e.report)
	require.NoError(t, err)
	assert.True(t, place.There)
	assert.Equal(t, "test-ca", place.Plan)
	assert.True(t, place.Made.Equal(made), place.Made)
	before, err := os.Stat(expect)
	require.NoError(t, err)
	_, err = Rehearse(e.ctx, e.report, opts)
	require.ErrorIs(t, err, ErrRehearsalThere)
	after, err := os.Stat(expect)
	require.NoError(t, err)
	assert.True(t, os.SameFile(before, after), "the rehearsal that was there is kept")
	opts.Replace = true
	_, err = Rehearse(e.ctx, e.report, opts)
	require.NoError(t, err)

	// a rehearsal whose expectation cannot be read is still one
	require.NoError(t, os.WriteFile(expect, []byte("{"), 0o600))
	place, err = FindPlace(e.output, e.report)
	require.NoError(t, err)
	assert.True(t, place.There)
	assert.Empty(t, place.Plan)

	// empty: it is used
	require.NoError(t, os.RemoveAll(dir))
	require.NoError(t, os.Mkdir(dir, 0o700))
	place, err = FindPlace(e.output, e.report)
	require.NoError(t, err)
	assert.False(t, place.There)
	opts.Replace = false
	_, err = Rehearse(e.ctx, e.report, opts)
	require.NoError(t, err)

	// something else is never replaced, whatever the caller says
	opts.Replace = true
	refused := func(name, want string) {
		t.Helper()
		_, err := FindPlace(e.output, e.report)
		require.ErrorIs(t, err, ErrNotRehearsal, name)
		assert.Contains(t, err.Error(), want, name)
		_, err = Rehearse(e.ctx, e.report, opts)
		require.ErrorIs(t, err, ErrNotRehearsal, name)
	}
	notes := filepath.Join(dir, "notes.txt")
	require.NoError(t, os.WriteFile(notes, []byte("mine"), 0o600))
	refused("a rehearsal with a file of somebody", `"notes.txt"`)
	assert.FileExists(t, notes)
	assert.FileExists(t, expect)
	require.NoError(t, os.Remove(notes))

	inner := filepath.Join(dir, "more.pem")
	require.NoError(t, os.Mkdir(inner, 0o700))
	refused("a rehearsal with a folder", `"more.pem"`)
	assert.DirExists(t, inner)
	require.NoError(t, os.Remove(inner))

	require.NoError(t, os.Remove(expect))
	refused("certificates with no rehearsal", ExpectFile)
	assert.FileExists(t, filepath.Join(dir, "t_root.pem"))

	require.NoError(t, os.RemoveAll(dir))
	require.NoError(t, os.WriteFile(dir, []byte("mine"), 0o600))
	refused("a file", "is not a folder")
	assert.FileExists(t, dir)

	// a link is not followed: what it leads to is kept
	elsewhere := filepath.Join(e.dir, "elsewhere")
	require.NoError(t, os.Mkdir(elsewhere, 0o700))
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.Symlink(elsewhere, dir))
	refused("a link", "is not a folder")
	assert.DirExists(t, elsewhere)
	require.NoError(t, os.Remove(dir))

	// what an interrupted rehearsal left is looked at too
	foreign := filepath.Join(e.output, newDir(rehearsalDir(e.report)))
	require.NoError(t, os.Mkdir(foreign, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(foreign, "notes.txt"), []byte("mine"), 0o600))
	_, err = Rehearse(e.ctx, e.report, opts)
	require.ErrorIs(t, err, ErrNotRehearsal)
	assert.FileExists(t, filepath.Join(foreign, "notes.txt"))

	require.NoError(t, os.RemoveAll(foreign))

	// no output folder, and one that is gone
	for _, output := range []string{"", filepath.Join(e.dir, "gone")} {
		_, err = FindPlace(output, e.report)
		require.Error(t, err)
		opts.Output = output
		_, err = Rehearse(e.ctx, e.report, opts)
		require.Error(t, err)
	}
	assert.NoDirExists(t, filepath.Join(e.dir, "gone"))
}

// TestRehearsalKeepsThePlan: a file of the plan that is in the folder the
// rehearsal replaces, by its path or by a link, stops the rehearsal before
// anything is removed.
func TestRehearsalKeepsThePlan(t *testing.T) {
	t.Parallel()
	for name, output := range map[string]func(e *engine) string{
		"a link into the output folder": func(e *engine) string { return e.output },
		"the folder of the plan":        func(e *engine) string { return e.planDir },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEngine(t, false)
			e.output = output(e)
			e.rehearse()
			inside := filepath.Join(RehearsalPath(e.output, e.report), "t_l1.pem")
			// a report of a plan that names the file: the lint refuses a
			// link that leads out of the folder of the plan
			report := *e.report
			at, err := filepath.Rel(e.planDir, inside)
			require.NoError(t, err)
			report.Files = append([]File{{Path: filepath.ToSlash(at)}}, report.Files...)

			_, err = Rehearse(e.ctx, &report, e.rehearseOptions())
			require.ErrorIs(t, err, ErrPlanBlocked)
			assert.Contains(t, err.Error(), "which the rehearsal replaces")
			assert.FileExists(t, inside)

			// what an interrupted replacement left is removed, so a file
			// of the plan there stops the rehearsal too
			current := RehearsalPath(e.output, e.report)
			for _, left := range []string{newDir(rehearsalDir(e.report)), oldDir(rehearsalDir(e.report))} {
				dir := filepath.Join(e.output, left)
				require.NoError(t, os.CopyFS(dir, os.DirFS(current)))
				inside := filepath.Join(dir, "t_l1.pem")
				at, err := filepath.Rel(e.planDir, inside)
				require.NoError(t, err)
				report.Files[0].Path = filepath.ToSlash(at)
				_, err = Rehearse(e.ctx, &report, e.rehearseOptions())
				require.ErrorIs(t, err, ErrPlanBlocked, left)
				assert.FileExists(t, inside)
				require.NoError(t, os.RemoveAll(dir))
			}
		})
	}
}

// TestLeftoversAreOfARehearsal: a folder with the name of one that an
// interrupted replacement leaves, and with certificates of somebody, is not
// put back and not removed, whether there is a rehearsal or not.
func TestLeftoversAreOfARehearsal(t *testing.T) {
	t.Parallel()
	for _, name := range []func(string) string{newDir, oldDir} {
		for _, current := range []bool{false, true} {
			for _, mark := range []string{"", ExpectFile, DigestFile} {
				e := newEngine(t, false)
				if current {
					e.rehearse()
				}
				dir := filepath.Join(e.output, name(rehearsalDir(e.report)))
				require.NoError(t, os.MkdirAll(dir, 0o700))
				cert := filepath.Join(dir, "certificate.pem")
				require.NoError(t, os.WriteFile(cert, []byte("mine"), 0o600))
				if mark != "" {
					require.NoError(t, os.WriteFile(filepath.Join(dir, mark), []byte("{}"), 0o600))
				}

				_, err := FindPlace(e.output, e.report)
				require.ErrorIs(t, err, ErrNotRehearsal, "%s %v %s", dir, current, mark)
				assert.Contains(t, err.Error(), filepath.Base(dir))
				_, err = Rehearse(e.ctx, e.report, e.rehearseOptions())
				require.ErrorIs(t, err, ErrNotRehearsal)
				root, err := os.OpenRoot(e.output)
				require.NoError(t, err)
				require.ErrorIs(t, removeFiles(root, name(rehearsalDir(e.report))), ErrNotRehearsal)
				require.NoError(t, root.Close())
				assert.FileExists(t, cert)
			}
		}
	}
}

// TestLeftoversOfAnInterruption: what an interrupted write or removal leaves
// has the files that mark a rehearsal while it has a certificate, and the
// next rehearsal removes it.
func TestLeftoversOfAnInterruption(t *testing.T) {
	t.Parallel()
	e := newEngine(t, false)
	e.rehearse()
	current := RehearsalPath(e.output, e.report)
	for _, name := range []string{newDir(rehearsalDir(e.report)), oldDir(rehearsalDir(e.report))} {
		for _, files := range [][]string{
			nil,
			{ExpectFile},
			{DigestFile},
			{ExpectFile, DigestFile},
			{ExpectFile, DigestFile, "t_root.pem"},
		} {
			dir := filepath.Join(e.output, name)
			require.NoError(t, os.Mkdir(dir, 0o700))
			for _, f := range files {
				require.NoError(t, os.WriteFile(filepath.Join(dir, f), nil, 0o600))
			}
			e.rehearse()
			assert.NoDirExists(t, dir, files)
			assert.FileExists(t, filepath.Join(current, ExpectFile))
		}
	}
}

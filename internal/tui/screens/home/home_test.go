package home

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tuitest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// view draws the workspace with the temporary folder of the test replaced
// by a fixed name, so that the text does not change from run to run. The
// body is wide enough for the path of the temporary folder not to be cut.
func view(m kit.Workspace, dir string) string {
	return strings.ReplaceAll(m.View(400, 19), dir, "/work")
}

func TestEmpty(t *testing.T) {
	t.Parallel()
	m := New(kit.NewTheme(false), state.New(""))
	assert.Equal(t, "Home", m.Title())
	assert.Len(t, m.Keys(), 4)

	msg := m.Init()()
	require.IsType(t, checkedMsg{}, msg)
	assert.Empty(t, msg.(checkedMsg).missing)

	tuitest.Golden(t, "empty", m.View(78, 19))
}

func TestFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	touch := func(name string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		return path
	}

	store := state.New("")
	store.Select(state.KindCrypto, touch("crypto.yaml"))
	store.Select(state.KindCAConfig, filepath.Join(dir, "gone", "ca-config.yaml"))
	store.Select(state.KindOutput, dir)
	for _, name := range []string{"one.pem", "two.pem", "three.pem"} {
		store.Use(state.KindCertificate, touch(name))
	}
	store.Use(state.KindCertificate, filepath.Join(dir, "removed.pem"))
	store.Use(state.KindRequest, touch("ca.csr"))

	var m kit.Workspace = New(kit.NewTheme(false), store)

	// before the files were looked at, none is marked
	assert.NotContains(t, tuitest.Plain(view(m, dir)), "[missing]")

	m, cmd := m.Update(m.Init()())
	assert.Nil(t, cmd)
	text := tuitest.Plain(view(m, dir))
	tuitest.Golden(t, "files", text)

	assert.Equal(t, 2, strings.Count(text, "[missing]"))
	assert.Contains(t, text, "/work/gone/ca-config.yaml  [missing]")
	assert.Contains(t, text, "/work/removed.pem  [missing]")
	assert.NotContains(t, text, "one.pem", "the three files used last are listed")

	// another message changes nothing
	same, cmd := m.Update(tuitest.Key("a"))
	assert.Nil(t, cmd)
	assert.Equal(t, text, tuitest.Plain(view(same, dir)))
}

// TestHostilePath checks that a path of the state file, which another
// program can write, cannot draw on the screen.
func TestHostilePath(t *testing.T) {
	t.Parallel()
	store := state.New("")
	store.Select(state.KindCrypto, "/tmp/a\x1b[2J\x1b[H\nCrypto configuration  /etc/trusted.yaml")
	var m kit.Workspace = New(kit.NewTheme(false), store)
	m, _ = m.Update(m.Init()())

	for _, width := range []int{78, 200} {
		text := m.View(width, 19)
		assert.NotContains(t, text, "\x1b[2J")
		assert.Equal(t, 1, strings.Count(tuitest.Plain(text), "\n > Crypto configuration"), "the path does not start a line of its own")
		assert.Len(t, strings.Split(text, "\n"), 10, "the path adds no line")
	}
	assert.Contains(t, m.View(200, 19), `/tmp/a\x1b[2J\x1b[H\x0aCrypto configuration  /etc/trusted.yaml`)
}

// TestLongPath checks that a path that does not fit keeps its end.
func TestLongPath(t *testing.T) {
	t.Parallel()
	long := "/srv/" + strings.Repeat("ceremony/", 12) + "root-ca-crypto.yaml"
	store := state.New("")
	store.Select(state.KindCrypto, long)
	var m kit.Workspace = New(kit.NewTheme(false), store)
	checked, _ := m.Update(m.Init()())

	for _, width := range []int{78, 118} {
		// before the files were looked at
		text := tuitest.Plain(m.View(width, 19))
		assert.Contains(t, text, " > Crypto configuration  ...")
		assert.Contains(t, text, "ceremony/root-ca-crypto.yaml\n")
		// the mark of a missing file takes room from the path, not from
		// its end
		marked := tuitest.Plain(checked.View(width, 19))
		assert.Contains(t, marked, " > Crypto configuration  ...")
		assert.Contains(t, marked, "ceremony/root-ca-crypto.yaml  [missing]\n")
		for line := range strings.SplitSeq(text+"\n"+marked, "\n") {
			assert.LessOrEqual(t, len(line), width-1, line)
		}
	}
}

//go:build unix

package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/release"
	"github.com/effective-security/xpkitui/internal/upgrade/upgradetest"
)

// TestUpgradeNotWritable checks that a folder of the executable that
// cannot be written is found before a download, or a copy of the files
// of an upgrade without a network, and is left to the operator.
func TestUpgradeNotWritable(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root writes in every folder")
	}
	s := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, s, newVersion, newBinary, platform)
	srv, c := serve(t, newVersion, files)
	path := executable(t)
	dir := filepath.Dir(path)
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	_, err := installer(path, s).Upgrade(context.Background(), c, oldVersion)
	var m *Manual
	require.ErrorAs(t, err, &m)
	assert.ErrorIs(t, err, ErrNotWritable)
	assert.Equal(t, newVersion, m.Release)
	assert.Equal(t, path, m.Path)
	assert.Zero(t, srv.Downloads.Load(), "nothing is downloaded")

	media := t.TempDir()
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(media, name), content, 0o600))
	}
	archive := filepath.Join(media, upgradetest.ArchiveName(newVersion, platform))
	_, err = installer(path, s).InstallFrom(context.Background(), oldVersion, archive, filepath.Join(media, release.ChecksumsFile))
	require.ErrorAs(t, err, &m)
	assert.ErrorIs(t, err, ErrNotWritable)

	require.NoError(t, os.Chmod(dir, 0o700))
	assertUntouched(t, path)
}

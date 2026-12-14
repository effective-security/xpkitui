//go:build unix

package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/release"
	"github.com/effective-security/xpkitui/internal/upgrade/upgradetest"
)

// TestInstallFIFO checks that a FIFO in place of a file is refused at
// once: it would wait for a writer that never comes, and ctrl+c is the
// one of the upgrade then.
func TestInstallFIFO(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, s, newVersion, newBinary, platform)
	archive := upgradetest.ArchiveName(newVersion, platform)
	for _, name := range []string{release.ChecksumsFile, release.SignatureFile, archive} {
		dir := media(t, files)
		require.NoError(t, os.Remove(filepath.Join(dir, name)))
		require.NoError(t, syscall.Mkfifo(filepath.Join(dir, name), 0o600))
		path := executable(t)
		_, err := installer(path, s).InstallFrom(context.Background(), oldVersion, filepath.Join(dir, archive), filepath.Join(dir, release.ChecksumsFile))
		assert.ErrorContains(t, err, "is not a file", name)
		assertUntouched(t, path)
	}
}

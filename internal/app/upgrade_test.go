package app

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/effective-security/xpkitui/internal/release"
	"github.com/effective-security/xpkitui/internal/state"
	"github.com/effective-security/xpkitui/internal/upgrade"
	"github.com/effective-security/xpkitui/internal/upgrade/upgradetest"
)

// runUpgradeOf runs xpkitui upgrade as build, on the executable path,
// with the key of s and the GitHub of api.
func runUpgradeOf(t *testing.T, api, build, path string, s *upgradetest.Signer) result {
	t.Helper()
	var out, errOut bytes.Buffer
	res := result{}
	res.code = run(config{
		args:   []string{"xpkitui", "upgrade"},
		out:    &out,
		errOut: &errOut,
		open: func() (terminal, error) {
			res.opened++
			return terminal{}, nil
		},
		harden:    func() error { return nil },
		statePath: filepath.Join(t.TempDir(), state.FileName),
		logBase:   t.TempDir(),
		api:       api,
		build:     build,
		installer: func() (*upgrade.Installer, error) {
			return &upgrade.Installer{
				Path:     path,
				Platform: upgrade.Platform(),
				Key:      s.Key,
			}, nil
		},
	})
	res.out, res.errOut = out.String(), errOut.String()
	return res
}

func TestUpgradeCommand(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, s, "v0.1.40", upgradetest.Binary("v0.1.40"), upgrade.Platform())
	srv := upgradetest.NewServer(t, upgradetest.Options{Tag: "v0.1.40", Files: files})
	path := filepath.Join(t.TempDir(), "xpkitui")
	require.NoError(t, os.WriteFile(path, []byte("the old one"), 0o755))

	res := runUpgradeOf(t, srv.URL, "v0.1.33", path, s)
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Empty(t, res.errOut)
	assert.Zero(t, res.opened, "the terminal is not used")
	archive := upgradetest.ArchiveName("v0.1.40", upgrade.Platform())
	assert.Equal(t, "The latest release is v0.1.40; this is v0.1.33.\n"+
		"The checksum file of v0.1.40 is signed by the key of the releases.\n"+
		"Downloading "+archive+".\n"+
		"Checking that the new binary runs here.\n"+
		"xpkitui v0.1.33 was upgraded to v0.1.40: "+path+"\n"+
		"The previous executable is "+path+".old; to go back, rename it to "+path+".\n"+
		"Start xpkitui again to use v0.1.40.\n", res.out)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, upgradetest.Binary("v0.1.40"), got)

	// the same again: nothing to do
	res = runUpgradeOf(t, srv.URL, "v0.1.40", path, s)
	assert.Equal(t, exitOK, res.code, res.errOut)
	assert.Equal(t, "This is the latest release, v0.1.40: there is nothing to upgrade.\n", res.out)
}

func TestUpgradeCommandRefused(t *testing.T) {
	t.Parallel()
	s := upgradetest.NewSigner(t)
	files := upgradetest.Release(t, s, "v0.1.40", upgradetest.Binary("v0.1.40"), upgrade.Platform())
	// a checksum file of the release, signed with the key of another
	files[release.SignatureFile] = upgradetest.NewSigner(t).Sign(files[release.ChecksumsFile], "xpkitui v0.1.40")
	srv := upgradetest.NewServer(t, upgradetest.Options{Tag: "v0.1.40", Files: files})
	path := filepath.Join(t.TempDir(), "xpkitui")
	require.NoError(t, os.WriteFile(path, []byte("the old one"), 0o755))

	res := runUpgradeOf(t, srv.URL, "v0.1.33", path, s)
	assert.Equal(t, exitError, res.code)
	assert.Contains(t, res.errOut, "xpkitui: upgrade: checksums.txt: the key ")
	assert.Contains(t, res.errOut, "signed with another key\nThe executable was not changed.\n")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "the old one", string(got))
	_, err = os.Stat(path + upgrade.OldSuffix)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

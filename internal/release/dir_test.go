package release

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The variables of TestReleaseDir. Without the first the test is skipped:
// a release is not a fixture of the tests, it is checked by the workflow
// of a release and by a maintainer (scripts/sign-release.sh).
const (
	// releaseDirEnv is the folder of the archives and checksums.txt.
	releaseDirEnv = "XPKITUI_RELEASE_DIR"
	// releaseVersionEnv is the version of the release: the folder has
	// the archive of each platform of the version and no other.
	releaseVersionEnv = "XPKITUI_RELEASE_VERSION"
	// releaseSignedEnv is the trusted comment the signature must have;
	// without it the signature is not checked.
	releaseSignedEnv = "XPKITUI_RELEASE_SIGNED"
	// releaseKeyEnv is the path of a public key that checks the
	// signature in place of the compiled one: the key a release candidate
	// is signed with, which is never the key of the releases, or the
	// previous key, which signs the release that brings a new one.
	releaseKeyEnv  = "XPKITUI_RELEASE_PUBKEY"
	archivePattern = "*.tar.gz"
	archivePrefix  = "xpkitui_"
	archiveSuffix  = ".tar.gz"
)

// platforms are those of a release (DESIGN.md, section 12), as the
// workflow of a release names its archives.
var platforms = []string{"linux_amd64", "linux_arm64", "darwin_arm64"}

// TestReleaseDir checks the files of a release in a folder, as the program
// reads them: checksums.txt names each archive of the folder once, with
// its digest, and the archives are those of the version.
func TestReleaseDir(t *testing.T) {
	dir := os.Getenv(releaseDirEnv)
	if dir == "" {
		t.Skip(releaseDirEnv + " names no release")
	}
	checksums, err := os.ReadFile(filepath.Join(dir, ChecksumsFile))
	require.NoError(t, err)

	var c Checksums
	if comment := os.Getenv(releaseSignedEnv); comment != "" {
		key, err := Key()
		require.NoError(t, err)
		if path := os.Getenv(releaseKeyEnv); path != "" {
			file, err := os.ReadFile(path)
			require.NoError(t, err)
			key, err = ParsePublicKey(file)
			require.NoError(t, err)
		}
		signature, err := os.ReadFile(filepath.Join(dir, SignatureFile))
		require.NoError(t, err)
		var trusted string
		c, trusted, err = verifyWith(key, checksums, signature)
		require.NoError(t, err)
		assert.Equal(t, comment, trusted, "the trusted comment")
		t.Logf("signed by the key %s: %q", key.ID(), trusted)
	} else {
		c, err = ParseChecksums(checksums)
		require.NoError(t, err)
	}

	archives, err := filepath.Glob(filepath.Join(dir, archivePattern))
	require.NoError(t, err)
	require.NotEmpty(t, archives)
	names := make([]string, 0, len(archives))
	for _, path := range archives {
		name := filepath.Base(path)
		names = append(names, name)
		f, err := os.Open(path)
		require.NoError(t, err)
		assert.NoError(t, c.Check(name, f), name)
		_ = f.Close()
	}
	assert.ElementsMatch(t, names, c.Names(), "the checksum file names the archives and nothing else")

	if version := os.Getenv(releaseVersionEnv); version != "" {
		want := make([]string, 0, len(platforms))
		for _, p := range platforms {
			want = append(want, archivePrefix+version+"_"+p+archiveSuffix)
		}
		assert.ElementsMatch(t, want, names, "the archives of %s", version)
	}
}

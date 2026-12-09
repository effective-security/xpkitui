package ops

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A CA configuration with one profile of a CA, and what the tests add to
// it.
const (
	plainConfig = "profiles:\n  ca:\n    description: %s\n    expiry: 1h\n    usages:\n      - cert sign\n    ca_constraint:\n      is_ca: true\n"
	// kept is in a file that a configuration names: it must not be read.
	kept = "KEPT-OUT-OF-THE-CONFIGURATION"
)

// configFile writes a CA configuration and returns its path.
func configFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// TestConfigurationIsItsFile refuses a CA configuration that the library
// would complete from another place: the digest of the file would not
// stand for it.
func TestConfigurationIsItsFile(t *testing.T) {
	t.Parallel()
	other := filepath.Join(t.TempDir(), "other.txt")
	require.NoError(t, os.WriteFile(other, []byte(kept), 0o600))

	values := map[string]string{
		"a file":                 "file://" + other,
		"a file after variables": `"${XPKITUI_NOT_SET}file://` + other + `"`,
		"a file that is missing": "file:///no/such/file",
		"a secret":               "secret://ca/description",
		"a secret in a variable": `"${secret://ca/description}"`,
	}
	for name, value := range values {
		path := configFile(t, "ca.yaml", strings.Replace(plainConfig, "%s", value, 1))
		_, err := Profiles(path)
		require.Error(t, err, name)
		assert.ErrorContains(t, err, "is taken from another place than this file", name)
		assert.NotContains(t, err.Error(), kept, name)
	}

	t.Run("in a list, in JSON", func(t *testing.T) {
		t.Parallel()
		path := configFile(t, "ca.json",
			`{"profiles":{"ca":{"expiry":"1h","usages":["file://`+other+`","cert sign"],"ca_constraint":{"is_ca":true}}}}`)
		_, err := Profiles(path)
		require.ErrorContains(t, err, "is taken from another place than this file")
		assert.NotContains(t, err.Error(), kept)
	})

	t.Run("under a key that is not text", func(t *testing.T) {
		t.Parallel()
		path := configFile(t, "ca.yaml", strings.Replace(plainConfig, "%s", "plain", 1)+
			"1:\n  2: file://"+other+"\n")
		_, err := Profiles(path)
		require.ErrorContains(t, err, "is taken from another place than this file")
		assert.NotContains(t, err.Error(), kept)
	})

	t.Run("a file that is no configuration", func(t *testing.T) {
		t.Parallel()
		_, err := Profiles(configFile(t, "ca.yaml", "profiles: [\n"))
		require.ErrorContains(t, err, "CA configuration")
		_, err = Profiles(configFile(t, "ca.json", "{"))
		require.ErrorContains(t, err, "CA configuration")
		_, err = Profiles(filepath.Join(t.TempDir(), "missing.yaml"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("the review and the operation refuse it too", func(t *testing.T) {
		t.Parallel()
		path := configFile(t, "ca.yaml", strings.Replace(plainConfig, "%s", "file://"+other, 1))
		r, _ := memory(t)
		_, err := r.ReviewRoot(context.Background(), &CreateRootRequest{
			Plain:      true,
			CSRProfile: csrProfile(t, trustyRoot),
			KeyLabel:   "root",
			CAConfig:   path,
			Profile:    "ca",
			Output:     filepath.Join(t.TempDir(), "root"),
		})
		require.ErrorContains(t, err, "is taken from another place than this file")
	})

	t.Run("a path the library would change", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		for _, sub := range []string{"a", "a$XPKITUI_NOT_SET", "a${XPKITUI_NOT_SET}"} {
			require.NoError(t, os.MkdirAll(filepath.Join(dir, sub), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, sub, "ca.yaml"),
				[]byte(strings.Replace(plainConfig, "%s", sub, 1)), 0o600))
		}
		// the library would read the file of the folder a for the others
		for _, sub := range []string{"a$XPKITUI_NOT_SET", "a${XPKITUI_NOT_SET}"} {
			_, err := Profiles(filepath.Join(dir, sub, "ca.yaml"))
			require.ErrorContains(t, err, "the path has a variable or a ~", sub)
		}
		_, err := Profiles(filepath.Join("~", "ca.yaml"))
		require.ErrorContains(t, err, "the path has a variable or a ~")

		list, err := Profiles(filepath.Join(dir, "a", "ca.yaml"))
		require.NoError(t, err)
		require.Len(t, list, 1)
		assert.Equal(t, "a", list[0].Description)
	})
}

// TestConfigurationWithAVariable keeps what the library does with a
// variable of the environment in a value: the environment is the one of
// the run.
func TestConfigurationWithAVariable(t *testing.T) {
	t.Setenv("XPKITUI_TEST_DESCRIPTION", "from the environment")
	path := configFile(t, "ca.yaml", strings.Replace(plainConfig, "%s", `"${XPKITUI_TEST_DESCRIPTION}"`, 1))
	list, err := Profiles(path)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "from the environment", list[0].Description)

	// a variable that names a file is a file
	t.Setenv("XPKITUI_TEST_DESCRIPTION", "file:///no/such/file")
	_, err = Profiles(path)
	require.ErrorContains(t, err, "is taken from another place than this file")
}

// TestConfigurationWithAnEmptyProfile gives the library the files it fails
// on with a panic.
func TestConfigurationWithAnEmptyProfile(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"with an issuer":    "authority:\n  issuers:\n    - label: ca\nprofiles:\n  ca:\n",
		"without an issuer": "profiles:\n  ca:\n",
		"in JSON":           `{"authority":{"issuers":[{"label":"ca"}]},"profiles":{"ca":null}}`,
	} {
		file := "ca.yaml"
		if strings.HasPrefix(content, "{") {
			file = "ca.json"
		}
		path := configFile(t, file, content)
		assert.NotPanics(t, func() {
			_, err := Profiles(path)
			require.Error(t, err, name)
			assert.ErrorContains(t, err, "CA configuration", name)
		}, name)
	}
}

func TestReadInput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name string, size int) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("x", size)), 0o600))
		return path
	}

	for _, size := range []int{0, 1, 4096, maxInput} {
		data, err := readInput(write("file", size))
		require.NoError(t, err, size)
		assert.Len(t, data, size)
		// one buffer, so that clearing it clears the content
		assert.LessOrEqual(t, cap(data), size+1)
	}

	_, err := readInput(write("large", maxInput+1))
	require.ErrorContains(t, err, "is larger than")
	_, err = readInput(dir)
	require.ErrorContains(t, err, "is not a file")
	_, err = readInput(filepath.Join(dir, "missing"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

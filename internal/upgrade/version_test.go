package upgrade

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReleaseVersion(t *testing.T) {
	t.Parallel()
	for _, tag := range []string{"v0.1.33", "v1.0.0", "v10.20.300"} {
		got, err := ReleaseVersion(tag)
		require.NoError(t, err, tag)
		assert.Equal(t, tag, got)
	}
	for _, tag := range []string{
		"",
		"0.1.33",
		"v0.1",
		"v0.1.33-rc1",
		"v0.1.33+dirty",
		"v0.1.33-dirty",
		"devel",
		"v0.1.33\x1b[31m",
		"v0.1.33 candidate, not a release",
		"v00.1.33",
	} {
		_, err := ReleaseVersion(tag)
		assert.ErrorIs(t, err, ErrNotRelease, tag)
	}
	_, err := ReleaseVersion("v0.1.33\x1b[31m")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "\x1b", "a hostile tag comes out escaped")
}

func TestCompare(t *testing.T) {
	t.Parallel()
	cases := []struct {
		build string
		tag   string
		want  int
	}{
		{"v0.1.33", "v0.1.33", 0},
		{"0.1.33", "v0.1.33", 0},
		{"v0.1.32", "v0.1.33", -1},
		{"v0.1.34", "v0.1.33", 1},
		{"v0.1.9", "v0.1.10", -1},
		{"v0.2.1", "v0.1.99", 1},
		{"v1.0.0", "v0.9.9", 1},
		// a modified build of a commit is a pre-release of its version
		{"v0.1.34-dirty", "v0.1.34", -1},
		{"v0.1.34-dirty", "v0.1.33", 1},
		// a pseudo-version of go build in a checkout after v0.1.33
		{"v0.1.34-0.20261214203000-202f826b9dd5+dirty", "v0.1.33", 1},
		{"v0.1.34-0.20261214203000-202f826b9dd5", "v0.1.34", -1},
		// the build metadata does not order
		{"v0.1.33+dirty", "v0.1.33", 0},
	}
	for _, c := range cases {
		got, err := Compare(c.build, c.tag)
		require.NoError(t, err, c.build)
		assert.Equal(t, c.want, got, "%s and %s", c.build, c.tag)
	}

	for _, build := range []string{"devel", "devel-202f826b9dd5-dirty", "", "v"} {
		_, err := Compare(build, "v0.1.33")
		assert.ErrorIs(t, err, ErrNotRelease, build)
	}
	_, err := Compare("v0.1.33", "v0.1.34-rc1")
	assert.ErrorIs(t, err, ErrNotRelease, "a tag is a release")
}

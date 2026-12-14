package upgrade

import (
	"strings"

	"github.com/cockroachdb/errors"
	"golang.org/x/mod/semver"
)

// ErrNotRelease is a version that cannot be compared with a release: a
// build without a version ("devel"), or text that is not a semantic
// version.
var ErrNotRelease = errors.New("not the version of a release")

// versionPrefix is the prefix of the tag of a release.
const versionPrefix = "v"

// canonical returns a version in the form of semver: "v1.2.3", with a
// pre-release when it has one. The build metadata ("+dirty") is left out,
// as it does not order versions.
func canonical(v string) (string, error) {
	if !strings.HasPrefix(v, versionPrefix) {
		v = versionPrefix + v
	}
	if !semver.IsValid(v) {
		return "", errors.Wrapf(ErrNotRelease, "%q", v)
	}
	return semver.Canonical(v), nil
}

// ReleaseVersion checks the tag of a release: "v<major>.<minor>.<patch>",
// without a pre-release or build metadata, as the workflow of a release
// tags it. It returns ErrNotRelease for any other text.
func ReleaseVersion(tag string) (string, error) {
	c, err := canonical(tag)
	if err != nil || c != tag || semver.Prerelease(c) != "" {
		return "", errors.Wrapf(ErrNotRelease, "%q", tag)
	}
	return tag, nil
}

// Compare compares the version of a build with the tag of a release, as
// semantic versions: -1 when the build is older, 0 when it is the
// release, 1 when it is newer. A build of a commit after a tag
// ("v0.1.34-dirty", or a pseudo-version of go build) is a pre-release of
// the next version: older than its release and newer than the one
// before. A version that is neither returns ErrNotRelease.
func Compare(build, tag string) (int, error) {
	b, err := canonical(build)
	if err != nil {
		return 0, err
	}
	t, err := ReleaseVersion(tag)
	if err != nil {
		return 0, err
	}
	return semver.Compare(b, t), nil
}

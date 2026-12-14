package upgrade

import (
	"context"
)

// dateLayout is how the date of a release is written.
const dateLayout = "2006-01-02"

// Status is the version of the running program next to the latest
// release.
type Status struct {
	// Build is the version of the running program.
	Build string
	// Latest is the latest release.
	Latest *Release
	// Order is Compare of the two: -1 when the latest release is newer
	// than the build. It is zero when Unknown.
	Order int
	// Unknown says that the version of the build is not one that is
	// compared with a release: a build without a version.
	Unknown bool
}

// Check asks GitHub for the latest release and compares it with build,
// the version of the running program.
func Check(ctx context.Context, c *Client, build string) (*Status, error) {
	latest, err := c.Latest(ctx)
	if err != nil {
		return nil, err
	}
	s := &Status{Build: build, Latest: latest}
	// the tag was checked: only the version of the build can be one
	// that is not compared
	if s.Order, err = Compare(build, latest.Version); err != nil {
		s.Unknown, s.Order = true, 0
	}
	return s, nil
}

// Newer reports whether the latest release is newer than the build.
func (s *Status) Newer() bool {
	return !s.Unknown && s.Order < 0
}

// Text says in one sentence what the check found. The version of the
// build is the program's own and the tag was checked (ReleaseVersion);
// the caller sanitizes the sentence where it draws it, as any text.
func (s *Status) Text() string {
	latest := s.Latest.Version
	if !s.Latest.Published.IsZero() {
		latest += ", published " + s.Latest.Published.UTC().Format(dateLayout)
	}
	switch {
	case s.Unknown:
		return "This build (" + s.Build + ") is not a release; the latest release is " + latest + "."
	case s.Order < 0:
		return "A newer release is out: " + latest + "; this is " + s.Build + "."
	case s.Order > 0:
		return "This build (" + s.Build + ") is newer than the latest release, " + latest + "."
	}
	return "This is the latest release, " + latest + "."
}

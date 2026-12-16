package ejbca

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
)

// Version is a parsed EJBCA version.
type Version struct {
	Edition             string
	Major, Minor, Patch int
}

// ErrUnknownVersion reports a version string that cannot be parsed.
var ErrUnknownVersion = errors.New("EJBCA version cannot be read")

// versionPattern finds "EJBCA <major>.<minor>[.<patch>[.<build>...]] [<edition>]";
// anywhere in the string, such as "Keyfactor EJBCA 9.1.0 Community"; anything
// after the edition, such as the build hash, is ignored.
var versionPattern = regexp.MustCompile(`(?:^|\s)EJBCA\s+(\d{1,6})\.(\d{1,6})(?:\.(\d{1,6})(?:\.\d{1,6})*)?(?:\s+([A-Za-z]+))?(?:[^\d.]|$)`)

// ParseVersion parses the getEjbcaVersion answer, such as
// "EJBCA 9.1.1 Community (5045c834d0c99315db96d88d32cc449ff334b07f)".
func ParseVersion(s string) (Version, error) {
	m := versionPattern.FindStringSubmatch(s)
	if m == nil {
		return Version{}, ErrUnknownVersion
	}
	v := Version{Edition: m[4]}
	v.Major, _ = strconv.Atoi(m[1])
	v.Minor, _ = strconv.Atoi(m[2])
	if m[3] != "" {
		v.Patch, _ = strconv.Atoi(m[3])
	}
	return v, nil
}

// AtLeast reports whether v is major.minor or newer.
func (v Version) AtLeast(major, minor int) bool {
	return v.Major > major || (v.Major == major && v.Minor >= minor)
}

// String renders v as "9.1.1 Community".
func (v Version) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Edition != "" {
		s += " " + v.Edition
	}
	return s
}

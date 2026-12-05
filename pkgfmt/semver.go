// Package pkgfmt defines the Quantbook package format: the manifest schema,
// package identifiers, strict semantic versions, platform targets, and the
// safety rules applied to a package zip. It has no dependency on any other
// Quantbook code; the manifest schema is the shared contract.
package pkgfmt

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// MaxVersionLen bounds a version string (it becomes a path component).
const MaxVersionLen = 64

// SemverPattern is the strict SemVer 2.0.0 grammar (no leading zeros in
// numeric parts). Its character set is also what makes a version safe to use
// as a single path component: no '/', no '..', never empty.
const SemverPattern = `^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-((0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(\.(0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(\+[0-9a-zA-Z-]+(\.[0-9a-zA-Z-]+)*)?$`

var semverRe = regexp.MustCompile(SemverPattern)

// ValidVersion reports whether v is a strict semantic version.
func ValidVersion(v string) error {
	if v == "" || len(v) > MaxVersionLen || !semverRe.MatchString(v) {
		return fmt.Errorf("%q is not a valid semantic version", v)
	}
	return nil
}

// CompareVersions orders two valid versions by SemVer precedence (build
// metadata ignored): negative when a < b, zero when equal, positive when
// a > b. It returns an error if either is not a valid version.
func CompareVersions(a, b string) (int, error) {
	pa := semverRe.FindStringSubmatch(a)
	pb := semverRe.FindStringSubmatch(b)
	if pa == nil || len(a) > MaxVersionLen {
		return 0, fmt.Errorf("%q is not a valid semantic version", a)
	}
	if pb == nil || len(b) > MaxVersionLen {
		return 0, fmt.Errorf("%q is not a valid semantic version", b)
	}
	for i := 1; i <= 3; i++ {
		if c := cmpNumeric(pa[i], pb[i]); c != 0 {
			return c, nil
		}
	}
	ra, rb := pa[5], pb[5] // pre-release identifiers (group 4 includes the dash)
	switch {
	case ra == "" && rb == "":
		return 0, nil
	case ra == "":
		return 1, nil // a release outranks any pre-release
	case rb == "":
		return -1, nil
	}
	ia, ib := strings.Split(ra, "."), strings.Split(rb, ".")
	for i := 0; i < len(ia) || i < len(ib); i++ {
		if i >= len(ia) {
			return -1, nil
		}
		if i >= len(ib) {
			return 1, nil
		}
		na, nb := isNumeric(ia[i]), isNumeric(ib[i])
		switch {
		case na && nb:
			if c := cmpNumeric(ia[i], ib[i]); c != 0 {
				return c, nil
			}
		case na:
			return -1, nil
		case nb:
			return 1, nil
		case ia[i] != ib[i]:
			if ia[i] < ib[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	return 0, nil
}

// MustCompare is CompareVersions for versions already known to be valid;
// invalid input sorts as equal.
func MustCompare(a, b string) int {
	c, _ := CompareVersions(a, b)
	return c
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// cmpNumeric compares two non-negative decimal strings of any length.
func cmpNumeric(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// ParseProtocol parses a wire-protocol version, "major.minor" with no
// leading zeros.
func ParseProtocol(v string) (major, minor int, err error) {
	parts := strings.Split(v, ".")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("protocol version %q must look like \"major.minor\"", v)
	}
	major, err = strconv.Atoi(parts[0])
	if err != nil || major < 0 || parts[0] != strconv.Itoa(major) {
		return 0, 0, fmt.Errorf("protocol version %q has an invalid major component", v)
	}
	minor, err = strconv.Atoi(parts[1])
	if err != nil || minor < 0 || parts[1] != strconv.Itoa(minor) {
		return 0, 0, fmt.Errorf("protocol version %q has an invalid minor component", v)
	}
	return major, minor, nil
}

// ProtocolCompatible reports whether a package built against pkgProtocol can
// run on a node speaking nodeProtocol: equal majors, and the package's minor
// is not newer than the node's. Malformed input is never compatible.
func ProtocolCompatible(pkgProtocol, nodeProtocol string) bool {
	pm, pn, err := ParseProtocol(pkgProtocol)
	if err != nil {
		return false
	}
	nm, nn, err := ParseProtocol(nodeProtocol)
	if err != nil {
		return false
	}
	return pm == nm && pn <= nn
}

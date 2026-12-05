package pkgfmt

import (
	"fmt"
	"regexp"
	"strings"
)

// Package kinds.
const (
	KindService = "service"
	KindLogic   = "logic"
	KindNode    = "node"
)

// Kinds lists every package kind.
var Kinds = []string{KindService, KindLogic, KindNode}

// ValidKind reports whether k is a package kind.
func ValidKind(k string) bool {
	return k == KindService || k == KindLogic || k == KindNode
}

// TargetAny is the file target of a package that ships a single file for
// every platform (a service or logic zip).
const TargetAny = "any"

var (
	slugRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`)
	slugDisallowed = regexp.MustCompile(`[^a-z0-9.]+`)
	slugDots       = regexp.MustCompile(`\.`)
	slugTrimDashes = regexp.MustCompile(`^-+|-+$`)
	targetRe       = regexp.MustCompile(`^[a-z0-9]+-[a-z0-9]+$`)
	variantRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	platformKeyRe  = regexp.MustCompile(`^linux-(amd64|arm64)$`)
	sha256Re       = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Slugify derives the package identifier from a manifest name: lower-cased,
// every run of characters outside a-z, 0-9 and '.' becomes '-', dots become
// '-', and leading/trailing '-' are dropped.
func Slugify(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = slugDisallowed.ReplaceAllString(s, "-")
	s = slugDots.ReplaceAllString(s, "-")
	s = slugTrimDashes.ReplaceAllString(s, "")
	return s
}

// ValidSlug reports whether s is a well-formed package identifier. It is the
// only form of a package name the registry ever turns into a path or key.
func ValidSlug(s string) bool { return slugRe.MatchString(s) }

// ValidTarget reports whether t is a file target: "any", or a
// "<goos>-<goarch>" pair such as "linux-arm64".
func ValidTarget(t string) bool { return t == TargetAny || targetRe.MatchString(t) }

// ValidVariant reports whether v is a well-formed file variant label (for
// example "commercial"). The empty string means no variant.
func ValidVariant(v string) bool { return v == "" || variantRe.MatchString(v) }

// IsPlatformKey reports whether k is a "platforms" key this format supports.
func IsPlatformKey(k string) bool { return platformKeyRe.MatchString(k) }

// SupportedPlatform reports whether "<goos>-<goarch>" is a supported module
// platform.
func SupportedPlatform(goos, goarch string) bool { return IsPlatformKey(goos + "-" + goarch) }

// ValidDigest reports whether s is a lower-case hex SHA-256.
func ValidDigest(s string) bool { return sha256Re.MatchString(s) }

// SplitPlatform splits "<goos>-<goarch>".
func SplitPlatform(p string) (goos, goarch string, ok bool) {
	i := strings.LastIndex(p, "-")
	if i <= 0 || i == len(p)-1 {
		return "", "", false
	}
	return p[:i], p[i+1:], true
}

// CheckSlug returns a descriptive error for an invalid package identifier.
func CheckSlug(s string) error {
	if !ValidSlug(s) {
		return fmt.Errorf("%q is not a valid package name (lower-case letters, digits and '-', at most 100 characters)", s)
	}
	return nil
}

package pkgfmt

import (
	"archive/zip"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

// Limits applied to a package zip.
const (
	// MaxEntries is the maximum number of files in a package.
	MaxEntries = 200
	// DefaultMaxUncompressed is the default cap on the total decompressed
	// size of a package.
	DefaultMaxUncompressed int64 = 512 * 1024 * 1024
)

// AllowedExtensions returns the extension allow-list (lower-case, with the
// dot), sorted. Entries named by the manifest as runnable (the binaries) are
// exempt.
func AllowedExtensions() []string {
	out := make([]string, 0, len(allowedExtensions))
	for e := range allowedExtensions {
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}

var allowedExtensions = map[string]bool{
	".json": true, ".md": true, ".lua": true, ".js": true, ".mjs": true,
	".toml": true, ".yaml": true, ".yml": true, ".txt": true,
}

// uiExtensions are the extra file types allowed under a manifest's UI root.
var uiExtensions = map[string]bool{
	".html": true, ".css": true, ".map": true, ".svg": true, ".png": true,
	".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true,
}

// SafeEntryPath rejects zip-slip (".." segments), absolute and drive-letter
// paths, NUL bytes and empty names.
func SafeEntryPath(name string) bool {
	if name == "" || strings.ContainsRune(name, 0) {
		return false
	}
	n := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(n, "/") {
		return false
	}
	if len(n) >= 2 && n[1] == ':' {
		return false
	}
	for _, part := range strings.Split(n, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// Entry is one file of an inspected package.
type Entry struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// Package is the result of inspecting a package zip.
type Package struct {
	Manifest    Manifest
	RawManifest []byte
	Entries     []Entry // sorted by name, directories omitted
}

// Has reports whether the package contains the named file.
func (p *Package) Has(name string) bool {
	for _, e := range p.Entries {
		if e.Name == name {
			return true
		}
	}
	return false
}

// InspectOptions tunes Inspect.
type InspectOptions struct {
	// MaxUncompressed caps the total decompressed bytes (DefaultMaxUncompressed
	// when zero).
	MaxUncompressed int64
	// Kind, when non-empty, is the package kind the zip must declare.
	Kind string
}

// Inspect validates the zip in r against the package rules without ever
// holding it in memory: entry count, safe paths, the extension allow-list
// (the manifest's entry paths exempt), a decompressed-byte total enforced
// while actually reading each entry — never trusted from the header — a valid
// manifest.json, and that every entry the manifest names exists in the zip.
// Package contents are read and discarded, never executed.
func Inspect(r io.ReaderAt, size int64, opt InspectOptions) (*Package, error) {
	limit := opt.MaxUncompressed
	if limit <= 0 {
		limit = DefaultMaxUncompressed
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("not a valid zip file: %w", err)
	}
	if len(zr.File) > MaxEntries {
		return nil, fmt.Errorf("archive contains too many files (max %d)", MaxEntries)
	}

	var rawManifest []byte
	for _, f := range zr.File {
		if f.Name == "manifest.json" {
			rawManifest, err = readEntry(f, MaxManifestBytes)
			if err != nil {
				return nil, err
			}
			break
		}
	}
	if rawManifest == nil {
		return nil, fmt.Errorf("missing manifest.json")
	}
	m, err := ParseManifest(rawManifest)
	if err != nil {
		return nil, err
	}
	if opt.Kind != "" && m.ItemType != opt.Kind {
		return nil, fmt.Errorf("manifest.json declares itemType %q, expected %q", m.ItemType, opt.Kind)
	}
	exempt := map[string]bool{}
	for _, p := range m.EntryPaths() {
		exempt[p] = true
	}

	uiRoot := m.UIRoot()

	var total int64
	entries := make([]Entry, 0, len(zr.File))
	seen := map[string]bool{}
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		if !SafeEntryPath(f.Name) {
			return nil, fmt.Errorf("unsafe path in archive: %s", f.Name)
		}
		if seen[f.Name] {
			return nil, fmt.Errorf("duplicate entry in archive: %s", f.Name)
		}
		seen[f.Name] = true
		ext := strings.ToLower(path.Ext(f.Name))
		inUI := uiRoot != "" && strings.HasPrefix(f.Name, uiRoot)
		if !exempt[f.Name] && !allowedExtensions[ext] && !(inUI && uiExtensions[ext]) {
			return nil, fmt.Errorf("disallowed file type: %s", f.Name)
		}
		if total+int64(f.UncompressedSize64) > limit {
			return nil, fmt.Errorf("archive exceeds the allowed uncompressed size")
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("failed to read archive entry %s: %w", f.Name, err)
		}
		n, err := io.CopyN(io.Discard, rc, limit-total+1)
		rc.Close()
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("corrupt archive entry %s: %w", f.Name, err)
		}
		if n > limit-total {
			return nil, fmt.Errorf("archive exceeds the allowed uncompressed size during extraction")
		}
		total += n
		entries = append(entries, Entry{Name: f.Name, Size: n})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })

	pkg := &Package{Manifest: m, RawManifest: rawManifest, Entries: entries}
	for _, p := range m.EntryPaths() {
		if !pkg.Has(p) {
			return nil, fmt.Errorf("manifest entry %q is not present in the archive", p)
		}
	}
	if m.UI != nil && !pkg.Has(m.UI.Entry) {
		return nil, fmt.Errorf("manifest ui entry %q is not present in the archive", m.UI.Entry)
	}
	return pkg, nil
}

func readEntry(f *zip.File, max int64) ([]byte, error) {
	if int64(f.UncompressedSize64) > max {
		return nil, fmt.Errorf("%s exceeds the allowed size", f.Name)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", f.Name, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", f.Name, err)
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s exceeds the allowed size", f.Name)
	}
	return data, nil
}

// ReadEntry returns the named file of the zip in r, at most max bytes
// (ErrEntryTooLarge past that), or ErrNoEntry.
func ReadEntry(r io.ReaderAt, size int64, name string, max int64) ([]byte, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("not a valid zip file: %w", err)
	}
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		if !SafeEntryPath(name) {
			break
		}
		return readEntry(f, max)
	}
	return nil, ErrNoEntry
}

// ErrNoEntry is returned by ReadEntry when the zip has no such file.
var ErrNoEntry = fmt.Errorf("no such entry")

// ListEntries lists the files of the zip in r (directories omitted) with
// their declared uncompressed sizes, sorted by name. Paths that are not safe
// are left out. It does not decompress anything.
func ListEntries(r io.ReaderAt, size int64) ([]Entry, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("not a valid zip file: %w", err)
	}
	out := make([]Entry, 0, len(zr.File))
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/") || !SafeEntryPath(f.Name) {
			continue
		}
		out = append(out, Entry{Name: f.Name, Size: int64(f.UncompressedSize64)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// TextEntry reports whether a package file may be shown as text: its
// extension is on the allow-list (the manifest's executable entries never
// are).
func TextEntry(name string) bool { return allowedExtensions[strings.ToLower(path.Ext(name))] }

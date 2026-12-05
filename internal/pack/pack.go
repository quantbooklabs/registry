// Package pack builds a registry-ready module zip from a source directory: a
// service (a Go main package plus config.example.yml, or prebuilt binaries)
// or a logic (an entry script plus optional README.md and config.yml).
package pack

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/quantbooklabs/registry/pkgfmt"
)

// DefaultPlatforms is used when no platform set is given.
var DefaultPlatforms = []string{"linux-amd64", "linux-arm64"}

// Options controls Module.
type Options struct {
	// OutDir receives <slug>-<version>.zip.
	OutDir string
	// Platforms is the "<goos>-<goarch>" set for a service; DefaultPlatforms
	// when empty and no Binaries are given. Ignored for a logic.
	Platforms []string
	// Binaries maps a platform to a prebuilt executable that is packed
	// instead of compiling the directory for that platform. When Platforms is
	// empty the platform set is the keys of Binaries.
	Binaries map[string]string
}

// Result is one module's packaging outcome.
type Result struct {
	Dir       string
	Slug      string
	Version   string
	ItemType  string
	Platforms []string // empty for a logic
	OutPath   string
	Size      int64
	Protocol  string // wire-protocol version the manifest declares
	SHA256    string // hex SHA-256 of the zip, what a node verifies
}

// Module packages the module directory dir and returns what it did.
func Module(dir string, opt Options) (Result, error) {
	rawManifest, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return Result{}, fmt.Errorf("reading manifest.json: %w", err)
	}
	manifest, err := pkgfmt.ParseManifest(rawManifest)
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w", filepath.Join(dir, "manifest.json"), err)
	}
	slug := manifest.Slug()

	var (
		files         map[string][]byte
		binaryNames   []string
		platformsUsed []string
	)
	switch manifest.ItemType {
	case pkgfmt.KindService:
		files, binaryNames, platformsUsed, err = packService(dir, manifest, opt)
	case pkgfmt.KindLogic:
		files, binaryNames, err = packLogic(dir, manifest)
	case pkgfmt.KindNode:
		err = fmt.Errorf("manifest.json: node releases are not packed into a zip; upload the binary per target instead")
	default:
		err = fmt.Errorf("manifest.json: unknown itemType %q", manifest.ItemType)
	}
	if err != nil {
		return Result{}, err
	}

	manifestBytes := rawManifest
	if len(platformsUsed) > 1 {
		manifest.Entry = ""
		manifest.Platforms = make(map[string]string, len(platformsUsed))
		for _, p := range platformsUsed {
			manifest.Platforms[p] = "bin-" + p
		}
		manifestBytes, err = json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return Result{}, fmt.Errorf("re-marshaling manifest.json: %w", err)
		}
	}
	files["manifest.json"] = manifestBytes

	zipBytes, err := buildZip(files, binaryNames)
	if err != nil {
		return Result{}, err
	}
	if err := selfVerify(zipBytes, platformsUsed); err != nil {
		return Result{}, fmt.Errorf("built package would fail registry validation: %w", err)
	}

	outDir := opt.OutDir
	if outDir == "" {
		outDir = "."
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return Result{}, err
	}
	outPath := filepath.Join(outDir, fmt.Sprintf("%s-%s.zip", slug, manifest.Version))
	if err := os.WriteFile(outPath, zipBytes, 0o644); err != nil {
		return Result{}, err
	}
	sum := sha256.Sum256(zipBytes)
	return Result{
		Dir: dir, Slug: slug, Version: manifest.Version, ItemType: manifest.ItemType,
		Platforms: platformsUsed, OutPath: outPath, Size: int64(len(zipBytes)),
		Protocol: manifest.Protocol, SHA256: hex.EncodeToString(sum[:]),
	}, nil
}

// addUIFiles adds every file under the service's UI root (the directory of the
// manifest's ui.entry, e.g. "ui/") to files, keyed by package-relative path.
// Only regular files are packed: symlinks are refused rather than followed, and
// dotfiles (editor and OS litter) are skipped.
func addUIFiles(dir, uiRoot string, files map[string][]byte) error {
	root := filepath.Join(dir, filepath.FromSlash(strings.TrimSuffix(uiRoot, "/")))
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("reading the ui directory %q: %w", uiRoot, err)
		}
		if strings.HasPrefix(d.Name(), ".") && p != root {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("ui file %s is not a regular file (symlinks are not packed)", p)
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = b
		return nil
	})
}

func packService(dir string, manifest pkgfmt.Manifest, opt Options) (files map[string][]byte, binaryNames, platformsUsed []string, err error) {
	if manifest.Platforms != nil {
		return nil, nil, nil, fmt.Errorf(`manifest.json already declares "platforms" — the platform set is decided by the packer, not the source manifest`)
	}
	configBytes, err := os.ReadFile(filepath.Join(dir, "config.example.yml"))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("reading config.example.yml (required for a service module): %w", err)
	}
	files = map[string][]byte{"config.example.yml": configBytes}
	if readme, rerr := os.ReadFile(filepath.Join(dir, "README.md")); rerr == nil {
		files["README.md"] = readme
	}

	if manifest.UI != nil {
		if err := addUIFiles(dir, manifest.UIRoot(), files); err != nil {
			return nil, nil, nil, err
		}
	}

	platformsUsed = append([]string(nil), opt.Platforms...)
	if len(platformsUsed) == 0 {
		if len(opt.Binaries) > 0 {
			for p := range opt.Binaries {
				platformsUsed = append(platformsUsed, p)
			}
			sort.Strings(platformsUsed)
		} else {
			platformsUsed = append(platformsUsed, DefaultPlatforms...)
		}
	}
	for _, p := range platformsUsed {
		goos, goarch, ok := pkgfmt.SplitPlatform(p)
		if !ok || !pkgfmt.SupportedPlatform(goos, goarch) {
			return nil, nil, nil, fmt.Errorf("unsupported platform %q (supported: linux-amd64, linux-arm64)", p)
		}
	}
	for p := range opt.Binaries {
		found := false
		for _, q := range platformsUsed {
			found = found || p == q
		}
		if !found {
			return nil, nil, nil, fmt.Errorf("prebuilt binary given for %q, which is not in the platform set %v", p, platformsUsed)
		}
	}

	binFor := func(p string) ([]byte, error) {
		if path, ok := opt.Binaries[p]; ok {
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("reading prebuilt binary for %s: %w", p, err)
			}
			return b, nil
		}
		goos, goarch, _ := pkgfmt.SplitPlatform(p)
		b, err := BuildBinary(dir, goos, goarch)
		if err != nil {
			return nil, fmt.Errorf("building for %s: %w", p, err)
		}
		return b, nil
	}

	if len(platformsUsed) == 1 {
		bin, err := binFor(platformsUsed[0])
		if err != nil {
			return nil, nil, nil, err
		}
		entry := manifest.Entry
		if entry == "" {
			entry = "bin"
		}
		files[entry] = bin
		return files, []string{entry}, platformsUsed, nil
	}
	for _, p := range platformsUsed {
		bin, err := binFor(p)
		if err != nil {
			return nil, nil, nil, err
		}
		name := "bin-" + p
		files[name] = bin
		binaryNames = append(binaryNames, name)
	}
	return files, binaryNames, platformsUsed, nil
}

// packLogic includes the resolved entry file (required) plus README.md and
// config.yml if present — a fixed allowlist, not an extension glob, since a
// logic directory also holds runtime artifacts (logs.txt, state.json) that
// share an allowed extension but must never be packaged.
func packLogic(dir string, manifest pkgfmt.Manifest) (files map[string][]byte, binaryNames []string, err error) {
	entry := manifest.Entry
	if entry == "" {
		entry = "main.lua"
	}
	entryBytes, err := os.ReadFile(filepath.Join(dir, entry))
	if err != nil {
		return nil, nil, fmt.Errorf("reading entry file %q: %w", entry, err)
	}
	files = map[string][]byte{entry: entryBytes}
	for _, extra := range []string{"README.md", "config.yml"} {
		if b, rerr := os.ReadFile(filepath.Join(dir, extra)); rerr == nil {
			files[extra] = b
		}
	}
	return files, nil, nil
}

// BuildBinary cross-compiles the Go main package in dir for goos/goarch and
// returns the executable's bytes. CGO is disabled so the result never depends
// on the ambient shell. The binary is stripped (-s -w) and built with
// -trimpath so published packages are smaller and carry no build paths.
func BuildBinary(dir, goos, goarch string) ([]byte, error) {
	tmp, err := os.CreateTemp("", "registry-pack-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpPath)

	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", tmpPath, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go build %s: %w\n%s", dir, err, stderr.String())
	}
	return os.ReadFile(tmpPath)
}

// buildZip writes files into a zip with a deterministic entry order. Entries
// named in binaryNames get mode 0755; everything else 0644.
func buildZip(files map[string][]byte, binaryNames []string) ([]byte, error) {
	isExec := make(map[string]bool, len(binaryNames))
	for _, n := range binaryNames {
		isExec[n] = true
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, name := range names {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		mode := os.FileMode(0o644)
		if isExec[name] {
			mode = 0o755
		}
		hdr.SetMode(mode)
		fw, err := w.CreateHeader(hdr)
		if err != nil {
			return nil, err
		}
		if _, err := fw.Write(files[name]); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// selfVerify runs the built zip through the same validation the registry
// applies on upload, plus that every platform resolves to a file in the zip.
func selfVerify(zipBytes []byte, platformsUsed []string) error {
	pkg, err := pkgfmt.Inspect(bytes.NewReader(zipBytes), int64(len(zipBytes)), pkgfmt.InspectOptions{})
	if err != nil {
		return err
	}
	check := func(goos, goarch string) error {
		resolved, err := pkg.Manifest.ResolveEntry(goos, goarch)
		if err != nil {
			return err
		}
		if !pkg.Has(resolved) {
			return fmt.Errorf("resolved entry %q not present in built zip", resolved)
		}
		return nil
	}
	if len(platformsUsed) == 0 {
		if err := check("linux", "amd64"); err != nil {
			return err
		}
	}
	for _, p := range platformsUsed {
		goos, goarch, _ := pkgfmt.SplitPlatform(p)
		if err := check(goos, goarch); err != nil {
			return err
		}
	}
	if pkg.Manifest.ItemType == pkgfmt.KindService && !pkg.Has("config.example.yml") {
		return fmt.Errorf("config.example.yml missing from built zip (required for a service)")
	}
	return nil
}

// ResolvePlatforms parses a -platforms value: "" gives DefaultPlatforms,
// "host" this machine's own GOOS-GOARCH, otherwise a comma-separated list of
// supported "<goos>-<goarch>" pairs.
func ResolvePlatforms(spec, hostGOOS, hostGOARCH string) ([]string, error) {
	spec = strings.TrimSpace(spec)
	switch spec {
	case "":
		return append([]string{}, DefaultPlatforms...), nil
	case "host":
		return []string{hostGOOS + "-" + hostGOARCH}, nil
	}
	parts := strings.Split(spec, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		goos, goarch, ok := pkgfmt.SplitPlatform(p)
		if !ok || !pkgfmt.SupportedPlatform(goos, goarch) {
			return nil, fmt.Errorf("unsupported platform %q (supported: linux-amd64, linux-arm64, or \"host\")", p)
		}
		out = append(out, p)
	}
	return out, nil
}

// Discover finds every directory under root holding a packable
// manifest.json (a service or logic; node manifests describe a release, not
// a module, and are skipped).
func Discover(root string) ([]string, error) {
	var dirs []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() != "manifest.json" {
			return nil
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		var head struct {
			ItemType string `json:"itemType"`
		}
		if json.Unmarshal(raw, &head) == nil && head.ItemType == pkgfmt.KindNode {
			return nil
		}
		dirs = append(dirs, filepath.Dir(path))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(dirs)
	return dirs, nil
}

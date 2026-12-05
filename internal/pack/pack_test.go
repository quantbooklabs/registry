package pack

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/quantbooklabs/registry/pkgfmt"
)

func zipNames(t *testing.T, path string) []string {
	t.Helper()
	r, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var names []string
	for _, f := range r.File {
		names = append(names, f.Name)
	}
	sort.Strings(names)
	return names
}

func zipBytes(t *testing.T, path, name string) []byte {
	t.Helper()
	r, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, f := range r.File {
		if f.Name == name {
			rc, _ := f.Open()
			defer rc.Close()
			b, _ := io.ReadAll(rc)
			return b
		}
	}
	t.Fatalf("%s not in %s", name, path)
	return nil
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const logicManifest = `{"name":"My Logic","itemType":"logic","category":"execution","version":"0.2.0","protocol":"1.1","summary":"s","description":"d"}`

func logicDir(t *testing.T) string {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "manifest.json"), logicManifest)
	write(t, filepath.Join(dir, "main.lua"), "print('hi')\n")
	write(t, filepath.Join(dir, "config.yml"), "a: 1\n")
	write(t, filepath.Join(dir, "README.md"), "# hi\n")
	write(t, filepath.Join(dir, "logs.txt"), "runtime junk\n")
	write(t, filepath.Join(dir, "state.json"), "{}")
	return dir
}

func TestPackLogic(t *testing.T) {
	res, err := Module(logicDir(t), Options{OutDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if res.ItemType != pkgfmt.KindLogic || res.Slug != "my-logic" || res.Protocol != "1.1" {
		t.Fatalf("result = %+v", res)
	}
	want := []string{"README.md", "config.yml", "main.lua", "manifest.json"}
	if got := zipNames(t, res.OutPath); !reflect.DeepEqual(got, want) {
		t.Fatalf("entries = %v, want %v (runtime artifacts must never be packed)", got, want)
	}
	if len(res.Platforms) != 0 {
		t.Errorf("a logic has no platforms, got %v", res.Platforms)
	}
}

func TestPackIsDeterministic(t *testing.T) {
	dir := logicDir(t)
	a, err := Module(dir, Options{OutDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Module(dir, Options{OutDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if a.SHA256 != b.SHA256 {
		t.Fatalf("same input gave different digests: %s vs %s", a.SHA256, b.SHA256)
	}
	raw, _ := os.ReadFile(a.OutPath)
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != a.SHA256 {
		t.Fatal("reported sha256 does not match the file on disk")
	}
}

func TestPackService_SinglePlatform(t *testing.T) {
	res, err := Module("testdata/tinyservice", Options{OutDir: t.TempDir(), Platforms: []string{"linux-amd64"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bin", "config.example.yml", "manifest.json"}
	if got := zipNames(t, res.OutPath); !reflect.DeepEqual(got, want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}
	var decoded map[string]any
	if err := json.Unmarshal(zipBytes(t, res.OutPath, "manifest.json"), &decoded); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded["platforms"]; ok {
		t.Error("single-platform package must not declare platforms")
	}
}

func TestPackService_MultiPlatform(t *testing.T) {
	res, err := Module("testdata/tinyservice", Options{OutDir: t.TempDir(), Platforms: []string{"linux-amd64", "linux-arm64"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bin-linux-amd64", "bin-linux-arm64", "config.example.yml", "manifest.json"}
	if got := zipNames(t, res.OutPath); !reflect.DeepEqual(got, want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}
	m, err := pkgfmt.ParseManifest(zipBytes(t, res.OutPath, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Entry != "" || m.Platforms["linux-amd64"] != "bin-linux-amd64" || m.Platforms["linux-arm64"] != "bin-linux-arm64" {
		t.Fatalf("manifest = %+v", m)
	}
}

func TestPackService_MultiPlatformKeepsAuthor(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "manifest.json"), `{"name":"A","author":"Me","itemType":"service","category":"c","version":"1.0.0","protocol":"1.1","summary":"s","description":"d","admin":{"port":9100,"path":"x"}}`)
	write(t, filepath.Join(dir, "config.example.yml"), "a: 1\n")
	bin := filepath.Join(t.TempDir(), "b")
	write(t, bin, "\x7fELF")
	res, err := Module(dir, Options{OutDir: t.TempDir(), Binaries: map[string]string{"linux-amd64": bin, "linux-arm64": bin}})
	if err != nil {
		t.Fatal(err)
	}
	m, err := pkgfmt.ParseManifest(zipBytes(t, res.OutPath, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Author != "Me" || m.Admin == nil || m.Admin.Port != 9100 {
		t.Fatalf("rewritten manifest dropped fields: %+v", m)
	}
}

func TestPackService_PrebuiltBinary(t *testing.T) {
	dir := t.TempDir() // no Go source: only a prebuilt binary can satisfy this
	write(t, filepath.Join(dir, "manifest.json"), `{"name":"Py Thing","itemType":"service","category":"c","version":"1.0.0","protocol":"1.1","summary":"s","description":"d"}`)
	write(t, filepath.Join(dir, "config.example.yml"), "a: 1\n")
	bin := filepath.Join(t.TempDir(), "thing")
	write(t, bin, "PREBUILT")
	res, err := Module(dir, Options{OutDir: t.TempDir(), Binaries: map[string]string{"linux-arm64": bin}})
	if err != nil {
		t.Fatal(err)
	}
	if string(zipBytes(t, res.OutPath, "bin")) != "PREBUILT" || !reflect.DeepEqual(res.Platforms, []string{"linux-arm64"}) {
		t.Fatalf("prebuilt binary not packed: %+v", res)
	}
	if _, err := Module(dir, Options{OutDir: t.TempDir(), Platforms: []string{"linux-amd64"}, Binaries: map[string]string{"linux-arm64": bin}}); err == nil {
		t.Fatal("a prebuilt binary outside the platform set must be rejected")
	}
}

func TestPackService_Rejections(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "manifest.json"), `{"name":"Broken","itemType":"service","category":"c","version":"0.0.1","protocol":"1.1","summary":"s","description":"d"}`)
	write(t, filepath.Join(dir, "main.go"), "package main\nfunc main(){}\n")
	if _, err := Module(dir, Options{OutDir: t.TempDir(), Platforms: []string{"linux-amd64"}}); err == nil {
		t.Fatal("missing config.example.yml must fail")
	}

	dir2 := t.TempDir()
	write(t, filepath.Join(dir2, "manifest.json"), `{"name":"Broken","itemType":"service","category":"c","version":"0.0.1","protocol":"1.1","summary":"s","description":"d","platforms":{"linux-amd64":"x"}}`)
	write(t, filepath.Join(dir2, "config.example.yml"), "a: 1\n")
	if _, err := Module(dir2, Options{OutDir: t.TempDir()}); err == nil {
		t.Fatal("a source manifest declaring platforms must fail")
	}

	dir3 := t.TempDir()
	write(t, filepath.Join(dir3, "manifest.json"), `{"name":"N","itemType":"node","version":"1.0.0","protocol":"1.1","summary":"s","description":"d"}`)
	if _, err := Module(dir3, Options{OutDir: t.TempDir()}); err == nil {
		t.Fatal("a node manifest must not be packed as a module")
	}
	if _, err := Module(t.TempDir(), Options{OutDir: t.TempDir()}); err == nil {
		t.Fatal("a directory without manifest.json must fail")
	}
}

func TestResolvePlatforms(t *testing.T) {
	cases := []struct {
		spec    string
		want    []string
		wantErr bool
	}{
		{"", []string{"linux-amd64", "linux-arm64"}, false},
		{"host", []string{"linux-amd64"}, false},
		{"linux-arm64", []string{"linux-arm64"}, false},
		{"linux-amd64, linux-arm64", []string{"linux-amd64", "linux-arm64"}, false},
		{"darwin-arm64", nil, true},
		{"linux-386", nil, true},
		{"nonsense", nil, true},
	}
	for _, c := range cases {
		got, err := ResolvePlatforms(c.spec, "linux", "amd64")
		if (err != nil) != c.wantErr || (!c.wantErr && !reflect.DeepEqual(got, c.want)) {
			t.Errorf("ResolvePlatforms(%q) = %v, %v", c.spec, got, err)
		}
	}
}

func TestDiscoverSkipsNodeManifests(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a", "manifest.json"), logicManifest)
	write(t, filepath.Join(root, "b", "manifest.json"), `{"name":"N","itemType":"node","version":"1.0.0","protocol":"1.1","summary":"s","description":"d"}`)
	write(t, filepath.Join(root, "c", "other.json"), "{}")
	dirs, err := Discover(root)
	if err != nil || len(dirs) != 1 || dirs[0] != filepath.Join(root, "a") {
		t.Fatalf("Discover = %v, %v", dirs, err)
	}
}

// The repository's own modules must pack with the new packer (skipped when
// this module is extracted on its own).
func TestPackRepositoryLogics(t *testing.T) {
	dirs, _ := filepath.Glob("../../../cmd/lua/logics/*")
	if len(dirs) == 0 {
		t.Skip("repository logics not present")
	}
	for _, d := range dirs {
		if _, err := os.Stat(filepath.Join(d, "manifest.json")); err != nil {
			continue
		}
		if _, err := Module(d, Options{OutDir: t.TempDir()}); err != nil {
			t.Errorf("%s: %v", d, err)
		}
	}
}

// The digest of this fixture's package was produced by the packer that
// `registry pack` replaced. Installed versions record their package digest,
// so the zip layout (entry order, modes, compression, timestamps) must not
// change: a package built before and after the move has the same sha256.
func TestPackageDigestIsFrozen(t *testing.T) {
	const want = "ecfc2a4e38359263a5dc2dfb1150b2cc43a1458b115ea1cd840abffd54016098"
	res, err := Module("testdata/golden-logic", Options{OutDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if res.SHA256 != want {
		t.Fatalf("package digest = %s, want %s", res.SHA256, want)
	}
}

func TestPackService_UI(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "manifest.json"), `{"name":"Ui Thing","itemType":"service","category":"c","version":"1.0.0","protocol":"1.1","summary":"s","description":"d","ui":{"entry":"ui/index.html"}}`)
	write(t, filepath.Join(dir, "config.example.yml"), "a: 1\n")
	write(t, filepath.Join(dir, "ui", "index.html"), "<html>")
	write(t, filepath.Join(dir, "ui", "css", "style.css"), "b{}")
	write(t, filepath.Join(dir, "ui", ".DS_Store"), "junk")
	write(t, filepath.Join(dir, "other", "page.html"), "not packed")
	bin := filepath.Join(t.TempDir(), "thing")
	write(t, bin, "PREBUILT")

	res, err := Module(dir, Options{OutDir: t.TempDir(), Binaries: map[string]string{"linux-amd64": bin}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bin", "config.example.yml", "manifest.json", "ui/css/style.css", "ui/index.html"}
	if got := zipNames(t, res.OutPath); !reflect.DeepEqual(got, want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}

	// A symlink in the UI root is refused, not followed.
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "ui", "leak.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := Module(dir, Options{OutDir: t.TempDir(), Binaries: map[string]string{"linux-amd64": bin}}); err == nil {
		t.Fatal("a symlink under the ui root must be rejected")
	}
	// A manifest whose ui entry is missing fails validation.
	os.Remove(filepath.Join(dir, "ui", "leak.txt"))
	os.Remove(filepath.Join(dir, "ui", "index.html"))
	if _, err := Module(dir, Options{OutDir: t.TempDir(), Binaries: map[string]string{"linux-amd64": bin}}); err == nil {
		t.Fatal("a missing ui entry must be rejected")
	}
}

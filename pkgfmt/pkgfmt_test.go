package pkgfmt

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The shared accept/reject fixtures. This copy travels with the module; the
// monorepo's drift test keeps it identical to the published schema/testdata.
const fixtureRoot = "testdata/manifest"

func fixtures(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(fixtureRoot, dir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures in %s/%s (err=%v)", fixtureRoot, dir, err)
	}
	return files
}

func TestSharedFixtures(t *testing.T) {
	for _, f := range fixtures(t, "valid") {
		raw, _ := os.ReadFile(f)
		if _, err := ParseManifest(raw); err != nil {
			t.Errorf("valid/%s rejected: %v", filepath.Base(f), err)
		}
	}
	for _, f := range fixtures(t, "invalid") {
		raw, _ := os.ReadFile(f)
		if _, err := ParseManifest(raw); err == nil {
			t.Errorf("invalid/%s accepted", filepath.Base(f))
		}
	}
}

func TestEmbeddedSchemaMatchesPublished(t *testing.T) {
	pub, err := os.ReadFile("../../schema/manifest.schema.json")
	if err != nil {
		t.Skip("published schema not next to this module (extracted copy)")
	}
	if !bytes.Equal(pub, SchemaJSON) {
		t.Fatal("embedded manifest.schema.json differs from schema/manifest.schema.json")
	}
}

func TestEntryDefaults(t *testing.T) {
	m, err := ParseManifest([]byte(`{"name":"A","itemType":"service","category":"c","version":"1.0.0","protocol":"1.1","summary":"s","description":"d"}`))
	if err != nil || m.Entry != "bin" {
		t.Fatalf("service entry = %q, %v", m.Entry, err)
	}
	m, err = ParseManifest([]byte(`{"name":"A","itemType":"logic","category":"c","version":"1.0.0","protocol":"1.1","summary":"s","description":"d"}`))
	if err != nil || m.Entry != "main.lua" {
		t.Fatalf("logic entry = %q, %v", m.Entry, err)
	}
	m, _ = ParseManifest([]byte(`{"name":"A","itemType":"node","version":"1.0.0","protocol":"1.1","summary":"s","description":"d"}`))
	if m.Entry != "" {
		t.Fatalf("node must have no entry, got %q", m.Entry)
	}
}

func TestNameWithoutSlugRejected(t *testing.T) {
	_, err := ParseManifest([]byte(`{"name":"!!!","itemType":"node","version":"1.0.0","protocol":"1.1","summary":"s","description":"d"}`))
	if err == nil {
		t.Fatal("a name that slugifies to nothing must be rejected")
	}
	_, err = ParseManifest([]byte(`{"name":"` + strings.Repeat("a", 101) + `","itemType":"node","version":"1.0.0","protocol":"1.1","summary":"s","description":"d"}`))
	if err == nil {
		t.Fatal("a slug longer than 100 must be rejected")
	}
}

func TestSlugify(t *testing.T) {
	cases := map[string]string{
		"Feed": "feed", "Hello World": "hello-world", "  A.B  ": "a-b",
		"Quantbook Node": "quantbook-node", "--x--": "x", "../etc": "etc", "a/b": "a-b",
	}
	for in, want := range cases {
		if got := Slugify(in); got != want {
			t.Errorf("Slugify(%q) = %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"", "-a", "A", "a/b", "..", "a b", strings.Repeat("a", 101)} {
		if ValidSlug(bad) {
			t.Errorf("ValidSlug(%q) = true", bad)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	order := []string{"0.9.0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0", "2.0.0"}
	for i := 0; i < len(order)-1; i++ {
		if c, _ := CompareVersions(order[i], order[i+1]); c >= 0 {
			t.Errorf("%s should sort before %s", order[i], order[i+1])
		}
		if c, _ := CompareVersions(order[i+1], order[i]); c <= 0 {
			t.Errorf("%s should sort after %s", order[i+1], order[i])
		}
	}
	if c, _ := CompareVersions("1.0.0+a", "1.0.0+b"); c != 0 {
		t.Error("build metadata must be ignored")
	}
	if c, _ := CompareVersions("1.0.0-alpha.2", "1.0.0-alpha.10"); c >= 0 {
		t.Error("numeric identifiers compare numerically")
	}
	if _, err := CompareVersions("x", "1.0.0"); err == nil {
		t.Error("invalid version must error")
	}
}

func TestValidVersionIsPathSafe(t *testing.T) {
	for _, v := range []string{"", "1.0", "../1.0.0", "1.0.0/x", "1.0.0\\x", "01.0.0", "1.0.0 ", strings.Repeat("1", 70) + ".0.0"} {
		if ValidVersion(v) == nil {
			t.Errorf("ValidVersion(%q) accepted", v)
		}
	}
	for _, v := range []string{"0.0.0", "1.2.3", "1.2.3-rc.1", "1.2.3+b.1", "1.2.3-0.x-y+z"} {
		if err := ValidVersion(v); err != nil {
			t.Errorf("ValidVersion(%q): %v", v, err)
		}
	}
}

func TestProtocolCompatible(t *testing.T) {
	cases := []struct {
		pkg, node string
		want      bool
	}{
		{"1.1", "1.1", true}, {"1.0", "1.1", true}, {"1.2", "1.1", false},
		{"2.0", "1.1", false}, {"1", "1.1", false}, {"", "1.1", false}, {"1.1", "x", false}, {"01.1", "1.1", false},
	}
	for _, c := range cases {
		if got := ProtocolCompatible(c.pkg, c.node); got != c.want {
			t.Errorf("ProtocolCompatible(%q,%q) = %v", c.pkg, c.node, got)
		}
	}
}

func TestTargets(t *testing.T) {
	for _, ok := range []string{"any", "linux-amd64", "linux-arm64", "darwin-arm64"} {
		if !ValidTarget(ok) {
			t.Errorf("ValidTarget(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "../x", "linux/amd64", "linux-", "-amd64", "a-b-c", "LINUX-amd64", "linux-amd64/.."} {
		if ValidTarget(bad) {
			t.Errorf("ValidTarget(%q) = true", bad)
		}
	}
	if !ValidVariant("") || !ValidVariant("commercial") || ValidVariant("../x") || ValidVariant("A") {
		t.Error("ValidVariant")
	}
}

// ---- zip rules ----

func mkZip(t *testing.T, files map[string]string, order ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	names := order
	if len(names) == 0 {
		for n := range files {
			names = append(names, n)
		}
	}
	for _, n := range names {
		fw, err := w.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		fw.Write([]byte(files[n]))
	}
	w.Close()
	return buf.Bytes()
}

const svcManifest = `{"name":"Svc","itemType":"service","category":"c","version":"1.0.0","protocol":"1.1","summary":"s","description":"d"}`

func inspect(t *testing.T, z []byte, opt InspectOptions) (*Package, error) {
	t.Helper()
	return Inspect(bytes.NewReader(z), int64(len(z)), opt)
}

func TestInspectValid(t *testing.T) {
	z := mkZip(t, map[string]string{"manifest.json": svcManifest, "bin": "\x7fELF", "config.example.yml": "a: 1\n"})
	p, err := inspect(t, z, InspectOptions{Kind: KindService})
	if err != nil {
		t.Fatal(err)
	}
	if p.Manifest.Slug() != "svc" || !p.Has("bin") || len(p.Entries) != 3 {
		t.Fatalf("unexpected package: %+v", p)
	}
}

func TestInspectRejects(t *testing.T) {
	big := strings.Repeat("a", 4096)
	cases := map[string]struct {
		files map[string]string
		opt   InspectOptions
	}{
		"no manifest":        {map[string]string{"bin": "x"}, InspectOptions{}},
		"zip slip":           {map[string]string{"manifest.json": svcManifest, "bin": "x", "../evil.txt": "x"}, InspectOptions{}},
		"absolute path":      {map[string]string{"manifest.json": svcManifest, "bin": "x", "/etc/x.txt": "x"}, InspectOptions{}},
		"disallowed type":    {map[string]string{"manifest.json": svcManifest, "bin": "x", "run.sh": "x"}, InspectOptions{}},
		"missing entry":      {map[string]string{"manifest.json": svcManifest}, InspectOptions{}},
		"wrong kind":         {map[string]string{"manifest.json": svcManifest, "bin": "x"}, InspectOptions{Kind: KindLogic}},
		"uncompressed limit": {map[string]string{"manifest.json": svcManifest, "bin": big}, InspectOptions{MaxUncompressed: 1000}},
	}
	for name, c := range cases {
		if _, err := inspect(t, mkZip(t, c.files), c.opt); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Inspect(bytes.NewReader([]byte("not a zip")), 9, InspectOptions{}); err == nil {
		t.Error("garbage accepted")
	}
}

func TestInspectTooManyEntries(t *testing.T) {
	files := map[string]string{"manifest.json": svcManifest, "bin": "x"}
	for i := 0; i < MaxEntries; i++ {
		files["f"+strings.Repeat("a", i%5)+string(rune('a'+i%26))+strings.Repeat("b", i/26)+".txt"] = "x"
	}
	if _, err := inspect(t, mkZip(t, files), InspectOptions{}); err == nil {
		t.Fatal("expected too many entries")
	}
}

func TestInspectDuplicateEntry(t *testing.T) {
	z := mkZip(t, map[string]string{"manifest.json": svcManifest, "bin": "x"}, "manifest.json", "bin", "a.txt", "a.txt")
	if _, err := inspect(t, z, InspectOptions{}); err == nil {
		t.Fatal("duplicate entry accepted")
	}
}

func TestReadEntry(t *testing.T) {
	z := mkZip(t, map[string]string{"manifest.json": svcManifest, "bin": "x", "README.md": "hello"})
	b, err := ReadEntry(bytes.NewReader(z), int64(len(z)), "README.md", 100)
	if err != nil || string(b) != "hello" {
		t.Fatalf("ReadEntry = %q, %v", b, err)
	}
	if _, err := ReadEntry(bytes.NewReader(z), int64(len(z)), "nope", 100); err != ErrNoEntry {
		t.Fatalf("want ErrNoEntry, got %v", err)
	}
	if _, err := ReadEntry(bytes.NewReader(z), int64(len(z)), "README.md", 2); err == nil {
		t.Fatal("size cap not enforced")
	}
}

const uiManifest = `{"name":"Svc","itemType":"service","category":"c","version":"1.0.0","protocol":"1.1","summary":"s","description":"d","ui":{"entry":"ui/index.html"}}`

func TestInspectServiceUI(t *testing.T) {
	ok := map[string]string{
		"manifest.json": uiManifest, "bin": "x", "config.example.yml": "a: 1\n",
		"ui/index.html": "<html>", "ui/style.css": "b{}", "ui/logo.png": "\x89PNG", "ui/app.js": "1",
	}
	if _, err := inspect(t, mkZip(t, ok), InspectOptions{Kind: KindService}); err != nil {
		t.Fatalf("valid ui package rejected: %v", err)
	}
	for name, files := range map[string]map[string]string{
		"web assets outside the ui root": {"manifest.json": uiManifest, "bin": "x", "ui/index.html": "<html>", "other/page.html": "x"},
		"missing ui entry":               {"manifest.json": uiManifest, "bin": "x", "ui/app.js": "1"},
		"executable inside ui root":      {"manifest.json": uiManifest, "bin": "x", "ui/index.html": "<html>", "ui/run.sh": "x"},
	} {
		if _, err := inspect(t, mkZip(t, files), InspectOptions{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

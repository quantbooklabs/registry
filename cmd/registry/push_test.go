package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/quantbooklabs/registry/client"
	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/pack"
	"github.com/quantbooklabs/registry/internal/server"
	"github.com/quantbooklabs/registry/internal/store"
	"github.com/quantbooklabs/registry/pkgfmt"
)

func startRegistry(t *testing.T, adminKey string) string {
	t.Helper()
	url, _ := startRegistryAt(t, t.TempDir(), adminKey)
	return url
}

// startRegistryAt serves dir; stop shuts it down and releases the database so
// the directory can be opened offline.
func startRegistryAt(t *testing.T, dir, adminKey string) (url string, stop func()) {
	t.Helper()
	t.Setenv("REGISTRY_ADMIN_KEY", "")
	cfg := server.Config{DataDir: dir, Review: server.ReviewNone, AdminKey: adminKey}
	cfg.Limits.AnonRatePerMinute = -1
	if err := cfg.Defaults(); err != nil {
		t.Fatal(err)
	}
	cfg.AdminKey = adminKey
	bs, _ := blob.Open(filepath.Join(dir, "blobs"))
	st, err := store.Open(filepath.Join(dir, "meta"))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(server.New(cfg, st, bs, nil))
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			ts.Close()
			st.Close()
		}
	}
	t.Cleanup(stop)
	return ts.URL, stop
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func logicDir(t *testing.T, name, version string) string {
	dir := filepath.Join(t.TempDir(), name)
	writeFile(t, filepath.Join(dir, "manifest.json"), `{"name":"`+name+`","itemType":"logic","category":"execution","version":"`+version+`","protocol":"1.1","summary":"s","description":"d"}`)
	writeFile(t, filepath.Join(dir, "main.lua"), "print('"+version+"')\n")
	return dir
}

func TestPushDirectoryAndZip(t *testing.T) {
	url := startRegistry(t, "")
	d := logicDir(t, "demo", "1.0.0")

	code, out, errOut := capture(t, func() int { return run([]string{"push", "-registry", url, d}) })
	if code != 0 || !strings.HasPrefix(out, "published") || !strings.Contains(out, "demo 1.0.0") {
		t.Fatalf("first push: %d %q %q", code, out, errOut)
	}
	// Re-pushing the same directory packs the same bytes: a no-op that succeeds.
	code, out, _ = capture(t, func() int { return run([]string{"push", "-registry", url, d}) })
	if code != 0 || !strings.HasPrefix(out, "unchanged") {
		t.Fatalf("re-push: %d %q", code, out)
	}
	// A prebuilt zip works the same way and is also a no-op.
	res, err := pack.Module(d, pack.Options{OutDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ = capture(t, func() int { return run([]string{"push", "-json", "-registry", url, res.OutPath}) })
	var r uploadReport
	if code != 0 || json.Unmarshal([]byte(out), &r) != nil || r.Action != "unchanged" || r.SHA256 != res.SHA256 || r.Kind != "logic" {
		t.Fatalf("zip push: %d %q", code, out)
	}
	// Changed content under the same version is a conflict: exit 3.
	writeFile(t, filepath.Join(d, "main.lua"), "print('changed')\n")
	code, _, errOut = capture(t, func() int { return run([]string{"push", "-registry", url, d}) })
	if code != exitConflict || !strings.Contains(errOut, "conflict") {
		t.Fatalf("conflict: %d %q", code, errOut)
	}
	// A new version is simply published.
	writeFile(t, filepath.Join(d, "manifest.json"), `{"name":"demo","itemType":"logic","category":"execution","version":"1.0.1","protocol":"1.1","summary":"s","description":"d"}`)
	if code, out, _ := capture(t, func() int { return run([]string{"push", "-registry", url, d}) }); code != 0 || !strings.HasPrefix(out, "published") {
		t.Fatalf("new version: %d %q", code, out)
	}
}

func TestPushExitCodes(t *testing.T) {
	url := startRegistry(t, "adm")
	d := logicDir(t, "demo", "1.0.0")
	t.Setenv("REGISTRY_TOKEN", "")
	t.Setenv("REGISTRY_ADMIN_KEY", "")
	if code, _, errOut := capture(t, func() int { return run([]string{"push", "-registry", url, d}) }); code != exitAuth {
		t.Fatalf("no credential: %d %q", code, errOut)
	}
	t.Setenv("REGISTRY_TOKEN", "wrong")
	if code, _, _ := capture(t, func() int { return run([]string{"push", "-registry", url, d}) }); code != exitAuth {
		t.Fatalf("bad credential: %d", code)
	}
	t.Setenv("REGISTRY_TOKEN", "adm")
	// A zip that is not a package is refused by the registry: exit 5.
	bad := filepath.Join(t.TempDir(), "bad.zip")
	writeFile(t, bad, "not a zip")
	if code, _, _ := capture(t, func() int { return run([]string{"push", "-registry", url, bad}) }); code != exitInvalid {
		t.Fatalf("invalid package: %d", code)
	}
	// A directory that cannot be packed fails locally, also exit 5.
	empty := t.TempDir()
	if code, _, _ := capture(t, func() int { return run([]string{"push", "-registry", url, empty}) }); code != exitInvalid {
		t.Fatalf("unpackable directory: %d", code)
	}
	if code, _, _ := capture(t, func() int { return run([]string{"push", "-registry", url, "/does/not/exist"}) }); code != exitFail {
		t.Fatalf("missing source: %d", code)
	}
	if code, _, _ := capture(t, func() int { return run([]string{"push", "-registry", "http://127.0.0.1:1", d}) }); code != exitFail {
		t.Fatalf("unreachable registry: %d", code)
	}
	// Usage errors.
	for _, a := range [][]string{{"push"}, {"push", "-registry", url}, {"push", "-registry", url, "-platforms", "darwin-arm64", d}, {"push", "-registry", url, "-bin", "x", d}} {
		if code, _, _ := capture(t, func() int { return run(a) }); code != exitUsage {
			t.Errorf("%v: %d, want usage", a, code)
		}
	}
	// One failure does not stop the others, and the first failure's code wins.
	good := logicDir(t, "good", "1.0.0")
	code, out, _ := capture(t, func() int { return run([]string{"push", "-registry", url, bad, good}) })
	if code != exitInvalid || !strings.Contains(out, "good 1.0.0") {
		t.Fatalf("mixed push: %d %q", code, out)
	}
}

func TestReleaseNode(t *testing.T) {
	url := startRegistry(t, "")
	dir := t.TempDir()
	man := filepath.Join(dir, "m.json")
	writeFile(t, man, `{"name":"Quantbook Node","itemType":"node","version":"0.3.0","protocol":"1.1","summary":"s","description":"d","versionNote":"hello"}`)
	amd, arm, com := filepath.Join(dir, "amd"), filepath.Join(dir, "arm"), filepath.Join(dir, "com")
	writeFile(t, amd, "AMD")
	writeFile(t, arm, "ARM")
	writeFile(t, com, "COM")
	args := []string{"release", "-registry", url, "-manifest", man, "-channel", "beta", "linux-amd64=" + amd, "linux-arm64=" + arm, "linux-amd64@commercial=" + com}

	code, out, errOut := capture(t, func() int { return run(args) })
	if code != 0 || strings.Count(out, "published ") != 4 || !strings.Contains(out, "linux-amd64+commercial") {
		t.Fatalf("release: %d %q %q", code, out, errOut)
	}
	code, out, _ = capture(t, func() int { return run(args) })
	if code != 0 || strings.Count(out, "unchanged") != 4 || strings.Contains(out, "\npublished") || strings.HasPrefix(out, "published") {
		t.Fatalf("re-release must change nothing: %d %q", code, out)
	}
	// A binary that differs from the published one is a conflict.
	writeFile(t, arm, "ARM-REBUILT")
	if code, _, _ := capture(t, func() int { return run(args) }); code != exitConflict {
		t.Fatalf("rebuilt binary: %d", code)
	}

	resp, err := http.Get(url + "/v1/packages/quantbook-node/latest?channel=beta")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var v struct {
		Version string
		Files   []struct{ Target string }
	}
	json.NewDecoder(resp.Body).Decode(&v)
	if v.Version != "0.3.0" || len(v.Files) != 3 {
		t.Fatalf("latest = %+v", v)
	}

	// Local validation.
	notNode := filepath.Join(dir, "svc.json")
	writeFile(t, notNode, `{"name":"X","itemType":"service","category":"c","version":"1.0.0","protocol":"1.1","summary":"s","description":"d"}`)
	if code, _, _ := capture(t, func() int {
		return run([]string{"release", "-registry", url, "-manifest", notNode, "linux-amd64=" + amd})
	}); code != exitInvalid {
		t.Fatalf("non-node manifest: %d", code)
	}
	for _, a := range [][]string{{"release", "-registry", url, "-manifest", man, "any=" + amd}, {"release", "-registry", url, "-manifest", man, "nonsense"}, {"release", "-registry", url, "-manifest", man}, {"release", "-manifest", man, "linux-amd64=" + amd}} {
		if code, _, _ := capture(t, func() int { return run(a) }); code != exitUsage {
			t.Errorf("%v: %d, want usage", a, code)
		}
	}
	if code, _, _ := capture(t, func() int {
		return run([]string{"release", "-registry", url, "-manifest", man, "-channel", "beta", "linux-amd64=" + filepath.Join(dir, "missing")})
	}); code != exitFail {
		t.Fatalf("missing binary: %d", code)
	}
}

// Every service and logic checked into the surrounding repository can be
// packed for this machine and pushed; pushing them all again changes nothing.
func TestPushRepositoryModules(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles every service")
	}
	var dirs []string
	for _, root := range []string{"../../../cmd"} {
		if _, err := os.Stat(root); err != nil {
			t.Skip("repository modules not present (extracted copy)")
		}
		found, err := pack.Discover(root)
		if err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, found...)
	}
	if len(dirs) < 5 {
		t.Fatalf("expected the repository's modules, found %v", dirs)
	}
	url := startRegistry(t, "")
	args := append([]string{"push", "-registry", url, "-platforms=host"}, dirs...)
	code, out, errOut := capture(t, func() int { return run(args) })
	if code != 0 || strings.Count(out, "published ") != len(dirs) {
		t.Fatalf("first push: %d\n%s\n%s", code, out, errOut)
	}
	code, out, errOut = capture(t, func() int { return run(args) })
	if code != 0 || strings.HasPrefix(out, "published") || strings.Contains(out, "\npublished") || strings.Count(out, "unchanged") != len(dirs) {
		t.Fatalf("re-push must be a no-op: %d\n%s\n%s", code, out, errOut)
	}
}

func TestReleaseSignsEveryFile(t *testing.T) {
	url := startRegistry(t, "")
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "release.key")
	if code, out, errOut := capture(t, func() int { return run([]string{"keygen", "-o", keyFile}) }); code != 0 || !strings.Contains(out, "public key:") {
		t.Fatalf("keygen: %d %q %q", code, out, errOut)
	}
	if code, _, _ := capture(t, func() int { return run([]string{"keygen", "-o", keyFile}) }); code == 0 {
		t.Fatal("keygen must not overwrite an existing key")
	}
	if st, _ := os.Stat(keyFile); st == nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v", st)
	}
	priv, err := loadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)

	man := filepath.Join(dir, "m.json")
	writeFile(t, man, `{"name":"Quantbook Node","itemType":"node","version":"0.4.0","protocol":"1.1","data_format":3,"summary":"s","description":"d"}`)
	amd, com := filepath.Join(dir, "amd"), filepath.Join(dir, "com")
	writeFile(t, amd, "AMD")
	writeFile(t, com, "COM")
	args := []string{"release", "-registry", url, "-manifest", man, "-key", keyFile, "linux-amd64=" + amd, "linux-amd64@commercial=" + com}
	if code, out, errOut := capture(t, func() int { return run(args) }); code != 0 || strings.Count(out, "signed ") != 2 {
		t.Fatalf("signed release: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := capture(t, func() int { return run(args) }); code != 0 {
		t.Fatalf("re-running a signed release must be a no-op: %d %q", code, errOut)
	}

	// Each file's stored signature verifies against its served descriptor, and
	// the descriptor carries the manifest's data_format.
	c := client.New(url, "")
	for _, variant := range []string{"", "commercial"} {
		desc, err := c.Descriptor(context.Background(), "quantbook-node", "0.4.0", "linux-amd64", variant)
		if err != nil || !strings.Contains(string(desc), `"data_format":3`) {
			t.Fatalf("descriptor %q: %v %s", variant, err, desc)
		}
		resp, err := http.Get(url + "/v1/packages/quantbook-node/0.4.0")
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Files []struct{ Variant, Signature string }
		}
		json.NewDecoder(resp.Body).Decode(&v)
		resp.Body.Close()
		found := false
		for _, f := range v.Files {
			if f.Variant == variant {
				found = true
				if _, err := pkgfmt.VerifyDescriptor([]ed25519.PublicKey{pub}, desc, f.Signature); err != nil {
					t.Errorf("variant %q: %v", variant, err)
				}
			}
		}
		if !found {
			t.Errorf("variant %q not listed", variant)
		}
	}

	// A different key may not replace an attached signature.
	other := filepath.Join(dir, "other.key")
	capture(t, func() int { return run([]string{"keygen", "-o", other}) })
	if code, _, _ := capture(t, func() int {
		return run([]string{"sign", "-registry", url, "-key", other, "-version", "0.4.0", "-target", "linux-amd64"})
	}); code != exitConflict {
		t.Fatalf("re-signing with another key: %d, want conflict", code)
	}
	// Offline signing of a descriptor file.
	df := filepath.Join(dir, "d.json")
	writeFile(t, df, `{"a":1}`+"\n")
	if code, out, _ := capture(t, func() int { return run([]string{"sign", "-key", keyFile, "-descriptor", df}) }); code != 0 || !strings.HasPrefix(out, "ed25519:") {
		t.Fatalf("offline sign: %d %q", code, out)
	}
}

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func publishDemo(t *testing.T, url string) {
	t.Helper()
	d := logicDir(t, "demo", "1.0.0")
	if code, out, errOut := capture(t, func() int { return run([]string{"push", "-registry", url, d}) }); code != 0 {
		t.Fatalf("push: %d %s %s", code, out, errOut)
	}
}

func TestBackupRestoreVerifyGCCommands(t *testing.T) {
	// A registry on a directory we control, so the offline commands can open it.
	dir := t.TempDir()
	url, stop := startRegistryAt(t, dir, "adm")
	t.Setenv("REGISTRY_ADMIN_KEY", "adm")
	publishDemo(t, url)
	// a leftover upload nothing references
	os.MkdirAll(filepath.Join(dir, "blobs", "sha256", "00"), 0o755)

	// Backup to a local path (downloaded) and to a file:// target (written by the server).
	local := filepath.Join(t.TempDir(), "snap.tar")
	if code, out, errOut := capture(t, func() int { return run([]string{"backup", "-registry", url, local}) }); code != 0 || !strings.Contains(out, "backed up") {
		t.Fatalf("backup to a path: %d %q %q", code, out, errOut)
	}
	if st, err := os.Stat(local); err != nil || st.Size() == 0 {
		t.Fatalf("snapshot not written: %v", err)
	}
	if _, err := os.Stat(local + ".partial"); err == nil {
		t.Fatal("partial file left behind")
	}
	remote := filepath.Join(t.TempDir(), "srv-snap.tar")
	if code, out, _ := capture(t, func() int { return run([]string{"backup", "-registry", url, "file://" + remote}) }); code != 0 || !strings.Contains(out, "backed up") {
		t.Fatalf("backup to file://: %d %q", code, out)
	}
	if _, err := os.Stat(remote); err != nil {
		t.Fatal(err)
	}
	// Wrong credential: exit 4.
	t.Setenv("REGISTRY_ADMIN_KEY", "nope")
	if code, _, _ := capture(t, func() int { return run([]string{"backup", "-registry", url, local + "2"}) }); code != exitAuth {
		t.Fatalf("bad credential: %d", code)
	}
	t.Setenv("REGISTRY_ADMIN_KEY", "adm")

	// Online verify and gc.
	if code, out, _ := capture(t, func() int { return run([]string{"verify", "-registry", url}) }); code != 0 || !strings.Contains(out, "ok") {
		t.Fatalf("verify: %d %q", code, out)
	}
	if code, out, _ := capture(t, func() int { return run([]string{"gc", "-registry", url, "-dry-run", "-min-age", "0s"}) }); code != 0 || !strings.Contains(out, "would remove 0") {
		t.Fatalf("gc: %d %q", code, out)
	}
	stop()

	// Offline: restore into a fresh directory, verify it, corrupt it, see verify fail.
	fresh := filepath.Join(t.TempDir(), "restored")
	if code, out, errOut := capture(t, func() int { return run([]string{"restore", "-data-dir", fresh, local}) }); code != 0 || !strings.Contains(out, "restored 1 blobs") {
		t.Fatalf("restore: %d %q %q", code, out, errOut)
	}
	if code, out, _ := capture(t, func() int { return run([]string{"verify", "-data-dir", fresh}) }); code != 0 || !strings.Contains(out, "ok") {
		t.Fatalf("offline verify: %d %q", code, out)
	}
	if code, _, errOut := capture(t, func() int { return run([]string{"restore", "-data-dir", fresh, local}) }); code != exitFail || !strings.Contains(errOut, "not empty") {
		t.Fatalf("restoring over data: %d %q", code, errOut)
	}
	var blobFile string
	filepath.Walk(filepath.Join(fresh, "blobs", "sha256"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			blobFile = p
		}
		return nil
	})
	os.WriteFile(blobFile, []byte("bit rot"), 0o644)
	code, out, _ := capture(t, func() int { return run([]string{"verify", "-data-dir", fresh}) })
	if code != exitFail || !strings.Contains(out, "CORRUPT") || !strings.Contains(out, "demo 1.0.0 any") {
		t.Fatalf("verify of a corrupt blob: %d %q", code, out)
	}
	// Orphans go with gc; referenced blobs stay.
	orphan := filepath.Join(fresh, "blobs", "sha256", "ab")
	os.MkdirAll(orphan, 0o755)
	if code, out, _ := capture(t, func() int { return run([]string{"gc", "-data-dir", fresh, "-min-age", "0s"}) }); code != 0 || !strings.Contains(out, "removed 0") {
		t.Fatalf("gc: %d %q", code, out)
	}
	if _, err := os.Stat(blobFile); err != nil {
		t.Fatal("gc removed a referenced blob")
	}
}

func TestMaintenanceUsageErrors(t *testing.T) {
	for _, a := range [][]string{
		{"backup"}, {"backup", "a", "b"}, {"restore"}, {"restore", "-data-dir", "x"}, {"copy"},
		{"verify"}, {"verify", "-registry", "u", "-data-dir", "d"}, {"gc"}, {"gc", "-registry", "u", "-data-dir", "d"},
	} {
		if code, _, _ := capture(t, func() int { return run(a) }); code != exitUsage {
			t.Errorf("%v: %d, want usage", a, code)
		}
	}
	// Opening a directory a running registry holds says so.
	dir := t.TempDir()
	url, stop := startRegistryAt(t, dir, "")
	_ = url
	defer stop()
	if code, _, errOut := capture(t, func() int { return run([]string{"verify", "-data-dir", dir}) }); code != exitFail || !strings.Contains(errOut, "still running") {
		t.Fatalf("offline verify of a live registry: %d %q", code, errOut)
	}
}

func TestCopyCommand(t *testing.T) {
	srcDir, dstDir := t.TempDir(), t.TempDir()
	src, stopSrc := startRegistryAt(t, srcDir, "src-key")
	dst, stopDst := startRegistryAt(t, dstDir, "dst-key")
	defer stopSrc()
	defer stopDst()
	t.Setenv("REGISTRY_ADMIN_KEY", "src-key")
	publishDemo(t, src)

	t.Setenv("REGISTRY_COPY_TOKEN", "dst-key")
	code, out, errOut := capture(t, func() int { return run([]string{"copy", "-registry", src, dst}) })
	if code != 0 || !strings.Contains(out, "1 blobs sent") {
		t.Fatalf("copy: %d %q %q", code, out, errOut)
	}
	code, out, _ = capture(t, func() int { return run([]string{"copy", "-registry", src, "-json", dst}) })
	if code != 0 || !strings.Contains(out, `"blobs_sent": 0`) || !strings.Contains(out, `"changes": 0`) {
		t.Fatalf("second copy: %d %q", code, out)
	}
	t.Setenv("REGISTRY_COPY_TOKEN", "wrong")
	d2 := logicDir(t, "demo2", "1.0.0")
	capture(t, func() int { return run([]string{"push", "-registry", src, d2}) })
	if code, _, _ := capture(t, func() int { return run([]string{"copy", "-registry", src, dst}) }); code == 0 {
		t.Fatal("a wrong destination credential succeeded")
	}
}

package main

import (
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/server"
	"github.com/quantbooklabs/registry/internal/store"
)

// capture runs fn with stdout and stderr redirected and returns both.
func capture(t *testing.T, fn func() int) (code int, stdout, stderr string) {
	t.Helper()
	oo, oe := os.Stdout, os.Stderr
	or, ow, _ := os.Pipe()
	er, ew, _ := os.Pipe()
	os.Stdout, os.Stderr = ow, ew
	code = fn()
	ow.Close()
	ew.Close()
	os.Stdout, os.Stderr = oo, oe
	ob, _ := io.ReadAll(or)
	eb, _ := io.ReadAll(er)
	return code, string(ob), string(eb)
}

func TestTokenCommands(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("REGISTRY_ADMIN_KEY", "adm")
	cfg := server.Config{DataDir: dir}
	cfg.Limits.AnonRatePerMinute = -1
	if err := cfg.Defaults(); err != nil {
		t.Fatal(err)
	}
	bs, _ := blob.Open(filepath.Join(dir, "blobs"))
	st, _ := store.Open("")
	defer st.Close()
	ts := httptest.NewServer(server.New(cfg, st, bs, nil))
	defer ts.Close()

	code, out, errOut := capture(t, func() int {
		return run([]string{"token", "create", "-registry", ts.URL, "-name", "ci", "-scopes", "publish,read", "-prefix", "acme-", "-expires", "24h"})
	})
	secret := strings.TrimSpace(out)
	if code != 0 || !strings.HasPrefix(secret, "qbr_") || !strings.Contains(errOut, "shown once") {
		t.Fatalf("create: %d out=%q err=%q", code, out, errOut)
	}
	code, out, _ = capture(t, func() int { return run([]string{"token", "list", "-registry", ts.URL}) })
	if code != 0 || !strings.Contains(out, "active") || !strings.Contains(out, "publish,read") || strings.Contains(out, secret) {
		t.Fatalf("list: %d %q", code, out)
	}
	id := strings.Fields(out)[0]
	code, out, _ = capture(t, func() int { return run([]string{"token", "revoke", "-registry", ts.URL, id}) })
	if code != 0 || !strings.Contains(out, "revoked") {
		t.Fatalf("revoke: %d %q", code, out)
	}
	_, out, _ = capture(t, func() int { return run([]string{"token", "list", "-registry", ts.URL}) })
	if !strings.Contains(out, "revoked") {
		t.Fatalf("list after revoke: %q", out)
	}

	// Without the admin key the server refuses, and the CLI says so.
	t.Setenv("REGISTRY_ADMIN_KEY", "")
	code, _, errOut = capture(t, func() int { return run([]string{"token", "list", "-registry", ts.URL}) })
	if code != 1 || !strings.Contains(errOut, "401") {
		t.Fatalf("no credential: %d %q", code, errOut)
	}
	if code, _, _ := capture(t, func() int { return run([]string{"token", "revoke", "-registry", ts.URL}) }); code != 2 {
		t.Fatalf("revoke without an id: %d", code)
	}
}

func TestUsageAndUnknownCommand(t *testing.T) {
	if code, _, errOut := capture(t, func() int { return run(nil) }); code != 2 || !strings.Contains(errOut, "serve") || !strings.Contains(errOut, "pack") {
		t.Fatalf("no args: %d %q", code, errOut)
	}
	if code, _, _ := capture(t, func() int { return run([]string{"frobnicate"}) }); code != 2 {
		t.Fatalf("unknown command: %d", code)
	}
	if code, _, _ := capture(t, func() int { return run([]string{"help"}) }); code != 0 {
		t.Fatalf("help: %d", code)
	}
}

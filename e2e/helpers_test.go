// Package e2e drives an in-process registry over real HTTP.
package e2e

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/server"
	"github.com/quantbooklabs/registry/internal/store"
)

const adminKey = "test-admin-key"

type env struct {
	t    *testing.T
	URL  string
	Dir  string
	St   *store.Store
	Blob *blob.Store
	Cfg  server.Config
	ts   *httptest.Server
}

// start runs a registry. mod may adjust the config; the admin key is set
// unless open is true.
func start(t *testing.T, open bool, mod func(*server.Config)) *env {
	t.Helper()
	return startWith(t, t.TempDir(), open, mod)
}

// startWith runs a registry on an existing (or new) data directory.
func startWith(t *testing.T, dir string, open bool, mod func(*server.Config)) *env {
	t.Helper()
	t.Setenv("REGISTRY_ADMIN_KEY", "")
	cfg := server.Config{DataDir: dir, Review: server.ReviewRequired}
	if !open {
		cfg.AdminKey = adminKey
	}
	cfg.Limits.AnonRatePerMinute = -1
	cfg.Limits.MinFreeMB = -0
	if mod != nil {
		mod(&cfg)
	}
	if err := cfg.Defaults(); err != nil {
		t.Fatal(err)
	}
	if !open && cfg.AdminKey == "" {
		cfg.AdminKey = adminKey
	}
	bs, err := blob.Open(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "meta"))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(server.New(cfg, st, bs, nil))
	e := &env{t: t, URL: ts.URL, Dir: dir, St: st, Blob: bs, Cfg: cfg, ts: ts}
	t.Cleanup(func() { ts.Close(); st.Close() })
	return e
}

type resp struct {
	*http.Response
	Body []byte
}

func (r resp) JSON(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("response is not JSON (%d): %q", r.StatusCode, r.Body)
	}
}

// errCode returns the {"error":{"code"}} of an error response.
func (r resp) errCode(t *testing.T) string {
	t.Helper()
	var e struct {
		Error struct{ Code string } `json:"error"`
	}
	r.JSON(t, &e)
	return e.Error.Code
}

type opt func(*http.Request)

func hdr(k, v string) opt { return func(r *http.Request) { r.Header.Set(k, v) } }

func (e *env) do(method, path, token string, body io.Reader, opts ...opt) resp {
	e.t.Helper()
	req, err := http.NewRequest(method, e.URL+path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for _, o := range opts {
		o(req)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{res, b}
}

func (e *env) get(path, token string, opts ...opt) resp {
	return e.do("GET", path, token, nil, opts...)
}
func (e *env) post(path, token string, body io.Reader, opts ...opt) resp {
	return e.do("POST", path, token, body, opts...)
}
func (e *env) put(path, token string, body io.Reader, opts ...opt) resp {
	return e.do("PUT", path, token, body, opts...)
}

func (e *env) mint(spec map[string]any) string {
	e.t.Helper()
	b, _ := json.Marshal(spec)
	r := e.post("/v1/tokens", adminKey, bytes.NewReader(b))
	if r.StatusCode != 201 {
		e.t.Fatalf("mint token: %d %s", r.StatusCode, r.Body)
	}
	var out struct{ Token string }
	r.JSON(e.t, &out)
	return out.Token
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func manifestJSON(name, version, kind string, extra map[string]any) []byte {
	m := map[string]any{"name": name, "itemType": kind, "version": version, "protocol": "1.1", "summary": "summary of " + name, "description": "description of " + name}
	if kind != "node" {
		m["category"] = "connectors"
	}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

// serviceZip builds a valid single-platform service package.
func serviceZip(t *testing.T, name, version string, extraFiles map[string]string) []byte {
	return zipOf(t, map[string][]byte{
		"manifest.json":      manifestJSON(name, version, "service", map[string]any{"versionNote": "notes for " + version}),
		"bin":                []byte("\x7fELF fake binary " + name + version),
		"config.example.yml": []byte("name: " + name + "\n"),
		"README.md":          []byte("# " + name + "\nreadme " + version + "\n"),
	}, extraFiles)
}

func zipOf(t *testing.T, files map[string][]byte, extra map[string]string) []byte {
	t.Helper()
	all := map[string][]byte{}
	for n, c := range files {
		all[n] = c
	}
	for n, c := range extra {
		all[n] = []byte(c)
	}
	names := make([]string, 0, len(all))
	for n := range all {
		names = append(names, n)
	}
	sort.Strings(names) // deterministic bytes: identical input must give an identical zip
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, n := range names {
		fw, _ := w.Create(n)
		fw.Write(all[n])
	}
	w.Close()
	return buf.Bytes()
}

func (e *env) publish(token string, z []byte, opts ...opt) resp {
	return e.post("/v1/packages", token, bytes.NewReader(z), opts...)
}

func (e *env) approve(name, version string) {
	e.t.Helper()
	if r := e.post("/v1/packages/"+name+"/"+version+"/approve", adminKey, nil); r.StatusCode != 200 {
		e.t.Fatalf("approve: %d %s", r.StatusCode, r.Body)
	}
}

func str(v any) string { return fmt.Sprint(v) }

var _ = strings.TrimSpace

package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/quantbooklabs/registry/client"
	"github.com/quantbooklabs/registry/internal/backup"
	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/store"
)

// seed publishes and approves a few packages through the API.
func seed(t *testing.T, e *env) map[string][]byte {
	t.Helper()
	zips := map[string][]byte{
		"feed-1.0.0": serviceZip(t, "Feed", "1.0.0", nil),
		"feed-1.1.0": serviceZip(t, "Feed", "1.1.0", nil),
		"lua-0.1.0":  serviceZip(t, "Lua", "0.1.0", nil),
	}
	for _, z := range []string{"feed-1.0.0", "feed-1.1.0", "lua-0.1.0"} {
		if r := e.publish(adminKey, zips[z]); r.StatusCode != 201 {
			t.Fatalf("publish %s: %d %s", z, r.StatusCode, r.Body)
		}
	}
	e.approve("feed", "1.0.0")
	e.approve("feed", "1.1.0")
	e.approve("lua", "0.1.0")
	e.get("/v1/packages/feed/1.0.0/download", "")
	e.get("/v1/packages/feed/1.0.0/download", "")
	return zips
}

func TestBackupDownloadRestoreServesIdenticalBytes(t *testing.T) {
	e := start(t, false, nil)
	zips := seed(t, e)
	e.post("/v1/packages/lua/0.1.0/yank", adminKey, strings.NewReader(`{"reason":"bad"}`))

	if r := e.get("/v1/admin/backup", ""); r.StatusCode != 401 {
		t.Fatalf("anonymous backup: %d", r.StatusCode)
	}
	rev := e.mint(map[string]any{"name": "rev", "scopes": []string{"review"}})
	if r := e.get("/v1/admin/backup", rev); r.StatusCode != 403 {
		t.Fatalf("review token backup: %d", r.StatusCode)
	}
	snap := e.get("/v1/admin/backup", adminKey)
	if snap.StatusCode != 200 || snap.Header.Get("Content-Type") != "application/x-tar" || len(snap.Body) == 0 {
		t.Fatalf("backup: %d %s", snap.StatusCode, snap.Header.Get("Content-Type"))
	}

	dir := filepath.Join(t.TempDir(), "restored")
	if _, err := backup.Restore(bytes.NewReader(snap.Body), dir); err != nil {
		t.Fatal(err)
	}
	// Serve the restored data and compare every response with the original.
	e2 := startOn(t, dir, false)
	for _, p := range []string{"/v1/packages", "/v1/packages/feed", "/v1/packages/feed/1.0.0", "/v1/packages/feed/latest", "/v1/packages/lua/0.1.0", "/v1/packages/feed/1.0.0/contents"} {
		a, b := e.get(p, adminKey), e2.get(p, adminKey)
		if a.StatusCode != b.StatusCode || !bytes.Equal(a.Body, b.Body) {
			t.Errorf("GET %s differs after restore:\n%s\n%s", p, a.Body, b.Body)
		}
	}
	for k, z := range zips {
		name, ver, _ := strings.Cut(k, "-")
		a, b := e.get("/v1/packages/"+name+"/"+ver+"/download", adminKey), e2.get("/v1/packages/"+name+"/"+ver+"/download", adminKey)
		if a.StatusCode != b.StatusCode || !bytes.Equal(a.Body, b.Body) {
			t.Errorf("download %s differs", k)
		}
		if a.StatusCode == 200 && !bytes.Equal(b.Body, z) {
			t.Errorf("restored %s is not the uploaded package", k)
		}
	}
	if g := e2.get("/v1/packages/lua/0.1.0/download", ""); g.StatusCode != 410 {
		t.Fatalf("a yanked version must stay yanked after restore: %d", g.StatusCode)
	}
	// The admin key still works (config), and a minted token minted before the
	// snapshot still authenticates.
	if r := e2.get("/v1/tokens", adminKey); r.StatusCode != 200 || !strings.Contains(string(r.Body), `"rev"`) {
		t.Fatalf("tokens after restore: %d %s", r.StatusCode, r.Body)
	}
	if r := e2.get("/v1/changes", rev); r.StatusCode != 200 {
		t.Fatalf("restored token rejected: %d", r.StatusCode)
	}
}

// startOn serves an existing data directory.
func startOn(t *testing.T, dir string, open bool) *env {
	t.Helper()
	return startWith(t, dir, open, nil)
}

func TestBackupToFileAndHTTPTargets(t *testing.T) {
	e := start(t, false, nil)
	seed(t, e)
	out := t.TempDir()

	body := func(s string) io.Reader { return strings.NewReader(s) }
	target := "file://" + filepath.ToSlash(out) + "/snap-{ts}.tar"
	r := e.post("/v1/admin/backup", adminKey, body(`{"url":"`+target+`"}`))
	var res struct {
		Target string
		Bytes  int64
		SHA256 string
		Blobs  int
	}
	r.JSON(t, &res)
	files, _ := filepath.Glob(filepath.Join(out, "snap-*.tar"))
	if r.StatusCode != 200 || len(files) != 1 || strings.Contains(files[0], "{ts}") || res.Blobs != 3 {
		t.Fatalf("file backup: %d %s files=%v", r.StatusCode, r.Body, files)
	}
	if b, _ := os.ReadFile(files[0]); int64(len(b)) != res.Bytes || sum(b) != res.SHA256 {
		t.Fatal("the delivered file does not match the reported size and digest")
	}
	if leftovers, _ := filepath.Glob(filepath.Join(out, "*.partial")); len(leftovers) != 0 {
		t.Fatalf("temp files left: %v", leftovers)
	}
	// The delivered snapshot restores.
	f, _ := os.Open(files[0])
	defer f.Close()
	if _, err := backup.Restore(f, filepath.Join(t.TempDir(), "r")); err != nil {
		t.Fatal(err)
	}

	// An HTTP PUT target (what a presigned object-store URL looks like): one
	// PUT with a Content-Length and a signature in the query that never
	// reaches the response.
	var got struct {
		method, query string
		length        int64
		body          []byte
	}
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.method, got.query, got.length = r.Method, r.URL.RawQuery, r.ContentLength
		got.body, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer sink.Close()
	r = e.post("/v1/admin/backup", adminKey, body(`{"url":"`+sink.URL+`/bucket/snap.tar?X-Sig=SECRET"}`))
	if r.StatusCode != 200 || got.method != "PUT" || got.length <= 0 || int64(len(got.body)) != got.length || got.query != "X-Sig=SECRET" {
		t.Fatalf("http backup: %d %s %+v", r.StatusCode, r.Body, got)
	}
	if strings.Contains(string(r.Body), "SECRET") {
		t.Fatalf("the presigned query leaked into the response: %s", r.Body)
	}
	if _, err := backup.Restore(bytes.NewReader(got.body), filepath.Join(t.TempDir(), "r")); err != nil {
		t.Fatalf("PUT body is not a snapshot: %v", err)
	}
	// A target that refuses the upload is reported, not swallowed.
	deny := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 403) }))
	defer deny.Close()
	if r := e.post("/v1/admin/backup", adminKey, body(`{"url":"`+deny.URL+`/x"}`)); r.StatusCode < 400 {
		t.Fatalf("a refused upload reported success: %d", r.StatusCode)
	}

	for _, bad := range []string{"", "ftp://x/y", "http://example.org/x", "file://relative/x", "file:///a/../b", "/plain/path"} {
		if r := e.post("/v1/admin/backup", adminKey, body(`{"url":"`+bad+`"}`)); r.StatusCode != 400 {
			t.Errorf("target %q: %d", bad, r.StatusCode)
		}
	}
	if r := e.post("/v1/admin/backup", adminKey, body(`nope`)); r.StatusCode != 400 {
		t.Fatalf("bad body: %d", r.StatusCode)
	}
}

func TestVerifyAndGCEndpoints(t *testing.T) {
	e := start(t, false, nil)
	seed(t, e)
	e.Blob.Put(strings.NewReader("an orphan"), blob.PutOptions{})

	var rep struct {
		OK           bool `json:"ok"`
		BlobsChecked int  `json:"blobs_checked"`
		Orphans      int
		Problems     []struct{ Kind, Digest string }
	}
	e.post("/v1/admin/verify", adminKey, nil).JSON(t, &rep)
	if !rep.OK || rep.BlobsChecked != 4 || rep.Orphans != 1 {
		t.Fatalf("verify = %+v", rep)
	}

	// The default grace period protects the fresh orphan.
	var gr map[string]any
	e.post("/v1/admin/gc", adminKey, nil).JSON(t, &gr)
	if gr["removed"].(float64) != 0 || gr["kept_young"].(float64) != 1 {
		t.Fatalf("gc with the default min_age: %v", gr)
	}
	e.post("/v1/admin/gc?dry_run=1&min_age=0s", adminKey, nil).JSON(t, &gr)
	if gr["removed"].(float64) != 1 || gr["dry_run"] != true {
		t.Fatalf("dry run: %v", gr)
	}
	e.post("/v1/admin/gc?min_age=0s", adminKey, nil).JSON(t, &gr)
	if gr["removed"].(float64) != 1 || gr["referenced"].(float64) != 3 {
		t.Fatalf("gc: %v", gr)
	}
	if r := e.post("/v1/admin/gc?min_age=banana", adminKey, nil); r.StatusCode != 400 {
		t.Fatalf("bad min_age: %d", r.StatusCode)
	}
	// Everything referenced still downloads.
	if r := e.get("/v1/packages/feed/1.0.0/download", ""); r.StatusCode != 200 {
		t.Fatalf("download after gc: %d", r.StatusCode)
	}

	// Corrupt a stored file: verify says which version it belongs to.
	_, f, _ := e.St.GetFile("lua", "0.1.0", "any", true)
	p, _ := e.Blob.Path(f.SHA256)
	os.WriteFile(p, []byte("bit rot"), 0o644)
	var bad struct {
		OK       bool
		Problems []struct {
			Kind  string
			Files []string
		}
	}
	e.post("/v1/admin/verify", adminKey, nil).JSON(t, &bad)
	if bad.OK || len(bad.Problems) != 1 || bad.Problems[0].Kind != "corrupt" || bad.Problems[0].Files[0] != "lua 0.1.0 any" {
		t.Fatalf("verify of a corrupt blob: %+v", bad)
	}
	for _, p := range []string{"/v1/admin/verify", "/v1/admin/gc"} {
		if r := e.post(p, "", nil); r.StatusCode != 401 {
			t.Errorf("anonymous %s: %d", p, r.StatusCode)
		}
	}
}

// ---- copy ----

func copier(src, dst *env) *backup.Copier {
	return &backup.Copier{Store: src.St, Blobs: src.Blob, Dest: client.New(dst.URL, adminKey), URL: dst.URL}
}

func mustRun(t *testing.T, c *backup.Copier) backup.CopyReport {
	t.Helper()
	rep, err := c.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestCopyIsIncrementalAndPropagatesChanges(t *testing.T) {
	src, dst := start(t, false, nil), start(t, false, nil)
	zips := seed(t, src)
	c := copier(src, dst)

	rep := mustRun(t, c)
	if rep.Changes == 0 || rep.BlobsSent != 3 || rep.VersionsImported != 3 {
		t.Fatalf("first copy: %+v", rep)
	}
	// The destination serves the same bytes, state and counters.
	for k, z := range zips {
		name, ver, _ := strings.Cut(k, "-")
		d := dst.get("/v1/packages/"+name+"/"+ver+"/download", "")
		if d.StatusCode != 200 || !bytes.Equal(d.Body, z) {
			t.Fatalf("copied %s: %d", k, d.StatusCode)
		}
	}
	var v struct {
		State, Publisher string
		Downloads        uint64
	}
	dst.get("/v1/packages/feed/1.0.0", "").JSON(t, &v)
	if v.State != "approved" || v.Publisher != "admin" || v.Downloads < 2 {
		t.Fatalf("copied record = %+v", v)
	}

	// Nothing new: nothing sent, cursor stays.
	if rep := mustRun(t, c); rep.Changes != 0 || rep.BlobsSent != 0 {
		t.Fatalf("idle copy: %+v", rep)
	}

	// New package + a state change + a delete.
	src.publish(adminKey, serviceZip(t, "News", "0.1.0", nil))
	src.approve("news", "0.1.0")
	src.post("/v1/packages/feed/1.1.0/yank", adminKey, strings.NewReader(`{"reason":"leak"}`))
	src.do("DELETE", "/v1/packages/lua/0.1.0", adminKey, nil)
	rep = mustRun(t, c)
	if rep.BlobsSent != 1 || rep.VersionsDeleted != 1 {
		t.Fatalf("incremental copy: %+v", rep)
	}
	if g := dst.get("/v1/packages/feed/1.1.0/download", ""); g.StatusCode != 410 {
		t.Fatalf("a yank must propagate: %d", g.StatusCode)
	}
	if g := dst.get("/v1/packages/lua/0.1.0", adminKey); g.StatusCode != 404 {
		t.Fatalf("a delete must propagate: %d", g.StatusCode)
	}
	if g := dst.get("/v1/packages/news/0.1.0/download", ""); g.StatusCode != 200 {
		t.Fatalf("new package: %d", g.StatusCode)
	}
	// Unyank → approved again at the destination.
	src.post("/v1/packages/feed/1.1.0/unyank", adminKey, nil)
	mustRun(t, c)
	if g := dst.get("/v1/packages/feed/1.1.0/download", ""); g.StatusCode != 200 {
		t.Fatalf("unyank must propagate: %d", g.StatusCode)
	}
	// Both ends now agree on every package.
	for _, n := range []string{"feed", "news"} {
		a, b := src.get("/v1/packages/"+n, adminKey), dst.get("/v1/packages/"+n, adminKey)
		var av, bv struct {
			Versions []struct{ Version, State string }
		}
		a.JSON(t, &av)
		b.JSON(t, &bv)
		if len(av.Versions) != len(bv.Versions) {
			t.Fatalf("%s: %v vs %v", n, av, bv)
		}
		for i := range av.Versions {
			if av.Versions[i] != bv.Versions[i] {
				t.Fatalf("%s: %v vs %v", n, av, bv)
			}
		}
	}
	// The destination can itself be copied onward (imports are in its feed).
	third := start(t, false, nil)
	rep = mustRun(t, copier(dst, third))
	if rep.VersionsImported == 0 {
		t.Fatalf("onward copy: %+v", rep)
	}
	if g := third.get("/v1/packages/news/0.1.0/download", ""); g.StatusCode != 200 {
		t.Fatalf("onward copy download: %d", g.StatusCode)
	}
}

// An interrupted copy resumes without re-sending blobs the remote already has.
func TestCopyResumesWithoutResendingBlobs(t *testing.T) {
	src, dst := start(t, false, nil), start(t, false, nil)
	for _, v := range []string{"1.0.0", "1.1.0", "1.2.0", "1.3.0"} {
		if r := src.publish(adminKey, serviceZip(t, "Feed", v, nil)); r.StatusCode != 201 {
			t.Fatal(string(r.Body))
		}
		src.approve("feed", v)
	}

	// A flaky front for the destination: the 3rd blob upload is stored by the
	// destination but the answer is lost (a connection dying after the write).
	var blobPuts, fail int32
	failAt := int32(3)
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isBlobPut := r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/v1/admin/blobs/")
		var n int32
		if isBlobPut {
			n = atomic.AddInt32(&blobPuts, 1)
		}
		rec := httptest.NewRecorder()
		dst.ts.Config.Handler.ServeHTTP(rec, r)
		if isBlobPut && n == failAt && atomic.AddInt32(&fail, 1) == 1 {
			http.Error(w, "connection lost", http.StatusBadGateway)
			return
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		w.Write(rec.Body.Bytes())
	}))
	defer flaky.Close()

	c := &backup.Copier{Store: src.St, Blobs: src.Blob, Dest: client.New(flaky.URL, adminKey), URL: flaky.URL}
	if _, err := c.Run(t.Context()); err == nil {
		t.Fatal("expected the interrupted copy to fail")
	}
	cur, _ := src.St.GetCursor(flaky.URL)
	if cur.Seq == 0 {
		t.Fatal("the cursor did not advance over the completed entries")
	}
	partial, _, _ := dst.St.Changes(0, 0)
	if len(partial) == 0 {
		t.Fatal("setup: nothing arrived before the failure")
	}

	putsBefore := atomic.LoadInt32(&blobPuts)
	rep, err := c.Run(t.Context())
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	resent := atomic.LoadInt32(&blobPuts) - putsBefore
	// 4 blobs in total: 2 delivered, the 3rd stored but unacknowledged (found
	// by digest, not re-sent), only the 4th goes over the wire on the resume.
	if resent != 1 || rep.BlobsSent != 1 {
		t.Fatalf("the resume re-sent blobs: %d PUTs, report %+v", resent, rep)
	}
	if total := atomic.LoadInt32(&blobPuts); total != 4 {
		t.Fatalf("%d blob uploads in total for 4 blobs", total)
	}
	for _, v := range []string{"1.0.0", "1.1.0", "1.2.0", "1.3.0"} {
		a, b := src.get("/v1/packages/feed/"+v+"/download", ""), dst.get("/v1/packages/feed/"+v+"/download", "")
		if b.StatusCode != 200 || !bytes.Equal(a.Body, b.Body) {
			t.Fatalf("feed %s after the resumed copy: %d", v, b.StatusCode)
		}
	}
	if rep := mustRun(t, c); rep.Changes != 0 {
		t.Fatalf("copy after completion: %+v", rep)
	}
}

func TestCopyRefusesToOverwriteDifferentContent(t *testing.T) {
	src, dst := start(t, false, nil), start(t, false, nil)
	src.publish(adminKey, serviceZip(t, "Feed", "1.0.0", nil))
	dst.publish(adminKey, serviceZip(t, "Feed", "1.0.0", map[string]string{"x.txt": "different"}))
	_, err := copier(src, dst).Run(t.Context())
	var ae *client.APIError
	if err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("err = %v %v", err, ae)
	}
	if g := dst.get("/v1/packages/feed/1.0.0", adminKey); !strings.Contains(string(g.Body), `"state"`) {
		t.Fatal("destination damaged")
	}
	var d struct{ Files []struct{ SHA256 string } }
	dst.get("/v1/packages/feed/1.0.0", adminKey).JSON(t, &d)
	_, f, _ := src.St.GetFile("feed", "1.0.0", "any", true)
	if d.Files[0].SHA256 == f.SHA256 {
		t.Fatal("the destination's published bytes were replaced")
	}
}

func TestCopyNeedsAnAdminCredentialAtTheDestination(t *testing.T) {
	src, dst := start(t, false, nil), start(t, false, nil)
	src.publish(adminKey, serviceZip(t, "Feed", "1.0.0", nil))
	pub := dst.mint(map[string]any{"name": "ci", "scopes": []string{"publish", "review"}})
	c := &backup.Copier{Store: src.St, Blobs: src.Blob, Dest: client.New(dst.URL, pub), URL: dst.URL}
	if _, err := c.Run(t.Context()); err == nil {
		t.Fatal("a non-admin credential must not be able to import")
	}
	c.Dest = client.New(dst.URL, "")
	if _, err := c.Run(t.Context()); err == nil {
		t.Fatal("an anonymous copy must fail")
	}
}

func TestAdminCopyEndpoint(t *testing.T) {
	src, dst := start(t, false, nil), start(t, false, nil)
	seed(t, src)
	body := func(token string) io.Reader {
		b, _ := json.Marshal(map[string]string{"url": dst.URL, "token": token})
		return bytes.NewReader(b)
	}
	if r := src.post("/v1/admin/copy", "", body(adminKey)); r.StatusCode != 401 {
		t.Fatalf("anonymous: %d", r.StatusCode)
	}
	if r := src.post("/v1/admin/copy", adminKey, body("wrong")); r.StatusCode != 502 || r.errCode(t) != "copy_failed" {
		t.Fatalf("bad destination token: %d %s", r.StatusCode, r.Body)
	}
	r := src.post("/v1/admin/copy", adminKey, body(adminKey))
	var rep map[string]any
	r.JSON(t, &rep)
	if r.StatusCode != 200 || rep["blobs_sent"].(float64) != 3 {
		t.Fatalf("copy: %d %s", r.StatusCode, r.Body)
	}
	if r := src.post("/v1/admin/copy", adminKey, strings.NewReader(`{"url":"http://example.org"}`)); r.StatusCode != 400 {
		t.Fatalf("non-loopback http destination: %d", r.StatusCode)
	}
	if r := src.post("/v1/admin/copy", adminKey, strings.NewReader(`{}`)); r.StatusCode != 400 {
		t.Fatalf("missing url: %d", r.StatusCode)
	}
}

func TestImportEndpointRequiresBlobs(t *testing.T) {
	e := start(t, false, nil)
	rec := store.Version{Name: "feed", Kind: "service", Version: "1.0.0", State: "approved", Channel: "stable", Protocol: "1.1",
		Manifest: manifestJSON("Feed", "1.0.0", "service", nil),
		Files:    []store.File{{Target: "any", Filename: "feed-1.0.0.zip", SHA256: sum([]byte("zip")), Size: 3}}}
	b, _ := json.Marshal(rec)
	if r := e.put("/v1/admin/import", adminKey, bytes.NewReader(b)); r.StatusCode != 409 || !strings.Contains(string(r.Body), "upload it first") {
		t.Fatalf("import without its blob: %d %s", r.StatusCode, r.Body)
	}
	// A blob upload is verified against the digest in its URL.
	if r := e.put("/v1/admin/blobs/"+sum([]byte("zip")), adminKey, strings.NewReader("not zip")); r.StatusCode != 422 {
		t.Fatalf("mismatching blob: %d", r.StatusCode)
	}
	if r := e.put("/v1/admin/blobs/"+sum([]byte("zip")), adminKey, strings.NewReader("zip")); r.StatusCode != 201 {
		t.Fatalf("blob: %d", r.StatusCode)
	}
	if r := e.put("/v1/admin/blobs/"+sum([]byte("zip")), adminKey, strings.NewReader("zip")); r.StatusCode != 200 {
		t.Fatalf("blob again: %d", r.StatusCode)
	}
	if r := e.put("/v1/admin/blobs/not-a-digest", adminKey, strings.NewReader("zip")); r.StatusCode != 400 {
		t.Fatalf("bad digest: %d", r.StatusCode)
	}
	if r := e.do("HEAD", "/v1/admin/blobs/"+sum([]byte("zip")), adminKey, nil); r.StatusCode != 200 {
		t.Fatalf("HEAD: %d", r.StatusCode)
	}
	if r := e.do("HEAD", "/v1/admin/blobs/"+sum([]byte("other")), adminKey, nil); r.StatusCode != 404 {
		t.Fatalf("HEAD missing: %d", r.StatusCode)
	}
	// Size must agree with the stored blob.
	rec.Files[0].Size = 99
	b, _ = json.Marshal(rec)
	if r := e.put("/v1/admin/import", adminKey, bytes.NewReader(b)); r.StatusCode != 409 {
		t.Fatalf("size mismatch: %d %s", r.StatusCode, r.Body)
	}
	rec.Files[0].Size = 3
	b, _ = json.Marshal(rec)
	if r := e.put("/v1/admin/import", adminKey, bytes.NewReader(b)); r.StatusCode != 201 {
		t.Fatalf("import: %d %s", r.StatusCode, r.Body)
	}
	if r := e.put("/v1/admin/import", adminKey, bytes.NewReader(b)); r.StatusCode != 200 {
		t.Fatalf("import again: %d", r.StatusCode)
	}
	if d := e.get("/v1/packages/feed/1.0.0/download", ""); d.StatusCode != 200 || string(d.Body) != "zip" {
		t.Fatalf("imported package: %d", d.StatusCode)
	}
	if r := e.put("/v1/admin/import", adminKey, strings.NewReader("{")); r.StatusCode != 400 {
		t.Fatalf("garbage: %d", r.StatusCode)
	}
	for _, p := range []string{"/v1/admin/import", "/v1/admin/blobs/" + sum([]byte("zip"))} {
		if r := e.put(p, "", bytes.NewReader(b)); r.StatusCode != 401 {
			t.Errorf("anonymous PUT %s: %d", p, r.StatusCode)
		}
	}
}

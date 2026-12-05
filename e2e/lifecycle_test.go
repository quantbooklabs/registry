package e2e

import (
	"bytes"
	"github.com/quantbooklabs/registry/internal/server"
	"io"
	"net/http"
	"strings"
	"testing"
)

// publish → pending is not downloadable → approve → download and verify the
// digest → update check → yank → download is 410.
func TestModuleLifecycle(t *testing.T) {
	e := start(t, false, nil)
	z := serviceZip(t, "Feed", "0.2.0", nil)

	r := e.publish(adminKey, z)
	if r.StatusCode != 201 {
		t.Fatalf("publish: %d %s", r.StatusCode, r.Body)
	}
	var pub struct {
		Name, Version, Kind, State, SHA256, DownloadPath string
		Created                                          bool
		Size                                             int64
	}
	r.JSON(t, &pub)
	if pub.Name != "feed" || pub.Version != "0.2.0" || pub.Kind != "service" || pub.State != "pending" || !pub.Created || pub.SHA256 != sum(z) || pub.Size != int64(len(z)) {
		t.Fatalf("publish response = %+v", pub)
	}

	// Pending: invisible and undownloadable to the public, visible to a reviewer.
	for _, p := range []string{"/v1/packages/feed", "/v1/packages/feed/0.2.0", "/v1/packages/feed/latest", "/v1/packages/feed/0.2.0/download"} {
		if r := e.get(p, ""); r.StatusCode != 404 {
			t.Errorf("anonymous GET %s = %d, want 404", p, r.StatusCode)
		}
	}
	var list struct {
		Packages []map[string]any
		Total    int
	}
	e.get("/v1/packages", "").JSON(t, &list)
	if list.Total != 0 {
		t.Fatalf("pending package is listed: %+v", list)
	}
	e.get("/v1/packages?all=1", adminKey).JSON(t, &list)
	if list.Total != 1 {
		t.Fatalf("a reviewer should see the pending package: %+v", list)
	}
	if r := e.get("/v1/packages?all=1", ""); r.StatusCode != 403 && r.StatusCode != 401 {
		t.Fatalf("anonymous all=1 = %d", r.StatusCode)
	}
	if r := e.get("/v1/packages/feed/0.2.0/download", adminKey); r.StatusCode != 200 || !bytes.Equal(r.Body, z) {
		t.Fatalf("reviewer download of a pending version: %d", r.StatusCode)
	}
	if r := e.get("/v1/updates?module=feed@0.1.0&protocol=1.1", ""); r.StatusCode != 200 || strings.Contains(string(r.Body), "0.2.0") {
		t.Fatalf("a pending version leaked into the update check: %s", r.Body)
	}

	e.approve("feed", "0.2.0")

	// Download: bytes, digest, ETag, Range.
	d := e.get("/v1/packages/feed/0.2.0/download", "")
	if d.StatusCode != 200 || !bytes.Equal(d.Body, z) || sum(d.Body) != pub.SHA256 {
		t.Fatalf("download: %d, digest ok=%v", d.StatusCode, sum(d.Body) == pub.SHA256)
	}
	if d.Header.Get("ETag") != `"sha256-`+pub.SHA256+`"` || d.Header.Get("X-Checksum-Sha256") != pub.SHA256 || !strings.HasPrefix(d.Header.Get("Digest"), "sha-256=") {
		t.Fatalf("headers: %v", d.Header)
	}
	if cd := d.Header.Get("Content-Disposition"); !strings.Contains(cd, "feed-0.2.0.zip") {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	if d.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("Content-Type = %q", d.Header.Get("Content-Type"))
	}
	rg := e.get("/v1/packages/feed/0.2.0/download", "", hdr("Range", "bytes=10-29"))
	if rg.StatusCode != 206 || !bytes.Equal(rg.Body, z[10:30]) {
		t.Fatalf("range: %d len=%d", rg.StatusCode, len(rg.Body))
	}
	if nm := e.get("/v1/packages/feed/0.2.0/download", "", hdr("If-None-Match", d.Header.Get("ETag"))); nm.StatusCode != 304 {
		t.Fatalf("conditional GET = %d", nm.StatusCode)
	}
	if lt := e.get("/v1/packages/feed/latest/download", ""); lt.StatusCode != 200 || !bytes.Equal(lt.Body, z) {
		t.Fatalf("latest download: %d", lt.StatusCode)
	}

	// Counters: one full download + the latest one counted; range, 304 and HEAD are not.
	e.do("HEAD", "/v1/packages/feed/0.2.0/download", "", nil)
	var show struct {
		Downloads uint64
		Versions  []struct {
			Version   string
			State     string
			Downloads uint64
			Files     []struct {
				Target       string
				SHA256       string
				DownloadPath string `json:"download_path"`
				Downloads    uint64
			}
		}
	}
	e.get("/v1/packages/feed", "").JSON(t, &show)
	if len(show.Versions) != 1 || show.Downloads != 2 || show.Versions[0].Files[0].Downloads != 2 {
		t.Fatalf("download counts: %+v", show)
	}
	if show.Versions[0].Files[0].DownloadPath != "/v1/packages/feed/0.2.0/download" {
		t.Fatalf("download_path = %q", show.Versions[0].Files[0].DownloadPath)
	}

	// Update check: the installed 0.1.0 is offered 0.2.0 with its digest.
	var upd struct {
		Updates []struct {
			Name   string
			Update *struct {
				Version      string
				SHA256       string
				DownloadPath string `json:"download_path"`
				Note         string
				SizeBytes    int64 `json:"size_bytes"`
			}
		}
		Errors []string
	}
	e.get("/v1/updates?module=feed@0.1.0&module=unknown@1.0.0&module=bad&protocol=1.1", "").JSON(t, &upd)
	if len(upd.Updates) != 1 || upd.Updates[0].Update == nil || upd.Updates[0].Update.Version != "0.2.0" ||
		upd.Updates[0].Update.SHA256 != pub.SHA256 || upd.Updates[0].Update.SizeBytes != pub.Size ||
		upd.Updates[0].Update.DownloadPath != "/v1/packages/feed/0.2.0/download" || upd.Updates[0].Update.Note != "notes for 0.2.0" {
		t.Fatalf("updates = %+v", upd)
	}
	if len(upd.Errors) != 1 {
		t.Fatalf("a malformed module entry must be reported: %+v", upd.Errors)
	}
	if r := e.get("/v1/updates?module=feed@0.2.0&protocol=1.1", ""); strings.Contains(string(r.Body), `"update": {`) {
		t.Fatalf("up to date node still offered an update: %s", r.Body)
	}
	if r := e.get("/v1/updates?module=feed@0.1.0&protocol=nope", ""); r.StatusCode != 400 {
		t.Fatalf("bad protocol = %d", r.StatusCode)
	}

	// Yank: 410 Gone with the reason, by exact version and via latest, and no
	// longer offered by the update check.
	y := e.post("/v1/packages/feed/0.2.0/yank", adminKey, strings.NewReader(`{"reason":"leaks a key"}`))
	if y.StatusCode != 200 {
		t.Fatalf("yank: %d %s", y.StatusCode, y.Body)
	}
	for _, p := range []string{"/v1/packages/feed/0.2.0/download", "/v1/packages/feed/0.2.0/contents"} {
		g := e.get(p, "")
		var eb struct{ Error struct{ Code, Reason string } }
		g.JSON(t, &eb)
		if g.StatusCode != 410 || eb.Error.Code != "gone" || eb.Error.Reason != "leaks a key" {
			t.Fatalf("GET %s after yank = %d %s", p, g.StatusCode, g.Body)
		}
	}
	if g := e.get("/v1/packages/feed/latest/download", ""); g.StatusCode != 404 {
		t.Fatalf("latest must not resolve to a yanked version: %d", g.StatusCode)
	}
	if r := e.get("/v1/updates?module=feed@0.1.0&protocol=1.1", ""); strings.Contains(string(r.Body), "0.2.0") {
		t.Fatalf("a yanked version is still offered: %s", r.Body)
	}
	// The record stays visible, as yanked.
	var v struct {
		State      string
		YankReason string `json:"yank_reason"`
	}
	e.get("/v1/packages/feed/0.2.0", "").JSON(t, &v)
	if v.State != "yanked" || v.YankReason != "leaks a key" {
		t.Fatalf("version view = %+v", v)
	}
	// Unyank restores it.
	if r := e.post("/v1/packages/feed/0.2.0/unyank", adminKey, nil); r.StatusCode != 200 {
		t.Fatalf("unyank: %d", r.StatusCode)
	}
	if g := e.get("/v1/packages/feed/0.2.0/download", ""); g.StatusCode != 200 || !bytes.Equal(g.Body, z) {
		t.Fatalf("download after unyank: %d", g.StatusCode)
	}
}

func TestIdempotentRepublishAndConflict(t *testing.T) {
	e := start(t, true, func(c *serverConfig) { c.Review = "none" })
	z := serviceZip(t, "Feed", "1.0.0", nil)
	if r := e.publish("", z); r.StatusCode != 201 {
		t.Fatalf("first: %d %s", r.StatusCode, r.Body)
	}
	r := e.publish("", z)
	var out struct{ Created bool }
	r.JSON(t, &out)
	if r.StatusCode != 200 || out.Created {
		t.Fatalf("identical re-publish must be a 200 no-op: %d %s", r.StatusCode, r.Body)
	}
	z2 := serviceZip(t, "Feed", "1.0.0", map[string]string{"extra.txt": "different bytes"})
	if r := e.publish("", z2); r.StatusCode != 409 || r.errCode(t) != "conflict" {
		t.Fatalf("different bytes for a published version: %d %s", r.StatusCode, r.Body)
	}
	// review: none → approved straight away.
	var v struct{ State string }
	e.get("/v1/packages/feed/1.0.0", "").JSON(t, &v)
	if v.State != "approved" {
		t.Fatalf("state = %s", v.State)
	}
	// Both uploads left exactly one stored copy of the original.
	var blobs int
	e.Blob.Walk(func(string, int64) error { blobs++; return nil })
	if blobs != 1 {
		t.Fatalf("%d blobs stored; the rejected upload must leave nothing", blobs)
	}
}

func TestUploadValidation(t *testing.T) {
	e := start(t, true, func(c *serverConfig) { c.Review = "none"; c.Limits.MaxUploadMB = 1 })
	cases := map[string][]byte{
		"not a zip":            []byte("hello"),
		"no manifest":          zipOf(t, map[string][]byte{"bin": []byte("x")}, nil),
		"zip slip":             serviceZip(t, "A", "1.0.0", map[string]string{"../../etc/evil.txt": "x"}),
		"disallowed type":      serviceZip(t, "A", "1.0.0", map[string]string{"run.sh": "x"}),
		"missing entry":        zipOf(t, map[string][]byte{"manifest.json": manifestJSON("A", "1.0.0", "service", nil)}, nil),
		"bad manifest":         zipOf(t, map[string][]byte{"manifest.json": []byte(`{"name":"A"}`), "bin": []byte("x")}, nil),
		"node kind as a zip":   zipOf(t, map[string][]byte{"manifest.json": manifestJSON("A", "1.0.0", "node", nil)}, nil),
		"forbidden slug key":   zipOf(t, map[string][]byte{"manifest.json": manifestJSON("A", "1.0.0", "service", map[string]any{"slug": "evil"}), "bin": []byte("x")}, nil),
		"traversal in version": zipOf(t, map[string][]byte{"manifest.json": manifestJSON("A", "../../1.0.0", "service", nil), "bin": []byte("x")}, nil),
	}
	for name, z := range cases {
		r := e.publish("", z)
		if r.StatusCode != 422 {
			t.Errorf("%s: %d %s", name, r.StatusCode, r.Body)
			continue
		}
		if c := r.errCode(t); c != "invalid_package" {
			t.Errorf("%s: code %q", name, c)
		}
	}
	// Nothing was stored for any rejected upload.
	var blobs int
	e.Blob.Walk(func(string, int64) error { blobs++; return nil })
	if blobs != 0 {
		t.Fatalf("%d blobs after only rejected uploads", blobs)
	}
	if tmp, _ := e.Blob.TmpFiles(); len(tmp) != 0 {
		t.Fatalf("temp files: %v", tmp)
	}
	var list struct{ Total int }
	e.get("/v1/packages?all=1", "").JSON(t, &list)
	if list.Total != 0 {
		t.Fatal("a rejected upload created a package")
	}

	// Checksum header.
	z := serviceZip(t, "Ok", "1.0.0", nil)
	if r := e.publish("", z, hdr("X-Checksum-Sha256", strings.Repeat("0", 64))); r.StatusCode != 422 || r.errCode(t) != "checksum_mismatch" {
		t.Fatalf("wrong checksum: %d %s", r.StatusCode, r.Body)
	}
	if r := e.publish("", z, hdr("X-Checksum-Sha256", "nonsense")); r.StatusCode != 400 {
		t.Fatalf("malformed checksum: %d", r.StatusCode)
	}
	if r := e.publish("", z, hdr("X-Checksum-Sha256", sum(z))); r.StatusCode != 201 {
		t.Fatalf("right checksum: %d %s", r.StatusCode, r.Body)
	}

	// Size cap (1 MB), enforced on the streamed bytes.
	big := serviceZip(t, "Big", "1.0.0", map[string]string{"data.txt": strings.Repeat("x", 3<<20)})
	big = zipOf(t, map[string][]byte{"manifest.json": manifestJSON("Big", "1.0.0", "service", nil), "bin": randomBytes(2 << 20), "config.example.yml": []byte("a: 1\n")}, nil)
	if r := e.publish("", big); r.StatusCode != 413 || r.errCode(t) != "too_large" {
		t.Fatalf("oversized upload: %d %s", r.StatusCode, r.Body)
	}
	// ...also when the client does not declare a length.
	r := e.do("POST", "/v1/packages", "", io.NopCloser(bytes.NewReader(big)))
	if r.StatusCode != 413 {
		t.Fatalf("oversized chunked upload: %d", r.StatusCode)
	}
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	x := uint32(2463534242)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = byte(x)
	}
	return b
}

func TestMalformedPathsNeverMatch(t *testing.T) {
	e := start(t, true, func(c *serverConfig) { c.Review = "none" })
	e.publish("", serviceZip(t, "Feed", "1.0.0", nil))
	for _, p := range []string{
		"/v1/packages/..%2F..%2Fetc", "/v1/packages/Feed", "/v1/packages/feed%3Ax", "/v1/packages/feed/1.0",
		"/v1/packages/feed/..%2F1.0.0/download", "/v1/packages/feed/1.0.0/files/..%2Fany", "/v1/packages/feed/1.0.0/files/linux-amd64",
		"/v1/packages/feed/1.0.0/contents/..%2F..%2Fmanifest.json", "/v1/packages/feed/1.0.0/contents/bin", "/v1/packages/feed/1.0.0/contents/nope.txt",
	} {
		if r := e.get(p, ""); r.StatusCode < 400 || r.StatusCode >= 500 {
			t.Errorf("GET %s = %d, want a 4xx", p, r.StatusCode)
		}
	}
	// Target "any" works only through /download for a module; the node-style path is a 404 for a missing target.
	if r := e.get("/v1/packages/feed/1.0.0/files/any", ""); r.StatusCode != 200 {
		t.Errorf("target any = %d", r.StatusCode)
	}
}

func TestContents(t *testing.T) {
	e := start(t, true, func(c *serverConfig) { c.Review = "none" })
	e.publish("", serviceZip(t, "Feed", "1.0.0", nil))
	var list struct{ Entries []struct{ Name string } }
	e.get("/v1/packages/feed/1.0.0/contents", "").JSON(t, &list)
	names := []string{}
	for _, en := range list.Entries {
		names = append(names, en.Name)
	}
	if strings.Join(names, ",") != "README.md,bin,config.example.yml,manifest.json" {
		t.Fatalf("entries = %v", names)
	}
	r := e.get("/v1/packages/feed/1.0.0/contents/README.md", "")
	if r.StatusCode != 200 || !strings.HasPrefix(string(r.Body), "# Feed") || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("README: %d %q %s", r.StatusCode, r.Body, r.Header.Get("Content-Type"))
	}
	if r := e.get("/v1/packages/feed/1.0.0/contents/bin", ""); r.StatusCode != 400 {
		t.Fatalf("a binary must not be readable as text: %d", r.StatusCode)
	}
	if r := e.get("/v1/packages/feed/latest/contents/manifest.json", ""); r.StatusCode != 200 || !strings.Contains(string(r.Body), `"name"`) {
		t.Fatalf("manifest via latest: %d", r.StatusCode)
	}
}

func TestChangesAuditAndDelete(t *testing.T) {
	e := start(t, false, nil)
	e.publish(adminKey, serviceZip(t, "Feed", "1.0.0", nil))
	e.approve("feed", "1.0.0")
	var ch struct {
		Changes []struct {
			Seq     uint64
			Op      string
			Name    string
			Version string
		}
		Head uint64
	}
	e.get("/v1/changes?since=0", adminKey).JSON(t, &ch)
	if len(ch.Changes) != 2 || ch.Changes[0].Op != "version" || ch.Changes[1].Op != "approve" || ch.Head != 2 {
		t.Fatalf("changes = %+v", ch)
	}
	e.get("/v1/changes?since=1", adminKey).JSON(t, &ch)
	if len(ch.Changes) != 1 || ch.Changes[0].Seq != 2 {
		t.Fatalf("since=1: %+v", ch)
	}
	if r := e.get("/v1/changes", ""); r.StatusCode != 401 {
		t.Fatalf("anonymous changes = %d", r.StatusCode)
	}
	if r := e.get("/v1/changes?since=x", adminKey); r.StatusCode != 400 {
		t.Fatalf("bad since = %d", r.StatusCode)
	}

	var aud struct {
		Entries []struct{ Action, Actor string }
	}
	e.get("/v1/audit", adminKey).JSON(t, &aud)
	if len(aud.Entries) != 2 || aud.Entries[0].Action != "approve" || aud.Entries[0].Actor != "admin" {
		t.Fatalf("audit = %+v", aud)
	}

	// Delete is admin-only and final.
	rev := e.mint(map[string]any{"name": "rev", "scopes": []string{"review"}})
	if r := e.do("DELETE", "/v1/packages/feed/1.0.0", rev, nil); r.StatusCode != 403 {
		t.Fatalf("review token deleting: %d", r.StatusCode)
	}
	if r := e.do("DELETE", "/v1/packages/feed/1.0.0", adminKey, nil); r.StatusCode != 204 {
		t.Fatalf("delete: %d %s", r.StatusCode, r.Body)
	}
	if r := e.get("/v1/packages/feed/1.0.0", ""); r.StatusCode != 404 {
		t.Fatalf("deleted version: %d", r.StatusCode)
	}
	if r := e.do("DELETE", "/v1/packages/feed/1.0.0", adminKey, nil); r.StatusCode != 404 {
		t.Fatalf("deleting twice: %d", r.StatusCode)
	}
	// The bytes stay for gc, and the version can be published afresh.
	var blobs int
	e.Blob.Walk(func(string, int64) error { blobs++; return nil })
	if blobs != 1 {
		t.Fatalf("delete must leave the blob for gc: %d", blobs)
	}
	e.publish(adminKey, serviceZip(t, "Feed", "1.0.0", nil))
	e.publish(adminKey, serviceZip(t, "Feed", "1.1.0", nil))
	if r := e.do("DELETE", "/v1/packages/feed", adminKey, nil); r.StatusCode != 204 {
		t.Fatalf("delete package: %d", r.StatusCode)
	}
	if r := e.get("/v1/packages/feed", adminKey); r.StatusCode != 404 {
		t.Fatalf("deleted package: %d", r.StatusCode)
	}
}

func TestListSortSearchFilter(t *testing.T) {
	e := start(t, true, func(c *serverConfig) { c.Review = "none" })
	e.publish("", serviceZip(t, "Alpha", "1.0.0", nil))
	e.publish("", serviceZip(t, "Bravo", "1.0.0", nil))
	logic := zipOf(t, map[string][]byte{"manifest.json": manifestJSON("Charlie", "1.0.0", "logic", nil), "main.lua": []byte("print(1)")}, nil)
	e.publish("", logic)
	for i := 0; i < 3; i++ {
		e.get("/v1/packages/bravo/1.0.0/download", "")
	}
	names := func(q string) string {
		var out struct {
			Packages []struct{ Name string }
			Total    int
		}
		e.get("/v1/packages?"+q, "").JSON(t, &out)
		var n []string
		for _, p := range out.Packages {
			n = append(n, p.Name)
		}
		return strings.Join(n, ",")
	}
	if got := names(""); got != "alpha,bravo,charlie" {
		t.Fatalf("default order: %s", got)
	}
	if got := names("sort=downloads"); got != "bravo,alpha,charlie" {
		t.Fatalf("sort=downloads: %s", got)
	}
	if got := names("kind=logic"); got != "charlie" {
		t.Fatalf("kind=logic: %s", got)
	}
	if got := names("q=BRAV"); got != "bravo" {
		t.Fatalf("q: %s", got)
	}
	if got := names("limit=1&offset=1"); got != "bravo" {
		t.Fatalf("paging: %s", got)
	}
	for _, bad := range []string{"sort=popularity", "kind=widget", "limit=0", "limit=9999", "offset=-1"} {
		if r := e.get("/v1/packages?"+bad, ""); r.StatusCode != 400 {
			t.Errorf("%s = %d", bad, r.StatusCode)
		}
	}
}

func TestInfoAndHealth(t *testing.T) {
	e := start(t, true, nil)
	var h struct{ Status string }
	e.get("/healthz", "").JSON(t, &h)
	if h.Status != "ok" {
		t.Fatalf("health = %+v", h)
	}
	var info struct {
		API    string
		Review string
		Auth   struct{ Open bool }
		Limits struct {
			MaxUploadBytes int64 `json:"max_upload_bytes"`
		}
	}
	e.get("/v1/", "").JSON(t, &info)
	if info.API != "v1" || info.Review != "required" || !info.Auth.Open || info.Limits.MaxUploadBytes != 512<<20 {
		t.Fatalf("info = %+v", info)
	}
	if r := e.get("/v1/nope", ""); r.StatusCode != 404 {
		t.Fatalf("unknown path = %d", r.StatusCode)
	}
	if r := e.do("PATCH", "/v1/packages", "", nil); r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method = %d", r.StatusCode)
	}
}

func TestAnonymousRateLimit(t *testing.T) {
	e := start(t, true, func(c *serverConfig) { c.Limits.AnonRatePerMinute = 60 })
	limited := false
	for i := 0; i < 60; i++ {
		if r := e.get("/v1/packages", ""); r.StatusCode == 429 {
			limited = true
			if r.Header.Get("Retry-After") == "" || r.errCode(t) != "rate_limited" {
				t.Fatalf("429 response: %v %s", r.Header, r.Body)
			}
			break
		}
	}
	if !limited {
		t.Fatal("no rate limiting after 60 rapid anonymous requests")
	}
	// A credentialed caller is not limited, and health is exempt.
	if r := e.get("/v1/packages", "any-token"); r.StatusCode == 429 {
		t.Fatal("credentialed requests are not rate limited")
	}
	if r := e.get("/healthz", ""); r.StatusCode != 200 {
		t.Fatalf("health = %d", r.StatusCode)
	}
}

type serverConfig = server.Config

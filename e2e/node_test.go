package e2e

import (
	"bytes"
	"strings"
	"testing"
)

type nodeVersion struct {
	Version string
	State   string
	Channel string
	Files   []struct {
		Target       string
		Variant      string
		SHA256       string
		Size         int64
		DownloadPath string `json:"download_path"`
		Downloads    uint64
		Signature    string
	}
}

// A node release: its manifest once, then one binary per target; latest
// resolves per channel and returns each file's target, sha256, size and path.
func TestNodeReleaseFlow(t *testing.T) {
	e := start(t, false, nil)
	man := manifestJSON("Quantbook Node", "0.16.0", "node", map[string]any{"versionNote": "first beta"})
	amd := randomBytes(300_000)
	arm := randomBytes(310_000)

	// Binaries before the manifest are refused.
	if r := e.put("/v1/packages/quantbook-node/0.16.0/files/linux-arm64", adminKey, bytes.NewReader(arm)); r.StatusCode != 404 {
		t.Fatalf("binary before manifest: %d %s", r.StatusCode, r.Body)
	}
	// The manifest must agree with the URL.
	if r := e.put("/v1/packages/quantbook-node/0.17.0/manifest?channel=beta", adminKey, bytes.NewReader(man)); r.StatusCode != 400 {
		t.Fatalf("manifest/URL version mismatch: %d", r.StatusCode)
	}
	if r := e.put("/v1/packages/other/0.16.0/manifest", adminKey, bytes.NewReader(man)); r.StatusCode != 400 {
		t.Fatalf("manifest/URL name mismatch: %d", r.StatusCode)
	}
	if r := e.put("/v1/packages/feed/1.0.0/manifest", adminKey, bytes.NewReader(manifestJSON("Feed", "1.0.0", "service", nil))); r.StatusCode != 400 {
		t.Fatalf("a service manifest through the node route: %d", r.StatusCode)
	}
	if r := e.put("/v1/packages/quantbook-node/0.16.0/manifest?channel=nightly", adminKey, bytes.NewReader(man)); r.StatusCode != 400 {
		t.Fatalf("bad channel: %d", r.StatusCode)
	}
	if r := e.put("/v1/packages/quantbook-node/0.16.0/manifest", adminKey, strings.NewReader(`{"name":"x"}`)); r.StatusCode != 422 {
		t.Fatalf("invalid manifest: %d", r.StatusCode)
	}

	if r := e.put("/v1/packages/quantbook-node/0.16.0/manifest?channel=beta", adminKey, bytes.NewReader(man)); r.StatusCode != 201 {
		t.Fatalf("manifest: %d %s", r.StatusCode, r.Body)
	}
	if r := e.put("/v1/packages/quantbook-node/0.16.0/manifest?channel=beta", adminKey, bytes.NewReader(man)); r.StatusCode != 200 {
		t.Fatalf("manifest again: %d", r.StatusCode)
	}
	if r := e.put("/v1/packages/quantbook-node/0.16.0/manifest?channel=stable", adminKey, bytes.NewReader(man)); r.StatusCode != 409 {
		t.Fatalf("changing the channel of a published version: %d", r.StatusCode)
	}
	if r := e.put("/v1/packages/quantbook-node/0.16.0/files/linux-amd64", adminKey, bytes.NewReader(amd), hdr("X-Checksum-Sha256", sum(amd))); r.StatusCode != 201 {
		t.Fatalf("amd64: %d %s", r.StatusCode, r.Body)
	}
	if r := e.put("/v1/packages/quantbook-node/0.16.0/files/linux-arm64", adminKey, bytes.NewReader(arm)); r.StatusCode != 201 {
		t.Fatalf("arm64: %d %s", r.StatusCode, r.Body)
	}
	if r := e.put("/v1/packages/quantbook-node/0.16.0/files/linux-arm64", adminKey, bytes.NewReader(arm)); r.StatusCode != 200 {
		t.Fatalf("arm64 again: %d", r.StatusCode)
	}
	if r := e.put("/v1/packages/quantbook-node/0.16.0/files/linux-arm64", adminKey, bytes.NewReader(amd)); r.StatusCode != 409 {
		t.Fatalf("different bytes for a published target: %d", r.StatusCode)
	}
	if r := e.put("/v1/packages/quantbook-node/0.16.0/files/any", adminKey, bytes.NewReader(amd)); r.StatusCode != 400 {
		t.Fatalf("target any on a node: %d", r.StatusCode)
	}
	if r := e.put("/v1/packages/quantbook-node/0.16.0/files/linux-amd64?variant=commercial", adminKey, bytes.NewReader(randomBytes(1000))); r.StatusCode != 201 {
		t.Fatalf("variant: %d", r.StatusCode)
	}
	// Only the two real binaries (plus the variant) are stored: the doomed
	// uploads left nothing.
	var blobs int
	e.Blob.Walk(func(string, int64) error { blobs++; return nil })
	if blobs != 3 {
		t.Fatalf("%d blobs, want 3", blobs)
	}

	// Pending until approved.
	if r := e.get("/v1/packages/quantbook-node/latest?channel=beta", ""); r.StatusCode != 404 {
		t.Fatalf("pending node release is public: %d", r.StatusCode)
	}
	e.approve("quantbook-node", "0.16.0")
	// Once reviewed, the content is fixed under review: required.
	if r := e.put("/v1/packages/quantbook-node/0.16.0/files/linux-riscv64", adminKey, bytes.NewReader(randomBytes(10))); r.StatusCode != 409 {
		t.Fatalf("adding a target after review: %d", r.StatusCode)
	}

	// latest: stable sees nothing (this release is on beta); beta sees it.
	if r := e.get("/v1/packages/quantbook-node/latest", ""); r.StatusCode != 404 {
		t.Fatalf("a beta release is not stable-latest: %d", r.StatusCode)
	}
	var v nodeVersion
	r := e.get("/v1/packages/quantbook-node/latest?channel=beta", "")
	if r.StatusCode != 200 {
		t.Fatalf("latest beta: %d %s", r.StatusCode, r.Body)
	}
	r.JSON(t, &v)
	if v.Version != "0.16.0" || v.Channel != "beta" || len(v.Files) != 3 {
		t.Fatalf("latest = %+v", v)
	}
	byTarget := map[string]int{}
	for i, f := range v.Files {
		byTarget[f.Target+"+"+f.Variant] = i
	}
	a, ar := v.Files[byTarget["linux-amd64+"]], v.Files[byTarget["linux-arm64+"]]
	if a.SHA256 != sum(amd) || a.Size != int64(len(amd)) || ar.SHA256 != sum(arm) || a.DownloadPath != "/v1/packages/quantbook-node/0.16.0/files/linux-amd64" {
		t.Fatalf("files = %+v", v.Files)
	}
	if c := v.Files[byTarget["linux-amd64+commercial"]]; c.DownloadPath != "/v1/packages/quantbook-node/0.16.0/files/linux-amd64?variant=commercial" {
		t.Fatalf("variant path = %q", c.DownloadPath)
	}

	// Download by the advertised path, and by latest.
	d := e.get(a.DownloadPath, "")
	if d.StatusCode != 200 || !bytes.Equal(d.Body, amd) || d.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("download amd64: %d", d.StatusCode)
	}
	if d := e.get("/v1/packages/quantbook-node/latest/files/linux-arm64?channel=beta", ""); d.StatusCode != 200 || !bytes.Equal(d.Body, arm) {
		t.Fatalf("download latest arm64: %d", d.StatusCode)
	}
	if d := e.get("/v1/packages/quantbook-node/0.16.0/files/linux-amd64?variant=commercial", ""); d.StatusCode != 200 || len(d.Body) != 1000 {
		t.Fatalf("variant download: %d", d.StatusCode)
	}
	// /download needs a target when there are several files.
	if d := e.get("/v1/packages/quantbook-node/0.16.0/download", ""); d.StatusCode != 400 || !strings.Contains(string(d.Body), "linux-arm64") {
		t.Fatalf("ambiguous download: %d %s", d.StatusCode, d.Body)
	}
	if d := e.get("/v1/packages/quantbook-node/0.16.0/download?target=linux-arm64", ""); d.StatusCode != 200 || !bytes.Equal(d.Body, arm) {
		t.Fatalf("?target=: %d", d.StatusCode)
	}
	if d := e.get("/v1/packages/quantbook-node/0.16.0/files/linux-riscv64", ""); d.StatusCode != 404 {
		t.Fatalf("missing target: %d", d.StatusCode)
	}
	// Contents are for modules only.
	if d := e.get("/v1/packages/quantbook-node/0.16.0/contents", ""); d.StatusCode != 400 {
		t.Fatalf("node contents: %d", d.StatusCode)
	}

	// Counts per file, summed per version and per package.
	e.get(a.DownloadPath, "")
	var out nodeVersion
	e.get("/v1/packages/quantbook-node/0.16.0", "").JSON(t, &out)
	got := map[string]uint64{}
	for _, f := range out.Files {
		got[f.Target+"+"+f.Variant] = f.Downloads
	}
	if got["linux-amd64+"] != 2 || got["linux-arm64+"] != 2 || got["linux-amd64+commercial"] != 1 {
		t.Fatalf("per-file downloads = %v", got)
	}
	var pkg struct{ Downloads uint64 }
	e.get("/v1/packages/quantbook-node", "").JSON(t, &pkg)
	if pkg.Downloads != 5 {
		t.Fatalf("package downloads = %d", pkg.Downloads)
	}

	// Node packages are not part of the module update check.
	if r := e.get("/v1/updates?module=quantbook-node@0.1.0&protocol=1.1", ""); strings.Contains(string(r.Body), "0.16.0") {
		t.Fatalf("a node release in the module update check: %s", r.Body)
	}

	// A stable release becomes latest on both channels.
	man2 := manifestJSON("Quantbook Node", "0.15.0", "node", nil)
	e.put("/v1/packages/quantbook-node/0.15.0/manifest", adminKey, bytes.NewReader(man2))
	e.put("/v1/packages/quantbook-node/0.15.0/files/linux-arm64", adminKey, bytes.NewReader(randomBytes(500)))
	e.approve("quantbook-node", "0.15.0")
	var l nodeVersion
	e.get("/v1/packages/quantbook-node/latest", "").JSON(t, &l)
	if l.Version != "0.15.0" {
		t.Fatalf("stable latest = %s", l.Version)
	}
	e.get("/v1/packages/quantbook-node/latest?channel=beta", "").JSON(t, &l)
	if l.Version != "0.16.0" {
		t.Fatalf("beta latest = %s (the newest of stable and beta)", l.Version)
	}
}

func TestSignatureSlot(t *testing.T) {
	e := start(t, true, func(c *serverConfig) { c.Review = "none" })
	e.publish("", serviceZip(t, "Feed", "1.0.0", nil))
	desc := e.get("/v1/packages/feed/1.0.0/files/any/descriptor", "")
	if desc.StatusCode != 200 || !strings.Contains(string(desc.Body), `"sha256":"`) || strings.Contains(string(desc.Body), " ") {
		t.Fatalf("descriptor: %d %s", desc.StatusCode, desc.Body)
	}
	if r := e.put("/v1/packages/feed/1.0.0/files/any/signature", "", strings.NewReader("c2lnLUE=\n")); r.StatusCode != 200 {
		t.Fatalf("sign: %d %s", r.StatusCode, r.Body)
	}
	if r := e.put("/v1/packages/feed/1.0.0/files/any/signature", "", strings.NewReader("c2lnLUE=")); r.StatusCode != 200 {
		t.Fatalf("same signature again: %d", r.StatusCode)
	}
	if r := e.put("/v1/packages/feed/1.0.0/files/any/signature", "", strings.NewReader("different")); r.StatusCode != 409 {
		t.Fatalf("replacing a signature: %d", r.StatusCode)
	}
	var v nodeVersion
	e.get("/v1/packages/feed/1.0.0", "").JSON(t, &v)
	if v.Files[0].Signature != "c2lnLUE=" {
		t.Fatalf("signature not returned: %+v", v.Files)
	}
	if r := e.put("/v1/packages/feed/1.0.0/files/linux-arm64/signature", "", strings.NewReader("x")); r.StatusCode != 404 {
		t.Fatalf("signing a missing file: %d", r.StatusCode)
	}
}

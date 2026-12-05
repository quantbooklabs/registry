package e2e

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

func TestOpenRegistryNeedsNoCredentials(t *testing.T) {
	// No admin key: everything works with no token, even with public_read off.
	e := start(t, true, func(c *serverConfig) { f := false; c.PublicRead = &f })
	if r := e.publish("", serviceZip(t, "Feed", "1.0.0", nil)); r.StatusCode != 201 {
		t.Fatalf("publish: %d %s", r.StatusCode, r.Body)
	}
	if r := e.post("/v1/packages/feed/1.0.0/approve", "", nil); r.StatusCode != 200 {
		t.Fatalf("approve: %d %s", r.StatusCode, r.Body)
	}
	if r := e.get("/v1/packages/feed/latest/download", ""); r.StatusCode != 200 {
		t.Fatalf("download: %d", r.StatusCode)
	}
	if r := e.post("/v1/tokens", "", strings.NewReader(`{"name":"x","scopes":["read"]}`)); r.StatusCode != 201 {
		t.Fatalf("token minting in open mode: %d", r.StatusCode)
	}
	if r := e.do("DELETE", "/v1/packages/feed/1.0.0", "", nil); r.StatusCode != 204 {
		t.Fatalf("delete: %d", r.StatusCode)
	}
}

func TestPrivateRegistry(t *testing.T) {
	e := start(t, false, func(c *serverConfig) { f := false; c.PublicRead = &f })
	for _, p := range []string{"/v1/packages", "/v1/", "/v1/updates?protocol=1.1", "/v1/packages/x/latest/download"} {
		r := e.get(p, "")
		if r.StatusCode != 401 || r.Header.Get("WWW-Authenticate") == "" || r.errCode(t) != "unauthorized" {
			t.Errorf("anonymous %s = %d", p, r.StatusCode)
		}
	}
	if r := e.get("/healthz", ""); r.StatusCode != 200 {
		t.Fatalf("health must not need a credential: %d", r.StatusCode)
	}
	if r := e.get("/v1/packages", "wrong"); r.StatusCode != 401 {
		t.Fatalf("bad token: %d", r.StatusCode)
	}
	if r := e.get("/v1/packages", adminKey); r.StatusCode != 200 {
		t.Fatalf("admin key: %d", r.StatusCode)
	}
	read := e.mint(map[string]any{"name": "reader", "scopes": []string{"read"}})
	if r := e.get("/v1/packages", read); r.StatusCode != 200 {
		t.Fatalf("read token: %d", r.StatusCode)
	}
}

func TestScopesOverHTTP(t *testing.T) {
	e := start(t, false, nil)
	read := e.mint(map[string]any{"name": "ro", "scopes": []string{"read"}})
	pub := e.mint(map[string]any{"name": "ci", "scopes": []string{"publish"}})
	rev := e.mint(map[string]any{"name": "rev", "scopes": []string{"review"}})
	z := serviceZip(t, "Feed", "1.0.0", nil)

	// Anonymous and read-only callers cannot publish.
	if r := e.publish("", z); r.StatusCode != 401 {
		t.Fatalf("anonymous publish: %d", r.StatusCode)
	}
	if r := e.publish(read, z); r.StatusCode != 403 || r.errCode(t) != "forbidden" {
		t.Fatalf("read-only publish: %d", r.StatusCode)
	}
	if r := e.publish(pub, z); r.StatusCode != 201 {
		t.Fatalf("publish token: %d %s", r.StatusCode, r.Body)
	}
	// A publisher cannot approve its own work, nor read it back publicly.
	if r := e.post("/v1/packages/feed/1.0.0/approve", pub, nil); r.StatusCode != 403 {
		t.Fatalf("publish token approving: %d", r.StatusCode)
	}
	if r := e.get("/v1/packages/feed/1.0.0/download", pub); r.StatusCode != 404 {
		t.Fatalf("a publish-scope token reads pending files: %d", r.StatusCode)
	}
	// A reviewer sees pending, approves, but cannot publish, delete or mint.
	if r := e.get("/v1/packages/feed/1.0.0/download", rev); r.StatusCode != 200 {
		t.Fatalf("reviewer cannot inspect pending: %d", r.StatusCode)
	}
	if r := e.publish(rev, serviceZip(t, "Other", "1.0.0", nil)); r.StatusCode != 403 {
		t.Fatalf("review token publishing: %d", r.StatusCode)
	}
	if r := e.post("/v1/packages/feed/1.0.0/approve", rev, strings.NewReader(`{"note":"lgtm"}`)); r.StatusCode != 200 {
		t.Fatalf("review approve: %d %s", r.StatusCode, r.Body)
	}
	if r := e.do("DELETE", "/v1/packages/feed/1.0.0", rev, nil); r.StatusCode != 403 {
		t.Fatalf("review token deleting: %d", r.StatusCode)
	}
	for _, tok := range []string{read, pub, rev} {
		if r := e.get("/v1/tokens", tok); r.StatusCode != 403 {
			t.Fatalf("non-admin listing tokens: %d", r.StatusCode)
		}
		if r := e.post("/v1/tokens", tok, strings.NewReader(`{"name":"x","scopes":["admin"]}`)); r.StatusCode != 403 {
			t.Fatalf("non-admin minting: %d", r.StatusCode)
		}
	}
	// The reviewer is recorded; the review note is visible to reviewers only.
	var v struct {
		Reviewer   string
		ReviewNote string `json:"review_note"`
	}
	e.get("/v1/packages/feed/1.0.0", rev).JSON(t, &v)
	if v.Reviewer != "rev" || v.ReviewNote != "lgtm" {
		t.Fatalf("review record = %+v", v)
	}
	v.Reviewer, v.ReviewNote = "", ""
	e.get("/v1/packages/feed/1.0.0", "").JSON(t, &v)
	if v.Reviewer != "" || v.ReviewNote != "" {
		t.Fatalf("review details leaked to the public: %+v", v)
	}
	// Illegal transitions are 409s, not 500s.
	if r := e.post("/v1/packages/feed/1.0.0/approve", rev, nil); r.StatusCode != 409 {
		t.Fatalf("approving twice: %d", r.StatusCode)
	}
	if r := e.post("/v1/packages/feed/1.0.0/reject", rev, nil); r.StatusCode != 409 {
		t.Fatalf("rejecting an approved version: %d", r.StatusCode)
	}
	if r := e.post("/v1/packages/feed/9.9.9/approve", rev, nil); r.StatusCode != 404 {
		t.Fatalf("approving a missing version: %d", r.StatusCode)
	}
	if r := e.post("/v1/packages/feed/1.0.0/yank", rev, strings.NewReader("{")); r.StatusCode != 400 {
		t.Fatalf("malformed body: %d", r.StatusCode)
	}
}

func TestRejectedVersionStaysHidden(t *testing.T) {
	e := start(t, false, nil)
	e.publish(adminKey, serviceZip(t, "Feed", "1.0.0", nil))
	if r := e.post("/v1/packages/feed/1.0.0/reject", adminKey, strings.NewReader(`{"note":"no"}`)); r.StatusCode != 200 {
		t.Fatalf("reject: %d", r.StatusCode)
	}
	if r := e.get("/v1/packages/feed/1.0.0", ""); r.StatusCode != 404 {
		t.Fatalf("rejected is public: %d", r.StatusCode)
	}
	if r := e.post("/v1/packages/feed/1.0.0/approve", adminKey, nil); r.StatusCode != 409 {
		t.Fatalf("a rejected version cannot be approved: %d", r.StatusCode)
	}
	// Re-uploading identical bytes does not resurrect or duplicate it.
	if r := e.publish(adminKey, serviceZip(t, "Feed", "1.0.0", nil)); r.StatusCode != 200 {
		t.Fatalf("re-publish of a rejected version: %d %s", r.StatusCode, r.Body)
	}
}

func TestTokenRestrictionsAndRevocation(t *testing.T) {
	e := start(t, false, nil)
	tok := e.mint(map[string]any{"name": "acme-ci", "scopes": []string{"publish"}, "prefix": "acme-", "kinds": []string{"service"}, "max_upload_bytes": 4000})
	ok := serviceZip(t, "Acme Feed", "1.0.0", nil)
	if r := e.publish(tok, ok); r.StatusCode != 201 {
		t.Fatalf("in-scope publish: %d %s", r.StatusCode, r.Body)
	}
	if r := e.publish(tok, serviceZip(t, "Other Feed", "1.0.0", nil)); r.StatusCode != 403 {
		t.Fatalf("outside the name prefix: %d %s", r.StatusCode, r.Body)
	}
	logic := zipOf(t, map[string][]byte{"manifest.json": manifestJSON("Acme Logic", "1.0.0", "logic", nil), "main.lua": []byte("x")}, nil)
	if r := e.publish(tok, logic); r.StatusCode != 403 {
		t.Fatalf("outside the allowed kinds: %d", r.StatusCode)
	}
	big := zipOf(t, map[string][]byte{"manifest.json": manifestJSON("Acme Big", "1.0.0", "service", nil), "bin": randomBytes(10_000), "config.example.yml": []byte("a: 1\n")}, nil)
	if r := e.publish(tok, big); r.StatusCode != 413 {
		t.Fatalf("over the token's own upload cap: %d", r.StatusCode)
	}
	if r := e.put("/v1/packages/acme-node/1.0.0/manifest", tok, bytes.NewReader(manifestJSON("Acme Node", "1.0.0", "node", nil))); r.StatusCode != 403 {
		t.Fatalf("a service-only token publishing a node: %d", r.StatusCode)
	}
	// Restrictions apply to review operations too.
	rev := e.mint(map[string]any{"name": "acme-rev", "scopes": []string{"review"}, "prefix": "other-"})
	if r := e.post("/v1/packages/acme-feed/1.0.0/approve", rev, nil); r.StatusCode != 403 {
		t.Fatalf("a prefix-restricted reviewer: %d", r.StatusCode)
	}

	// Revocation takes effect at once and keeps an audit trail.
	var list struct{ Tokens []struct{ ID, Name string } }
	e.get("/v1/tokens", adminKey).JSON(t, &list)
	var id string
	for _, tk := range list.Tokens {
		if tk.Name == "acme-ci" {
			id = tk.ID
		}
	}
	if id == "" {
		t.Fatalf("token not listed: %+v", list)
	}
	if strings.Contains(string(e.get("/v1/tokens", adminKey).Body), tok) {
		t.Fatal("the secret must never be listed")
	}
	if r := e.do("DELETE", "/v1/tokens/"+id, adminKey, nil); r.StatusCode != 200 {
		t.Fatalf("revoke: %d %s", r.StatusCode, r.Body)
	}
	if r := e.publish(tok, serviceZip(t, "Acme Feed", "2.0.0", nil)); r.StatusCode != 401 {
		t.Fatalf("revoked token: %d", r.StatusCode)
	}
	if r := e.do("DELETE", "/v1/tokens/nope", adminKey, nil); r.StatusCode != 404 {
		t.Fatalf("revoking an unknown token: %d", r.StatusCode)
	}
	var aud struct{ Entries []struct{ Action string } }
	e.get("/v1/audit?limit=50", adminKey).JSON(t, &aud)
	actions := ""
	for _, a := range aud.Entries {
		actions += a.Action + ","
	}
	if !strings.Contains(actions, "token.create") || !strings.Contains(actions, "token.revoke") {
		t.Fatalf("audit = %s", actions)
	}
}

func TestTokenCreateValidation(t *testing.T) {
	e := start(t, false, nil)
	for name, body := range map[string]string{
		"no scopes":     `{"name":"x"}`,
		"bad scope":     `{"name":"x","scopes":["root"]}`,
		"unknown field": `{"name":"x","scopes":["read"],"admin":true}`,
		"bad kind":      `{"name":"x","scopes":["read"],"kinds":["plugin"]}`,
		"bad prefix":    `{"name":"x","scopes":["read"],"prefix":"../"}`,
		"not json":      `scopes=read`,
	} {
		if r := e.post("/v1/tokens", adminKey, strings.NewReader(body)); r.StatusCode != 400 {
			t.Errorf("%s: %d %s", name, r.StatusCode, r.Body)
		}
	}
	r := e.post("/v1/tokens", adminKey, strings.NewReader(`{"name":"short","scopes":["read"],"expires_in":3600}`))
	var out struct {
		Token     string
		ExpiresAt *string `json:"expires_at"`
	}
	r.JSON(t, &out)
	if r.StatusCode != 201 || !strings.HasPrefix(out.Token, "qbr_") || out.ExpiresAt == nil {
		t.Fatalf("create: %d %s", r.StatusCode, r.Body)
	}
}

// The Hub keeps its own user authentication; a delegating credential lets it
// record who really published and approved.
func TestDelegatedActor(t *testing.T) {
	e := start(t, false, nil)
	hub := e.mint(map[string]any{"name": "hub", "scopes": []string{"publish", "review"}, "delegate": true})
	plain := e.mint(map[string]any{"name": "plain", "scopes": []string{"publish"}})

	if r := e.publish(hub, serviceZip(t, "Feed", "1.0.0", nil), hdr("X-Registry-Actor", "0xAbC123")); r.StatusCode != 201 {
		t.Fatalf("%d %s", r.StatusCode, r.Body)
	}
	if r := e.post("/v1/packages/feed/1.0.0/approve", hub, nil, hdr("X-Registry-Actor", "admin@example.org")); r.StatusCode != 200 {
		t.Fatalf("%d", r.StatusCode)
	}
	if r := e.publish(plain, serviceZip(t, "Two", "1.0.0", nil), hdr("X-Registry-Actor", "someone-else")); r.StatusCode != 201 {
		t.Fatalf("%d", r.StatusCode)
	}
	var v struct{ Publisher, Reviewer string }
	e.get("/v1/packages/feed/1.0.0", adminKey).JSON(t, &v)
	if v.Publisher != "0xAbC123" || v.Reviewer != "admin@example.org" {
		t.Fatalf("delegated record = %+v", v)
	}
	e.get("/v1/packages/two/1.0.0", adminKey).JSON(t, &v)
	if v.Publisher != "plain" {
		t.Fatalf("a non-delegating token chose its own publisher: %+v", v)
	}
}

func TestConcurrentPublishesOverHTTP(t *testing.T) {
	e := start(t, true, func(c *serverConfig) { c.Review = "none" })
	same := serviceZip(t, "Feed", "1.0.0", nil)
	var wg sync.WaitGroup
	codes := make([]int, 20)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = e.publish("", same).StatusCode
		}(i)
	}
	wg.Wait()
	created := 0
	for _, c := range codes {
		switch c {
		case 201:
			created++
		case 200:
		default:
			t.Fatalf("status %d in %v", c, codes)
		}
	}
	if created != 1 {
		t.Fatalf("%d creators in %v", created, codes)
	}

	// Different bytes for one version: exactly one winner, the rest conflict.
	codes = make([]int, 12)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			z := serviceZip(t, "Race", "1.0.0", map[string]string{"n.txt": string(rune('a' + i))})
			codes[i] = e.publish("", z).StatusCode
		}(i)
	}
	wg.Wait()
	wins, conflicts := 0, 0
	for _, c := range codes {
		switch c {
		case 201:
			wins++
		case 409:
			conflicts++
		default:
			t.Fatalf("status %d in %v", c, codes)
		}
	}
	if wins != 1 || conflicts != 11 {
		t.Fatalf("wins=%d conflicts=%d (%v)", wins, conflicts, codes)
	}
	var v struct{ Files []json.RawMessage }
	e.get("/v1/packages/race/1.0.0", "").JSON(t, &v)
	if len(v.Files) != 1 {
		t.Fatalf("files = %d", len(v.Files))
	}
}

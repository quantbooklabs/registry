package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/store"
)

// ---- config ----

func TestConfigDefaults(t *testing.T) {
	var c Config
	t.Setenv("REGISTRY_ADMIN_KEY", "")
	if err := c.Defaults(); err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8090" || c.Review != ReviewRequired || !*c.PublicRead || c.AdminKey != "" || c.Limits.MaxUploadMB != 512 {
		t.Fatalf("defaults = %+v", c)
	}
}

func TestConfigEnvKeyWins(t *testing.T) {
	t.Setenv("REGISTRY_ADMIN_KEY", "from-env")
	c := Config{AdminKey: "from-file"}
	c.Defaults()
	if c.AdminKey != "from-env" {
		t.Fatalf("admin key = %q", c.AdminKey)
	}
}

func TestLoadConfig(t *testing.T) {
	t.Setenv("REGISTRY_ADMIN_KEY", "")
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "r.yml")
		os.WriteFile(p, []byte(s), 0o644)
		return p
	}
	c, err := LoadConfig(write("listen: ':9000'\nreview: none\npublic_read: false\nlimits:\n  max_upload_mb: 5\n"))
	if err != nil || c.Listen != ":9000" || c.Review != "none" || *c.PublicRead || c.Limits.MaxUploadMB != 5 || c.Limits.MinFreeMB != 256 {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := LoadConfig(write("")); err != nil {
		t.Fatalf("an empty file is all defaults: %v", err)
	}
	for name, body := range map[string]string{
		"typo":      "listn: ':1'\n",
		"bad mode":  "review: maybe\n",
		"half tls":  "tls_cert: a\n",
		"negative":  "limits:\n  max_upload_mb: -3\n",
		"bad types": "listen: [1]\n",
	} {
		if _, err := LoadConfig(write(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := LoadConfig(filepath.Join(dir, "missing.yml")); err == nil {
		t.Error("missing file accepted")
	}
	// The shipped example parses as-is.
	if _, err := LoadConfig("../../registry.example.yml"); err != nil {
		t.Errorf("registry.example.yml: %v", err)
	}
}

// ---- rate limiter ----

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := newLimiter(60) // 1/sec, burst 20
	l.now = func() time.Time { return now }
	for i := 0; i < 20; i++ {
		if !l.allow("a") {
			t.Fatalf("burst request %d refused", i)
		}
	}
	if l.allow("a") {
		t.Fatal("over the burst")
	}
	if !l.allow("b") {
		t.Fatal("clients are limited independently")
	}
	now = now.Add(3 * time.Second)
	for i := 0; i < 3; i++ {
		if !l.allow("a") {
			t.Fatalf("refill %d", i)
		}
	}
	if l.allow("a") {
		t.Fatal("refill is rate-limited")
	}
	var off *limiter
	if !off.allow("x") || newLimiter(0) != nil || newLimiter(-1) != nil {
		t.Fatal("a disabled limiter allows everything")
	}
}

func TestClientKey(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.9:5555"
	r.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.1")
	if k := clientKey(r, false); k != "203.0.113.9" {
		t.Fatalf("untrusted proxy: %s", k)
	}
	if k := clientKey(r, true); k != "198.51.100.7" {
		t.Fatalf("trusted proxy: %s", k)
	}
}

// ---- update check: the Hub's test cases, ported ----

func publishApproved(t *testing.T, st *store.Store, name, version, protocol, note string) {
	t.Helper()
	m := fmt.Sprintf(`{"name":%q,"itemType":"service","category":"c","version":%q,"protocol":%q,"summary":"s","description":"d"}`, name, version, protocol)
	h := strings.Repeat("a", 60) + fmt.Sprintf("%04d", len(version)*1000+len(note))
	in := store.PublishInput{
		Version: store.VersionSpec{Name: name, Kind: "service", Version: version, Channel: "stable", Protocol: protocol, Note: note, Manifest: []byte(m)},
		File:    &store.FileSpec{Target: "any", Filename: name + "-" + version + ".zip", SHA256: h, Size: 10},
		State:   store.StateApproved,
	}
	if _, err := st.Publish(in); err != nil {
		t.Fatal(err)
	}
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestParseInstalled(t *testing.T) {
	mods, errs := ParseInstalled([]string{"grid-maker@1.0.0", "grid-maker@1.0.0", "bad", "../x@1.0.0", "a@1.0", "ok@2.0.0-rc.1"})
	want := []Installed{{"grid-maker", "1.0.0"}, {"ok", "2.0.0-rc.1"}}
	if len(mods) != 2 || mods[0] != want[0] || mods[1] != want[1] {
		t.Fatalf("modules = %v", mods)
	}
	if len(errs) != 3 {
		t.Fatalf("errors = %v", errs)
	}
}

func TestUpdatesNewestCompatibleWithCumulativeNotes(t *testing.T) {
	st := openStore(t)
	publishApproved(t, st, "grid-maker", "1.2.0", "1.1", "note 1.2.0")
	publishApproved(t, st, "grid-maker", "1.1.0", "1.1", "note 1.1.0")
	publishApproved(t, st, "grid-maker", "1.0.0", "1.1", "note 1.0.0")
	res, err := ComputeUpdates(st, []Installed{{"grid-maker", "1.0.0"}}, "1.1", "")
	if err != nil || len(res) != 1 {
		t.Fatalf("%v %v", res, err)
	}
	r := res[0]
	if r.Update == nil || r.Update.Version != "1.2.0" || r.Update.DownloadPath != "/v1/packages/grid-maker/1.2.0/download" || r.Update.SizeBytes != 10 || len(r.Update.SHA256) != 64 {
		t.Fatalf("update = %+v", r.Update)
	}
	if len(r.Update.Notes) != 2 || r.Update.Notes[0].Version != "1.2.0" || r.Update.Notes[1].Version != "1.1.0" {
		t.Fatalf("notes = %+v", r.Update.Notes)
	}
	if r.Blocked != nil || r.Installed != "1.0.0" || r.ItemType != "service" {
		t.Fatalf("result = %+v", r)
	}
}

func TestUpdatesNothingWhenCurrentOrUnknownOrNotApproved(t *testing.T) {
	st := openStore(t)
	publishApproved(t, st, "grid-maker", "1.0.0", "1.1", "")
	// A pending 9.0.0 and a yanked 8.0.0 must never be offered.
	m := `{"name":"grid-maker","itemType":"service","category":"c","version":"9.0.0","protocol":"1.1","summary":"s","description":"d"}`
	st.Publish(store.PublishInput{
		Version: store.VersionSpec{Name: "grid-maker", Kind: "service", Version: "9.0.0", Channel: "stable", Protocol: "1.1", Manifest: []byte(m)},
		File:    &store.FileSpec{Target: "any", Filename: "x.zip", SHA256: strings.Repeat("b", 64), Size: 1}, State: store.StatePending,
	})
	publishApproved(t, st, "grid-maker", "8.0.0", "1.1", "yanked one")
	st.Transition("grid-maker", "8.0.0", store.StateYanked, "r", "bad")
	out, err := ComputeUpdates(st, []Installed{{"grid-maker", "1.0.0"}, {"nope", "1.0.0"}}, "1.1", "")
	if err != nil || len(out) != 0 {
		t.Fatalf("expected nothing, got %+v %v", out, err)
	}
}

func TestUpdatesIncompatibleNewestIsFlaggedNotOffered(t *testing.T) {
	st := openStore(t)
	publishApproved(t, st, "feed", "3.0.0", "2.0", "")
	publishApproved(t, st, "feed", "2.0.0", "1.1", "")
	publishApproved(t, st, "feed", "1.0.0", "1.1", "")
	res, _ := ComputeUpdates(st, []Installed{{"feed", "1.0.0"}}, "1.1", "")
	r := res[0]
	if r.Update == nil || r.Update.Version != "2.0.0" || r.Blocked == nil || r.Blocked.Version != "3.0.0" || !r.Blocked.NeedsNewerQuantbook {
		t.Fatalf("%+v / %+v", r.Update, r.Blocked)
	}

	st2 := openStore(t)
	publishApproved(t, st2, "feed", "3.0.0", "2.0", "")
	publishApproved(t, st2, "feed", "1.0.0", "1.1", "")
	res, _ = ComputeUpdates(st2, []Installed{{"feed", "1.0.0"}}, "1.1", "")
	if res[0].Update != nil || res[0].Blocked == nil || res[0].Blocked.Version != "3.0.0" {
		t.Fatalf("only an incompatible newer version: %+v", res[0])
	}
}

func TestUpdatesProtocolGatesTheNode(t *testing.T) {
	st := openStore(t)
	publishApproved(t, st, "old", "1.1.0", "1.1", "")
	publishApproved(t, st, "old", "1.0.0", "1.0", "")
	res, _ := ComputeUpdates(st, []Installed{{"old", "1.0.0"}}, "1.0", "")
	if res[0].Update != nil || res[0].Blocked == nil || res[0].Blocked.Version != "1.1.0" {
		t.Fatalf("a 1.1-built version is too new for a 1.0 node: %+v", res[0])
	}
}

func TestUpdatesRejectsBadProtocolAndChannel(t *testing.T) {
	st := openStore(t)
	if _, err := ComputeUpdates(st, nil, "banana", ""); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("bad protocol: %v", err)
	}
	if _, err := ComputeUpdates(st, nil, "1.1", "nightly"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("bad channel: %v", err)
	}
}

func TestUpdatesChannels(t *testing.T) {
	st := openStore(t)
	publishApproved(t, st, "feed", "1.0.0", "1.1", "")
	m := `{"name":"feed","itemType":"service","category":"c","version":"1.1.0-beta.1","protocol":"1.1","summary":"s","description":"d"}`
	st.Publish(store.PublishInput{
		Version: store.VersionSpec{Name: "feed", Kind: "service", Version: "1.1.0-beta.1", Channel: "beta", Protocol: "1.1", Manifest: []byte(m)},
		File:    &store.FileSpec{Target: "any", Filename: "x.zip", SHA256: strings.Repeat("c", 64), Size: 1}, State: store.StateApproved,
	})
	stable, _ := ComputeUpdates(st, []Installed{{"feed", "1.0.0"}}, "1.1", "stable")
	if len(stable) != 0 {
		t.Fatalf("a beta must not be offered on stable: %+v", stable)
	}
	beta, _ := ComputeUpdates(st, []Installed{{"feed", "1.0.0"}}, "1.1", "beta")
	if len(beta) != 1 || beta[0].Update.Version != "1.1.0-beta.1" {
		t.Fatalf("beta channel: %+v", beta)
	}
}

func TestUpdatesMultipleModulesKeepOrder(t *testing.T) {
	st := openStore(t)
	publishApproved(t, st, "a", "2.0.0", "1.1", "")
	publishApproved(t, st, "b", "2.0.0", "1.1", "")
	res, _ := ComputeUpdates(st, []Installed{{"b", "1.0.0"}, {"a", "1.0.0"}}, "1.1", "")
	if len(res) != 2 || res[0].Name != "b" || res[1].Name != "a" {
		t.Fatalf("results = %+v", res)
	}
}

var _ http.Handler = (*Server)(nil)

func TestConfigScheduledJobs(t *testing.T) {
	t.Setenv("REGISTRY_ADMIN_KEY", "")
	dir := t.TempDir()
	load := func(body string) (Config, error) {
		p := filepath.Join(dir, "r.yml")
		os.WriteFile(p, []byte(body), 0o644)
		return LoadConfig(p)
	}
	c, err := load("backup:\n  url: file:///var/backups/r-{ts}.tar\n  interval: 24h\ncopy:\n  url: https://mirror.example.org\n  token_env: MIRROR_KEY\n  interval: 1h\n")
	if err != nil || c.Backup == nil || c.Copy == nil || c.Copy.TokenEnv != "MIRROR_KEY" {
		t.Fatalf("%+v %v", c, err)
	}
	for name, body := range map[string]string{
		"backup without interval": "backup:\n  url: file:///x.tar\n",
		"backup too frequent":     "backup:\n  url: file:///x.tar\n  interval: 5s\n",
		"backup bad scheme":       "backup:\n  url: ftp://x/y\n  interval: 1h\n",
		"backup relative path":    "backup:\n  url: file://x.tar\n  interval: 1h\n",
		"copy to a file":          "copy:\n  url: file:///x\n  interval: 1h\n",
		"copy over plain http":    "copy:\n  url: http://example.org\n  interval: 1h\n",
		"copy bad interval":       "copy:\n  url: https://x.example\n  interval: soon\n",
		"unknown job key":         "backup:\n  url: file:///x.tar\n  interval: 1h\n  retain: 3\n",
	} {
		if _, err := load(body); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestEveryRunsAndStops(t *testing.T) {
	st := openStore(t)
	cfg := Config{}
	cfg.Defaults()
	bs, err := blob.Open(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, st, bs, nil)
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan struct{}, 8)
	done := make(chan struct{})
	go func() {
		s.every(ctx, 5*time.Millisecond, "test job", func(context.Context) error {
			ran <- struct{}{}
			return errors.New("transient") // a failing run does not stop the schedule
		})
		close(done)
	}()
	for i := 0; i < 3; i++ {
		select {
		case <-ran:
		case <-time.After(2 * time.Second):
			t.Fatal("the job did not keep running after a failure")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the schedule did not stop with its context")
	}
}

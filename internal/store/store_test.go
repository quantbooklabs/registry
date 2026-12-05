package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quantbooklabs/registry/internal/blob"
)

func digest(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func manifest(name, version, summary string) []byte {
	return []byte(fmt.Sprintf(`{"name":%q,"itemType":"service","category":"connectors","version":%q,"protocol":"1.1","summary":%q,"description":"d"}`, name, version, summary))
}

func modInput(name, version, content, state string) PublishInput {
	return PublishInput{
		Version: VersionSpec{Name: name, Kind: "service", Version: version, Channel: "stable", Protocol: "1.1", Publisher: "alice", Manifest: manifest(name, version, "sum "+name)},
		File:    &FileSpec{Target: "any", Filename: name + "-" + version + ".zip", SHA256: digest(content), Size: int64(len(content))},
		State:   state, Actor: "alice",
	}
}

func nodeManifestInput(version, state string) PublishInput {
	return PublishInput{
		Version: VersionSpec{Name: "quantbook-node", Kind: "node", Version: version, Channel: "beta", Protocol: "1.1", Manifest: []byte(`{"name":"Quantbook Node","itemType":"node","version":"` + version + `","protocol":"1.1","summary":"s","description":"d"}`)},
		State:   state, Actor: "ci",
	}
}

func nodeFile(version, target, content string) FileSpec {
	return FileSpec{Target: target, Filename: "quantbook-" + version + "-" + target, SHA256: digest(content), Size: int64(len(content))}
}

func mustPublish(t *testing.T, s *Store, in PublishInput) PublishResult {
	t.Helper()
	r, err := s.Publish(in)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	return r
}

func TestPublishCreatesAndIsIdempotent(t *testing.T) {
	s := open(t)
	r := mustPublish(t, s, modInput("feed", "0.1.0", "zip-bytes", StatePending))
	if !r.VersionCreated || !r.FileCreated || r.Version.State != StatePending || r.File.Key() != "any" {
		t.Fatalf("first publish = %+v", r)
	}
	again := mustPublish(t, s, modInput("feed", "0.1.0", "zip-bytes", StatePending))
	if again.VersionCreated || again.FileCreated {
		t.Fatalf("identical re-publish must be a no-op: %+v", again)
	}
	chg, head, _ := s.Changes(0, 0)
	if len(chg) != 1 || head != 1 {
		t.Fatalf("a no-op publish must not touch the change feed: %v head=%d", chg, head)
	}
	if aud, _ := s.Audit(10); len(aud) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(aud))
	}
}

func TestPublishDifferentBytesIsConflict(t *testing.T) {
	s := open(t)
	mustPublish(t, s, modInput("feed", "0.1.0", "AAA", StatePending))
	_, err := s.Publish(modInput("feed", "0.1.0", "BBB", StatePending))
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("want ErrConflict, got %v", err)
	}
	// Even after approval the original stays.
	if _, err := s.Transition("feed", "0.1.0", StateApproved, "rev", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Publish(modInput("feed", "0.1.0", "BBB", StateApproved)); !errors.Is(err, ErrConflict) {
		t.Fatalf("approved version changed: %v", err)
	}
	_, f, err := s.GetFile("feed", "0.1.0", "any", false)
	if err != nil || f.SHA256 != digest("AAA") {
		t.Fatalf("stored file = %+v, %v", f, err)
	}
}

func TestPublishManifestAndChannelImmutable(t *testing.T) {
	s := open(t)
	mustPublish(t, s, modInput("feed", "0.1.0", "A", StatePending))
	in := modInput("feed", "0.1.0", "A", StatePending)
	in.Version.Manifest = manifest("feed", "0.1.0", "changed summary")
	if _, err := s.Publish(in); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed manifest: %v", err)
	}
	in = modInput("feed", "0.1.0", "A", StatePending)
	in.Version.Channel = "beta"
	if _, err := s.Publish(in); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed channel: %v", err)
	}
}

func TestConcurrentPublishSameVersionSameBytes(t *testing.T) {
	s := open(t)
	var created, noops int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := s.Publish(modInput("feed", "1.0.0", "same", StatePending))
			if err != nil {
				t.Errorf("publish: %v", err)
				return
			}
			if r.VersionCreated {
				atomic.AddInt32(&created, 1)
			} else {
				atomic.AddInt32(&noops, 1)
			}
		}()
	}
	wg.Wait()
	if created != 1 || noops != 31 {
		t.Fatalf("created=%d noops=%d, want exactly one creator", created, noops)
	}
	if chg, _, _ := s.Changes(0, 0); len(chg) != 1 {
		t.Fatalf("%d change entries", len(chg))
	}
}

func TestConcurrentPublishSameVersionDifferentBytes(t *testing.T) {
	s := open(t)
	var wins, conflicts int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.Publish(modInput("feed", "1.0.0", fmt.Sprintf("bytes-%d", i), StatePending))
			switch {
			case err == nil:
				atomic.AddInt32(&wins, 1)
			case errors.Is(err, ErrConflict):
				atomic.AddInt32(&conflicts, 1)
			default:
				t.Errorf("unexpected: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 || conflicts != 15 {
		t.Fatalf("wins=%d conflicts=%d, want 1 and 15", wins, conflicts)
	}
	v, _ := s.GetVersion("feed", "1.0.0", true)
	if len(v.Files) != 1 {
		t.Fatalf("version has %d files", len(v.Files))
	}
}

func TestKindMismatchAndFileShape(t *testing.T) {
	s := open(t)
	mustPublish(t, s, modInput("feed", "0.1.0", "A", StatePending))
	in := nodeManifestInput("0.1.0", StatePending)
	in.Version.Name = "feed"
	if _, err := s.Publish(in); !errors.Is(err, ErrConflict) {
		t.Fatalf("package kind change: %v", err)
	}
	// A module has exactly one file, target any.
	bad := modInput("other", "0.1.0", "A", StatePending)
	bad.File.Target = "linux-amd64"
	if _, err := s.Publish(bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("module with a platform target: %v", err)
	}
	// A node file needs a platform.
	n := nodeManifestInput("0.2.0", StatePending)
	f := nodeFile("0.2.0", "any", "bin")
	n.File = &f
	if _, err := s.Publish(n); !errors.Is(err, ErrInvalid) {
		t.Fatalf("node file with target any: %v", err)
	}
}

func TestNodeReleaseFlow(t *testing.T) {
	s := open(t)
	r := mustPublish(t, s, nodeManifestInput("0.16.0", StatePending))
	if !r.VersionCreated || r.File != nil {
		t.Fatalf("manifest-only publish = %+v", r)
	}
	if _, err := s.Transition("quantbook-node", "0.16.0", StateApproved, "rev", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("approving a version with no files: %v", err)
	}
	for _, tg := range []string{"linux-amd64", "linux-arm64"} {
		in := nodeManifestInput("0.16.0", StatePending)
		f := nodeFile("0.16.0", tg, "bin-"+tg)
		in.File = &f
		r := mustPublish(t, s, in)
		if r.VersionCreated || !r.FileCreated {
			t.Fatalf("%s: %+v", tg, r)
		}
	}
	// A commercial variant is a separate file of the same target.
	in := nodeManifestInput("0.16.0", StatePending)
	f := nodeFile("0.16.0", "linux-amd64", "bin-commercial")
	f.Variant = "commercial"
	in.File = &f
	mustPublish(t, s, in)

	v, _ := s.GetVersion("quantbook-node", "0.16.0", true)
	keys := []string{}
	for _, f := range v.Files {
		keys = append(keys, f.Key())
	}
	if strings.Join(keys, ",") != "linux-amd64,linux-amd64+commercial,linux-arm64" {
		t.Fatalf("file keys = %v", keys)
	}
	if _, err := s.Transition("quantbook-node", "0.16.0", StateApproved, "rev", "ok"); err != nil {
		t.Fatal(err)
	}
	// After review, a new file must not be added when review is required…
	in = nodeManifestInput("0.16.0", StatePending)
	f2 := nodeFile("0.16.0", "linux-riscv64", "late")
	in.File = &f2
	if _, err := s.Publish(in); !errors.Is(err, ErrConflict) {
		t.Fatalf("adding a file to an approved version under review: %v", err)
	}
	// …but a registry that auto-approves may.
	in.State = StateApproved
	if r := mustPublish(t, s, in); !r.FileCreated {
		t.Fatalf("auto-approve registry should accept the new target: %+v", r)
	}
}

func TestStateMachine(t *testing.T) {
	states := []string{StatePending, StateApproved, StateRejected, StateYanked}
	legal := map[[2]string]bool{
		{StatePending, StateApproved}: true, {StatePending, StateRejected}: true,
		{StateApproved, StateYanked}: true, {StateYanked, StateApproved}: true,
	}
	// path to each starting state
	reach := map[string][]string{
		StatePending:  {},
		StateApproved: {StateApproved},
		StateRejected: {StateRejected},
		StateYanked:   {StateApproved, StateYanked},
	}
	for _, from := range states {
		for _, to := range states {
			t.Run(from+"->"+to, func(t *testing.T) {
				s := open(t)
				mustPublish(t, s, modInput("feed", "1.0.0", "x", StatePending))
				for _, step := range reach[from] {
					if _, err := s.Transition("feed", "1.0.0", step, "rev", "r"); err != nil {
						t.Fatalf("setup %s: %v", step, err)
					}
				}
				before, _, _ := s.Changes(0, 0)
				v, err := s.Transition("feed", "1.0.0", to, "rev", "why")
				if legal[[2]string{from, to}] {
					if err != nil || v.State != to {
						t.Fatalf("legal transition failed: %v", err)
					}
					after, _, _ := s.Changes(0, 0)
					if len(after) != len(before)+1 {
						t.Fatal("a legal transition must add one change entry")
					}
					return
				}
				if !errors.Is(err, ErrIllegalTransition) {
					t.Fatalf("want ErrIllegalTransition, got %v", err)
				}
				got, _ := s.GetVersion("feed", "1.0.0", true)
				if got.State != from {
					t.Fatalf("an illegal transition changed the state to %s", got.State)
				}
				after, _, _ := s.Changes(0, 0)
				if len(after) != len(before) {
					t.Fatal("an illegal transition must not be recorded")
				}
			})
		}
	}
}

func TestTransitionRecordsReviewAndYankDetails(t *testing.T) {
	s := open(t)
	mustPublish(t, s, modInput("feed", "1.0.0", "x", StatePending))
	v, _ := s.Transition("feed", "1.0.0", StateApproved, "bob", "looks fine")
	if v.Reviewer != "bob" || v.ReviewNote != "looks fine" || v.ReviewedAt == nil {
		t.Fatalf("review record = %+v", v)
	}
	v, _ = s.Transition("feed", "1.0.0", StateYanked, "bob", "leaks a key")
	if v.YankReason != "leaks a key" || v.YankedAt == nil {
		t.Fatalf("yank record = %+v", v)
	}
	v, _ = s.Transition("feed", "1.0.0", StateApproved, "bob", "")
	if v.YankReason != "" || v.YankedAt != nil {
		t.Fatalf("unyank must clear the yank record: %+v", v)
	}
	if _, err := s.Transition("nope", "1.0.0", StateApproved, "bob", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown version: %v", err)
	}
	if _, err := s.Transition("feed", "1.0.0", "bogus", "bob", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown state: %v", err)
	}
}

func TestVisibility(t *testing.T) {
	s := open(t)
	mustPublish(t, s, modInput("feed", "1.0.0", "a", StatePending))
	if _, err := s.GetVersion("feed", "1.0.0", false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pending visible to the public: %v", err)
	}
	if _, err := s.GetPackage("feed", false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a package with only pending versions is public: %v", err)
	}
	if rows, _, _ := s.ListPackages(ListOptions{}); len(rows) != 0 {
		t.Fatalf("listing leaks pending: %v", rows)
	}
	if rows, _, _ := s.ListPackages(ListOptions{All: true}); len(rows) != 1 {
		t.Fatalf("reviewer listing: %v", rows)
	}
	s.Transition("feed", "1.0.0", StateRejected, "rev", "no")
	if _, err := s.GetVersion("feed", "1.0.0", false); !errors.Is(err, ErrNotFound) {
		t.Fatal("rejected is public")
	}
	if _, err := s.GetVersion("feed", "1.0.0", true); err != nil {
		t.Fatal(err)
	}
	mustPublish(t, s, modInput("feed", "1.1.0", "b", StateApproved))
	s.Transition("feed", "1.1.0", StateYanked, "rev", "bad")
	v, err := s.GetVersion("feed", "1.1.0", false)
	if err != nil || v.State != StateYanked {
		t.Fatalf("a yanked version stays visible, as yanked: %+v %v", v, err)
	}
}

func TestLatestChannelsAndYank(t *testing.T) {
	s := open(t)
	pub := func(ver, ch string) {
		in := modInput("feed", ver, "c"+ver, StateApproved)
		in.Version.Channel = ch
		mustPublish(t, s, in)
	}
	pub("1.0.0", "stable")
	pub("1.1.0", "stable")
	pub("2.0.0-beta.1", "beta")
	pub("1.2.0-rc.1", "stable") // a pre-release on the stable channel still orders below 1.2.0
	if v, _ := s.Latest("feed", "stable"); v.Version != "1.2.0-rc.1" {
		t.Fatalf("stable latest = %s", v.Version)
	}
	if v, _ := s.Latest("feed", "beta"); v.Version != "2.0.0-beta.1" {
		t.Fatalf("beta latest = %s (beta sees stable and beta)", v.Version)
	}
	s.Transition("feed", "1.2.0-rc.1", StateYanked, "rev", "")
	if v, _ := s.Latest("feed", ""); v.Version != "1.1.0" {
		t.Fatalf("yanked must never be latest; got %s", v.Version)
	}
	if _, err := s.Latest("ghost", "stable"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.Latest("feed", "nightly"); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	// Newest first, by precedence not string order.
	mustPublish(t, s, modInput("feed", "1.10.0", "x", StateApproved))
	p, _ := s.GetPackage("feed", true)
	if p.Versions[0].Version != "2.0.0-beta.1" || p.Versions[1].Version != "1.10.0" {
		t.Fatalf("version order = %v", func() []string {
			var o []string
			for _, v := range p.Versions {
				o = append(o, v.Version)
			}
			return o
		}())
	}
}

func TestDownloadCounters(t *testing.T) {
	s := open(t)
	n := nodeManifestInput("1.0.0", StateApproved)
	mustPublish(t, s, n)
	for _, tg := range []string{"linux-amd64", "linux-arm64"} {
		in := nodeManifestInput("1.0.0", StateApproved)
		f := nodeFile("1.0.0", tg, tg)
		in.File = &f
		mustPublish(t, s, in)
	}
	mustPublish(t, s, nodeManifestInput("1.1.0", StateApproved))
	in := nodeManifestInput("1.1.0", StateApproved)
	f := nodeFile("1.1.0", "linux-amd64", "x")
	in.File = &f
	mustPublish(t, s, in)

	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tg := "linux-amd64"
			if i%3 == 0 {
				tg = "linux-arm64"
			}
			if err := s.IncDownload("quantbook-node", "1.0.0", tg); err != nil {
				t.Errorf("inc: %v", err)
			}
		}(i)
	}
	wg.Wait()
	s.IncDownload("quantbook-node", "1.1.0", "linux-amd64")

	v, _ := s.GetVersion("quantbook-node", "1.0.0", false)
	per := map[string]uint64{}
	for _, f := range v.Files {
		per[f.Key()] = f.Downloads
	}
	if per["linux-arm64"] != 20 || per["linux-amd64"] != 40 || v.Downloads != 60 {
		t.Fatalf("per-file %v, version total %d", per, v.Downloads)
	}
	p, _ := s.GetPackage("quantbook-node", false)
	if p.Downloads != 61 {
		t.Fatalf("package downloads = %d, want 61", p.Downloads)
	}
	if err := s.IncDownload("quantbook-node", "1.0.0", "linux-riscv64"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("counting a file that does not exist: %v", err)
	}
	// Downloads are not mutations: no change/audit noise.
	if chg, _, _ := s.Changes(0, 0); len(chg) != 5 {
		t.Fatalf("change feed has %d entries after counting downloads", len(chg))
	}
}

func TestListSortFilterSearch(t *testing.T) {
	s := open(t)
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { clock = clock.Add(time.Hour); return clock })
	mustPublish(t, s, modInput("alpha", "1.0.0", "a", StateApproved))
	mustPublish(t, s, modInput("bravo", "1.0.0", "b", StateApproved))
	l := modInput("charlie", "1.0.0", "c", StateApproved)
	l.Version.Kind = "logic"
	mustPublish(t, s, l)
	mustPublish(t, s, nodeManifestInput("1.0.0", StateApproved))
	for i := 0; i < 3; i++ {
		s.IncDownload("bravo", "1.0.0", "any")
	}
	s.IncDownload("alpha", "1.0.0", "any")
	mustPublish(t, s, modInput("alpha", "1.1.0", "a2", StateApproved)) // alpha is now the most recently updated

	names := func(o ListOptions) string {
		rows, _, err := s.ListPackages(o)
		if err != nil {
			t.Fatal(err)
		}
		var n []string
		for _, r := range rows {
			n = append(n, r.Name)
		}
		return strings.Join(n, ",")
	}
	if got := names(ListOptions{}); got != "alpha,bravo,charlie,quantbook-node" {
		t.Fatalf("by name: %s", got)
	}
	if got := names(ListOptions{Sort: SortDownloads}); got != "bravo,alpha,charlie,quantbook-node" {
		t.Fatalf("by downloads: %s", got)
	}
	if got := names(ListOptions{Sort: SortUpdated}); got != "alpha,quantbook-node,charlie,bravo" {
		t.Fatalf("by updated: %s", got)
	}
	if got := names(ListOptions{Kind: "logic"}); got != "charlie" {
		t.Fatalf("kind: %s", got)
	}
	if got := names(ListOptions{Query: "SUM BRA"}); got != "bravo" {
		t.Fatalf("search by summary: %s", got)
	}
	if got := names(ListOptions{Query: "connectors"}); got != "alpha,bravo,charlie" {
		t.Fatalf("search by category: %s", got)
	}
	rows, total, _ := s.ListPackages(ListOptions{Limit: 2, Offset: 1})
	if total != 4 || len(rows) != 2 || rows[0].Name != "bravo" {
		t.Fatalf("paging: total=%d rows=%v", total, rows)
	}
	if _, _, err := s.ListPackages(ListOptions{Sort: "bogus"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("bad sort accepted")
	}
	if rows[0].Latest != "1.0.0" || rows[0].Versions != 1 {
		t.Fatalf("summary row = %+v", rows[0])
	}
}

func TestDelete(t *testing.T) {
	s := open(t)
	mustPublish(t, s, modInput("feed", "1.0.0", "one", StateApproved))
	mustPublish(t, s, modInput("feed", "1.1.0", "two", StateApproved))
	s.IncDownload("feed", "1.0.0", "any")
	res, err := s.Delete("feed", "1.0.0", "admin")
	if err != nil || len(res.Digests) != 1 || res.Digests[0] != digest("one") {
		t.Fatalf("delete = %+v, %v", res, err)
	}
	if _, err := s.GetVersion("feed", "1.0.0", true); !errors.Is(err, ErrNotFound) {
		t.Fatal("deleted version still readable")
	}
	if p, err := s.GetPackage("feed", true); err != nil || len(p.Versions) != 1 {
		t.Fatalf("package after deleting one version: %+v %v", p, err)
	}
	// Re-publishing the deleted version starts from zero downloads.
	mustPublish(t, s, modInput("feed", "1.0.0", "one", StateApproved))
	if v, _ := s.GetVersion("feed", "1.0.0", true); v.Downloads != 0 {
		t.Fatalf("counter survived delete: %d", v.Downloads)
	}
	s.Delete("feed", "1.0.0", "admin")
	s.Delete("feed", "1.1.0", "admin")
	if _, err := s.GetPackage("feed", true); !errors.Is(err, ErrNotFound) {
		t.Fatal("package must go with its last version")
	}
	if d, _ := s.Digests(); len(d) != 0 {
		t.Fatalf("file records remain: %v", d)
	}
	if _, err := s.Delete("feed", "9.9.9", "admin"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// A different kind may now take the name.
	n := nodeManifestInput("1.0.0", StateApproved)
	n.Version.Name = "feed"
	mustPublish(t, s, n)
}

func TestChangeFeedAndAudit(t *testing.T) {
	s := open(t)
	mustPublish(t, s, modInput("feed", "1.0.0", "x", StatePending))
	s.Transition("feed", "1.0.0", StateApproved, "bob", "ok")
	s.Transition("feed", "1.0.0", StateYanked, "bob", "bad")
	s.Delete("feed", "1.0.0", "root")

	all, head, _ := s.Changes(0, 0)
	ops := []string{}
	for i, c := range all {
		ops = append(ops, c.Op)
		if c.Seq != uint64(i+1) {
			t.Fatalf("sequence gap: %v", all)
		}
	}
	if strings.Join(ops, ",") != "version,approve,yank,delete" || head != 4 {
		t.Fatalf("ops = %v head = %d", ops, head)
	}
	part, _, _ := s.Changes(2, 0)
	if len(part) != 2 || part[0].Seq != 3 {
		t.Fatalf("since=2: %v", part)
	}
	if lim, _, _ := s.Changes(0, 1); len(lim) != 1 {
		t.Fatalf("limit: %v", lim)
	}
	aud, _ := s.Audit(0)
	if len(aud) != 4 || aud[0].Action != "delete" || aud[0].Actor != "root" || aud[3].Actor != "alice" {
		t.Fatalf("audit = %+v", aud)
	}
}

func TestSignatureSlot(t *testing.T) {
	s := open(t)
	mustPublish(t, s, modInput("feed", "1.0.0", "x", StateApproved))
	f, err := s.SetSignature("feed", "1.0.0", "any", "sig-A", "signer")
	if err != nil || f.Signature != "sig-A" {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err := s.SetSignature("feed", "1.0.0", "any", "sig-A", "signer"); err != nil {
		t.Fatalf("same signature again: %v", err)
	}
	if _, err := s.SetSignature("feed", "1.0.0", "any", "sig-B", "signer"); !errors.Is(err, ErrConflict) {
		t.Fatalf("replacing a signature: %v", err)
	}
	if _, err := s.SetSignature("feed", "1.0.0", "linux-arm64", "s", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	v, fl, _ := s.GetFile("feed", "1.0.0", "any", false)
	d1 := Descriptor(v, fl)
	d2 := Descriptor(v, fl)
	if !bytes.Equal(d1, d2) || !strings.Contains(string(d1), `"sha256":"`+digest("x")+`"`) {
		t.Fatalf("descriptor = %s", d1)
	}
	if string(d1) != `{"name":"feed","version":"1.0.0","kind":"service","target":"any","variant":"","channel":"stable","sha256":"`+digest("x")+`","size":1,"protocol":"1.1"}` {
		t.Fatalf("descriptor not canonical: %s", d1)
	}
}

func TestPathSafetyOfIdentifiers(t *testing.T) {
	s := open(t)
	before, _ := s.Digests()
	bad := []func(*PublishInput){
		func(in *PublishInput) { in.Version.Name = "../etc/passwd" },
		func(in *PublishInput) { in.Version.Name = "a/b" },
		func(in *PublishInput) { in.Version.Name = "feed:evil" },
		func(in *PublishInput) { in.Version.Name = "" },
		func(in *PublishInput) { in.Version.Name = "Feed" },
		func(in *PublishInput) { in.Version.Version = "../../1.0.0" },
		func(in *PublishInput) { in.Version.Version = "1.0.0/x" },
		func(in *PublishInput) { in.Version.Version = "1.0" },
		func(in *PublishInput) { in.File.Target = "../linux-amd64" },
		func(in *PublishInput) { in.File.Target = "any/../x" },
		func(in *PublishInput) { in.File.Variant = "../x" },
		func(in *PublishInput) { in.File.Filename = "../evil.zip" },
		func(in *PublishInput) { in.File.Filename = "a\\b" },
		func(in *PublishInput) { in.File.SHA256 = "../../x" },
		func(in *PublishInput) { in.File.SHA256 = strings.Repeat("A", 64) },
		func(in *PublishInput) { in.Version.Kind = "plugin" },
		func(in *PublishInput) { in.Version.Channel = "nightly" },
		func(in *PublishInput) { in.Version.Protocol = "x" },
		func(in *PublishInput) { in.Version.Manifest = []byte("{") },
		func(in *PublishInput) { in.State = "approved-ish" },
	}
	for i, mut := range bad {
		in := modInput("feed", "1.0.0", "x", StatePending)
		mut(&in)
		if _, err := s.Publish(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("case %d accepted or wrong error: %v", i, err)
		}
	}
	if chg, _, _ := s.Changes(0, 0); len(chg) != 0 {
		t.Fatalf("rejected input left %d change entries", len(chg))
	}
	if after, _ := s.Digests(); len(after) != len(before) {
		t.Fatal("rejected input created records")
	}
	for _, name := range []string{"../x", "a/b", "A", ""} {
		if _, err := s.Delete(name, "1.0.0", "x"); !errors.Is(err, ErrInvalid) {
			t.Errorf("Delete(%q): %v", name, err)
		}
		if _, err := s.Transition(name, "1.0.0", StateApproved, "x", ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("Transition(%q): %v", name, err)
		}
	}
}

func TestNameIsNotAPrefixOfAnother(t *testing.T) {
	s := open(t)
	mustPublish(t, s, modInput("feed", "1.0.0", "a", StateApproved))
	mustPublish(t, s, modInput("feed-x", "9.0.0", "b", StateApproved))
	p, _ := s.GetPackage("feed", true)
	if len(p.Versions) != 1 || p.Versions[0].Version != "1.0.0" {
		t.Fatalf("package feed picked up feed-x's versions: %+v", p.Versions)
	}
	s.Delete("feed", "1.0.0", "x")
	if _, err := s.GetPackage("feed-x", true); err != nil {
		t.Fatalf("deleting feed damaged feed-x: %v", err)
	}
}

func TestPersistsAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustPublish(t, s, modInput("feed", "1.0.0", "x", StateApproved))
	s.IncDownload("feed", "1.0.0", "any")
	s.Close()
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v, err := s.GetVersion("feed", "1.0.0", false)
	if err != nil || v.Downloads != 1 || len(v.Files) != 1 {
		t.Fatalf("after reopen: %+v %v", v, err)
	}
	if _, head, _ := s.Changes(0, 0); head != 1 {
		t.Fatalf("sequence did not persist: %d", head)
	}
	r := mustPublish(t, s, modInput("feed", "1.1.0", "y", StateApproved))
	_ = r
	if _, head, _ := s.Changes(0, 0); head != 2 {
		t.Fatalf("sequence continued wrong: %d", head)
	}
}

// A crash between the blob write and the metadata commit leaves the bytes in
// the blob store with no record pointing at them: a collectable orphan and
// nothing else. A later publish of the same bytes dedupes onto the orphan.
func TestCrashBetweenBlobAndMetadataLeavesOnlyAnOrphan(t *testing.T) {
	root := t.TempDir()
	bs, err := blob.Open(root + "/blobs")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(root + "/meta")
	if err != nil {
		t.Fatal(err)
	}
	info, err := bs.Put(strings.NewReader("package-bytes"), blob.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// ...the process dies here: Publish never runs.
	s.Close()

	// Restart.
	bs2, _ := blob.Open(root + "/blobs")
	s2, _ := Open(root + "/meta")
	defer s2.Close()
	if rows, _, _ := s2.ListPackages(ListOptions{All: true}); len(rows) != 0 {
		t.Fatalf("metadata shows a package that was never committed: %v", rows)
	}
	referenced, _ := s2.Digests()
	var orphans []string
	bs2.Walk(func(d string, _ int64) error {
		if _, ok := referenced[d]; !ok {
			orphans = append(orphans, d)
		}
		return nil
	})
	if len(orphans) != 1 || orphans[0] != info.SHA256 {
		t.Fatalf("orphans = %v, want exactly the uncommitted blob", orphans)
	}
	if tmp, _ := bs2.TmpFiles(); len(tmp) != 0 {
		t.Fatalf("temp files survived the restart: %v", tmp)
	}

	// Re-publishing the same bytes reuses the orphan and commits normally.
	again, err := bs2.Put(strings.NewReader("package-bytes"), blob.PutOptions{})
	if err != nil || !again.Existed {
		t.Fatalf("dedupe onto the orphan: %+v %v", again, err)
	}
	in := modInput("feed", "1.0.0", "package-bytes", StateApproved)
	if _, err := s2.Publish(in); err != nil {
		t.Fatal(err)
	}
	referenced, _ = s2.Digests()
	if _, ok := referenced[info.SHA256]; !ok {
		t.Fatal("the blob is not referenced after the retry")
	}
}

// encoding/json compacts a RawMessage on write; an identical manifest that is
// pretty-printed must still be recognised as the same one.
func TestRepublishWithPrettyManifestIsIdempotent(t *testing.T) {
	s := open(t)
	in := modInput("feed", "1.0.0", "x", StatePending)
	in.Version.Manifest = []byte("{\n  \"name\": \"feed\",\n  \"itemType\": \"service\"\n}\n")
	mustPublish(t, s, in)
	r := mustPublish(t, s, in)
	if r.VersionCreated || r.FileCreated {
		t.Fatalf("identical re-publish was not a no-op: %+v", r)
	}
	other := in
	other.Version.Manifest = []byte(`{"name":"feed","itemType":"logic"}`)
	if _, err := s.Publish(other); !errors.Is(err, ErrConflict) {
		t.Fatalf("a different manifest must still conflict: %v", err)
	}
	// A manifest mentioning <angle brackets> (escaped on write) is stable too.
	html := in
	html.Version.Name = "angle"
	html.Version.Manifest = []byte(`{"description": "logics/<name>/main.lua & more"}`)
	mustPublish(t, s, html)
	if r := mustPublish(t, s, html); r.VersionCreated || r.FileCreated {
		t.Fatalf("manifest with <>& re-published as new: %+v", r)
	}
	// Whitespace-only differences are not differences.
	reflowed := in
	reflowed.Version.Manifest = []byte(`{"name":"feed","itemType":"service"}`)
	if r := mustPublish(t, s, reflowed); r.VersionCreated {
		t.Fatalf("whitespace-only change treated as new: %+v", r)
	}
}

// A node manifest's data_format is part of the signed descriptor; modules have
// none, so their descriptor is unchanged.
func TestDescriptorCarriesDataFormat(t *testing.T) {
	v := Version{Name: "quantbook-node", Kind: "node", Version: "1.0.0", Channel: "stable", Protocol: "1.1",
		Manifest: []byte(`{"itemType":"node","data_format":4}`)}
	f := File{Target: "linux-amd64", SHA256: "ab", Size: 3}
	if got := string(Descriptor(v, f)); !strings.HasSuffix(got, `"protocol":"1.1","data_format":4}`) {
		t.Fatalf("descriptor = %s", got)
	}
	for _, m := range []string{`{"itemType":"node"}`, `{"data_format":0}`, `{"data_format":-2}`, `not json`} {
		v.Manifest = []byte(m)
		if got := string(Descriptor(v, f)); strings.Contains(got, "data_format") {
			t.Errorf("manifest %s: descriptor = %s", m, got)
		}
	}
}

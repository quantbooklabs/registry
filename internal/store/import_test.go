package store

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func sampleRecord() Version {
	t0 := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	return Version{
		Name: "feed", Kind: "service", Version: "1.0.0", State: StateApproved, Channel: "stable", Protocol: "1.1",
		Publisher: "0xabc", Note: "first", Manifest: manifest("feed", "1.0.0", "s"),
		CreatedAt: t0, UpdatedAt: t1, Reviewer: "bob", ReviewedAt: &t1, ReviewNote: "ok",
		Files: []File{{Target: "any", Filename: "feed-1.0.0.zip", SHA256: digest("zip"), Size: 3, Downloads: 42, CreatedAt: t0}},
	}
}

func TestImportPreservesEverything(t *testing.T) {
	s := open(t)
	rec := sampleRecord()
	res, err := s.ImportVersion(rec, "migrate")
	if err != nil || !res.Created || !res.Changed {
		t.Fatalf("%+v %v", res, err)
	}
	v, err := s.GetVersion("feed", "1.0.0", false)
	if err != nil {
		t.Fatal(err)
	}
	if v.State != StateApproved || v.Publisher != "0xabc" || !v.CreatedAt.Equal(rec.CreatedAt) || !v.UpdatedAt.Equal(rec.UpdatedAt) ||
		v.Reviewer != "bob" || v.ReviewNote != "ok" || v.ReviewedAt == nil || v.Downloads != 42 || v.Files[0].Downloads != 42 || !v.Files[0].CreatedAt.Equal(rec.CreatedAt) {
		t.Fatalf("imported record = %+v", v)
	}
	if p, _ := s.GetPackage("feed", false); !p.UpdatedAt.Equal(rec.UpdatedAt) || p.Downloads != 42 {
		t.Fatalf("package = %+v", p)
	}
	// It is a normal, installable version afterwards.
	if l, err := s.Latest("feed", "stable"); err != nil || l.Version != "1.0.0" {
		t.Fatalf("latest = %+v %v", l, err)
	}
	if chg, _, _ := s.Changes(0, 0); len(chg) != 1 || chg[0].Op != OpImport || chg[0].Actor != "migrate" {
		t.Fatalf("changes = %+v", chg)
	}
}

func TestImportIsIdempotentAndQuiet(t *testing.T) {
	s := open(t)
	rec := sampleRecord()
	s.ImportVersion(rec, "x")
	res, err := s.ImportVersion(rec, "x")
	if err != nil || res.Changed || res.Created {
		t.Fatalf("repeat import: %+v %v", res, err)
	}
	if _, head, _ := s.Changes(0, 0); head != 1 {
		t.Fatalf("a no-op import wrote to the change feed (head %d)", head)
	}
}

func TestImportPropagatesMutableState(t *testing.T) {
	s := open(t)
	rec := sampleRecord()
	s.ImportVersion(rec, "x")

	later := rec.UpdatedAt.Add(time.Hour)
	rec.State, rec.YankReason, rec.YankedAt, rec.UpdatedAt = StateYanked, "bad", &later, later
	rec.Files[0].Downloads = 50
	rec.Files[0].Signature = "sig"
	res, err := s.ImportVersion(rec, "x")
	if err != nil || !res.Changed || res.Created {
		t.Fatalf("%+v %v", res, err)
	}
	v, _ := s.GetVersion("feed", "1.0.0", false)
	if v.State != StateYanked || v.YankReason != "bad" || v.Downloads != 50 || v.Files[0].Signature != "sig" {
		t.Fatalf("after re-import: %+v", v)
	}
	// Imported records continue the normal lifecycle.
	if _, err := s.Transition("feed", "1.0.0", StateApproved, "bob", ""); err != nil {
		t.Fatalf("unyank after import: %v", err)
	}
	// A record without a signature does not erase an existing one.
	rec.Files[0].Signature = ""
	rec.State, rec.YankReason, rec.YankedAt = StateApproved, "", nil
	s.ImportVersion(rec, "x")
	if v, _ := s.GetVersion("feed", "1.0.0", false); v.Files[0].Signature != "sig" {
		t.Fatalf("signature lost: %+v", v.Files[0])
	}
}

func TestImportKeepsImmutability(t *testing.T) {
	s := open(t)
	s.ImportVersion(sampleRecord(), "x")

	changed := sampleRecord()
	changed.Files[0].SHA256 = digest("other")
	if _, err := s.ImportVersion(changed, "x"); !errors.Is(err, ErrConflict) {
		t.Fatalf("different bytes: %v", err)
	}
	changed = sampleRecord()
	changed.Manifest = manifest("feed", "1.0.0", "a different summary")
	if _, err := s.ImportVersion(changed, "x"); !errors.Is(err, ErrConflict) {
		t.Fatalf("different manifest: %v", err)
	}
	changed = sampleRecord()
	changed.Channel = "beta"
	if _, err := s.ImportVersion(changed, "x"); !errors.Is(err, ErrConflict) {
		t.Fatalf("different channel: %v", err)
	}
	changed = sampleRecord()
	changed.Files[0].Signature = "a"
	s.ImportVersion(changed, "x")
	changed.Files[0].Signature = "b"
	if _, err := s.ImportVersion(changed, "x"); !errors.Is(err, ErrConflict) {
		t.Fatalf("different signature: %v", err)
	}
	// Kind mismatch with an existing package.
	n := sampleRecord()
	n.Kind, n.Version = "logic", "2.0.0"
	if _, err := s.ImportVersion(n, "x"); !errors.Is(err, ErrConflict) {
		t.Fatalf("kind change: %v", err)
	}
	// Files may be added.
	more := sampleRecord()
	more.Kind = "service"
	more.Files = append(more.Files, File{Target: "linux-arm64", Filename: "f", SHA256: digest("arm"), Size: 3})
	if _, err := s.ImportVersion(more, "x"); err == nil {
		t.Fatal("a service version cannot gain a platform file")
	}
}

func TestImportAddsNodeFiles(t *testing.T) {
	s := open(t)
	rec := Version{Name: "quantbook-node", Kind: "node", Version: "1.0.0", State: StateApproved, Channel: "stable", Protocol: "1.1",
		Manifest: []byte(`{"name":"Quantbook Node","itemType":"node","version":"1.0.0","protocol":"1.1","summary":"s","description":"d"}`),
		Files:    []File{{Target: "linux-amd64", Filename: "a", SHA256: digest("a"), Size: 1}}}
	s.ImportVersion(rec, "x")
	rec.Files = append(rec.Files, File{Target: "linux-arm64", Filename: "b", SHA256: digest("b"), Size: 1})
	if res, err := s.ImportVersion(rec, "x"); err != nil || !res.Changed || res.Created {
		t.Fatalf("%+v %v", res, err)
	}
	if v, _ := s.GetVersion("quantbook-node", "1.0.0", false); len(v.Files) != 2 {
		t.Fatalf("files = %+v", v.Files)
	}
}

func TestImportValidatesInput(t *testing.T) {
	s := open(t)
	bad := map[string]func(*Version){
		"traversal name": func(v *Version) { v.Name = "../x" },
		"bad version":    func(v *Version) { v.Version = "1" },
		"bad kind":       func(v *Version) { v.Kind = "plugin" },
		"bad state":      func(v *Version) { v.State = "approved-ish" },
		"bad channel":    func(v *Version) { v.Channel = "nightly" },
		"bad protocol":   func(v *Version) { v.Protocol = "x" },
		"bad manifest":   func(v *Version) { v.Manifest = []byte("{") },
		"bad digest":     func(v *Version) { v.Files[0].SHA256 = "../../x" },
		"bad target":     func(v *Version) { v.Files[0].Target = "../any" },
		"bad filename":   func(v *Version) { v.Files[0].Filename = "../x.zip" },
		"duplicate file": func(v *Version) { v.Files = append(v.Files, v.Files[0]) },
	}
	for name, mut := range bad {
		rec := sampleRecord()
		mut(&rec)
		if _, err := s.ImportVersion(rec, "x"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if chg, _, _ := s.Changes(0, 0); len(chg) != 0 {
		t.Fatalf("rejected imports wrote %d changes", len(chg))
	}
	if _, err := s.ImportVersion(Version{}, "x"); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("empty record: %v", err)
	}
}

func TestCopyCursor(t *testing.T) {
	s := open(t)
	if c, err := s.GetCursor("https://a.example"); err != nil || c.Seq != 0 {
		t.Fatalf("%+v %v", c, err)
	}
	s.SetCursor("https://a.example", 7)
	s.SetCursor("https://b.example", 3)
	if c, _ := s.GetCursor("https://a.example"); c.Seq != 7 || c.URL != "https://a.example" || c.UpdatedAt.IsZero() {
		t.Fatalf("a = %+v", c)
	}
	if c, _ := s.GetCursor("https://b.example"); c.Seq != 3 {
		t.Fatalf("b = %+v", c)
	}
}

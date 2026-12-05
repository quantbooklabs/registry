package backup_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/quantbooklabs/registry/internal/backup"
	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/store"
)

type reg struct {
	dir string
	St  *store.Store
	Bs  *blob.Store
}

func newReg(t *testing.T) *reg {
	t.Helper()
	dir := t.TempDir()
	bs, err := blob.Open(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "meta"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &reg{dir, st, bs}
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// put stores content as a blob and publishes it as a module version.
func (r *reg) put(t *testing.T, name, version, content, state string) {
	t.Helper()
	info, err := r.Bs.Put(strings.NewReader(content), blob.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	m := fmt.Sprintf(`{"name":%q,"itemType":"service","category":"c","version":%q,"protocol":"1.1","summary":"s <x> & y","description":"d"}`, name, version)
	_, err = r.St.Publish(store.PublishInput{
		Version: store.VersionSpec{Name: name, Kind: "service", Version: version, Channel: "stable", Protocol: "1.1", Publisher: "alice", Note: "n", Manifest: []byte(m)},
		File:    &store.FileSpec{Target: "any", Filename: name + "-" + version + ".zip", SHA256: info.SHA256, Size: info.Size},
		State:   state, Actor: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (r *reg) putNode(t *testing.T, version string, files map[string]string) {
	t.Helper()
	m := fmt.Sprintf(`{"name":"Quantbook Node","itemType":"node","version":%q,"protocol":"1.1","summary":"s","description":"d"}`, version)
	spec := store.VersionSpec{Name: "quantbook-node", Kind: "node", Version: version, Channel: "beta", Protocol: "1.1", Manifest: []byte(m)}
	if _, err := r.St.Publish(store.PublishInput{Version: spec, State: store.StatePending, Actor: "ci"}); err != nil {
		t.Fatal(err)
	}
	for key, content := range files {
		target, variant, _ := strings.Cut(key, "@")
		info, _ := r.Bs.Put(strings.NewReader(content), blob.PutOptions{})
		if _, err := r.St.Publish(store.PublishInput{Version: spec, File: &store.FileSpec{Target: target, Variant: variant, Filename: "f-" + key, SHA256: info.SHA256, Size: info.Size}, State: store.StatePending, Actor: "ci"}); err != nil {
			t.Fatal(err)
		}
	}
}

// populate builds a registry with every kind of record the snapshot must carry.
func populate(t *testing.T, r *reg) (token string) {
	t.Helper()
	r.put(t, "feed", "1.0.0", "feed-one", store.StateApproved)
	r.put(t, "feed", "1.1.0", "feed-two", store.StatePending)
	r.put(t, "lua", "0.1.0", "lua-bin", store.StatePending)
	r.St.Transition("lua", "0.1.0", store.StateApproved, "bob", "good")
	r.St.Transition("lua", "0.1.0", store.StateYanked, "bob", "bad key")
	r.putNode(t, "0.16.0", map[string]string{"linux-amd64": "node-amd", "linux-arm64": "node-arm", "linux-arm64@commercial": "node-arm-c"})
	r.St.Transition("quantbook-node", "0.16.0", store.StateApproved, "bob", "")
	r.St.SetSignature("quantbook-node", "0.16.0", "linux-arm64", "c2ln", "ci")
	for i := 0; i < 5; i++ {
		r.St.IncDownload("feed", "1.0.0", "any")
	}
	r.St.IncDownload("quantbook-node", "0.16.0", "linux-arm64")
	_, secret, err := r.St.CreateToken(store.TokenSpec{Name: "ci", Scopes: []string{"publish"}}, "root")
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

// dump renders every package, version, file and counter of a registry.
func dump(t *testing.T, st *store.Store) map[string]any {
	t.Helper()
	rows, _, err := st.ListPackages(store.ListOptions{All: true})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	for _, row := range rows {
		p, err := st.GetPackage(row.Name, true)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(p)
		var v any
		json.Unmarshal(b, &v)
		out[row.Name] = v
	}
	ch, head, _ := st.Changes(0, 0)
	out["_changes"], out["_head"] = ch, head
	aud, _ := st.Audit(1000)
	out["_audit"] = aud
	return out
}

func snapshot(t *testing.T, r *reg) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := backup.Snapshot(r.St, r.Bs, &buf, "test"); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestSnapshotRestoreIsByteIdentical(t *testing.T) {
	src := newReg(t)
	secret := populate(t, src)
	// An unreferenced blob and a doomed upload's leftovers are tolerated.
	src.Bs.Put(strings.NewReader("orphan"), blob.PutOptions{})
	snap := snapshot(t, src)

	dest := filepath.Join(t.TempDir(), "restored")
	stats, err := backup.Restore(bytes.NewReader(snap), dest)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Blobs != 7 || stats.MetaBytes == 0 {
		t.Fatalf("stats = %+v", stats)
	}
	bs, _ := blob.Open(filepath.Join(dest, "blobs"))
	st, err := store.Open(filepath.Join(dest, "meta"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Metadata: every record, counter, review/yank detail, signature, the change
	// feed and the audit log.
	if a, b := dump(t, src.St), dump(t, st); !reflect.DeepEqual(a, b) {
		ja, _ := json.MarshalIndent(a, "", " ")
		jb, _ := json.MarshalIndent(b, "", " ")
		t.Fatalf("metadata differs after restore:\n--- source\n%s\n--- restored\n%s", ja, jb)
	}
	// Blobs: byte for byte.
	count := 0
	src.Bs.Walk(func(d string, size int64) error {
		count++
		a, _ := src.Bs.Open(d)
		b, err := bs.Open(d)
		if err != nil {
			t.Errorf("blob %s missing after restore", d)
			return nil
		}
		ab, _ := io.ReadAll(a)
		bb, _ := io.ReadAll(b)
		a.Close()
		b.Close()
		if !bytes.Equal(ab, bb) {
			t.Errorf("blob %s differs", d)
		}
		return nil
	})
	if count != 7 {
		t.Fatalf("source had %d blobs", count)
	}
	// Tokens survive, and sequence numbers continue where they left off.
	if _, err := st.LookupToken(secret); err != nil {
		t.Fatalf("token lost in restore: %v", err)
	}
	_, head, _ := st.Changes(0, 1)
	r2 := &reg{dest, st, bs}
	r2.put(t, "later", "1.0.0", "later", store.StateApproved)
	if _, head2, _ := st.Changes(0, 1); head2 != head+1 {
		t.Fatalf("sequence after restore: %d -> %d", head, head2)
	}
	rep, err := backup.Verify(st, bs)
	if err != nil || !rep.OK {
		t.Fatalf("verify after restore: %+v %v", rep, err)
	}
}

func TestRestoreRefusesANonEmptyDirectory(t *testing.T) {
	src := newReg(t)
	populate(t, src)
	snap := snapshot(t, src)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "precious"), []byte("keep me"), 0o644)
	if _, err := backup.Restore(bytes.NewReader(snap), dir); !errors.Is(err, backup.ErrNotEmpty) {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "precious")); string(b) != "keep me" {
		t.Fatal("restore touched a non-empty directory")
	}
	// An existing but empty directory is fine.
	if _, err := backup.Restore(bytes.NewReader(snap), t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreRejectsDamagedSnapshots(t *testing.T) {
	src := newReg(t)
	populate(t, src)
	snap := snapshot(t, src)

	flipped := append([]byte(nil), snap...)
	i := bytes.Index(flipped, []byte("node-arm-c"))
	if i < 0 {
		t.Fatal("test setup: blob content not found in the tar")
	}
	flipped[i] ^= 0xff
	cases := map[string][]byte{
		"a corrupted blob": flipped,
		"a truncated tar":  snap[:len(snap)/2],
		"garbage":          []byte("this is not a tar"),
		"an empty input":   nil,
		"metadata cut off": snap[:2048],
	}
	for name, data := range cases {
		dir := filepath.Join(t.TempDir(), "r")
		if _, err := backup.Restore(bytes.NewReader(data), dir); err == nil {
			t.Errorf("%s restored without error", name)
		}
		if _, err := os.Stat(dir); err == nil {
			t.Errorf("%s left %s behind", name, dir)
		}
	}
	// A pre-existing empty directory is emptied again, not removed.
	dir := t.TempDir()
	if _, err := backup.Restore(bytes.NewReader(flipped), dir); err == nil {
		t.Fatal("corrupt blob accepted")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("failed restore left %v", ents)
	}
}

func TestSnapshotOfAnEmptyRegistry(t *testing.T) {
	src := newReg(t)
	snap := snapshot(t, src)
	dir := filepath.Join(t.TempDir(), "r")
	if _, err := backup.Restore(bytes.NewReader(snap), dir); err != nil {
		t.Fatal(err)
	}
}

// ---- verify ----

func TestVerifyReportsCorruptAndMissingBlobs(t *testing.T) {
	r := newReg(t)
	r.put(t, "feed", "1.0.0", "feed-one", store.StateApproved)
	r.put(t, "lua", "0.1.0", "lua-bin", store.StateApproved)
	r.put(t, "news", "0.1.0", "news-bin", store.StateApproved)
	r.Bs.Put(strings.NewReader("orphan"), blob.PutOptions{})

	rep, err := backup.Verify(r.St, r.Bs)
	if err != nil || !rep.OK || rep.BlobsChecked != 4 || rep.FilesChecked != 3 || rep.Orphans != 1 || len(rep.Problems) != 0 {
		t.Fatalf("clean registry: %+v %v", rep, err)
	}

	// Corrupt one blob in place (same size), delete another.
	p, _ := r.Bs.Path(sum("feed-one"))
	os.WriteFile(p, []byte("feed-ONE"), 0o644)
	p2, _ := r.Bs.Path(sum("lua-bin"))
	os.Remove(p2)

	rep, err = backup.Verify(r.St, r.Bs)
	if err != nil || rep.OK || len(rep.Problems) != 2 {
		t.Fatalf("damaged registry: %+v %v", rep, err)
	}
	byKind := map[string]backup.Problem{}
	for _, pr := range rep.Problems {
		byKind[pr.Kind] = pr
	}
	if c := byKind["corrupt"]; c.Digest != sum("feed-one") || len(c.Files) != 1 || c.Files[0] != "feed 1.0.0 any" {
		t.Fatalf("corrupt = %+v", c)
	}
	if m := byKind["missing"]; m.Digest != sum("lua-bin") || m.Files[0] != "lua 0.1.0 any" {
		t.Fatalf("missing = %+v", m)
	}

	// An unreferenced blob that is corrupt is reported too.
	op, _ := r.Bs.Path(sum("orphan"))
	os.WriteFile(op, []byte("0rphan"), 0o644)
	rep, _ = backup.Verify(r.St, r.Bs)
	if len(rep.Problems) != 3 {
		t.Fatalf("orphan corruption not reported: %+v", rep.Problems)
	}
}

// ---- gc ----

func TestGCRemovesOnlyUnreferencedBlobs(t *testing.T) {
	r := newReg(t)
	populate(t, r)
	r.Bs.Put(strings.NewReader("orphan-1"), blob.PutOptions{})
	r.Bs.Put(strings.NewReader("orphan-2"), blob.PutOptions{})
	// Even yanked and rejected versions keep their bytes.
	r.St.Transition("feed", "1.1.0", store.StateRejected, "bob", "")

	before := map[string]bool{}
	r.Bs.Walk(func(d string, _ int64) error { before[d] = true; return nil })

	dry, err := backup.GC(r.St, r.Bs, backup.GCOptions{DryRun: true})
	if err != nil || dry.Removed != 2 || !dry.DryRun {
		t.Fatalf("dry run: %+v %v", dry, err)
	}
	if !r.Bs.Has(sum("orphan-1")) {
		t.Fatal("a dry run removed a blob")
	}

	rep, err := backup.GC(r.St, r.Bs, backup.GCOptions{})
	if err != nil || rep.Removed != 2 || rep.BytesFreed != int64(len("orphan-1")+len("orphan-2")) {
		t.Fatalf("gc: %+v %v", rep, err)
	}
	refs, _ := r.St.Digests()
	for d := range before {
		_, referenced := refs[d]
		if referenced && !r.Bs.Has(d) {
			t.Fatalf("gc removed referenced blob %s", d)
		}
		if !referenced && r.Bs.Has(d) {
			t.Fatalf("gc kept unreferenced blob %s", d)
		}
	}
	if v, rep := backup.Verify(r.St, r.Bs); v.OK != true || rep != nil {
		t.Fatalf("registry not intact after gc: %+v", v)
	}
	again, _ := backup.GC(r.St, r.Bs, backup.GCOptions{})
	if again.Removed != 0 {
		t.Fatalf("second gc removed %d", again.Removed)
	}
}

func TestGCKeepsYoungBlobs(t *testing.T) {
	r := newReg(t)
	r.Bs.Put(strings.NewReader("fresh"), blob.PutOptions{})
	old := sum("stale")
	r.Bs.Put(strings.NewReader("stale"), blob.PutOptions{})
	p, _ := r.Bs.Path(old)
	past := time.Now().Add(-3 * time.Hour)
	os.Chtimes(p, past, past)

	rep, _ := backup.GC(r.St, r.Bs, backup.GCOptions{MinAge: time.Hour})
	if rep.Removed != 1 || rep.KeptYoung != 1 || r.Bs.Has(old) || !r.Bs.Has(sum("fresh")) {
		t.Fatalf("gc with a grace period: %+v", rep)
	}
}

// An upload that dedupes onto an old unreferenced blob (a retry after a
// failed publish) refreshes it, so a concurrent gc cannot take it.
func TestUploadRefreshesAnOldOrphan(t *testing.T) {
	r := newReg(t)
	r.Bs.Put(strings.NewReader("retry-me"), blob.PutOptions{})
	p, _ := r.Bs.Path(sum("retry-me"))
	past := time.Now().Add(-5 * time.Hour)
	os.Chtimes(p, past, past)
	if info, _ := r.Bs.Put(strings.NewReader("retry-me"), blob.PutOptions{}); !info.Existed {
		t.Fatal("expected a dedupe")
	}
	rep, _ := backup.GC(r.St, r.Bs, backup.GCOptions{MinAge: time.Hour})
	if rep.Removed != 0 || !r.Bs.Has(sum("retry-me")) {
		t.Fatalf("gc took a freshly re-uploaded blob: %+v", rep)
	}
}

func TestTargets(t *testing.T) {
	ok := []string{"file:///var/backups/r-{ts}.tar", "https://bucket.example.org/x.tar?sig=abc", "http://127.0.0.1:9000/x", "http://localhost/x"}
	bad := []string{"", "ftp://x/y", "file://remote/x", "file:///", "file:///a/../b", "file://relative", "http://example.org/x", "https://", "s3://bucket/x", "/plain/path"}
	for _, u := range ok {
		if _, err := backup.ValidateTarget(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range bad {
		if _, err := backup.ValidateTarget(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	if got := backup.ExpandTarget("file:///b/r-{ts}.tar", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)); got != "file:///b/r-20260102T030405Z.tar" {
		t.Errorf("ExpandTarget = %s", got)
	}
}

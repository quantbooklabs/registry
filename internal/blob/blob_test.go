package blob

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func open(t *testing.T) (*Store, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "blobs")
	s, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	return s, root
}

func TestPutOpenRoundTrip(t *testing.T) {
	s, root := open(t)
	data := []byte("hello registry")
	info, err := s.Put(bytes.NewReader(data), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if info.SHA256 != sum(data) || info.Size != int64(len(data)) || info.Existed {
		t.Fatalf("info = %+v", info)
	}
	f, err := s.Open(info.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(f)
	f.Close()
	if !bytes.Equal(got, data) {
		t.Fatal("content differs")
	}
	want := filepath.Join(root, "sha256", info.SHA256[:2], info.SHA256)
	if p, _ := s.Path(info.SHA256); p != want {
		t.Fatalf("Path = %s, want %s", p, want)
	}
	if tmp, _ := s.TmpFiles(); len(tmp) != 0 {
		t.Fatalf("temp files left behind: %v", tmp)
	}
}

func TestDedupe(t *testing.T) {
	s, _ := open(t)
	a, _ := s.Put(strings.NewReader("same"), PutOptions{})
	b, err := s.Put(strings.NewReader("same"), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if a.SHA256 != b.SHA256 || a.Existed || !b.Existed {
		t.Fatalf("a=%+v b=%+v", a, b)
	}
	n := 0
	s.Walk(func(string, int64) error { n++; return nil })
	if n != 1 {
		t.Fatalf("stored %d blobs for identical bytes", n)
	}
}

func TestSizeCap(t *testing.T) {
	s, _ := open(t)
	if _, err := s.Put(strings.NewReader(strings.Repeat("x", 100)), PutOptions{MaxBytes: 99}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	if _, err := s.Put(strings.NewReader(strings.Repeat("x", 99)), PutOptions{MaxBytes: 99}); err != nil {
		t.Fatalf("exactly at the cap must pass: %v", err)
	}
	// An honest Content-Length over the cap is refused before reading a byte.
	r := &countingReader{r: strings.NewReader("x")}
	if _, err := s.Put(r, PutOptions{MaxBytes: 10, SizeHint: 11}); !errors.Is(err, ErrTooLarge) || r.n != 0 {
		t.Fatalf("hint over cap: err=%v read=%d", err, r.n)
	}
	if tmp, _ := s.TmpFiles(); len(tmp) != 0 {
		t.Fatalf("failed uploads left temp files: %v", tmp)
	}
	if n := countBlobs(s); n != 1 {
		t.Fatalf("%d blobs stored, want only the one that fit", n)
	}
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) { n, err := c.r.Read(p); c.n += n; return n, err }

func countBlobs(s *Store) int {
	n := 0
	s.Walk(func(string, int64) error { n++; return nil })
	return n
}

func TestChecksum(t *testing.T) {
	s, _ := open(t)
	data := []byte("payload")
	if _, err := s.Put(bytes.NewReader(data), PutOptions{ExpectSHA256: strings.Repeat("0", 64)}); !errors.Is(err, ErrChecksum) {
		t.Fatalf("want ErrChecksum, got %v", err)
	}
	if countBlobs(s) != 0 {
		t.Fatal("a checksum failure must not commit the blob")
	}
	if _, err := s.Put(bytes.NewReader(data), PutOptions{ExpectSHA256: strings.ToUpper(sum(data))}); err != nil {
		t.Fatalf("upper-case expected digest should be accepted: %v", err)
	}
	if _, err := s.Put(bytes.NewReader(data), PutOptions{ExpectSHA256: "nope"}); !errors.Is(err, ErrBadDigest) {
		t.Fatalf("want ErrBadDigest, got %v", err)
	}
}

type failingReader struct{ n int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n > 0 {
		f.n--
		return copy(p, "abc"), nil
	}
	return 0, errors.New("connection reset")
}

func TestInterruptedUploadLeavesNothing(t *testing.T) {
	s, _ := open(t)
	if _, err := s.Put(&failingReader{n: 3}, PutOptions{}); err == nil {
		t.Fatal("expected the read error")
	}
	if tmp, _ := s.TmpFiles(); len(tmp) != 0 || countBlobs(s) != 0 {
		t.Fatalf("interrupted upload left tmp=%v blobs=%d", tmp, countBlobs(s))
	}
}

func TestOpenSweepsStaleTemp(t *testing.T) {
	s, root := open(t)
	stale := filepath.Join(root, "tmp", "put-crashed")
	os.WriteFile(stale, []byte("half"), 0o644)
	if tmp, _ := s.TmpFiles(); len(tmp) != 1 {
		t.Fatal("setup")
	}
	s2, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if tmp, _ := s2.TmpFiles(); len(tmp) != 0 {
		t.Fatalf("stale temp not swept: %v", tmp)
	}
}

func TestNotFoundDeleteHasStat(t *testing.T) {
	s, _ := open(t)
	d := sum([]byte("nope"))
	if _, err := s.Open(d); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.Stat(d); !errors.Is(err, ErrNotFound) || s.Has(d) {
		t.Fatalf("Stat/Has")
	}
	if err := s.Delete(d); err != nil {
		t.Fatalf("deleting a missing blob must not fail: %v", err)
	}
	info, _ := s.Put(strings.NewReader("x"), PutOptions{})
	if sz, err := s.Stat(info.SHA256); err != nil || sz != 1 {
		t.Fatalf("Stat = %d, %v", sz, err)
	}
	if err := s.Delete(info.SHA256); err != nil || s.Has(info.SHA256) {
		t.Fatalf("Delete: %v", err)
	}
}

func TestPathSafety(t *testing.T) {
	s, root := open(t)
	parent := filepath.Dir(root)
	bad := []string{"", "../../etc/passwd", "..", strings.Repeat("a", 63), strings.Repeat("A", 64), strings.Repeat("g", 64),
		"../" + strings.Repeat("a", 61), strings.Repeat("a", 64) + "/../x", "/" + strings.Repeat("a", 63)}
	for _, d := range bad {
		if _, err := s.Path(d); !errors.Is(err, ErrBadDigest) {
			t.Errorf("Path(%q) = %v", d, err)
		}
		if _, err := s.Open(d); !errors.Is(err, ErrBadDigest) {
			t.Errorf("Open(%q) = %v", d, err)
		}
		if err := s.Delete(d); !errors.Is(err, ErrBadDigest) {
			t.Errorf("Delete(%q) = %v", d, err)
		}
		if _, err := s.Put(strings.NewReader("x"), PutOptions{ExpectSHA256: d}); err == nil && d != "" {
			t.Errorf("Put with expect %q accepted", d)
		}
	}
	// Nothing was created outside the blob root.
	ents, _ := os.ReadDir(parent)
	if len(ents) != 1 || ents[0].Name() != "blobs" {
		t.Fatalf("unexpected entries beside the root: %v", ents)
	}
}

func TestFreeSpaceFloor(t *testing.T) {
	s, _ := open(t)
	s.MinFree = 1000
	s.freeFn = func(string) (int64, error) { return 1500, nil }
	if _, err := s.Put(strings.NewReader("small"), PutOptions{SizeHint: 400}); err != nil {
		t.Fatalf("500 left above the floor must be accepted: %v", err)
	}
	if _, err := s.Put(strings.NewReader("big"), PutOptions{SizeHint: 600}); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("want ErrNoSpace, got %v", err)
	}
	s.freeFn = func(string) (int64, error) { return 900, nil }
	if _, err := s.Put(strings.NewReader("x"), PutOptions{}); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("below the floor with no hint: %v", err)
	}
	s.MinFree = 0
	if _, err := s.Put(strings.NewReader("x"), PutOptions{}); err != nil {
		t.Fatalf("floor disabled: %v", err)
	}
	// The real statfs works on this platform.
	if _, err := freeBytes(t.TempDir()); err != nil {
		t.Skipf("statfs unavailable: %v", err)
	}
}

func TestConcurrentIdenticalPuts(t *testing.T) {
	s, _ := open(t)
	data := bytes.Repeat([]byte("z"), 1<<20)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if info, err := s.Put(bytes.NewReader(data), PutOptions{}); err != nil || info.SHA256 != sum(data) {
				t.Errorf("put: %v %+v", err, info)
			}
		}()
	}
	wg.Wait()
	if countBlobs(s) != 1 {
		t.Fatalf("%d blobs", countBlobs(s))
	}
	if tmp, _ := s.TmpFiles(); len(tmp) != 0 {
		t.Fatalf("temp files left: %v", tmp)
	}
}

func TestWalkSkipsForeignFiles(t *testing.T) {
	s, root := open(t)
	s.Put(strings.NewReader("a"), PutOptions{})
	os.MkdirAll(filepath.Join(root, "sha256", "zz"), 0o755)
	os.WriteFile(filepath.Join(root, "sha256", "zz", "README"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(root, "sha256", "stray"), []byte("x"), 0o644)
	if n := countBlobs(s); n != 1 {
		t.Fatalf("Walk saw %d entries", n)
	}
}

func TestValidateHook(t *testing.T) {
	s, _ := open(t)
	boom := errors.New("not a zip")
	var sawSize int64
	_, err := s.Put(strings.NewReader("garbage"), PutOptions{Validate: func(f *os.File, size int64, sha string) error {
		sawSize = size
		b := make([]byte, size)
		if _, rerr := f.ReadAt(b, 0); rerr != nil || string(b) != "garbage" {
			t.Errorf("validator must be able to read the received bytes: %v %q", rerr, b)
		}
		return boom
	}})
	var rej *RejectedError
	if !errors.As(err, &rej) || !errors.Is(err, boom) || sawSize != 7 {
		t.Fatalf("err = %v size=%d", err, sawSize)
	}
	if countBlobs(s) != 0 {
		t.Fatal("a rejected upload must not be stored")
	}
	if tmp, _ := s.TmpFiles(); len(tmp) != 0 {
		t.Fatalf("temp left: %v", tmp)
	}
	// Validation also runs when the bytes are already stored (dedupe must not
	// bypass a kind-specific check).
	s.Put(strings.NewReader("garbage"), PutOptions{})
	if _, err := s.Put(strings.NewReader("garbage"), PutOptions{Validate: func(*os.File, int64, string) error { return boom }}); !errors.Is(err, boom) {
		t.Fatalf("validator skipped for an existing blob: %v", err)
	}
}

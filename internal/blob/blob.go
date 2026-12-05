// Package blob is the registry's content-addressed file store.
//
// A blob lives at <root>/sha256/<aa>/<hex> where hex is the lower-case SHA-256
// of its bytes and aa its first two characters. Uploads are streamed to a
// temporary file under <root>/tmp while being hashed, fsynced, and renamed into
// place, so memory use is independent of blob size and a reader never sees a
// partial blob. Identical bytes are stored once. Paths are built only from
// validated digests: nothing a client sends can name a location outside root.
package blob

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Errors returned by the store; use errors.Is.
var (
	ErrNotFound  = errors.New("blob not found")
	ErrTooLarge  = errors.New("blob exceeds the size limit")
	ErrChecksum  = errors.New("blob checksum mismatch")
	ErrBadDigest = errors.New("malformed digest")
	ErrNoSpace   = errors.New("not enough free disk space")
)

var digestRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidDigest reports whether s is a lower-case hex SHA-256.
func ValidDigest(s string) bool { return digestRe.MatchString(s) }

// Store is a content-addressed blob directory.
type Store struct {
	root string
	// MinFree is the free-space floor in bytes: a Put is refused (ErrNoSpace)
	// when accepting it would leave less than this free on the volume.
	MinFree int64

	freeFn func(dir string) (int64, error) // replaced in tests
}

// Open prepares root (creating it) and removes temporary files left behind by
// an interrupted upload. It must be called before the registry accepts
// traffic; a single process owns the directory.
func Open(root string) (*Store, error) {
	s := &Store{root: root, freeFn: freeBytes}
	for _, d := range []string{s.blobDir(), s.tmpDir()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	if err := s.sweepTmp(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) blobDir() string { return filepath.Join(s.root, "sha256") }
func (s *Store) tmpDir() string  { return filepath.Join(s.root, "tmp") }

// Path returns the file path of the blob with this digest.
func (s *Store) Path(digest string) (string, error) {
	if !ValidDigest(digest) {
		return "", ErrBadDigest
	}
	return filepath.Join(s.blobDir(), digest[:2], digest), nil
}

func (s *Store) sweepTmp() error {
	ents, err := os.ReadDir(s.tmpDir())
	if err != nil {
		return err
	}
	for _, e := range ents {
		if err := os.RemoveAll(filepath.Join(s.tmpDir(), e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// PutOptions tunes Put.
type PutOptions struct {
	// MaxBytes caps the streamed size (0 = unlimited). Exceeding it fails with
	// ErrTooLarge before anything is committed.
	MaxBytes int64
	// ExpectSHA256, when set, must equal the computed digest or the upload
	// fails with ErrChecksum before commit.
	ExpectSHA256 string
	// Validate, when set, inspects the fully received bytes before anything is
	// committed (f is the temporary file, which it must only read; sha256 is the computed digest). An error
	// aborts the upload with a *RejectedError and nothing is stored.
	Validate func(f *os.File, size int64, sha256 string) error
	// SizeHint is the declared length (e.g. Content-Length), used only for the
	// free-space check. 0 = unknown.
	SizeHint int64
}

// RejectedError is returned by Put when PutOptions.Validate refused the
// bytes. It unwraps to the validator's own error.
type RejectedError struct{ Err error }

func (e *RejectedError) Error() string { return e.Err.Error() }
func (e *RejectedError) Unwrap() error { return e.Err }

// Info describes a stored blob.
type Info struct {
	SHA256 string
	Size   int64
	// Existed is true when identical bytes were already stored (the upload was
	// a dedupe, nothing new was written).
	Existed bool
}

// Put streams r into the store.
func (s *Store) Put(r io.Reader, opt PutOptions) (Info, error) {
	if opt.ExpectSHA256 != "" && !ValidDigest(strings.ToLower(opt.ExpectSHA256)) {
		return Info{}, fmt.Errorf("%w: expected checksum %q", ErrBadDigest, opt.ExpectSHA256)
	}
	if opt.MaxBytes > 0 && opt.SizeHint > opt.MaxBytes {
		return Info{}, ErrTooLarge
	}
	if err := s.checkSpace(opt.SizeHint); err != nil {
		return Info{}, err
	}

	tmp, err := os.CreateTemp(s.tmpDir(), "put-*")
	if err != nil {
		return Info{}, err
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			tmp.Close()
			os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	src := r
	if opt.MaxBytes > 0 {
		src = io.LimitReader(r, opt.MaxBytes+1)
	}
	n, err := io.Copy(io.MultiWriter(tmp, h), src)
	if err != nil {
		return Info{}, err
	}
	if opt.MaxBytes > 0 && n > opt.MaxBytes {
		return Info{}, ErrTooLarge
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if opt.ExpectSHA256 != "" && strings.ToLower(opt.ExpectSHA256) != digest {
		return Info{}, fmt.Errorf("%w: expected %s, got %s", ErrChecksum, strings.ToLower(opt.ExpectSHA256), digest)
	}

	if opt.Validate != nil {
		if err := opt.Validate(tmp, n, digest); err != nil {
			return Info{}, &RejectedError{Err: err}
		}
	}

	dst, _ := s.Path(digest)
	if st, err := os.Stat(dst); err == nil && st.Mode().IsRegular() {
		// Touch it: an upload that dedupes onto an old, still unreferenced
		// blob must not lose it to a garbage-collection pass that runs before
		// the metadata commit.
		now := time.Now()
		os.Chtimes(dst, now, now)
		return Info{SHA256: digest, Size: st.Size(), Existed: true}, nil
	}
	if err := tmp.Sync(); err != nil {
		return Info{}, err
	}
	if err := tmp.Close(); err != nil {
		return Info{}, err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return Info{}, err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return Info{}, err
	}
	committed = true
	syncDir(filepath.Dir(dst))
	return Info{SHA256: digest, Size: n}, nil
}

func (s *Store) checkSpace(hint int64) error {
	if s.MinFree <= 0 {
		return nil
	}
	free, err := s.freeFn(s.root)
	if err != nil {
		return nil // cannot tell; do not block uploads on a failed statfs
	}
	if free-hint < s.MinFree {
		return fmt.Errorf("%w: %d bytes free, floor is %d", ErrNoSpace, free, s.MinFree)
	}
	return nil
}

// Open opens the blob for reading.
func (s *Store) Open(digest string) (*os.File, error) {
	p, err := s.Path(digest)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	return f, err
}

// Stat returns the size of the blob.
func (s *Store) Stat(digest string) (int64, error) {
	p, err := s.Path(digest)
	if err != nil {
		return 0, err
	}
	st, err := os.Stat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// Has reports whether the blob exists.
func (s *Store) Has(digest string) bool {
	_, err := s.Stat(digest)
	return err == nil
}

// Delete removes the blob. Deleting a missing blob is not an error.
func (s *Store) Delete(digest string) error {
	p, err := s.Path(digest)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Walk calls fn for every stored blob. Files in the blob tree that are not
// well-formed blobs are skipped.
func (s *Store) Walk(fn func(digest string, size int64) error) error {
	return filepath.WalkDir(s.blobDir(), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		name := d.Name()
		if !ValidDigest(name) || filepath.Base(filepath.Dir(path)) != name[:2] {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return fn(name, info.Size())
	})
}

// WalkInfo is Walk with each blob's modification time (its last upload).
func (s *Store) WalkInfo(fn func(digest string, size int64, modTime time.Time) error) error {
	return filepath.WalkDir(s.blobDir(), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		name := d.Name()
		if !ValidDigest(name) || filepath.Base(filepath.Dir(path)) != name[:2] {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return fn(name, info.Size(), info.ModTime())
	})
}

// TmpFiles lists leftover temporary upload files (for diagnostics and tests).
func (s *Store) TmpFiles() ([]string, error) {
	ents, err := os.ReadDir(s.tmpDir())
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out, nil
}

func syncDir(dir string) {
	if f, err := os.Open(dir); err == nil {
		f.Sync()
		f.Close()
	}
}

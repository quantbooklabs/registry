// Package backup implements the registry's maintenance operations: point-in-
// time snapshots and restore, integrity verification, garbage collection and
// incremental copy to another registry.
package backup

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/store"
)

// Format is the snapshot layout version.
const Format = 1

const (
	headerName = "snapshot.json"
	metaName   = "meta.badger"
	blobPrefix = "blobs/"
)

// Header is the first entry of a snapshot.
type Header struct {
	Format    int       `json:"format"`
	CreatedAt time.Time `json:"created_at"`
	Software  string    `json:"software,omitempty"`
}

// Stats summarises a snapshot or restore.
type Stats struct {
	MetaBytes int64 `json:"meta_bytes"`
	Blobs     int   `json:"blobs"`
	BlobBytes int64 `json:"blob_bytes"`
}

// Snapshot writes a consistent snapshot as one tar: snapshot.json, the
// metadata stream (meta.badger) and every blob under blobs/<sha256>.
//
// Consistency: the metadata is captured first, then the blob directory is
// read. A blob is always written before the metadata that references it, so
// every blob the captured metadata names is on disk by then (blobs are never
// removed while a snapshot runs — callers hold off garbage collection). Blobs
// added since are included too and are simply unreferenced on restore.
func Snapshot(st *store.Store, bs *blob.Store, w io.Writer, software string) (Stats, error) {
	var stats Stats
	tmp, err := os.CreateTemp("", "registry-meta-*")
	if err != nil {
		return stats, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := st.Backup(tmp); err != nil {
		return stats, fmt.Errorf("capturing metadata: %w", err)
	}
	n, err := tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		return stats, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return stats, err
	}
	stats.MetaBytes = n

	tw := tar.NewWriter(w)
	hb, _ := json.Marshal(Header{Format: Format, CreatedAt: time.Now().UTC(), Software: software})
	if err := writeEntry(tw, headerName, int64(len(hb)), strings.NewReader(string(hb))); err != nil {
		return stats, err
	}
	if err := writeEntry(tw, metaName, n, tmp); err != nil {
		return stats, err
	}
	var digests []string
	sizes := map[string]int64{}
	if err := bs.Walk(func(d string, size int64) error {
		digests = append(digests, d)
		sizes[d] = size
		return nil
	}); err != nil {
		return stats, err
	}
	sort.Strings(digests)
	for _, d := range digests {
		f, err := bs.Open(d)
		if err != nil {
			return stats, fmt.Errorf("blob %s vanished during the snapshot: %w", d, err)
		}
		err = writeEntry(tw, blobPrefix+d, sizes[d], f)
		f.Close()
		if err != nil {
			return stats, err
		}
		stats.Blobs++
		stats.BlobBytes += sizes[d]
	}
	return stats, tw.Close()
}

func writeEntry(tw *tar.Writer, name string, size int64, r io.Reader) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: size, Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	n, err := io.Copy(tw, r)
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("%s changed size while being archived (%d, expected %d)", name, n, size)
	}
	return nil
}

// ErrNotEmpty is returned by Restore when the target already holds data.
var ErrNotEmpty = errors.New("data directory is not empty")

// Restore unpacks a snapshot into dataDir, which must not exist or be empty.
// Every blob is re-hashed on the way in, and the restored metadata is checked
// to reference only blobs that are present. On failure dataDir is left as it
// was found (removed if Restore created it).
func Restore(r io.Reader, dataDir string) (stats Stats, err error) {
	if ents, rerr := os.ReadDir(dataDir); rerr == nil {
		if len(ents) > 0 {
			return stats, fmt.Errorf("%w: %s", ErrNotEmpty, dataDir)
		}
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return stats, rerr
	}
	created := false
	if _, serr := os.Stat(dataDir); errors.Is(serr, os.ErrNotExist) {
		created = true
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return stats, err
	}
	defer func() {
		if err != nil {
			if created {
				os.RemoveAll(dataDir)
			} else {
				ents, _ := os.ReadDir(dataDir)
				for _, e := range ents {
					os.RemoveAll(filepath.Join(dataDir, e.Name()))
				}
			}
		}
	}()

	bs, err := blob.Open(filepath.Join(dataDir, "blobs"))
	if err != nil {
		return stats, err
	}
	st, err := store.Open(filepath.Join(dataDir, "meta"))
	if err != nil {
		return stats, err
	}
	defer st.Close()

	tr := tar.NewReader(r)
	sawHeader, sawMeta := false, false
	for {
		h, nerr := tr.Next()
		if nerr == io.EOF {
			break
		}
		if nerr != nil {
			return stats, fmt.Errorf("reading snapshot: %w", nerr)
		}
		switch {
		case h.Name == headerName:
			var hd Header
			if err := json.NewDecoder(io.LimitReader(tr, 1<<16)).Decode(&hd); err != nil {
				return stats, fmt.Errorf("snapshot header: %w", err)
			}
			if hd.Format != Format {
				return stats, fmt.Errorf("unsupported snapshot format %d", hd.Format)
			}
			sawHeader = true
		case h.Name == metaName:
			if !sawHeader {
				return stats, errors.New("not a registry snapshot (no header)")
			}
			if err := st.Load(tr); err != nil {
				return stats, fmt.Errorf("restoring metadata: %w", err)
			}
			stats.MetaBytes = h.Size
			sawMeta = true
		case strings.HasPrefix(h.Name, blobPrefix):
			d := strings.TrimPrefix(h.Name, blobPrefix)
			if !blob.ValidDigest(d) {
				return stats, fmt.Errorf("snapshot contains a malformed blob name %q", h.Name)
			}
			info, err := bs.Put(tr, blob.PutOptions{ExpectSHA256: d})
			if err != nil {
				return stats, fmt.Errorf("restoring blob %s: %w", d, err)
			}
			stats.Blobs++
			stats.BlobBytes += info.Size
		default:
			return stats, fmt.Errorf("unexpected entry %q in snapshot", h.Name)
		}
	}
	if !sawMeta {
		return stats, errors.New("snapshot has no metadata")
	}
	refs, err := st.Digests()
	if err != nil {
		return stats, err
	}
	var missing []string
	for d := range refs {
		if !bs.Has(d) {
			missing = append(missing, d)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return stats, fmt.Errorf("snapshot is incomplete: %d referenced blobs are missing (first: %s)", len(missing), missing[0])
	}
	return stats, nil
}

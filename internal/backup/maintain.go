package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sort"
	"time"

	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/store"
)

// Problem is one integrity finding.
type Problem struct {
	Kind   string `json:"kind"` // missing | corrupt | size_mismatch
	Digest string `json:"digest"`
	Detail string `json:"detail,omitempty"`
	// Files lists the "name version target" entries that reference the blob.
	Files []string `json:"files,omitempty"`
}

// VerifyReport is the result of Verify.
type VerifyReport struct {
	BlobsChecked int       `json:"blobs_checked"`
	BytesChecked int64     `json:"bytes_checked"`
	FilesChecked int       `json:"files_checked"`
	Orphans      int       `json:"orphans"` // intact blobs no file references
	Problems     []Problem `json:"problems"`
	OK           bool      `json:"ok"`
}

func hashBlob(bs *blob.Store, digest string) (string, error) {
	f, err := bs.Open(digest)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Verify re-hashes every blob on disk and checks it against the metadata:
// each file record's blob must exist, have the recorded size, and hash to its
// digest. Corrupt blobs are reported whether or not anything references them.
func Verify(st *store.Store, bs *blob.Store) (VerifyReport, error) {
	rep := VerifyReport{Problems: []Problem{}}
	refs, err := fileRefs(st)
	if err != nil {
		return rep, err
	}
	rep.FilesChecked = len(refs.files)
	onDisk := map[string]bool{}
	corrupt := map[string]bool{}
	err = bs.Walk(func(d string, size int64) error {
		onDisk[d] = true
		rep.BlobsChecked++
		rep.BytesChecked += size
		sum, err := hashBlob(bs, d)
		if err != nil {
			return err
		}
		if sum != d {
			corrupt[d] = true
			rep.Problems = append(rep.Problems, Problem{Kind: "corrupt", Digest: d, Detail: "content hashes to " + sum, Files: refs.byDigest[d]})
		} else if _, ok := refs.byDigest[d]; !ok {
			rep.Orphans++
		}
		return nil
	})
	if err != nil {
		return rep, err
	}
	for _, f := range refs.files {
		if !onDisk[f.SHA256] {
			rep.Problems = append(rep.Problems, Problem{Kind: "missing", Digest: f.SHA256, Detail: "referenced but not in the blob store", Files: []string{label(f)}})
			continue
		}
		if corrupt[f.SHA256] {
			continue
		}
		if sz, err := bs.Stat(f.SHA256); err == nil && sz != f.Size {
			rep.Problems = append(rep.Problems, Problem{Kind: "size_mismatch", Digest: f.SHA256, Detail: "record says " + itoa(f.Size) + " bytes, blob has " + itoa(sz), Files: []string{label(f)}})
		}
	}
	sort.Slice(rep.Problems, func(i, j int) bool {
		if rep.Problems[i].Kind != rep.Problems[j].Kind {
			return rep.Problems[i].Kind < rep.Problems[j].Kind
		}
		return rep.Problems[i].Digest < rep.Problems[j].Digest
	})
	rep.OK = len(rep.Problems) == 0
	return rep, nil
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func label(f store.File) string { return f.Name + " " + f.Version + " " + f.Key() }

type refSet struct {
	files    []store.File
	byDigest map[string][]string
}

func fileRefs(st *store.Store) (refSet, error) {
	files, err := st.AllFiles()
	if err != nil {
		return refSet{}, err
	}
	rs := refSet{files: files, byDigest: map[string][]string{}}
	for _, f := range files {
		rs.byDigest[f.SHA256] = append(rs.byDigest[f.SHA256], label(f))
	}
	return rs, nil
}

// GCOptions tunes GC.
type GCOptions struct {
	// MinAge protects young blobs: one uploaded less than this long ago may be
	// about to be referenced by a publish in flight, so it is kept.
	MinAge time.Duration
	// DryRun reports what would be removed without removing it.
	DryRun bool
}

// GCReport is the result of GC.
type GCReport struct {
	Referenced   int      `json:"referenced"`
	Removed      int      `json:"removed"`
	BytesFreed   int64    `json:"bytes_freed"`
	KeptYoung    int      `json:"kept_young"`
	DryRun       bool     `json:"dry_run"`
	RemovedBlobs []string `json:"removed_blobs,omitempty"`
}

// GC removes blobs no file record references. A referenced blob is never
// removed.
func GC(st *store.Store, bs *blob.Store, opt GCOptions) (GCReport, error) {
	rep := GCReport{DryRun: opt.DryRun}
	refs, err := st.Digests()
	if err != nil {
		return rep, err
	}
	rep.Referenced = len(refs)
	cutoff := time.Now().Add(-opt.MinAge)
	var victims []string
	var sizes = map[string]int64{}
	err = bs.WalkInfo(func(d string, size int64, mod time.Time) error {
		if _, ok := refs[d]; ok {
			return nil
		}
		if opt.MinAge > 0 && mod.After(cutoff) {
			rep.KeptYoung++
			return nil
		}
		victims = append(victims, d)
		sizes[d] = size
		return nil
	})
	if err != nil {
		return rep, err
	}
	sort.Strings(victims)
	// Re-read the references right before deleting: a publish may have
	// referenced a blob since the scan.
	now := refs
	if !opt.DryRun && len(victims) > 0 {
		if now, err = st.Digests(); err != nil {
			return rep, err
		}
	}
	for _, d := range victims {
		if !opt.DryRun {
			if _, ok := now[d]; ok {
				continue
			}
			if err := bs.Delete(d); err != nil {
				return rep, err
			}
		}
		rep.Removed++
		rep.BytesFreed += sizes[d]
		rep.RemovedBlobs = append(rep.RemovedBlobs, d)
	}
	return rep, nil
}

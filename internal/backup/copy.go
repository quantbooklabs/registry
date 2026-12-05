package backup

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/quantbooklabs/registry/client"
	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/store"
)

// CopyReport summarises one Copier.Run.
type CopyReport struct {
	Changes           int    `json:"changes"`            // change-feed entries processed
	VersionsImported  int    `json:"versions_imported"`  // records the destination changed
	VersionsUnchanged int    `json:"versions_unchanged"` // records it already had
	VersionsDeleted   int    `json:"versions_deleted"`
	BlobsSent         int    `json:"blobs_sent"`
	BlobsSkipped      int    `json:"blobs_skipped"` // the destination already had them
	BytesSent         int64  `json:"bytes_sent"`
	Cursor            uint64 `json:"cursor"`
}

// Copier pushes this registry's packages into another registry through its
// admin API, driven by the change feed. The position is a per-remote cursor
// kept in the local store, advanced after every processed entry, so an
// interrupted run resumes where it stopped and never re-sends a blob the
// remote already holds (every blob is checked by digest first).
type Copier struct {
	Store *store.Store
	Blobs *blob.Store
	// Dest is the destination registry (needs an admin credential).
	Dest *client.Client
	// URL identifies the remote for the cursor.
	URL string
	// BatchSize is how many feed entries to read at a time (default 200).
	BatchSize int
}

// Run copies everything that changed since the remote's cursor.
func (c *Copier) Run(ctx context.Context) (CopyReport, error) {
	var rep CopyReport
	cur, err := c.Store.GetCursor(c.URL)
	if err != nil {
		return rep, err
	}
	rep.Cursor = cur.Seq
	batch := c.BatchSize
	if batch <= 0 {
		batch = 200
	}
	known := map[string]bool{} // blobs the remote is known to hold
	for {
		changes, _, err := c.Store.Changes(rep.Cursor, batch)
		if err != nil {
			return rep, err
		}
		if len(changes) == 0 {
			return rep, nil
		}
		for _, ch := range changes {
			if err := ctx.Err(); err != nil {
				return rep, err
			}
			if err := c.apply(ctx, ch, known, &rep); err != nil {
				return rep, fmt.Errorf("copying change %d (%s %s %s): %w", ch.Seq, ch.Op, ch.Name, ch.Version, err)
			}
			if err := c.Store.SetCursor(c.URL, ch.Seq); err != nil {
				return rep, err
			}
			rep.Cursor = ch.Seq
			rep.Changes++
		}
	}
}

func (c *Copier) apply(ctx context.Context, ch store.Change, known map[string]bool, rep *CopyReport) error {
	if ch.Version == "" {
		return nil
	}
	if ch.Op == store.OpDelete {
		if err := c.Dest.DeleteVersion(ctx, ch.Name, ch.Version); err != nil {
			return err
		}
		rep.VersionsDeleted++
		return nil
	}
	v, err := c.Store.GetVersion(ch.Name, ch.Version, true)
	if err == store.ErrNotFound {
		return nil // deleted since; its delete entry follows
	}
	if err != nil {
		return err
	}
	for _, f := range v.Files {
		if known[f.SHA256] {
			rep.BlobsSkipped++
			continue
		}
		has, err := c.Dest.HasBlob(ctx, f.SHA256)
		if err != nil {
			return err
		}
		if !has {
			if err := c.sendBlob(ctx, f); err != nil {
				return err
			}
			rep.BlobsSent++
			rep.BytesSent += f.Size
		} else {
			rep.BlobsSkipped++
		}
		known[f.SHA256] = true
	}
	rec, err := json.Marshal(v)
	if err != nil {
		return err
	}
	res, err := c.Dest.ImportVersion(ctx, rec)
	if err != nil {
		return err
	}
	if res.Changed {
		rep.VersionsImported++
	} else {
		rep.VersionsUnchanged++
	}
	return nil
}

func (c *Copier) sendBlob(ctx context.Context, f store.File) error {
	r, err := c.Blobs.Open(f.SHA256)
	if err != nil {
		return fmt.Errorf("local blob %s: %w", f.SHA256, err)
	}
	defer r.Close()
	return c.Dest.PutBlob(ctx, f.SHA256, r, f.Size)
}

// Describe is a one-line summary of a report.
func (r CopyReport) Describe() string {
	return fmt.Sprintf("%d changes: %d imported, %d unchanged, %d deleted; %d blobs sent (%d bytes), %d skipped",
		r.Changes, r.VersionsImported, r.VersionsUnchanged, r.VersionsDeleted, r.BlobsSent, r.BytesSent, r.BlobsSkipped)
}

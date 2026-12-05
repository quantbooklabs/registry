package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	badger "github.com/dgraph-io/badger/v4"

	"github.com/quantbooklabs/registry/pkgfmt"
)

// Backup writes a consistent snapshot of the whole metadata database (a
// point-in-time Badger stream) to w.
func (s *Store) Backup(w io.Writer) error {
	_, err := s.db.Backup(w, 0)
	return err
}

// Load restores a stream written by Backup into this (empty) database.
func (s *Store) Load(r io.Reader) error { return s.db.Load(r, 64) }

// Cursor is the copy position for one remote registry.
type Cursor struct {
	URL       string    `json:"url"`
	Seq       uint64    `json:"seq"`
	UpdatedAt time.Time `json:"updated_at"`
}

func curKey(url string) []byte {
	h := sha256.Sum256([]byte(url))
	return []byte("cur:" + hex.EncodeToString(h[:8]))
}

// GetCursor returns the stored copy cursor for a remote (zero if none).
func (s *Store) GetCursor(url string) (Cursor, error) {
	c := Cursor{URL: url}
	err := s.db.View(func(txn *badger.Txn) error {
		err := getJSON(txn, curKey(url), &c)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	})
	return c, err
}

// SetCursor stores the copy cursor for a remote.
func (s *Store) SetCursor(url string, seq uint64) error {
	return s.write(func(txn *badger.Txn) error {
		return setJSON(txn, curKey(url), Cursor{URL: url, Seq: seq, UpdatedAt: s.now()})
	})
}

// ImportResult reports what ImportVersion changed.
type ImportResult struct {
	Created bool
	Changed bool
}

// ImportVersion writes a complete version record — state, review and yank
// details, timestamps, publisher, files with signatures and download counters
// — exactly as given. It is how a copy, a restore from another registry or a
// migration lands data.
//
// Immutability still holds: if the version already exists its kind, channel,
// manifest and every existing file's digest and size must equal the incoming
// ones (ErrConflict otherwise). Files may be added; state, review/yank
// details, signatures and counters are overwritten with the incoming values.
// Nothing is recorded when nothing changed, so repeating an import is free.
func (s *Store) ImportVersion(in Version, actor string) (ImportResult, error) {
	if err := pkgfmt.CheckSlug(in.Name); err != nil {
		return ImportResult{}, invalidf("%v", err)
	}
	if !pkgfmt.ValidKind(in.Kind) {
		return ImportResult{}, invalidf("unknown package kind %q", in.Kind)
	}
	if err := pkgfmt.ValidVersion(in.Version); err != nil {
		return ImportResult{}, invalidf("%v", err)
	}
	if !validState(in.State) {
		return ImportResult{}, invalidf("unknown state %q", in.State)
	}
	if in.Channel != ChannelStable && in.Channel != ChannelBeta {
		return ImportResult{}, invalidf("channel must be %q or %q", ChannelStable, ChannelBeta)
	}
	if _, _, err := pkgfmt.ParseProtocol(in.Protocol); err != nil {
		return ImportResult{}, invalidf("%v", err)
	}
	norm, err := json.Marshal(json.RawMessage(in.Manifest))
	if err != nil {
		return ImportResult{}, invalidf("manifest is not valid JSON")
	}
	in.Manifest = norm
	seen := map[string]bool{}
	for i := range in.Files {
		f := &in.Files[i]
		f.Name, f.Version = in.Name, in.Version
		pi := PublishInput{Version: VersionSpec{Name: in.Name, Kind: in.Kind, Version: in.Version, Channel: in.Channel, Protocol: in.Protocol, Manifest: norm}, File: &FileSpec{Target: f.Target, Variant: f.Variant, Filename: f.Filename, SHA256: f.SHA256, Size: f.Size}, State: StatePending}
		if err := pi.validate(); err != nil {
			return ImportResult{}, err
		}
		if seen[f.Key()] {
			return ImportResult{}, invalidf("duplicate file %q", f.Key())
		}
		seen[f.Key()] = true
	}
	if in.CreatedAt.IsZero() {
		in.CreatedAt = s.now()
	}
	if in.UpdatedAt.IsZero() {
		in.UpdatedAt = in.CreatedAt
	}

	var res ImportResult
	err = s.write(func(txn *badger.Txn) error {
		res = ImportResult{}
		var pkg Package
		switch err := getJSON(txn, pkgKey(in.Name), &pkg); {
		case errors.Is(err, ErrNotFound):
			pkg = Package{Name: in.Name, Kind: in.Kind, CreatedAt: in.CreatedAt}
		case err != nil:
			return err
		case pkg.Kind != in.Kind:
			return conflictf("package %q is a %s package, not a %s", in.Name, pkg.Kind, in.Kind)
		}
		var cur Version
		existed := true
		switch err := getJSON(txn, verKey(in.Name, in.Version), &cur); {
		case errors.Is(err, ErrNotFound):
			existed = false
		case err != nil:
			return err
		default:
			if !bytes.Equal(cur.Manifest, in.Manifest) || cur.Channel != in.Channel || cur.Kind != in.Kind {
				return conflictf("%s %s exists with a different manifest or channel", in.Name, in.Version)
			}
		}
		curFiles := map[string]File{}
		if existed {
			fl, err := listFiles(txn, in.Name, in.Version)
			if err != nil {
				return err
			}
			for _, f := range fl {
				curFiles[f.Key()] = f
			}
		}
		changed := !existed
		for _, f := range in.Files {
			old, ok := curFiles[f.Key()]
			switch {
			case !ok:
				changed = true
			case old.SHA256 != f.SHA256 || old.Size != f.Size:
				return conflictf("%s %s file %q exists with different content", in.Name, in.Version, f.Key())
			case old.Signature != "" && f.Signature != "" && old.Signature != f.Signature:
				return conflictf("%s %s file %q is signed differently", in.Name, in.Version, f.Key())
			case old.Filename != f.Filename || (f.Signature != "" && old.Signature != f.Signature) || old.Downloads != f.Downloads:
				changed = true
			}
		}
		rec := in
		rec.Files, rec.Downloads = nil, 0
		if existed {
			a, b := cur, rec
			a.Files, a.Downloads = nil, 0
			ab, _ := json.Marshal(a)
			bb, _ := json.Marshal(b)
			if !bytes.Equal(ab, bb) {
				changed = true
			}
		}
		if !changed {
			return nil
		}
		for _, f := range in.Files {
			old := curFiles[f.Key()]
			nf := f
			if nf.Signature == "" {
				nf.Signature = old.Signature
			}
			if nf.CreatedAt.IsZero() {
				nf.CreatedAt = old.CreatedAt
				if nf.CreatedAt.IsZero() {
					nf.CreatedAt = in.CreatedAt
				}
			}
			dl := nf.Downloads
			nf.Downloads = 0
			if err := setJSON(txn, fileKey(in.Name, in.Version, nf.Key()), nf); err != nil {
				return err
			}
			var buf [8]byte
			putU64(buf[:], dl)
			if err := txn.Set(dlKey(in.Name, in.Version, nf.Key()), buf[:]); err != nil {
				return err
			}
		}
		if err := setJSON(txn, verKey(in.Name, in.Version), rec); err != nil {
			return err
		}
		if in.UpdatedAt.After(pkg.UpdatedAt) {
			pkg.UpdatedAt = in.UpdatedAt
		}
		if err := setJSON(txn, pkgKey(in.Name), pkg); err != nil {
			return err
		}
		res = ImportResult{Created: !existed, Changed: true}
		return s.record(txn, OpImport, actor, in.Name, in.Version, "", fmt.Sprintf("state=%s files=%d", in.State, len(in.Files)))
	})
	return res, err
}

func putU64(b []byte, n uint64) {
	for i := 7; i >= 0; i-- {
		b[i] = byte(n)
		n >>= 8
	}
}

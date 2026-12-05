package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	badger "github.com/dgraph-io/badger/v4"

	"github.com/quantbooklabs/registry/pkgfmt"
)

// VersionSpec identifies and describes a version being published.
type VersionSpec struct {
	Name      string
	Kind      string
	Version   string
	Channel   string // "" = stable
	Protocol  string
	Publisher string
	Note      string
	Manifest  []byte // the exact manifest.json bytes
}

// FileSpec describes one file of a version; its bytes are already in the
// blob store under SHA256.
type FileSpec struct {
	Target   string
	Variant  string
	Filename string
	SHA256   string
	Size     int64
}

// PublishInput is one atomic publish: a version and, optionally, a file.
// (A node release first publishes its manifest alone, then one call per
// binary.)
type PublishInput struct {
	Version VersionSpec
	File    *FileSpec
	// State is the state a *new* version starts in: pending (review required)
	// or approved (review none).
	State string
	Actor string
}

// PublishResult reports what a Publish changed.
type PublishResult struct {
	Version        Version
	File           *File
	VersionCreated bool
	FileCreated    bool
}

func (in PublishInput) validate() error {
	v := in.Version
	if err := pkgfmt.CheckSlug(v.Name); err != nil {
		return invalidf("%v", err)
	}
	if !pkgfmt.ValidKind(v.Kind) {
		return invalidf("unknown package kind %q", v.Kind)
	}
	if err := pkgfmt.ValidVersion(v.Version); err != nil {
		return invalidf("%v", err)
	}
	if v.Channel != ChannelStable && v.Channel != ChannelBeta {
		return invalidf("channel must be %q or %q", ChannelStable, ChannelBeta)
	}
	if _, _, err := pkgfmt.ParseProtocol(v.Protocol); err != nil {
		return invalidf("%v", err)
	}
	if !json.Valid(v.Manifest) {
		return invalidf("manifest is not valid JSON")
	}
	if in.State != StatePending && in.State != StateApproved {
		return invalidf("a new version starts %q or %q, not %q", StatePending, StateApproved, in.State)
	}
	if f := in.File; f != nil {
		if !pkgfmt.ValidTarget(f.Target) {
			return invalidf("invalid file target %q", f.Target)
		}
		if !pkgfmt.ValidVariant(f.Variant) {
			return invalidf("invalid file variant %q", f.Variant)
		}
		if v.Kind == pkgfmt.KindNode {
			if f.Target == pkgfmt.TargetAny {
				return invalidf("a node release needs a platform target such as linux-arm64, not %q", pkgfmt.TargetAny)
			}
		} else if f.Target != pkgfmt.TargetAny || f.Variant != "" {
			return invalidf("a %s package has a single file with target %q and no variant", v.Kind, pkgfmt.TargetAny)
		}
		if !pkgfmt.ValidDigest(f.SHA256) {
			return invalidf("invalid sha256 %q", f.SHA256)
		}
		if f.Size < 0 {
			return invalidf("negative size")
		}
		if f.Filename == "" || len(f.Filename) > 200 || strings.ContainsAny(f.Filename, "/\\\x00\r\n\"") || f.Filename == "." || f.Filename == ".." {
			return invalidf("invalid filename %q", f.Filename)
		}
	}
	return nil
}

// Publish records a version and optionally one of its files, atomically.
//
// A published (name, version, file) is immutable: repeating a publish with
// identical content is a no-op, different content is ErrConflict. A new file
// may join an existing version only while it is pending, or approved by a
// registry that auto-approves; after review the version's content is fixed.
func (s *Store) Publish(in PublishInput) (PublishResult, error) {
	if err := in.validate(); err != nil {
		return PublishResult{}, err
	}
	// The manifest is kept (and compared) in the form encoding/json writes a
	// RawMessage: compacted, with <, > and & escaped. Comparing the raw upload
	// with the stored copy would call a re-publish of an identical manifest —
	// pretty-printed, or mentioning "<name>" — a conflict.
	norm, err := json.Marshal(json.RawMessage(in.Version.Manifest))
	if err != nil {
		return PublishResult{}, invalidf("manifest is not valid JSON")
	}
	in.Version.Manifest = norm
	var res PublishResult
	err = s.write(func(txn *badger.Txn) error {
		res = PublishResult{}
		v := in.Version
		now := s.now()

		var pkg Package
		switch err := getJSON(txn, pkgKey(v.Name), &pkg); {
		case errors.Is(err, ErrNotFound):
			pkg = Package{Name: v.Name, Kind: v.Kind, CreatedAt: now}
		case err != nil:
			return err
		case pkg.Kind != v.Kind:
			return conflictf("package %q is a %s package, not a %s", v.Name, pkg.Kind, v.Kind)
		}

		var ver Version
		switch err := getJSON(txn, verKey(v.Name, v.Version), &ver); {
		case errors.Is(err, ErrNotFound):
			ver = Version{
				Name: v.Name, Kind: v.Kind, Version: v.Version, State: in.State, Channel: v.Channel,
				Protocol: v.Protocol, Publisher: v.Publisher, Note: v.Note,
				Manifest: append(json.RawMessage(nil), v.Manifest...), CreatedAt: now, UpdatedAt: now,
			}
			res.VersionCreated = true
		case err != nil:
			return err
		default:
			if !bytes.Equal(ver.Manifest, v.Manifest) {
				return conflictf("%s %s is already published with a different manifest", v.Name, v.Version)
			}
			if ver.Channel != v.Channel {
				return conflictf("%s %s is already published on channel %q", v.Name, v.Version, ver.Channel)
			}
		}

		if f := in.File; f != nil {
			var existing File
			switch err := getJSON(txn, fileKey(v.Name, v.Version, FileKey(f.Target, f.Variant)), &existing); {
			case err == nil:
				if existing.SHA256 != f.SHA256 || existing.Size != f.Size {
					return conflictf("%s %s file %q is already published with different content", v.Name, v.Version, FileKey(f.Target, f.Variant))
				}
				res.File = &existing
			case errors.Is(err, ErrNotFound):
				if !res.VersionCreated {
					switch {
					case ver.State == StatePending:
					case ver.State == StateApproved && in.State == StateApproved:
					default:
						return conflictf("%s %s is %s; its files can no longer change", v.Name, v.Version, ver.State)
					}
				}
				nf := File{
					Name: v.Name, Version: v.Version, Target: f.Target, Variant: f.Variant, Filename: f.Filename,
					SHA256: f.SHA256, Size: f.Size, CreatedAt: now,
				}
				if err := setJSON(txn, fileKey(v.Name, v.Version, nf.Key()), nf); err != nil {
					return err
				}
				res.File = &nf
				res.FileCreated = true
			default:
				return err
			}
		}

		if !res.VersionCreated && !res.FileCreated {
			ver.Files, ver.Downloads = nil, 0
			res.Version = ver
			return nil // fully idempotent: nothing to write
		}
		pkg.UpdatedAt = now
		ver.UpdatedAt = now
		if err := setJSON(txn, pkgKey(v.Name), pkg); err != nil {
			return err
		}
		if err := setJSON(txn, verKey(v.Name, v.Version), ver); err != nil {
			return err
		}
		op, fk := OpVersion, ""
		if !res.VersionCreated {
			op = OpFile
		}
		if res.File != nil {
			fk = res.File.Key()
		}
		if res.VersionCreated || res.FileCreated {
			if err := s.record(txn, op, in.Actor, v.Name, v.Version, fk, fmt.Sprintf("state=%s channel=%s", ver.State, ver.Channel)); err != nil {
				return err
			}
		}
		res.Version = ver
		return nil
	})
	if err != nil {
		return PublishResult{}, err
	}
	return res, nil
}

// Transition moves a version through the lifecycle: pending→approved|rejected,
// approved→yanked, yanked→approved. note is the review note (approve/reject)
// or the yank reason. Approving needs at least one file.
func (s *Store) Transition(name, version, to, actor, note string) (Version, error) {
	if err := pkgfmt.CheckSlug(name); err != nil {
		return Version{}, invalidf("%v", err)
	}
	if err := pkgfmt.ValidVersion(version); err != nil {
		return Version{}, invalidf("%v", err)
	}
	if !validState(to) {
		return Version{}, invalidf("unknown state %q", to)
	}
	var out Version
	err := s.write(func(txn *badger.Txn) error {
		var v Version
		if err := getJSON(txn, verKey(name, version), &v); err != nil {
			return err
		}
		op, ok := legalTransition[[2]string{v.State, to}]
		if !ok {
			return fmt.Errorf("%w: %s %s is %s and cannot become %s", ErrIllegalTransition, name, version, v.State, to)
		}
		if to == StateApproved && v.State == StatePending {
			n, err := countFiles(txn, name, version)
			if err != nil {
				return err
			}
			if n == 0 {
				return conflictf("%s %s has no files to approve", name, version)
			}
		}
		now := s.now()
		v.State = to
		v.UpdatedAt = now
		switch op {
		case OpApprove, OpReject:
			v.Reviewer, v.ReviewedAt, v.ReviewNote = actor, &now, note
		case OpYank:
			v.YankReason, v.YankedAt = note, &now
		case OpUnyank:
			v.YankReason, v.YankedAt = "", nil
		}
		if err := setJSON(txn, verKey(name, version), v); err != nil {
			return err
		}
		var pkg Package
		if err := getJSON(txn, pkgKey(name), &pkg); err != nil {
			return err
		}
		pkg.UpdatedAt = now
		if err := setJSON(txn, pkgKey(name), pkg); err != nil {
			return err
		}
		out = v
		return s.record(txn, op, actor, name, version, "", note)
	})
	return out, err
}

func countFiles(txn *badger.Txn, name, version string) (int, error) {
	opts := badger.DefaultIteratorOptions
	opts.PrefetchValues = false
	opts.Prefix = filePrefix(name, version)
	it := txn.NewIterator(opts)
	defer it.Close()
	n := 0
	for it.Rewind(); it.Valid(); it.Next() {
		n++
	}
	return n, nil
}

// DeleteResult lists what a hard delete removed.
type DeleteResult struct {
	// Digests are the blobs the deleted files referenced; they may still be
	// referenced by other files, so only a gc pass may remove them.
	Digests []string
}

// Delete hard-deletes a version with its files and counters (admin only).
// The package disappears with its last version. Blob bytes are left for gc.
func (s *Store) Delete(name, version, actor string) (DeleteResult, error) {
	if err := pkgfmt.CheckSlug(name); err != nil {
		return DeleteResult{}, invalidf("%v", err)
	}
	if err := pkgfmt.ValidVersion(version); err != nil {
		return DeleteResult{}, invalidf("%v", err)
	}
	var res DeleteResult
	err := s.write(func(txn *badger.Txn) error {
		res = DeleteResult{}
		var v Version
		if err := getJSON(txn, verKey(name, version), &v); err != nil {
			return err
		}
		files, err := listFiles(txn, name, version)
		if err != nil {
			return err
		}
		for _, f := range files {
			res.Digests = append(res.Digests, f.SHA256)
			if err := txn.Delete(fileKey(name, version, f.Key())); err != nil {
				return err
			}
			if err := txn.Delete(dlKey(name, version, f.Key())); err != nil {
				return err
			}
		}
		if err := txn.Delete(verKey(name, version)); err != nil {
			return err
		}
		left, err := listVersionKeys(txn, name)
		if err != nil {
			return err
		}
		if len(left) == 0 {
			if err := txn.Delete(pkgKey(name)); err != nil {
				return err
			}
		} else {
			var pkg Package
			if err := getJSON(txn, pkgKey(name), &pkg); err != nil {
				return err
			}
			pkg.UpdatedAt = s.now()
			if err := setJSON(txn, pkgKey(name), pkg); err != nil {
				return err
			}
		}
		return s.record(txn, OpDelete, actor, name, version, "", "")
	})
	return res, err
}

// SetSignature stores the detached signature of a file's release descriptor
// (see Descriptor). The registry never verifies it. A signature is set once;
// repeating the same value is a no-op, a different one is ErrConflict.
func (s *Store) SetSignature(name, version, fkey, signature, actor string) (File, error) {
	if signature == "" || len(signature) > 16<<10 {
		return File{}, invalidf("signature must be 1 to %d bytes", 16<<10)
	}
	var out File
	err := s.write(func(txn *badger.Txn) error {
		var f File
		if err := getJSON(txn, fileKey(name, version, fkey), &f); err != nil {
			return err
		}
		if f.Signature != "" {
			if f.Signature != signature {
				return conflictf("%s %s %s is already signed", name, version, fkey)
			}
			out = f
			return nil
		}
		f.Signature = signature
		if err := setJSON(txn, fileKey(name, version, fkey), f); err != nil {
			return err
		}
		out = f
		return s.record(txn, OpSign, actor, name, version, fkey, "")
	})
	return out, err
}

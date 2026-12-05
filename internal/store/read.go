package store

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	badger "github.com/dgraph-io/badger/v4"

	"github.com/quantbooklabs/registry/pkgfmt"
)

func prefixIter(txn *badger.Txn, prefix []byte, values bool) *badger.Iterator {
	opts := badger.DefaultIteratorOptions
	opts.PrefetchValues = values
	opts.Prefix = prefix
	return txn.NewIterator(opts)
}

func listFiles(txn *badger.Txn, name, version string) ([]File, error) {
	it := prefixIter(txn, filePrefix(name, version), true)
	defer it.Close()
	var out []File
	for it.Rewind(); it.Valid(); it.Next() {
		var f File
		if err := it.Item().Value(func(b []byte) error { return json.Unmarshal(b, &f) }); err != nil {
			return nil, err
		}
		f.Downloads = readCounter(txn, dlKey(f.Name, f.Version, f.Key()))
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out, nil
}

func listVersionKeys(txn *badger.Txn, name string) ([]string, error) {
	it := prefixIter(txn, verPrefix(name), false)
	defer it.Close()
	var out []string
	for it.Rewind(); it.Valid(); it.Next() {
		out = append(out, string(it.Item().KeyCopy(nil)))
	}
	return out, nil
}

// loadVersions reads every version of a package with files and counters,
// newest first by SemVer precedence.
func loadVersions(txn *badger.Txn, name string) ([]Version, error) {
	it := prefixIter(txn, verPrefix(name), true)
	var out []Version
	for it.Rewind(); it.Valid(); it.Next() {
		var v Version
		if err := it.Item().Value(func(b []byte) error { return json.Unmarshal(b, &v) }); err != nil {
			it.Close()
			return nil, err
		}
		out = append(out, v)
	}
	it.Close()
	for i := range out {
		files, err := listFiles(txn, name, out[i].Version)
		if err != nil {
			return nil, err
		}
		out[i].Files = files
		for _, f := range files {
			out[i].Downloads += f.Downloads
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if c := pkgfmt.MustCompare(out[i].Version, out[j].Version); c != 0 {
			return c > 0
		}
		return out[i].Version > out[j].Version
	})
	return out, nil
}

// PackageInfo is a package with its versions (newest first).
type PackageInfo struct {
	Package
	Versions  []Version `json:"versions"`
	Downloads uint64    `json:"downloads"`
}

// GetPackage returns a package and its versions. With all=false only public
// versions (approved, yanked) are included and a package with none is
// ErrNotFound; all=true (reviewers) includes pending and rejected ones.
func (s *Store) GetPackage(name string, all bool) (PackageInfo, error) {
	var out PackageInfo
	err := s.db.View(func(txn *badger.Txn) error {
		if err := getJSON(txn, pkgKey(name), &out.Package); err != nil {
			return err
		}
		vs, err := loadVersions(txn, name)
		if err != nil {
			return err
		}
		for _, v := range vs {
			if all || Public(v.State) {
				out.Versions = append(out.Versions, v)
				out.Downloads += v.Downloads
			}
		}
		if len(out.Versions) == 0 {
			return ErrNotFound
		}
		return nil
	})
	return out, err
}

// GetVersion returns one version with its files. With all=false a pending or
// rejected version is ErrNotFound.
func (s *Store) GetVersion(name, version string, all bool) (Version, error) {
	var v Version
	err := s.db.View(func(txn *badger.Txn) error {
		if err := getJSON(txn, verKey(name, version), &v); err != nil {
			return err
		}
		if !all && !Public(v.State) {
			return ErrNotFound
		}
		files, err := listFiles(txn, name, version)
		if err != nil {
			return err
		}
		v.Files = files
		for _, f := range files {
			v.Downloads += f.Downloads
		}
		return nil
	})
	return v, err
}

// GetFile returns a file of a version with the version's visibility rule.
func (s *Store) GetFile(name, version, fkey string, all bool) (Version, File, error) {
	v, err := s.GetVersion(name, version, all)
	if err != nil {
		return Version{}, File{}, err
	}
	for _, f := range v.Files {
		if f.Key() == fkey {
			return v, f, nil
		}
	}
	return Version{}, File{}, ErrNotFound
}

// Latest returns the newest approved (never yanked) version of a package on a
// channel: "stable" considers stable versions only, "beta" considers stable
// and beta. Pending, rejected and yanked versions are never returned.
func (s *Store) Latest(name, channel string) (Version, error) {
	if channel == "" {
		channel = ChannelStable
	}
	if channel != ChannelStable && channel != ChannelBeta {
		return Version{}, invalidf("channel must be %q or %q", ChannelStable, ChannelBeta)
	}
	var out Version
	err := s.db.View(func(txn *badger.Txn) error {
		if _, err := txn.Get(pkgKey(name)); errors.Is(err, badger.ErrKeyNotFound) {
			return ErrNotFound
		}
		vs, err := loadVersions(txn, name)
		if err != nil {
			return err
		}
		for _, v := range vs {
			if v.State != StateApproved {
				continue
			}
			if channel == ChannelStable && v.Channel != ChannelStable {
				continue
			}
			out = v
			return nil
		}
		return ErrNotFound
	})
	return out, err
}

// Summary is one row of a package listing.
type Summary struct {
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	Summary   string    `json:"summary,omitempty"`
	Category  string    `json:"category,omitempty"`
	Latest    string    `json:"latest,omitempty"` // newest approved version
	Versions  int       `json:"versions"`
	Downloads uint64    `json:"downloads"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Sort orders of ListPackages.
const (
	SortName      = "name"
	SortUpdated   = "updated"
	SortDownloads = "downloads"
)

// ListOptions filters and orders ListPackages.
type ListOptions struct {
	Kind   string
	Query  string // case-insensitive substring of name, summary, description or category
	Sort   string // name (default), updated, downloads
	All    bool   // include non-public versions (reviewers)
	Offset int
	Limit  int // 0 = no limit
}

// ListPackages lists packages that have at least one visible version.
func (s *Store) ListPackages(o ListOptions) (rows []Summary, total int, err error) {
	switch o.Sort {
	case "", SortName, SortUpdated, SortDownloads:
	default:
		return nil, 0, invalidf("sort must be name, updated or downloads")
	}
	if o.Kind != "" && !pkgfmt.ValidKind(o.Kind) {
		return nil, 0, invalidf("unknown kind %q", o.Kind)
	}
	q := strings.ToLower(o.Query)
	err = s.db.View(func(txn *badger.Txn) error {
		it := prefixIter(txn, []byte("pkg:"), true)
		var pkgs []Package
		for it.Rewind(); it.Valid(); it.Next() {
			var p Package
			if err := it.Item().Value(func(b []byte) error { return json.Unmarshal(b, &p) }); err != nil {
				it.Close()
				return err
			}
			pkgs = append(pkgs, p)
		}
		it.Close()
		for _, p := range pkgs {
			if o.Kind != "" && p.Kind != o.Kind {
				continue
			}
			vs, err := loadVersions(txn, p.Name)
			if err != nil {
				return err
			}
			row := Summary{Name: p.Name, Kind: p.Kind, UpdatedAt: p.UpdatedAt}
			var shown *Version
			for i := range vs {
				v := vs[i]
				if !o.All && !Public(v.State) {
					continue
				}
				row.Versions++
				row.Downloads += v.Downloads
				if shown == nil {
					shown = &vs[i]
				}
				if row.Latest == "" && v.State == StateApproved {
					row.Latest = v.Version
				}
			}
			if shown == nil {
				continue
			}
			var m struct {
				Summary     string `json:"summary"`
				Description string `json:"description"`
				Category    string `json:"category"`
			}
			json.Unmarshal(shown.Manifest, &m)
			row.Summary, row.Category = m.Summary, m.Category
			if q != "" && !strings.Contains(strings.ToLower(p.Name+"\n"+m.Summary+"\n"+m.Description+"\n"+m.Category), q) {
				continue
			}
			rows = append(rows, row)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch o.Sort {
		case SortUpdated:
			if !a.UpdatedAt.Equal(b.UpdatedAt) {
				return a.UpdatedAt.After(b.UpdatedAt)
			}
		case SortDownloads:
			if a.Downloads != b.Downloads {
				return a.Downloads > b.Downloads
			}
		}
		return a.Name < b.Name
	})
	total = len(rows)
	if o.Offset > 0 {
		if o.Offset >= len(rows) {
			rows = nil
		} else {
			rows = rows[o.Offset:]
		}
	}
	if o.Limit > 0 && len(rows) > o.Limit {
		rows = rows[:o.Limit]
	}
	return rows, total, nil
}

// Changes returns up to limit change-feed entries with Seq > since, oldest
// first, and the highest sequence number issued so far.
func (s *Store) Changes(since uint64, limit int) (out []Change, head uint64, err error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	err = s.db.View(func(txn *badger.Txn) error {
		head = readCounter(txn, seqKey("chg"))
		it := prefixIter(txn, []byte("chg:"), true)
		defer it.Close()
		for it.Seek(seqedKey("chg", since+1)); it.Valid() && len(out) < limit; it.Next() {
			var c Change
			if err := it.Item().Value(func(b []byte) error { return json.Unmarshal(b, &c) }); err != nil {
				return err
			}
			out = append(out, c)
		}
		return nil
	})
	return
}

// Audit returns up to limit audit entries, newest first.
func (s *Store) Audit(limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var out []AuditEntry
	err := s.db.View(func(txn *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.Reverse = true
		opts.Prefix = []byte("aud:")
		it := txn.NewIterator(opts)
		defer it.Close()
		for it.Seek(append([]byte("aud:"), 0xff)); it.Valid() && len(out) < limit; it.Next() {
			var a AuditEntry
			if err := it.Item().Value(func(b []byte) error { return json.Unmarshal(b, &a) }); err != nil {
				return err
			}
			out = append(out, a)
		}
		return nil
	})
	return out, err
}

// Digests returns every blob digest referenced by a file record.
func (s *Store) Digests() (map[string]struct{}, error) {
	out := map[string]struct{}{}
	err := s.db.View(func(txn *badger.Txn) error {
		it := prefixIter(txn, []byte("file:"), true)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			var f File
			if err := it.Item().Value(func(b []byte) error { return json.Unmarshal(b, &f) }); err != nil {
				return err
			}
			out[f.SHA256] = struct{}{}
		}
		return nil
	})
	return out, err
}

// AllFiles returns every file record (any state), without download counters.
func (s *Store) AllFiles() ([]File, error) {
	var out []File
	err := s.db.View(func(txn *badger.Txn) error {
		it := prefixIter(txn, []byte("file:"), true)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			var f File
			if err := it.Item().Value(func(b []byte) error { return json.Unmarshal(b, &f) }); err != nil {
				return err
			}
			out = append(out, f)
		}
		return nil
	})
	return out, err
}

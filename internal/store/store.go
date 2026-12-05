package store

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	badger "github.com/dgraph-io/badger/v4"
)

// Store is the metadata database.
type Store struct {
	db  *badger.DB
	mu  sync.Mutex // the single writer
	now func() time.Time
}

// Open opens (creating) the database in dir. An empty dir opens an
// in-memory database (tests).
func Open(dir string) (*Store, error) {
	opts := badger.DefaultOptions(dir).WithLogger(nil)
	if dir == "" {
		opts = badger.DefaultOptions("").WithInMemory(true).WithLogger(nil)
	}
	db, err := badger.Open(opts)
	if err != nil {
		return nil, fmt.Errorf("opening metadata store: %w", err)
	}
	return &Store{db: db, now: func() time.Time { return time.Now().UTC() }}, nil
}

// DB exposes the underlying database (backup and restore).
func (s *Store) DB() *badger.DB { return s.db }

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// SetClock replaces the time source (tests).
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// ---- key layout ----
//
//	pkg:<name>                    Package
//	ver:<name>:<version>          Version
//	file:<name>:<version>:<key>   File
//	dl:<name>:<version>:<key>     download counter (8 bytes, big endian)
//	chg:<seq>                     Change
//	aud:<seq>                     AuditEntry
//	seq:chg / seq:aud             last sequence numbers
//
// Names, versions and file keys are validated before they reach a key, and
// none of them can contain ':'.

func pkgKey(name string) []byte               { return []byte("pkg:" + name) }
func verKey(name, version string) []byte      { return []byte("ver:" + name + ":" + version) }
func verPrefix(name string) []byte            { return []byte("ver:" + name + ":") }
func fileKey(n, v, k string) []byte           { return []byte("file:" + n + ":" + v + ":" + k) }
func filePrefix(n, v string) []byte           { return []byte("file:" + n + ":" + v + ":") }
func dlKey(n, v, k string) []byte             { return []byte("dl:" + n + ":" + v + ":" + k) }
func seqKey(kind string) []byte               { return []byte("seq:" + kind) }
func seqedKey(prefix string, n uint64) []byte { return []byte(fmt.Sprintf("%s:%020d", prefix, n)) }

func getJSON(txn *badger.Txn, key []byte, v any) error {
	it, err := txn.Get(key)
	if errors.Is(err, badger.ErrKeyNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return it.Value(func(b []byte) error { return json.Unmarshal(b, v) })
}

func setJSON(txn *badger.Txn, key []byte, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return txn.Set(key, b)
}

// nextSeq increments and returns the named counter.
func nextSeq(txn *badger.Txn, kind string) (uint64, error) {
	var n uint64
	it, err := txn.Get(seqKey(kind))
	switch {
	case errors.Is(err, badger.ErrKeyNotFound):
	case err != nil:
		return 0, err
	default:
		if err := it.Value(func(b []byte) error { n = binary.BigEndian.Uint64(b); return nil }); err != nil {
			return 0, err
		}
	}
	n++
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], n)
	return n, txn.Set(seqKey(kind), buf[:])
}

// record appends a change-feed entry and an audit entry for one mutation.
func (s *Store) record(txn *badger.Txn, op, actor, name, version, fkey, detail string) error {
	now := s.now()
	cs, err := nextSeq(txn, "chg")
	if err != nil {
		return err
	}
	if err := setJSON(txn, seqedKey("chg", cs), Change{Seq: cs, Time: now, Op: op, Name: name, Version: version, FileKey: fkey, Actor: actor}); err != nil {
		return err
	}
	return s.audit(txn, op, actor, name, version, fkey, detail)
}

// audit appends an audit entry only (mutations that are not package changes,
// such as token management, stay out of the change feed).
func (s *Store) audit(txn *badger.Txn, action, actor, name, version, fkey, detail string) error {
	as, err := nextSeq(txn, "aud")
	if err != nil {
		return err
	}
	return setJSON(txn, seqedKey("aud", as), AuditEntry{Seq: as, Time: s.now(), Actor: actor, Action: action, Name: name, Version: version, FileKey: fkey, Detail: detail})
}

// write runs fn in a read-write transaction under the single-writer lock.
func (s *Store) write(fn func(txn *badger.Txn) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Update(fn)
}

func readCounter(txn *badger.Txn, key []byte) uint64 {
	it, err := txn.Get(key)
	if err != nil {
		return 0
	}
	var n uint64
	it.Value(func(b []byte) error {
		if len(b) == 8 {
			n = binary.BigEndian.Uint64(b)
		}
		return nil
	})
	return n
}

// IncDownload counts one completed download of a file. It is safe to call
// concurrently and does not take the writer lock; it fails with ErrNotFound
// if the file no longer exists (a concurrent delete wins).
func (s *Store) IncDownload(name, version, fkey string) error {
	for i := 0; i < 50; i++ {
		err := s.db.Update(func(txn *badger.Txn) error {
			if _, err := txn.Get(fileKey(name, version, fkey)); errors.Is(err, badger.ErrKeyNotFound) {
				return ErrNotFound
			} else if err != nil {
				return err
			}
			var buf [8]byte
			binary.BigEndian.PutUint64(buf[:], readCounter(txn, dlKey(name, version, fkey))+1)
			return txn.Set(dlKey(name, version, fkey), buf[:])
		})
		if !errors.Is(err, badger.ErrConflict) {
			return err
		}
	}
	return badger.ErrConflict
}

package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	badger "github.com/dgraph-io/badger/v4"
)

// Token scopes.
const (
	ScopeRead    = "read"
	ScopePublish = "publish"
	ScopeReview  = "review"
	ScopeAdmin   = "admin"
)

// ValidScope reports whether s is a token scope.
func ValidScope(s string) bool {
	return s == ScopeRead || s == ScopePublish || s == ScopeReview || s == ScopeAdmin
}

// Token is a stored credential. The secret itself is never stored — only its
// SHA-256.
type Token struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Scopes    []string   `json:"scopes"`
	Prefix    string     `json:"prefix,omitempty"`    // package names must start with this
	Kinds     []string   `json:"kinds,omitempty"`     // package kinds the token may touch
	MaxBytes  int64      `json:"max_bytes,omitempty"` // per-upload size cap
	Delegate  bool       `json:"delegate,omitempty"`  // may state the acting user (X-Registry-Actor)
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	Hash      string     `json:"hash"`
}

// TokenSpec is what a caller chooses when minting a token.
type TokenSpec struct {
	Name      string
	Scopes    []string
	Prefix    string
	Kinds     []string
	MaxBytes  int64
	Delegate  bool
	ExpiresAt *time.Time
}

const tokenPrefix = "qbr_"

// HashToken returns the lookup hash of a bearer secret.
func HashToken(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

func tokKey(id string) []byte    { return []byte("tok:" + id) }
func tokHashKey(h string) []byte { return []byte("tokh:" + h) }

// CreateToken mints a token and returns it together with its secret, which is
// shown exactly once.
func (s *Store) CreateToken(spec TokenSpec, actor string) (Token, string, error) {
	if len(spec.Scopes) == 0 {
		return Token{}, "", invalidf("a token needs at least one scope")
	}
	seen := map[string]bool{}
	var scopes []string
	for _, sc := range spec.Scopes {
		if !ValidScope(sc) {
			return Token{}, "", invalidf("unknown scope %q (read, publish, review, admin)", sc)
		}
		if !seen[sc] {
			seen[sc] = true
			scopes = append(scopes, sc)
		}
	}
	sort.Strings(scopes)
	for _, k := range spec.Kinds {
		if k != "service" && k != "logic" && k != "node" {
			return Token{}, "", invalidf("unknown kind %q", k)
		}
	}
	if len(spec.Name) > 100 {
		return Token{}, "", invalidf("name is too long")
	}
	if spec.MaxBytes < 0 {
		return Token{}, "", invalidf("max_bytes must not be negative")
	}
	var idb, secb [16]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return Token{}, "", err
	}
	if _, err := rand.Read(secb[:]); err != nil {
		return Token{}, "", err
	}
	id := hex.EncodeToString(idb[:6])
	secret := tokenPrefix + id + "_" + base64.RawURLEncoding.EncodeToString(append(secb[:], idb[6:]...))
	tok := Token{
		ID: id, Name: spec.Name, Scopes: scopes, Prefix: spec.Prefix, Kinds: spec.Kinds, MaxBytes: spec.MaxBytes,
		Delegate: spec.Delegate, ExpiresAt: spec.ExpiresAt, CreatedAt: s.now(), Hash: HashToken(secret),
	}
	err := s.write(func(txn *badger.Txn) error {
		if err := setJSON(txn, tokKey(id), tok); err != nil {
			return err
		}
		if err := txn.Set(tokHashKey(tok.Hash), []byte(id)); err != nil {
			return err
		}
		return s.audit(txn, "token.create", actor, "", "", "", fmt.Sprintf("id=%s name=%s scopes=%v", id, spec.Name, scopes))
	})
	if err != nil {
		return Token{}, "", err
	}
	return tok, secret, nil
}

// LookupToken resolves a bearer secret. It returns ErrNotFound for an unknown
// token; revoked and expired tokens are returned as stored so the caller can
// say why.
func (s *Store) LookupToken(secret string) (Token, error) {
	var tok Token
	err := s.db.View(func(txn *badger.Txn) error {
		it, err := txn.Get(tokHashKey(HashToken(secret)))
		if errors.Is(err, badger.ErrKeyNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var id string
		if err := it.Value(func(b []byte) error { id = string(b); return nil }); err != nil {
			return err
		}
		return getJSON(txn, tokKey(id), &tok)
	})
	return tok, err
}

// ListTokens returns every token, newest first. Hashes are cleared.
func (s *Store) ListTokens() ([]Token, error) {
	var out []Token
	err := s.db.View(func(txn *badger.Txn) error {
		it := prefixIter(txn, []byte("tok:"), true)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			var t Token
			if err := it.Item().Value(func(b []byte) error { return json.Unmarshal(b, &t) }); err != nil {
				return err
			}
			t.Hash = ""
			out = append(out, t)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, err
}

// RevokeToken disables a token; the record stays for the audit trail.
// Revoking twice is a no-op.
func (s *Store) RevokeToken(id, actor string) (Token, error) {
	var out Token
	err := s.write(func(txn *badger.Txn) error {
		var t Token
		if err := getJSON(txn, tokKey(id), &t); err != nil {
			return err
		}
		if t.RevokedAt == nil {
			now := s.now()
			t.RevokedAt = &now
			if err := setJSON(txn, tokKey(id), t); err != nil {
				return err
			}
			if err := s.audit(txn, "token.revoke", actor, "", "", "", "id="+id); err != nil {
				return err
			}
		}
		t.Hash = ""
		out = t
		return nil
	})
	return out, err
}

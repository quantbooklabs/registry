// Package auth resolves who is calling the registry and what they may do.
//
// Credentials are bearer secrets: the root admin key (REGISTRY_ADMIN_KEY), or
// a token minted with it. When no admin key is configured the registry is
// open: every request is treated as an administrator and no credential is
// needed or checked. public_read independently controls whether anonymous
// readers are allowed when an admin key is set.
package auth

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/quantbooklabs/registry/internal/store"
)

// Errors. Unauthenticated maps to 401, Forbidden to 403.
var (
	ErrUnauthenticated = errors.New("authentication required")
	ErrBadCredential   = errors.New("invalid or expired credential")
	ErrForbidden       = errors.New("this credential may not do that")
)

// ActorHeader names the real user behind a delegating credential.
const ActorHeader = "X-Registry-Actor"

// Principal is an authenticated caller.
type Principal struct {
	// Actor is recorded as publisher/reviewer: the token's name, "admin",
	// "anonymous" or — for a delegating credential — the stated user.
	Actor string
	// Anonymous is true when no credential was presented.
	Anonymous bool
	// Open is true when the registry runs without an admin key.
	Open bool

	scopes   map[string]bool
	prefix   string
	kinds    []string
	maxBytes int64
	delegate bool
}

// Can reports whether the principal holds a scope. admin implies every scope;
// publish and review imply read.
func (p *Principal) Can(scope string) bool {
	if p.scopes[store.ScopeAdmin] || p.scopes[scope] {
		return true
	}
	if scope == store.ScopeRead {
		return p.scopes[store.ScopePublish] || p.scopes[store.ScopeReview]
	}
	return false
}

// MaxBytes is the token's per-upload cap (0 = none).
func (p *Principal) MaxBytes() int64 { return p.maxBytes }

// AllowsPackage reports whether the principal's name-prefix and kind
// restrictions permit touching a package. A package whose kind is not yet
// known passes the kind check (the caller re-checks once it is).
func (p *Principal) AllowsPackage(name, kind string) bool {
	if p.prefix != "" && !strings.HasPrefix(name, p.prefix) {
		return false
	}
	if len(p.kinds) > 0 && kind != "" {
		ok := false
		for _, k := range p.kinds {
			ok = ok || k == kind
		}
		return ok
	}
	return true
}

// Authenticator resolves credentials.
type Authenticator struct {
	AdminKey   string
	PublicRead bool
	Tokens     *store.Store
	Now        func() time.Time
}

// Open reports whether the registry runs without an admin key.
func (a *Authenticator) Open() bool { return a.AdminKey == "" }

func allScopes() map[string]bool {
	return map[string]bool{store.ScopeAdmin: true, store.ScopeRead: true, store.ScopePublish: true, store.ScopeReview: true}
}

// Authenticate resolves the request's credential. It returns an error only
// for a presented-but-bad credential; whether anonymous access suffices is
// the caller's decision (see Authorize).
func (a *Authenticator) Authenticate(r *http.Request) (*Principal, error) {
	hdr := r.Header.Get("Authorization")
	secret := ""
	if hdr != "" {
		const pfx = "bearer "
		if len(hdr) <= len(pfx) || !strings.EqualFold(hdr[:len(pfx)], pfx) {
			return nil, ErrBadCredential
		}
		secret = strings.TrimSpace(hdr[len(pfx):])
	}

	if a.Open() {
		// Open mode: nothing to check. A stated actor is simply recorded.
		p := &Principal{Actor: "anonymous", Anonymous: secret == "", Open: true, scopes: allScopes(), delegate: true}
		if v := cleanActor(r.Header.Get(ActorHeader)); v != "" {
			p.Actor = v
		}
		return p, nil
	}

	if secret == "" {
		return &Principal{Actor: "anonymous", Anonymous: true, scopes: map[string]bool{}}, nil
	}
	if subtle.ConstantTimeCompare([]byte(secret), []byte(a.AdminKey)) == 1 {
		p := &Principal{Actor: "admin", scopes: allScopes(), delegate: true}
		if v := cleanActor(r.Header.Get(ActorHeader)); v != "" {
			p.Actor = v
		}
		return p, nil
	}

	tok, err := a.Tokens.LookupToken(secret)
	if err != nil {
		return nil, ErrBadCredential
	}
	now := time.Now()
	if a.Now != nil {
		now = a.Now()
	}
	if tok.RevokedAt != nil || (tok.ExpiresAt != nil && !now.Before(*tok.ExpiresAt)) {
		return nil, ErrBadCredential
	}
	p := &Principal{Actor: tok.Name, scopes: map[string]bool{}, prefix: tok.Prefix, kinds: tok.Kinds, maxBytes: tok.MaxBytes, delegate: tok.Delegate}
	if p.Actor == "" {
		p.Actor = "token:" + tok.ID
	}
	for _, s := range tok.Scopes {
		p.scopes[s] = true
	}
	if tok.Delegate {
		if v := cleanActor(r.Header.Get(ActorHeader)); v != "" {
			p.Actor = v
		}
	}
	return p, nil
}

// Authorize authenticates the request and requires scope. An anonymous
// caller may read when public_read is on. Unauthenticated callers get
// ErrUnauthenticated (401), insufficient callers ErrForbidden (403).
func (a *Authenticator) Authorize(r *http.Request, scope string) (*Principal, error) {
	p, err := a.Authenticate(r)
	if err != nil {
		return nil, err
	}
	if scope == store.ScopeRead && p.Anonymous && a.PublicRead {
		return p, nil
	}
	if p.Anonymous && !p.Open {
		return nil, ErrUnauthenticated
	}
	if !p.Can(scope) {
		return nil, ErrForbidden
	}
	return p, nil
}

// cleanActor sanitizes a stated actor name: printable, bounded, no control
// characters.
func cleanActor(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		s = s[:200]
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}

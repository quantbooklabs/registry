package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/quantbooklabs/registry/internal/store"
)

func req(authz, actor string) *http.Request {
	r := httptest.NewRequest("GET", "/v1/packages", nil)
	if authz != "" {
		r.Header.Set("Authorization", authz)
	}
	if actor != "" {
		r.Header.Set(ActorHeader, actor)
	}
	return r
}

func newAuth(t *testing.T, key string, publicRead bool) (*Authenticator, *store.Store) {
	t.Helper()
	st, err := store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &Authenticator{AdminKey: key, PublicRead: publicRead, Tokens: st}, st
}

func TestOpenModeNeedsNoCredential(t *testing.T) {
	a, _ := newAuth(t, "", false) // even with public_read off
	for _, sc := range []string{"read", "publish", "review", "admin"} {
		p, err := a.Authorize(req("", ""), sc)
		if err != nil || !p.Can(sc) {
			t.Fatalf("open mode, scope %s: %v", sc, err)
		}
	}
	// A bogus bearer is ignored in open mode, not an error.
	if _, err := a.Authorize(req("Bearer whatever", ""), "admin"); err != nil {
		t.Fatalf("open mode with a stray token: %v", err)
	}
	p, _ := a.Authorize(req("", "carol"), "publish")
	if p.Actor != "carol" {
		t.Fatalf("actor = %q", p.Actor)
	}
}

func TestAdminKey(t *testing.T) {
	a, _ := newAuth(t, "s3cret", true)
	p, err := a.Authorize(req("Bearer s3cret", ""), "admin")
	if err != nil || p.Actor != "admin" {
		t.Fatalf("%v %+v", err, p)
	}
	for _, bad := range []string{"Bearer wrong", "Bearer ", "Basic s3cret", "s3cret", "Bearer s3cret2"} {
		if _, err := a.Authorize(req(bad, ""), "read"); !errors.Is(err, ErrBadCredential) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// The admin key may state the real user.
	p, _ = a.Authorize(req("Bearer s3cret", "dave"), "publish")
	if p.Actor != "dave" {
		t.Fatalf("delegated actor = %q", p.Actor)
	}
	if p, _ := a.Authorize(req("Bearer s3cret", "bad\nname"), "publish"); p.Actor != "admin" {
		t.Fatalf("control characters in the actor must be ignored: %q", p.Actor)
	}
}

func TestAnonymousReadsFollowPublicRead(t *testing.T) {
	pub, _ := newAuth(t, "k", true)
	if _, err := pub.Authorize(req("", ""), "read"); err != nil {
		t.Fatalf("public read: %v", err)
	}
	if _, err := pub.Authorize(req("", ""), "publish"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("anonymous publish: %v", err)
	}
	if _, err := pub.Authorize(req("", ""), "review"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("anonymous review: %v", err)
	}
	priv, _ := newAuth(t, "k", false)
	if _, err := priv.Authorize(req("", ""), "read"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("private read: %v", err)
	}
}

func TestTokenScopes(t *testing.T) {
	a, st := newAuth(t, "k", false)
	mint := func(spec store.TokenSpec) string {
		_, secret, err := st.CreateToken(spec, "test")
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + secret
	}
	reader := mint(store.TokenSpec{Name: "ro", Scopes: []string{"read"}})
	pub := mint(store.TokenSpec{Name: "ci", Scopes: []string{"publish"}})
	rev := mint(store.TokenSpec{Name: "reviewer", Scopes: []string{"review"}})
	adm := mint(store.TokenSpec{Name: "root2", Scopes: []string{"admin"}})

	cases := []struct {
		tok, scope string
		ok         bool
	}{
		{reader, "read", true}, {reader, "publish", false}, {reader, "review", false}, {reader, "admin", false},
		{pub, "read", true}, {pub, "publish", true}, {pub, "review", false}, {pub, "admin", false},
		{rev, "read", true}, {rev, "review", true}, {rev, "publish", false}, {rev, "admin", false},
		{adm, "read", true}, {adm, "publish", true}, {adm, "review", true}, {adm, "admin", true},
	}
	for _, c := range cases {
		_, err := a.Authorize(req(c.tok, ""), c.scope)
		if c.ok && err != nil {
			t.Errorf("%s: want ok, got %v", c.scope, err)
		}
		if !c.ok && !errors.Is(err, ErrForbidden) {
			t.Errorf("%s: want forbidden, got %v", c.scope, err)
		}
	}
	if p, _ := a.Authorize(req(pub, ""), "publish"); p.Actor != "ci" {
		t.Fatalf("actor = %q", p.Actor)
	}
	// Without delegate the stated actor is ignored.
	if p, _ := a.Authorize(req(pub, "mallory"), "publish"); p.Actor != "ci" {
		t.Fatalf("non-delegating token let the caller choose the actor: %q", p.Actor)
	}
}

func TestDelegateToken(t *testing.T) {
	a, st := newAuth(t, "k", false)
	_, secret, _ := st.CreateToken(store.TokenSpec{Name: "hub", Scopes: []string{"publish", "review"}, Delegate: true}, "t")
	p, err := a.Authorize(req("Bearer "+secret, "0xabc"), "publish")
	if err != nil || p.Actor != "0xabc" {
		t.Fatalf("%v %+v", err, p)
	}
}

func TestRevokedAndExpired(t *testing.T) {
	a, st := newAuth(t, "k", false)
	tok, secret, _ := st.CreateToken(store.TokenSpec{Name: "x", Scopes: []string{"read"}}, "t")
	if _, err := a.Authorize(req("Bearer "+secret, ""), "read"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RevokeToken(tok.ID, "t"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Authorize(req("Bearer "+secret, ""), "read"); !errors.Is(err, ErrBadCredential) {
		t.Fatalf("revoked: %v", err)
	}

	soon := time.Now().Add(time.Hour)
	_, secret2, _ := st.CreateToken(store.TokenSpec{Name: "y", Scopes: []string{"read"}, ExpiresAt: &soon}, "t")
	if _, err := a.Authorize(req("Bearer "+secret2, ""), "read"); err != nil {
		t.Fatalf("not yet expired: %v", err)
	}
	a.Now = func() time.Time { return soon.Add(time.Second) }
	if _, err := a.Authorize(req("Bearer "+secret2, ""), "read"); !errors.Is(err, ErrBadCredential) {
		t.Fatalf("expired: %v", err)
	}
}

func TestRestrictions(t *testing.T) {
	a, st := newAuth(t, "k", false)
	_, secret, _ := st.CreateToken(store.TokenSpec{Name: "acme-ci", Scopes: []string{"publish"}, Prefix: "acme-", Kinds: []string{"service"}, MaxBytes: 1000}, "t")
	p, err := a.Authorize(req("Bearer "+secret, ""), "publish")
	if err != nil {
		t.Fatal(err)
	}
	if !p.AllowsPackage("acme-feed", "service") || !p.AllowsPackage("acme-feed", "") {
		t.Fatal("matching package refused")
	}
	if p.AllowsPackage("other-feed", "service") || p.AllowsPackage("acme-feed", "logic") || p.AllowsPackage("acme-node", "node") {
		t.Fatal("restriction not enforced")
	}
	if p.MaxBytes() != 1000 {
		t.Fatalf("MaxBytes = %d", p.MaxBytes())
	}
	adm, _ := a.Authorize(req("Bearer k", ""), "publish")
	if !adm.AllowsPackage("anything", "node") {
		t.Fatal("the admin key has no restrictions")
	}
}

func TestTokenValidation(t *testing.T) {
	_, st := newAuth(t, "k", false)
	bad := []store.TokenSpec{
		{Name: "x"},
		{Name: "x", Scopes: []string{"root"}},
		{Name: "x", Scopes: []string{"read"}, Kinds: []string{"plugin"}},
		{Name: "x", Scopes: []string{"read"}, MaxBytes: -1},
	}
	for i, b := range bad {
		if _, _, err := st.CreateToken(b, "t"); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("case %d: %v", i, err)
		}
	}
	tok, secret, err := st.CreateToken(store.TokenSpec{Name: "ok", Scopes: []string{"read", "read", "publish"}}, "t")
	if err != nil || len(tok.Scopes) != 2 {
		t.Fatalf("%+v %v", tok, err)
	}
	list, _ := st.ListTokens()
	if len(list) != 1 || list[0].Hash != "" {
		t.Fatalf("list must never expose hashes: %+v", list)
	}
	if _, err := st.LookupToken(secret + "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("near-miss secret: %v", err)
	}
	// Secrets are not stored.
	got, _ := st.LookupToken(secret)
	if got.Hash == secret || got.Hash != store.HashToken(secret) {
		t.Fatal("secret handling")
	}
	// Token management stays out of the package change feed but is audited.
	if chg, _, _ := st.Changes(0, 0); len(chg) != 0 {
		t.Fatalf("token ops in the change feed: %v", chg)
	}
	if aud, _ := st.Audit(10); len(aud) == 0 || aud[0].Action != "token.create" {
		t.Fatalf("audit = %+v", aud)
	}
}

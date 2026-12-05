package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/quantbooklabs/registry/client"
	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/pack"
	"github.com/quantbooklabs/registry/internal/server"
	"github.com/quantbooklabs/registry/internal/store"
)

// startReviewRegistry serves a registry with review: required.
func startReviewRegistry(t *testing.T, adminKey string) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("REGISTRY_ADMIN_KEY", "")
	cfg := server.Config{DataDir: dir, Review: server.ReviewRequired, AdminKey: adminKey}
	cfg.Limits.AnonRatePerMinute = -1
	if err := cfg.Defaults(); err != nil {
		t.Fatal(err)
	}
	cfg.AdminKey = adminKey
	bs, _ := blob.Open(filepath.Join(dir, "blobs"))
	st, err := store.Open(filepath.Join(dir, "meta"))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(server.New(cfg, st, bs, nil))
	t.Cleanup(func() { ts.Close(); st.Close() })
	return ts.URL
}

func TestPublishApproveFlag(t *testing.T) {
	const admin = "admin-key"
	url := startReviewRegistry(t, admin)
	ctx := context.Background()
	ac := client.New(url, admin)

	mk := func(t *testing.T, scopes ...string) *client.Client {
		tok, err := ac.CreateToken(ctx, client.TokenRequest{Name: strings.Join(scopes, "-"), Scopes: scopes})
		if err != nil {
			t.Fatal(err)
		}
		return client.New(url, tok.Secret)
	}
	publish := func(t *testing.T, c *client.Client, name string, o client.UploadOptions) (client.PublishResult, error) {
		res, err := pack.Module(logicDir(t, name, "1.0.0"), pack.Options{OutDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		return publishZip(ctx, c, res.OutPath, o)
	}

	// Without the flag an admin publish is pending, like anyone's.
	r, err := publish(t, ac, "plain", client.UploadOptions{})
	if err != nil || r.State != "pending" {
		t.Fatalf("no flag: %+v %v", r, err)
	}
	// With the flag a review-scope credential publishes approved in one call.
	r, err = publish(t, ac, "flagged", client.UploadOptions{Approve: true})
	if err != nil || r.State != "approved" {
		t.Fatalf("admin flag: %+v %v", r, err)
	}
	rv := mk(t, "publish", "review")
	if r, err = publish(t, rv, "reviewer", client.UploadOptions{Approve: true}); err != nil || r.State != "approved" {
		t.Fatalf("review-scope flag: %+v %v", r, err)
	}
	// A publish-only credential asking for approval is refused, not ignored.
	pc := mk(t, "publish")
	if _, err = publish(t, pc, "sneaky", client.UploadOptions{Approve: true}); err == nil {
		t.Fatal("publish-only token approved its own upload")
	}
	var ae *client.APIError
	if !asAPIError(err, &ae) || ae.Status != http.StatusForbidden {
		t.Fatalf("want 403, got %v", err)
	}
	// ...and without the flag it still publishes, pending.
	if r, err = publish(t, pc, "sneaky", client.UploadOptions{}); err != nil || r.State != "pending" {
		t.Fatalf("publish-only: %+v %v", r, err)
	}
}

func publishZip(ctx context.Context, c *client.Client, zipPath string, o client.UploadOptions) (client.PublishResult, error) {
	f, err := os.Open(zipPath)
	if err != nil {
		return client.PublishResult{}, err
	}
	defer f.Close()
	fi, _ := f.Stat()
	return c.Publish(ctx, f, fi.Size(), o)
}

func asAPIError(err error, target **client.APIError) bool { return errors.As(err, target) }

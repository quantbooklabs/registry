package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUploadsSendRawBodiesAndHeaders(t *testing.T) {
	var got struct {
		method, path, query, auth, ct, sum string
		length                             int64
		body                               string
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.method, got.path, got.query = r.Method, r.URL.EscapedPath(), r.URL.RawQuery
		got.auth, got.ct, got.sum, got.length, got.body = r.Header.Get("Authorization"), r.Header.Get("Content-Type"), r.Header.Get("X-Checksum-Sha256"), r.ContentLength, string(b)
		w.WriteHeader(201)
		w.Write([]byte(`{"name":"n","version":"1.0.0","created":true,"state":"pending"}`))
	}))
	defer ts.Close()
	c := New(ts.URL+"/", "tok")

	res, err := c.Publish(context.Background(), strings.NewReader("ZIPBYTES"), 8, UploadOptions{Channel: "beta", SHA256: "abc"})
	if err != nil || !res.Created || res.Name != "n" {
		t.Fatalf("%+v %v", res, err)
	}
	if got.method != "POST" || got.path != "/v1/packages" || got.query != "channel=beta" || got.auth != "Bearer tok" || got.sum != "abc" || got.length != 8 || got.body != "ZIPBYTES" {
		t.Fatalf("request = %+v", got)
	}
	if _, err := c.PutNodeManifest(context.Background(), "quantbook-node", "0.1.0", []byte(`{}`), UploadOptions{}); err != nil || got.method != "PUT" || got.path != "/v1/packages/quantbook-node/0.1.0/manifest" || got.body != "{}" {
		t.Fatalf("manifest request = %+v %v", got, err)
	}
	if _, err := c.PutNodeFile(context.Background(), "quantbook-node", "0.1.0", "linux-arm64", "commercial", strings.NewReader("BIN"), 3, UploadOptions{}); err != nil ||
		got.path != "/v1/packages/quantbook-node/0.1.0/files/linux-arm64" || got.query != "variant=commercial" || got.body != "BIN" {
		t.Fatalf("file request = %+v %v", got, err)
	}
}

func TestAPIError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		w.Write([]byte(`{"error":{"code":"conflict","message":"already published"}}`))
	}))
	defer ts.Close()
	_, err := New(ts.URL, "").Publish(context.Background(), strings.NewReader("x"), 1, UploadOptions{})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 409 || ae.Code != "conflict" || !strings.Contains(err.Error(), "already published") {
		t.Fatalf("err = %v", err)
	}
	// A non-JSON error body still yields an APIError.
	ts2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "bad gateway", 502) }))
	defer ts2.Close()
	if _, err := New(ts2.URL, "").Info(context.Background()); !errors.As(err, &ae) || ae.Status != 502 {
		t.Fatalf("err = %v", err)
	}
}

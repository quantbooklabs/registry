// Package client is a Go client for the registry's HTTP API.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to one registry.
type Client struct {
	// Base is the registry's base URL, e.g. https://registry.example.org.
	Base string
	// Token is the bearer credential (admin key or token); empty for
	// anonymous access.
	Token string
	HTTP  *http.Client
}

// New returns a client for base. A trailing slash on base is ignored.
func New(base, token string) *Client {
	return &Client{Base: strings.TrimRight(base, "/"), Token: token, HTTP: &http.Client{Timeout: 0}}
}

// APIError is an error response from the registry.
type APIError struct {
	Status  int
	Code    string
	Message string
	Reason  string
}

func (e *APIError) Error() string {
	s := fmt.Sprintf("registry: %s (%d %s)", e.Message, e.Status, e.Code)
	if e.Reason != "" {
		s += ": " + e.Reason
	}
	return s
}

func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader, contentType string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return nil, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req, nil
}

// do sends a request and decodes a JSON response into out (when non-nil).
func (c *Client) do(req *http.Request, out any) (*http.Response, error) {
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return resp, decodeError(resp)
	}
	if out != nil && resp.StatusCode != http.StatusNoContent {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return resp, fmt.Errorf("decoding response: %w", err)
		}
	}
	return resp, nil
}

func decodeError(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Reason  string `json:"reason"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &e) == nil && e.Error.Code != "" {
		return &APIError{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message, Reason: e.Error.Reason}
	}
	return &APIError{Status: resp.StatusCode, Code: "http_error", Message: strings.TrimSpace(string(b))}
}

func (c *Client) json(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	ct := ""
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body, ct = bytes.NewReader(b), "application/json"
	}
	req, err := c.newRequest(ctx, method, path, body, ct)
	if err != nil {
		return err
	}
	_, err = c.do(req, out)
	return err
}

// TokenRequest is what CreateToken sends.
type TokenRequest struct {
	Name      string   `json:"name"`
	Scopes    []string `json:"scopes"`
	Prefix    string   `json:"prefix,omitempty"`
	Kinds     []string `json:"kinds,omitempty"`
	MaxBytes  int64    `json:"max_upload_bytes,omitempty"`
	Delegate  bool     `json:"delegate,omitempty"`
	ExpiresIn int64    `json:"expires_in,omitempty"` // seconds
}

// Token describes a stored token.
type Token struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Scopes    []string   `json:"scopes"`
	Prefix    string     `json:"prefix,omitempty"`
	Kinds     []string   `json:"kinds,omitempty"`
	MaxBytes  int64      `json:"max_upload_bytes,omitempty"`
	Delegate  bool       `json:"delegate,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// CreatedToken is a new token with its secret, shown once.
type CreatedToken struct {
	Token
	Secret string `json:"token"`
}

// CreateToken mints a token (admin credential required).
func (c *Client) CreateToken(ctx context.Context, r TokenRequest) (CreatedToken, error) {
	var out CreatedToken
	err := c.json(ctx, "POST", "/v1/tokens", r, &out)
	return out, err
}

// ListTokens lists every token.
func (c *Client) ListTokens(ctx context.Context) ([]Token, error) {
	var out struct {
		Tokens []Token `json:"tokens"`
	}
	err := c.json(ctx, "GET", "/v1/tokens", nil, &out)
	return out.Tokens, err
}

// RevokeToken disables a token.
func (c *Client) RevokeToken(ctx context.Context, id string) (Token, error) {
	var out Token
	err := c.json(ctx, "DELETE", "/v1/tokens/"+url.PathEscape(id), nil, &out)
	return out, err
}

// PublishResult is the registry's answer to an upload.
type PublishResult struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Channel      string `json:"channel"`
	Target       string `json:"target,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	Size         int64  `json:"size,omitempty"`
	DownloadPath string `json:"download_path,omitempty"`
	// Created is false when the identical content was already published (the
	// upload was a no-op).
	Created bool `json:"created"`
}

// UploadOptions tunes an upload.
type UploadOptions struct {
	// Channel is "stable" (default) or "beta".
	Channel string
	// SHA256 makes the registry verify the bytes before storing anything.
	SHA256 string
	// Approve asks the registry to approve the version at publish time
	// instead of leaving it pending. The credential needs the review scope.
	Approve bool
}

func (c *Client) upload(ctx context.Context, method, path string, q url.Values, body io.Reader, size int64, o UploadOptions) (PublishResult, error) {
	if o.Channel != "" {
		q.Set("channel", o.Channel)
	}
	if o.Approve {
		q.Set("approve", "1")
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	req, err := c.newRequest(ctx, method, path, body, "application/octet-stream")
	if err != nil {
		return PublishResult{}, err
	}
	if size >= 0 {
		req.ContentLength = size
	}
	if o.SHA256 != "" {
		req.Header.Set("X-Checksum-Sha256", o.SHA256)
	}
	var out PublishResult
	_, err = c.do(req, &out)
	return out, err
}

// Publish uploads a service or logic zip (POST /v1/packages). size is the
// body length (-1 if unknown). Name, version and kind come from the zip's
// manifest.
func (c *Client) Publish(ctx context.Context, zip io.Reader, size int64, o UploadOptions) (PublishResult, error) {
	return c.upload(ctx, "POST", "/v1/packages", url.Values{}, zip, size, o)
}

// PutNodeManifest uploads a node release's manifest.json, the first step of
// publishing a node release.
func (c *Client) PutNodeManifest(ctx context.Context, name, version string, manifest []byte, o UploadOptions) (PublishResult, error) {
	p := fmt.Sprintf("/v1/packages/%s/%s/manifest", url.PathEscape(name), url.PathEscape(version))
	return c.upload(ctx, "PUT", p, url.Values{}, bytes.NewReader(manifest), int64(len(manifest)), o)
}

// PutNodeFile uploads one binary of a node release (its manifest must already
// be uploaded). variant may be empty.
func (c *Client) PutNodeFile(ctx context.Context, name, version, target, variant string, file io.Reader, size int64, o UploadOptions) (PublishResult, error) {
	p := fmt.Sprintf("/v1/packages/%s/%s/files/%s", url.PathEscape(name), url.PathEscape(version), url.PathEscape(target))
	q := url.Values{}
	if variant != "" {
		q.Set("variant", variant)
	}
	return c.upload(ctx, "PUT", p, q, file, size, o)
}

// Descriptor returns the release descriptor of one file — the exact bytes a
// release signature covers (surrounding whitespace removed by the signer).
func (c *Client) Descriptor(ctx context.Context, name, version, target, variant string) ([]byte, error) {
	req, err := c.newRequest(ctx, "GET", filePath(name, version, target, variant, "/descriptor"), nil, "")
	if err != nil {
		return nil, err
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, decodeError(resp)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<16))
}

// PutSignature attaches a detached signature to one file (PUT …/signature).
// Repeating the same signature is a no-op; a different one is 409.
func (c *Client) PutSignature(ctx context.Context, name, version, target, variant, signature string) error {
	req, err := c.newRequest(ctx, "PUT", filePath(name, version, target, variant, "/signature"), strings.NewReader(signature), "text/plain")
	if err != nil {
		return err
	}
	_, err = c.do(req, nil)
	return err
}

func filePath(name, version, target, variant, suffix string) string {
	p := fmt.Sprintf("/v1/packages/%s/%s/files/%s%s", url.PathEscape(name), url.PathEscape(version), url.PathEscape(target), suffix)
	if variant != "" {
		p += "?variant=" + url.QueryEscape(variant)
	}
	return p
}

// Info returns GET /v1/ (version, review mode, limits).
func (c *Client) Info(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.json(ctx, "GET", "/v1/", nil, &out)
	return out, err
}

// HasBlob reports whether the registry already stores a blob (admin).
func (c *Client) HasBlob(ctx context.Context, digest string) (bool, error) {
	req, err := c.newRequest(ctx, "HEAD", "/v1/admin/blobs/"+url.PathEscape(digest), nil, "")
	if err != nil {
		return false, err
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return false, err
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case 200:
		return true, nil
	case 404:
		return false, nil
	}
	return false, &APIError{Status: resp.StatusCode, Code: "http_error", Message: "HEAD blob: " + resp.Status}
}

// PutBlob uploads a blob by digest (admin); the registry refuses it unless
// the bytes hash to digest.
func (c *Client) PutBlob(ctx context.Context, digest string, r io.Reader, size int64) error {
	req, err := c.newRequest(ctx, "PUT", "/v1/admin/blobs/"+url.PathEscape(digest), r, "application/octet-stream")
	if err != nil {
		return err
	}
	if size >= 0 {
		req.ContentLength = size
	}
	_, err = c.do(req, nil)
	return err
}

// ImportResult is the registry's answer to ImportVersion.
type ImportResult struct {
	Created bool `json:"created"`
	Changed bool `json:"changed"`
}

// ImportVersion lands a complete version record (admin). Every blob its files
// name must already be stored.
func (c *Client) ImportVersion(ctx context.Context, record []byte) (ImportResult, error) {
	req, err := c.newRequest(ctx, "PUT", "/v1/admin/import", bytes.NewReader(record), "application/json")
	if err != nil {
		return ImportResult{}, err
	}
	var out ImportResult
	_, err = c.do(req, &out)
	return out, err
}

// DeleteVersion hard-deletes a version (admin). A missing version is not an
// error.
func (c *Client) DeleteVersion(ctx context.Context, name, version string) error {
	err := c.json(ctx, "DELETE", "/v1/packages/"+url.PathEscape(name)+"/"+url.PathEscape(version), nil, nil)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == 404 {
		return nil
	}
	return err
}

// Maintenance is the JSON result of the admin maintenance endpoints.
type Maintenance map[string]any

// Admin runs a maintenance endpoint: "backup", "verify", "gc" or "copy".
// body may be nil. The result is the endpoint's JSON report.
func (c *Client) Admin(ctx context.Context, op string, query url.Values, body any) (Maintenance, error) {
	p := "/v1/admin/" + op
	if len(query) > 0 {
		p += "?" + query.Encode()
	}
	var out Maintenance
	err := c.json(ctx, "POST", p, body, &out)
	return out, err
}

// DownloadBackup streams GET /v1/admin/backup into w.
func (c *Client) DownloadBackup(ctx context.Context, w io.Writer) (int64, error) {
	req, err := c.newRequest(ctx, "GET", "/v1/admin/backup", nil, "")
	if err != nil {
		return 0, err
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, decodeError(resp)
	}
	return io.Copy(w, resp.Body)
}

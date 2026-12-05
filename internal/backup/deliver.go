package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ExpandTarget replaces {ts} in a backup target with the UTC time as
// 20060102T150405Z, so scheduled backups get distinct names.
func ExpandTarget(target string, now time.Time) string {
	return strings.ReplaceAll(target, "{ts}", now.UTC().Format("20060102T150405Z"))
}

// ValidateTarget checks a backup target: file:///absolute/path, https://… or
// http:// to a loopback address (for local testing). It returns the parsed URL.
func ValidateTarget(target string) (*url.URL, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("invalid backup target: %w", err)
	}
	switch u.Scheme {
	case "file":
		if u.Host != "" && u.Host != "localhost" {
			return nil, fmt.Errorf("file:// targets name a path on this machine (file:///path/to/snapshot.tar)")
		}
		p := filepath.Clean(u.Path)
		if !filepath.IsAbs(u.Path) || strings.Contains(u.Path, "..") || p == "/" {
			return nil, fmt.Errorf("file:// target needs an absolute path without '..'")
		}
	case "https":
		if u.Host == "" {
			return nil, fmt.Errorf("https target has no host")
		}
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, fmt.Errorf("plain http targets are only accepted for loopback addresses; use https")
		}
	default:
		return nil, fmt.Errorf("unsupported backup target %q (use file:///path, https://… or http://127.0.0.1…)", target)
	}
	return u, nil
}

// DeliverResult describes a delivered snapshot.
type DeliverResult struct {
	Target string `json:"target"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Deliver sends the finished snapshot file to its target: a file:// path is
// written atomically (temp file + rename), an http(s) target receives it with
// a single PUT carrying Content-Length (what presigned object-store URLs
// need).
func Deliver(ctx context.Context, snapshotPath, target string) (DeliverResult, error) {
	u, err := ValidateTarget(target)
	if err != nil {
		return DeliverResult{}, err
	}
	f, err := os.Open(snapshotPath)
	if err != nil {
		return DeliverResult{}, err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return DeliverResult{}, err
	}
	res := DeliverResult{Target: redact(u), Bytes: size, SHA256: hex.EncodeToString(h.Sum(nil))}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return res, err
	}

	if u.Scheme == "file" {
		dst := filepath.FromSlash(u.Path)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return res, err
		}
		tmp := dst + ".partial"
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return res, err
		}
		if _, err := io.Copy(out, f); err != nil {
			out.Close()
			os.Remove(tmp)
			return res, err
		}
		if err := out.Sync(); err != nil {
			out.Close()
			os.Remove(tmp)
			return res, err
		}
		if err := out.Close(); err != nil {
			os.Remove(tmp)
			return res, err
		}
		return res, os.Rename(tmp, dst)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), f)
	if err != nil {
		return res, err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/x-tar")
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return res, fmt.Errorf("uploading snapshot: %s", stripURL(err))
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 != 2 {
		return res, fmt.Errorf("uploading snapshot: target answered %s", resp.Status)
	}
	return res, nil
}

// redact drops the query string (presigned URLs carry credentials there).
func redact(u *url.URL) string {
	c := *u
	c.RawQuery, c.User = "", nil
	return c.String()
}

// stripURL keeps a transport error from echoing a presigned URL.
func stripURL(err error) string {
	if ue, ok := err.(*url.Error); ok {
		return ue.Op + ": " + ue.Err.Error()
	}
	return err.Error()
}

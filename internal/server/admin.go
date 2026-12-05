package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/quantbooklabs/registry/client"
	"github.com/quantbooklabs/registry/internal/backup"
	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/store"
)

func (s *Server) adminRoutes() {
	m := s.mux
	m.HandleFunc("GET /v1/admin/backup", s.backupDownload)
	m.HandleFunc("POST /v1/admin/backup", s.backupTo)
	m.HandleFunc("POST /v1/admin/verify", s.verify)
	m.HandleFunc("POST /v1/admin/gc", s.gc)
	m.HandleFunc("POST /v1/admin/copy", s.copyNow)
	m.HandleFunc("HEAD /v1/admin/blobs/{digest}", s.blobHead)
	m.HandleFunc("PUT /v1/admin/blobs/{digest}", s.blobPut)
	m.HandleFunc("PUT /v1/admin/import", s.importVersion)
}

// backupDownload: GET /v1/admin/backup — the snapshot tar as the response.
func (s *Server) backupDownload(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.need(w, r, store.ScopeAdmin); !ok {
		return
	}
	s.maint.RLock()
	defer s.maint.RUnlock()
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", `attachment; filename="registry-`+time.Now().UTC().Format("20060102T150405Z")+`.tar"`)
	if _, err := backup.Snapshot(s.st, s.blobs, w, Version); err != nil {
		// Headers are gone; the truncated tar is the signal. Log it.
		s.logger.Printf("backup download failed: %v", err)
	}
}

// snapshotFile writes a snapshot to a temporary file and returns its path.
func (s *Server) snapshotFile() (string, backup.Stats, error) {
	s.maint.RLock()
	defer s.maint.RUnlock()
	f, err := os.CreateTemp("", "registry-snapshot-*.tar")
	if err != nil {
		return "", backup.Stats{}, err
	}
	defer f.Close()
	stats, err := backup.Snapshot(s.st, s.blobs, f, Version)
	if err != nil {
		os.Remove(f.Name())
		return "", stats, err
	}
	return f.Name(), stats, nil
}

// RunBackup takes a snapshot and delivers it to target ({ts} is expanded).
func (s *Server) RunBackup(ctx context.Context, target string) (map[string]any, error) {
	target = backup.ExpandTarget(target, time.Now())
	if _, err := backup.ValidateTarget(target); err != nil {
		return nil, fmt.Errorf("%w: %v", store.ErrInvalid, err)
	}
	path, stats, err := s.snapshotFile()
	if err != nil {
		return nil, err
	}
	defer os.Remove(path)
	res, err := backup.Deliver(ctx, path, target)
	if err != nil {
		return nil, err
	}
	return map[string]any{"target": res.Target, "bytes": res.Bytes, "sha256": res.SHA256, "blobs": stats.Blobs, "blob_bytes": stats.BlobBytes}, nil
}

// backupTo: POST /v1/admin/backup {"url": "file:///…/snap-{ts}.tar" | "https://…"}.
func (s *Server) backupTo(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeAdmin)
	if !ok {
		return
	}
	var in struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil || in.URL == "" {
		writeErr(w, 400, "bad_request", `body must be {"url": "file:///path/snapshot.tar"} or an https:// URL`)
		return
	}
	res, err := s.RunBackup(r.Context(), in.URL)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.logger.Printf("backup by %s -> %v", p.Actor, res["target"])
	writeJSON(w, 200, res)
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.need(w, r, store.ScopeAdmin); !ok {
		return
	}
	s.maint.RLock()
	rep, err := backup.Verify(s.st, s.blobs)
	s.maint.RUnlock()
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, rep)
}

func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeAdmin)
	if !ok {
		return
	}
	q := r.URL.Query()
	opt := backup.GCOptions{MinAge: time.Hour, DryRun: q.Get("dry_run") == "1" || q.Get("dry_run") == "true"}
	if v := q.Get("min_age"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			writeErr(w, 400, "bad_request", "min_age must be a duration like 1h or 0s")
			return
		}
		opt.MinAge = d
	}
	s.maint.Lock()
	rep, err := backup.GC(s.st, s.blobs, opt)
	s.maint.Unlock()
	if err != nil {
		s.fail(w, err)
		return
	}
	if !opt.DryRun {
		s.logger.Printf("gc by %s: removed %d blobs (%d bytes)", p.Actor, rep.Removed, rep.BytesFreed)
	}
	writeJSON(w, 200, rep)
}

// RunCopy copies everything new since the remote's cursor into dest.
func (s *Server) RunCopy(ctx context.Context, destURL, token string) (backup.CopyReport, error) {
	if _, err := backup.ValidateTarget(destURL); err != nil {
		return backup.CopyReport{}, fmt.Errorf("%w: %v", store.ErrInvalid, err)
	}
	c := &backup.Copier{Store: s.st, Blobs: s.blobs, Dest: client.New(destURL, token), URL: destURL}
	s.maint.RLock()
	defer s.maint.RUnlock()
	return c.Run(ctx)
}

// copyNow: POST /v1/admin/copy {"url": "https://other-registry", "token": "…"}.
func (s *Server) copyNow(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.need(w, r, store.ScopeAdmin); !ok {
		return
	}
	var in struct {
		URL   string `json:"url"`
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil || in.URL == "" {
		writeErr(w, 400, "bad_request", `body must be {"url": "https://other-registry", "token": "<its admin credential>"}`)
		return
	}
	rep, err := s.RunCopy(r.Context(), in.URL, in.Token)
	if err != nil {
		var ae *client.APIError
		if errors.As(err, &ae) {
			writeErr(w, 502, "copy_failed", err.Error())
			return
		}
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, rep)
}

func (s *Server) blobHead(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.need(w, r, store.ScopeAdmin); !ok {
		return
	}
	size, err := s.blobs.Stat(r.PathValue("digest"))
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(200)
}

// blobPut stores a blob by digest; the bytes must hash to it.
func (s *Server) blobPut(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeAdmin)
	if !ok {
		return
	}
	d := r.PathValue("digest")
	if !blob.ValidDigest(d) {
		s.fail(w, blob.ErrBadDigest)
		return
	}
	info, err := s.blobs.Put(r.Body, blob.PutOptions{MaxBytes: s.uploadLimit(p), SizeHint: r.ContentLength, ExpectSHA256: d})
	if err != nil {
		s.fail(w, err)
		return
	}
	status := http.StatusCreated
	if info.Existed {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{"sha256": info.SHA256, "size": info.Size, "created": !info.Existed})
}

// importVersion: PUT /v1/admin/import — a complete version record (as returned
// by GET /v1/packages/{name}/{version}?… for a reviewer, or as read from
// another registry's store). Its blobs must already be uploaded.
func (s *Server) importVersion(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeAdmin)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	if err != nil {
		s.fail(w, err)
		return
	}
	var v store.Version
	if err := json.Unmarshal(raw, &v); err != nil {
		writeErr(w, 400, "bad_request", "body is not a version record: "+err.Error())
		return
	}
	for _, f := range v.Files {
		size, err := s.blobs.Stat(f.SHA256)
		if err != nil {
			writeErr(w, 409, "conflict", fmt.Sprintf("blob %s of file %q is not stored; upload it first (PUT /v1/admin/blobs/%s)", f.SHA256, f.Target, f.SHA256))
			return
		}
		if size != f.Size {
			writeErr(w, 409, "conflict", fmt.Sprintf("blob %s has %d bytes, the record says %d", f.SHA256, size, f.Size))
			return
		}
	}
	res, err := s.st.ImportVersion(v, p.Actor)
	if err != nil {
		s.fail(w, err)
		return
	}
	status := http.StatusOK
	if res.Created {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]bool{"created": res.Created, "changed": res.Changed})
}

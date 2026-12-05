package server

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/quantbooklabs/registry/internal/auth"
	"github.com/quantbooklabs/registry/internal/store"
	"github.com/quantbooklabs/registry/pkgfmt"
)

type fileView struct {
	Target       string `json:"target"`
	Variant      string `json:"variant,omitempty"`
	Filename     string `json:"filename"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Downloads    uint64 `json:"downloads"`
	Signature    string `json:"signature,omitempty"`
	DownloadPath string `json:"download_path"`
}

type versionView struct {
	Name       string          `json:"name"`
	Kind       string          `json:"kind"`
	Version    string          `json:"version"`
	State      string          `json:"state"`
	Channel    string          `json:"channel"`
	Protocol   string          `json:"protocol"`
	Publisher  string          `json:"publisher,omitempty"`
	Note       string          `json:"note,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
	Downloads  uint64          `json:"downloads"`
	YankReason string          `json:"yank_reason,omitempty"`
	YankedAt   *time.Time      `json:"yanked_at,omitempty"`
	Reviewer   string          `json:"reviewer,omitempty"`
	ReviewedAt *time.Time      `json:"reviewed_at,omitempty"`
	ReviewNote string          `json:"review_note,omitempty"`
	Files      []fileView      `json:"files"`
	Manifest   json.RawMessage `json:"manifest,omitempty"`
}

func viewOf(v store.Version, p *auth.Principal, withManifest bool) versionView {
	out := versionView{
		Name: v.Name, Kind: v.Kind, Version: v.Version, State: v.State, Channel: v.Channel, Protocol: v.Protocol,
		Publisher: v.Publisher, Note: v.Note, CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt, Downloads: v.Downloads,
		YankReason: v.YankReason, YankedAt: v.YankedAt, Files: []fileView{},
	}
	if p.Can(store.ScopeReview) {
		out.Reviewer, out.ReviewedAt, out.ReviewNote = v.Reviewer, v.ReviewedAt, v.ReviewNote
	}
	for _, f := range v.Files {
		out.Files = append(out.Files, fileView{
			Target: f.Target, Variant: f.Variant, Filename: f.Filename, SHA256: f.SHA256, Size: f.Size,
			Downloads: f.Downloads, Signature: f.Signature, DownloadPath: downloadPath(v.Kind, v.Name, v.Version, f),
		})
	}
	if withManifest {
		out.Manifest = v.Manifest
	}
	return out
}

func pageParams(r *http.Request) (limit, offset int, err error) {
	limit = 100
	q := r.URL.Query()
	if v := q.Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 || limit > 500 {
			return 0, 0, fmt.Errorf("%w: limit must be 1 to 500", store.ErrInvalid)
		}
	}
	if v := q.Get("offset"); v != "" {
		if offset, err = strconv.Atoi(v); err != nil || offset < 0 {
			return 0, 0, fmt.Errorf("%w: offset must be 0 or more", store.ErrInvalid)
		}
	}
	return
}

func (s *Server) listPackages(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeRead)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit, offset, err := pageParams(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	all := q.Get("all") == "1" || q.Get("all") == "true"
	if all && !p.Can(store.ScopeReview) {
		s.fail(w, auth.ErrForbidden)
		return
	}
	rows, total, err := s.st.ListPackages(store.ListOptions{
		Kind: q.Get("kind"), Query: q.Get("q"), Sort: q.Get("sort"), All: all, Offset: offset, Limit: limit,
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	if rows == nil {
		rows = []store.Summary{}
	}
	writeJSON(w, 200, map[string]any{"packages": rows, "total": total})
}

func (s *Server) showPackage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeRead)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if !pkgfmt.ValidSlug(name) {
		s.fail(w, store.ErrNotFound)
		return
	}
	pkg, err := s.st.GetPackage(name, p.Can(store.ScopeReview))
	if err != nil {
		s.fail(w, err)
		return
	}
	versions := make([]versionView, 0, len(pkg.Versions))
	for _, v := range pkg.Versions {
		versions = append(versions, viewOf(v, p, false))
	}
	writeJSON(w, 200, map[string]any{
		"name": pkg.Name, "kind": pkg.Kind, "created_at": pkg.CreatedAt, "updated_at": pkg.UpdatedAt,
		"downloads": pkg.Downloads, "versions": versions,
	})
}

// resolve finds the version a request names: an exact version, or "latest"
// on the ?channel (default stable). Pending and rejected versions are visible
// to reviewers only.
func (s *Server) resolve(w http.ResponseWriter, r *http.Request, p *auth.Principal) (store.Version, bool) {
	name, version := r.PathValue("name"), r.PathValue("version")
	if !pkgfmt.ValidSlug(name) || (version != "latest" && pkgfmt.ValidVersion(version) != nil) {
		s.fail(w, store.ErrNotFound)
		return store.Version{}, false
	}
	var v store.Version
	var err error
	if version == "latest" {
		var ch string
		if ch, err = queryChannel(r); err == nil {
			v, err = s.st.Latest(name, ch)
		}
	} else {
		v, err = s.st.GetVersion(name, version, p.Can(store.ScopeReview))
	}
	if err != nil {
		s.fail(w, err)
		return store.Version{}, false
	}
	return v, true
}

func (s *Server) showVersion(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeRead)
	if !ok {
		return
	}
	v, ok := s.resolve(w, r, p)
	if !ok {
		return
	}
	writeJSON(w, 200, viewOf(v, p, true))
}

// statusRecorder counts a response's body so a download is only counted when
// it completed.
type countWriter struct {
	http.ResponseWriter
	status  int
	written int64
}

func (c *countWriter) WriteHeader(s int) {
	if c.status == 0 {
		c.status = s
	}
	c.ResponseWriter.WriteHeader(s)
}
func (c *countWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	n, err := c.ResponseWriter.Write(b)
	c.written += int64(n)
	return n, err
}
func (c *countWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// downloadFile serves a file with ETag, Digest and Range support.
// GET .../{version}/download   (a version with exactly one file, or ?target=)
// GET .../{version}/files/{target}[?variant=]
func (s *Server) downloadFile(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeRead)
	if !ok {
		return
	}
	v, ok := s.resolve(w, r, p)
	if !ok {
		return
	}
	if v.State == store.StateYanked {
		writeGone(w, fmt.Sprintf("%s %s was yanked and can no longer be downloaded", v.Name, v.Version), v.YankReason)
		return
	}
	target := r.PathValue("target")
	if target == "" {
		target = r.URL.Query().Get("target")
	}
	var file *store.File
	if target == "" {
		if len(v.Files) != 1 {
			keys := []string{}
			for _, f := range v.Files {
				keys = append(keys, f.Key())
			}
			writeErr(w, 400, "bad_request", fmt.Sprintf("this version has %d files; choose one with ?target= (%s)", len(v.Files), strings.Join(keys, ", ")))
			return
		}
		file = &v.Files[0]
	} else {
		key := store.FileKey(target, r.URL.Query().Get("variant"))
		for i := range v.Files {
			if v.Files[i].Key() == key {
				file = &v.Files[i]
			}
		}
		if file == nil {
			s.fail(w, store.ErrNotFound)
			return
		}
	}

	f, err := s.blobs.Open(file.SHA256)
	if err != nil {
		s.logger.Printf("blob %s of %s %s is missing: %v", file.SHA256, v.Name, v.Version, err)
		writeErr(w, 500, "internal", "the stored file is unavailable")
		return
	}
	defer f.Close()

	raw, _ := hex.DecodeString(file.SHA256)
	h := w.Header()
	h.Set("ETag", `"sha256-`+file.SHA256+`"`)
	h.Set("Digest", "sha-256="+base64.StdEncoding.EncodeToString(raw))
	h.Set("X-Checksum-Sha256", file.SHA256)
	h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", file.Filename))
	if v.Kind == pkgfmt.KindNode {
		h.Set("Content-Type", "application/octet-stream")
	} else {
		h.Set("Content-Type", "application/zip")
	}
	switch {
	case v.State != store.StateApproved:
		h.Set("Cache-Control", "private, no-store")
	case r.PathValue("version") == "latest":
		h.Set("Cache-Control", "no-cache")
	default:
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	}

	cw := &countWriter{ResponseWriter: w}
	http.ServeContent(cw, r, file.Filename, time.Time{}, f)
	// Only a complete, successful GET counts as a download: ranged and
	// conditional (304) responses, HEAD and aborted transfers do not.
	if r.Method == http.MethodGet && cw.status == http.StatusOK && cw.written == file.Size && v.State == store.StateApproved {
		if err := s.st.IncDownload(v.Name, v.Version, file.Key()); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.logger.Printf("counting download of %s %s: %v", v.Name, v.Version, err)
		}
	}
}

func (s *Server) showDescriptor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeRead)
	if !ok {
		return
	}
	v, ok := s.resolve(w, r, p)
	if !ok {
		return
	}
	key := fileKeyFrom(r)
	for _, f := range v.Files {
		if f.Key() == key {
			w.Header().Set("Content-Type", "application/json")
			w.Write(append(store.Descriptor(v, f), '\n'))
			return
		}
	}
	s.fail(w, store.ErrNotFound)
}

// moduleZip opens the zip of a service/logic version for inspection.
func (s *Server) moduleZip(w http.ResponseWriter, r *http.Request) (f interface {
	io.ReaderAt
	io.Closer
}, size int64, ok bool) {
	p, ok := s.need(w, r, store.ScopeRead)
	if !ok {
		return nil, 0, false
	}
	v, ok := s.resolve(w, r, p)
	if !ok {
		return nil, 0, false
	}
	if v.State == store.StateYanked && !p.Can(store.ScopeReview) {
		writeGone(w, fmt.Sprintf("%s %s was yanked", v.Name, v.Version), v.YankReason)
		return nil, 0, false
	}
	if v.Kind == pkgfmt.KindNode || len(v.Files) != 1 {
		writeErr(w, 400, "bad_request", "contents are only available for service and logic packages")
		return nil, 0, false
	}
	file, err := s.blobs.Open(v.Files[0].SHA256)
	if err != nil {
		s.fail(w, err)
		return nil, 0, false
	}
	return file, v.Files[0].Size, true
}

func (s *Server) listContents(w http.ResponseWriter, r *http.Request) {
	z, size, ok := s.moduleZip(w, r)
	if !ok {
		return
	}
	defer z.Close()
	entries, err := pkgfmt.ListEntries(z, size)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"entries": entries})
}

// maxContentBytes bounds one entry read through the contents endpoint.
const maxContentBytes = 1 << 20

func (s *Server) readContent(w http.ResponseWriter, r *http.Request) {
	z, size, ok := s.moduleZip(w, r)
	if !ok {
		return
	}
	defer z.Close()
	path := r.PathValue("path")
	if !pkgfmt.SafeEntryPath(path) || !pkgfmt.TextEntry(path) {
		writeErr(w, 400, "bad_request", "only text files (json, md, lua, js, mjs, toml, yaml, yml, txt) can be read")
		return
	}
	b, err := pkgfmt.ReadEntry(z, size, path, maxContentBytes)
	switch {
	case errors.Is(err, pkgfmt.ErrNoEntry):
		s.fail(w, store.ErrNotFound)
		return
	case err != nil:
		writeErr(w, 413, "too_large", err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write(b)
}

func (s *Server) changes(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.need(w, r, store.ScopeReview); !ok {
		return
	}
	since, limit := uint64(0), 0
	if v := r.URL.Query().Get("since"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			s.fail(w, fmt.Errorf("%w: since must be a sequence number", store.ErrInvalid))
			return
		}
		since = n
	}
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			s.fail(w, fmt.Errorf("%w: limit must be a positive number", store.ErrInvalid))
			return
		}
		limit = n
	}
	ch, head, err := s.st.Changes(since, limit)
	if err != nil {
		s.fail(w, err)
		return
	}
	if ch == nil {
		ch = []store.Change{}
	}
	writeJSON(w, 200, map[string]any{"changes": ch, "head": head})
}

func (s *Server) auditLog(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.need(w, r, store.ScopeAdmin); !ok {
		return
	}
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			s.fail(w, fmt.Errorf("%w: limit must be 1 to 1000", store.ErrInvalid))
			return
		}
		limit = n
	}
	a, err := s.st.Audit(limit)
	if err != nil {
		s.fail(w, err)
		return
	}
	if a == nil {
		a = []store.AuditEntry{}
	}
	writeJSON(w, 200, map[string]any{"entries": a})
}

// ---- tokens ----

type tokenView struct {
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

func tokenOf(t store.Token) tokenView {
	return tokenView{ID: t.ID, Name: t.Name, Scopes: t.Scopes, Prefix: t.Prefix, Kinds: t.Kinds, MaxBytes: t.MaxBytes,
		Delegate: t.Delegate, ExpiresAt: t.ExpiresAt, CreatedAt: t.CreatedAt, RevokedAt: t.RevokedAt}
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeAdmin)
	if !ok {
		return
	}
	var in struct {
		Name      string     `json:"name"`
		Scopes    []string   `json:"scopes"`
		Prefix    string     `json:"prefix"`
		Kinds     []string   `json:"kinds"`
		MaxBytes  int64      `json:"max_upload_bytes"`
		Delegate  bool       `json:"delegate"`
		ExpiresIn int64      `json:"expires_in"` // seconds
		ExpiresAt *time.Time `json:"expires_at"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, 400, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	spec := store.TokenSpec{Name: in.Name, Scopes: in.Scopes, Prefix: in.Prefix, Kinds: in.Kinds, MaxBytes: in.MaxBytes, Delegate: in.Delegate, ExpiresAt: in.ExpiresAt}
	if in.ExpiresIn > 0 {
		t := time.Now().UTC().Add(time.Duration(in.ExpiresIn) * time.Second)
		spec.ExpiresAt = &t
	}
	if in.Prefix != "" && !pkgfmt.ValidSlug(strings.TrimSuffix(in.Prefix, "-")+"x") {
		writeErr(w, 400, "bad_request", "prefix must look like the start of a package name (lower-case letters, digits, '-')")
		return
	}
	tok, secret, err := s.st.CreateToken(spec, p.Actor)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 201, struct {
		tokenView
		Token string `json:"token"`
	}{tokenOf(tok), secret})
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.need(w, r, store.ScopeAdmin); !ok {
		return
	}
	toks, err := s.st.ListTokens()
	if err != nil {
		s.fail(w, err)
		return
	}
	out := make([]tokenView, 0, len(toks))
	for _, t := range toks {
		out = append(out, tokenOf(t))
	}
	writeJSON(w, 200, map[string]any{"tokens": out})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeAdmin)
	if !ok {
		return
	}
	t, err := s.st.RevokeToken(r.PathValue("id"), p.Actor)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, tokenOf(t))
}

// Package server is the registry's HTTP API (/v1): raw bodies, bearer tokens,
// JSON responses, errors as {"error":{"code","message"}}.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/quantbooklabs/registry/internal/auth"
	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/store"
)

// Version is the registry build version (set with -ldflags).
var Version = "dev"

// Server serves the registry API.
type Server struct {
	cfg    Config
	st     *store.Store
	blobs  *blob.Store
	auth   *auth.Authenticator
	rate   *limiter
	mux    *http.ServeMux
	logger *log.Logger
	// maint serialises garbage collection (exclusive) against snapshots,
	// verification and copy (shared): a blob must not disappear mid-snapshot.
	maint sync.RWMutex
}

// New builds the API handler over an open store and blob store. cfg must have
// had Defaults applied.
func New(cfg Config, st *store.Store, blobs *blob.Store, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(discard{}, "", 0)
	}
	blobs.MinFree = cfg.Limits.MinFreeMB << 20
	s := &Server{
		cfg: cfg, st: st, blobs: blobs, logger: logger,
		auth: &auth.Authenticator{AdminKey: cfg.AdminKey, PublicRead: *cfg.PublicRead, Tokens: st},
		rate: newLimiter(cfg.Limits.AnonRatePerMinute),
		mux:  http.NewServeMux(),
	}
	s.routes()
	s.adminRoutes()
	return s
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /healthz", s.health)
	m.HandleFunc("GET /v1/{$}", s.info)
	m.HandleFunc("GET /v1/updates", s.updates)

	m.HandleFunc("POST /v1/packages", s.publishModule)
	m.HandleFunc("GET /v1/packages", s.listPackages)
	m.HandleFunc("GET /v1/packages/{name}", s.showPackage)
	m.HandleFunc("DELETE /v1/packages/{name}", s.deletePackage)

	m.HandleFunc("GET /v1/packages/{name}/{version}", s.showVersion)
	m.HandleFunc("DELETE /v1/packages/{name}/{version}", s.deleteVersion)
	m.HandleFunc("PUT /v1/packages/{name}/{version}/manifest", s.putNodeManifest)
	m.HandleFunc("PUT /v1/packages/{name}/{version}/files/{target}", s.putNodeFile)
	m.HandleFunc("GET /v1/packages/{name}/{version}/files/{target}", s.downloadFile)
	m.HandleFunc("GET /v1/packages/{name}/{version}/download", s.downloadFile)
	m.HandleFunc("PUT /v1/packages/{name}/{version}/files/{target}/signature", s.putSignature)
	m.HandleFunc("GET /v1/packages/{name}/{version}/files/{target}/descriptor", s.showDescriptor)
	m.HandleFunc("GET /v1/packages/{name}/{version}/contents", s.listContents)
	m.HandleFunc("GET /v1/packages/{name}/{version}/contents/{path...}", s.readContent)
	for _, op := range []string{"approve", "reject", "yank", "unyank"} {
		m.HandleFunc("POST /v1/packages/{name}/{version}/"+op, s.review(op))
	}

	m.HandleFunc("GET /v1/changes", s.changes)
	m.HandleFunc("GET /v1/audit", s.auditLog)
	m.HandleFunc("POST /v1/tokens", s.createToken)
	m.HandleFunc("GET /v1/tokens", s.listTokens)
	m.HandleFunc("DELETE /v1/tokens/{id}", s.revokeToken)
}

// ServeHTTP implements http.Handler: panic recovery, anonymous rate limiting,
// request logging.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &statusWriter{ResponseWriter: w}
	defer func() {
		if v := recover(); v != nil {
			s.logger.Printf("panic: %v\n%s", v, debug.Stack())
			if rec.status == 0 {
				writeErr(rec, http.StatusInternalServerError, "internal", "internal error")
			}
		}
		if r.URL.Path != "/healthz" {
			s.logger.Printf("%s %s %d %s", r.Method, r.URL.Path, rec.code(), time.Since(start).Round(time.Millisecond))
		}
	}()
	if r.URL.Path != "/healthz" && r.Header.Get("Authorization") == "" && !s.rate.allow(clientKey(r, s.cfg.TrustProxy)) {
		rec.Header().Set("Retry-After", "10")
		writeErr(rec, http.StatusTooManyRequests, "rate_limited", "too many anonymous requests; slow down or authenticate")
		return
	}
	rec.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(rec, r)
}

// ---- response helpers ----

type statusWriter struct {
	http.ResponseWriter
	status  int
	written int64
}

func (w *statusWriter) WriteHeader(c int) {
	if w.status == 0 {
		w.status = c
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.written += int64(n)
	return n, err
}

func (w *statusWriter) code() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type errBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Reason  string `json:"reason,omitempty"`
	} `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		writeErr(w, 500, "internal", "encoding response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(append(b, '\n'))
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	var e errBody
	e.Error.Code, e.Error.Message = code, msg
	writeJSON(w, status, e)
}

func writeGone(w http.ResponseWriter, msg, reason string) {
	var e errBody
	e.Error.Code, e.Error.Message, e.Error.Reason = "gone", msg, reason
	writeJSON(w, http.StatusGone, e)
}

// fail maps an internal error to the conventional status.
func (s *Server) fail(w http.ResponseWriter, err error) {
	var tooBig *http.MaxBytesError
	var rej *blob.RejectedError
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		w.Header().Set("WWW-Authenticate", `Bearer realm="registry"`)
		writeErr(w, 401, "unauthorized", err.Error())
	case errors.Is(err, auth.ErrBadCredential):
		w.Header().Set("WWW-Authenticate", `Bearer realm="registry", error="invalid_token"`)
		writeErr(w, 401, "unauthorized", err.Error())
	case errors.Is(err, auth.ErrForbidden), errors.Is(err, errPermission):
		writeErr(w, 403, "forbidden", err.Error())
	case errors.Is(err, store.ErrNotFound), errors.Is(err, blob.ErrNotFound):
		writeErr(w, 404, "not_found", "not found")
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrIllegalTransition):
		writeErr(w, 409, "conflict", cleanMsg(err))
	case errors.Is(err, blob.ErrChecksum):
		writeErr(w, 422, "checksum_mismatch", err.Error())
	case errors.Is(err, blob.ErrTooLarge), errors.As(err, &tooBig):
		writeErr(w, 413, "too_large", "upload exceeds the size limit")
	case errors.Is(err, blob.ErrNoSpace):
		writeErr(w, 507, "insufficient_storage", "the registry is low on disk space")
	case errors.As(err, &rej):
		writeErr(w, 422, "invalid_package", rej.Error())
	case errors.Is(err, store.ErrInvalid), errors.Is(err, blob.ErrBadDigest):
		writeErr(w, 400, "bad_request", cleanMsg(err))
	default:
		s.logger.Printf("internal error: %v", err)
		writeErr(w, 500, "internal", "internal error")
	}
}

// cleanMsg strips the sentinel prefix ("conflict: ...") from a wrapped error.
func cleanMsg(err error) string {
	m := err.Error()
	for _, p := range []string{"conflict: ", "invalid input: ", "illegal state transition: "} {
		m = strings.TrimPrefix(m, p)
	}
	return m
}

var errPermission = errors.New("this credential may not touch that package")

// need authorizes the request for scope, writing the error response itself.
func (s *Server) need(w http.ResponseWriter, r *http.Request, scope string) (*auth.Principal, bool) {
	p, err := s.auth.Authorize(r, scope)
	if err != nil {
		s.fail(w, err)
		return nil, false
	}
	return p, true
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if _, _, err := s.st.Changes(0, 1); err != nil {
		writeErr(w, 503, "unavailable", "metadata store unavailable")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.need(w, r, store.ScopeRead); !ok {
		return
	}
	writeJSON(w, 200, map[string]any{
		"name":    "quantbook-registry",
		"api":     "v1",
		"version": Version,
		"review":  s.cfg.Review,
		"auth": map[string]any{
			"open":        s.auth.Open(),
			"public_read": *s.cfg.PublicRead,
		},
		"limits": map[string]any{
			"max_upload_bytes":       s.cfg.Limits.MaxUploadMB << 20,
			"max_uncompressed_bytes": s.cfg.Limits.MaxUncompressedMB << 20,
			"min_free_bytes":         s.cfg.Limits.MinFreeMB << 20,
		},
	})
}

// initialState is the state a newly published version starts in.
func (s *Server) initialState() string {
	if s.cfg.Review == ReviewNone {
		return store.StateApproved
	}
	return store.StatePending
}

// publishState is the state a version published by p starts in. A caller
// holding the review scope may ask for approval at publish time with
// ?approve=1 (or the X-Registry-Approve: true header), skipping the separate
// approve call; anyone else asking gets 403 rather than a silently pending
// version. Without the flag the registry's review mode decides.
func (s *Server) publishState(r *http.Request, p *auth.Principal) (string, error) {
	v := r.URL.Query().Get("approve")
	if v == "" {
		v = r.Header.Get("X-Registry-Approve")
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false":
		return s.initialState(), nil
	case "1", "true":
		if !p.Can(store.ScopeReview) {
			return "", errPermission
		}
		return store.StateApproved, nil
	}
	return "", fmt.Errorf("%w: approve must be 1 or true", store.ErrInvalid)
}

// uploadLimit is the byte cap for one upload by p.
func (s *Server) uploadLimit(p interface{ MaxBytes() int64 }) int64 {
	max := s.cfg.Limits.MaxUploadMB << 20
	if t := p.MaxBytes(); t > 0 && t < max {
		max = t
	}
	return max
}

func fmtf(format string, a ...any) string { return fmt.Sprintf(format, a...) }

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

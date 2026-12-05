package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/store"
	"github.com/quantbooklabs/registry/pkgfmt"
)

func queryChannel(r *http.Request) (string, error) {
	c := r.URL.Query().Get("channel")
	if c == "" {
		return store.ChannelStable, nil
	}
	if c != store.ChannelStable && c != store.ChannelBeta {
		return "", fmt.Errorf("%w: channel must be %q or %q", store.ErrInvalid, store.ChannelStable, store.ChannelBeta)
	}
	return c, nil
}

type publishResponse struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Channel      string `json:"channel"`
	Target       string `json:"target,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	Size         int64  `json:"size,omitempty"`
	Created      bool   `json:"created"`
	DownloadPath string `json:"download_path,omitempty"`
}

func respondPublish(w http.ResponseWriter, res store.PublishResult) {
	out := publishResponse{
		Name: res.Version.Name, Version: res.Version.Version, Kind: res.Version.Kind,
		State: res.Version.State, Channel: res.Version.Channel, Created: res.VersionCreated || res.FileCreated,
	}
	if f := res.File; f != nil {
		out.Target, out.SHA256, out.Size = f.Key(), f.SHA256, f.Size
		out.DownloadPath = downloadPath(res.Version.Kind, res.Version.Name, res.Version.Version, *f)
	}
	status := http.StatusOK
	if out.Created {
		status = http.StatusCreated
	}
	writeJSON(w, status, out)
}

func downloadPath(kind, name, version string, f store.File) string {
	if kind != pkgfmt.KindNode {
		return fmt.Sprintf("/v1/packages/%s/%s/download", name, version)
	}
	p := fmt.Sprintf("/v1/packages/%s/%s/files/%s", name, version, f.Target)
	if f.Variant != "" {
		p += "?variant=" + f.Variant
	}
	return p
}

// publishModule: POST /v1/packages — the body is the package zip; name,
// version and kind come from its manifest.json.
func (s *Server) publishModule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopePublish)
	if !ok {
		return
	}
	state, err := s.publishState(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	channel, err := queryChannel(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	max := s.uploadLimit(p)

	var pkg *pkgfmt.Package
	info, err := s.blobs.Put(r.Body, blob.PutOptions{
		MaxBytes:     max,
		SizeHint:     r.ContentLength,
		ExpectSHA256: r.Header.Get("X-Checksum-Sha256"),
		Validate: func(f *os.File, size int64, digest string) error {
			got, err := pkgfmt.Inspect(f, size, pkgfmt.InspectOptions{MaxUncompressed: s.cfg.Limits.MaxUncompressedMB << 20})
			if err != nil {
				return err
			}
			if got.Manifest.ItemType == pkgfmt.KindNode {
				return errors.New(`itemType "node" is not uploaded as a zip: PUT the manifest, then each binary (see API.md)`)
			}
			if !p.AllowsPackage(got.Manifest.Slug(), got.Manifest.ItemType) {
				return errPermission
			}
			if err := s.precheck(got.Manifest.Slug(), got.Manifest.Version, pkgfmt.TargetAny, digest); err != nil {
				return err
			}
			pkg = got
			return nil
		},
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	m := pkg.Manifest
	res, err := s.st.Publish(store.PublishInput{
		Version: store.VersionSpec{
			Name: m.Slug(), Kind: m.ItemType, Version: m.Version, Channel: channel, Protocol: m.Protocol,
			Publisher: p.Actor, Note: m.VersionNote, Manifest: pkg.RawManifest,
		},
		File:  &store.FileSpec{Target: pkgfmt.TargetAny, Filename: fmt.Sprintf("%s-%s.zip", m.Slug(), m.Version), SHA256: info.SHA256, Size: info.Size},
		State: state, Actor: p.Actor,
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	respondPublish(w, res)
}

// putNodeManifest: PUT /v1/packages/{name}/{version}/manifest — the raw
// manifest.json of a node release, uploaded once before its binaries.
func (s *Server) putNodeManifest(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopePublish)
	if !ok {
		return
	}
	state, err := s.publishState(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	channel, err := queryChannel(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, pkgfmt.MaxManifestBytes))
	if err != nil {
		s.fail(w, err)
		return
	}
	m, err := pkgfmt.ParseManifest(raw)
	if err != nil {
		writeErr(w, 422, "invalid_manifest", err.Error())
		return
	}
	name, version := r.PathValue("name"), r.PathValue("version")
	switch {
	case m.ItemType != pkgfmt.KindNode:
		writeErr(w, 400, "bad_request", `only itemType "node" manifests are uploaded this way; publish a service or logic as a zip with POST /v1/packages`)
		return
	case m.Slug() != name:
		writeErr(w, 400, "bad_request", fmt.Sprintf("manifest name %q is package %q, not %q", m.Name, m.Slug(), name))
		return
	case m.Version != version:
		writeErr(w, 400, "bad_request", fmt.Sprintf("manifest version %q does not match %q in the URL", m.Version, version))
		return
	case !p.AllowsPackage(name, m.ItemType):
		s.fail(w, errPermission)
		return
	}
	res, err := s.st.Publish(store.PublishInput{
		Version: store.VersionSpec{Name: name, Kind: m.ItemType, Version: version, Channel: channel, Protocol: m.Protocol, Publisher: p.Actor, Note: m.VersionNote, Manifest: raw},
		State:   state, Actor: p.Actor,
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	respondPublish(w, res)
}

// putNodeFile: PUT /v1/packages/{name}/{version}/files/{target}[?variant=] —
// one raw binary of a node release whose manifest is already uploaded.
func (s *Server) putNodeFile(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopePublish)
	if !ok {
		return
	}
	state, err := s.publishState(r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	name, version, target := r.PathValue("name"), r.PathValue("version"), r.PathValue("target")
	variant := r.URL.Query().Get("variant")
	if !pkgfmt.ValidSlug(name) || pkgfmt.ValidVersion(version) != nil {
		s.fail(w, fmt.Errorf("%w: malformed package name or version", store.ErrInvalid))
		return
	}
	ver, err := s.st.GetVersion(name, version, true)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, 404, "not_found", "no such version: upload its manifest first (PUT .../manifest)")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	if ver.Kind != pkgfmt.KindNode {
		writeErr(w, 400, "bad_request", "single files are only uploaded for node releases; publish a service or logic as a zip with POST /v1/packages")
		return
	}
	if !p.AllowsPackage(name, ver.Kind) {
		s.fail(w, errPermission)
		return
	}
	if !pkgfmt.ValidTarget(target) || target == pkgfmt.TargetAny || !pkgfmt.ValidVariant(variant) {
		s.fail(w, fmt.Errorf("%w: invalid target or variant", store.ErrInvalid))
		return
	}
	info, err := s.blobs.Put(r.Body, blob.PutOptions{
		MaxBytes: s.uploadLimit(p), SizeHint: r.ContentLength, ExpectSHA256: r.Header.Get("X-Checksum-Sha256"),
		Validate: func(_ *os.File, _ int64, digest string) error {
			return s.precheck(name, version, store.FileKey(target, variant), digest)
		},
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	filename := fmt.Sprintf("%s-%s-%s", name, version, target)
	if variant != "" {
		filename += "-" + variant
	}
	res, err := s.st.Publish(store.PublishInput{
		Version: store.VersionSpec{Name: name, Kind: ver.Kind, Version: version, Channel: ver.Channel, Protocol: ver.Protocol, Publisher: ver.Publisher, Note: ver.Note, Manifest: ver.Manifest},
		File:    &store.FileSpec{Target: target, Variant: variant, Filename: filename, SHA256: info.SHA256, Size: info.Size},
		State:   state, Actor: p.Actor,
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	respondPublish(w, res)
}

// putSignature: PUT .../files/{target}/signature — a detached signature over
// the file's release descriptor. Stored, never verified.
func (s *Server) putSignature(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopePublish)
	if !ok {
		return
	}
	name, version := r.PathValue("name"), r.PathValue("version")
	ver, err := s.st.GetVersion(name, version, true)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !p.AllowsPackage(name, ver.Kind) {
		s.fail(w, errPermission)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		s.fail(w, err)
		return
	}
	f, err := s.st.SetSignature(name, version, fileKeyFrom(r), strings.TrimSpace(string(raw)), p.Actor)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"target": f.Key(), "signed": true})
}

func fileKeyFrom(r *http.Request) string {
	return store.FileKey(r.PathValue("target"), r.URL.Query().Get("variant"))
}

// review returns the handler of approve | reject | yank | unyank.
func (s *Server) review(op string) http.HandlerFunc {
	to := map[string]string{"approve": store.StateApproved, "reject": store.StateRejected, "yank": store.StateYanked, "unyank": store.StateApproved}[op]
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.need(w, r, store.ScopeReview)
		if !ok {
			return
		}
		name, version := r.PathValue("name"), r.PathValue("version")
		cur, err := s.st.GetVersion(name, version, true)
		if err != nil {
			s.fail(w, err)
			return
		}
		if !p.AllowsPackage(name, cur.Kind) {
			s.fail(w, errPermission)
			return
		}
		var body struct {
			Note   string `json:"note"`
			Reason string `json:"reason"`
		}
		if r.ContentLength != 0 {
			raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
			if err != nil {
				s.fail(w, err)
				return
			}
			if len(strings.TrimSpace(string(raw))) > 0 {
				if err := json.Unmarshal(raw, &body); err != nil {
					writeErr(w, 400, "bad_request", `the body, when present, is JSON like {"note": "..."}`)
					return
				}
			}
		}
		note := body.Note
		if note == "" {
			note = body.Reason
		}
		if len(note) > 2000 {
			writeErr(w, 400, "bad_request", "note is too long")
			return
		}
		v, err := s.st.Transition(name, version, to, p.Actor, note)
		if err != nil {
			s.fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"name": v.Name, "version": v.Version, "state": v.State})
	}
}

func (s *Server) deleteVersion(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeAdmin)
	if !ok {
		return
	}
	name, version := r.PathValue("name"), r.PathValue("version")
	if cur, err := s.st.GetVersion(name, version, true); err == nil && !p.AllowsPackage(name, cur.Kind) {
		s.fail(w, errPermission)
		return
	}
	if _, err := s.st.Delete(name, version, p.Actor); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// deletePackage removes every version of a package.
func (s *Server) deletePackage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.need(w, r, store.ScopeAdmin)
	if !ok {
		return
	}
	name := r.PathValue("name")
	pkg, err := s.st.GetPackage(name, true)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !p.AllowsPackage(name, pkg.Kind) {
		s.fail(w, errPermission)
		return
	}
	for _, v := range pkg.Versions {
		if _, err := s.st.Delete(name, v.Version, p.Actor); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.fail(w, err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// precheck refuses, before any byte is committed, an upload that the
// immutability rule would reject anyway: a file already published with
// different content. (The store re-checks atomically; this only keeps
// doomed uploads from leaving an unreferenced blob behind.)
func (s *Server) precheck(name, version, fileKey, digest string) error {
	_, f, err := s.st.GetFile(name, version, fileKey, true)
	if err != nil {
		return nil // nothing published there yet
	}
	if f.SHA256 != digest {
		return fmt.Errorf("%w: %s %s file %q is already published with different content", store.ErrConflict, name, version, fileKey)
	}
	return nil
}

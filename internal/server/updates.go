package server

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/quantbooklabs/registry/internal/store"
	"github.com/quantbooklabs/registry/pkgfmt"
)

// MaxModulesPerUpdateRequest bounds one update check.
const MaxModulesPerUpdateRequest = 100

// Installed is one module a node already holds.
type Installed struct{ Name, Version string }

// ParseInstalled parses `name@version` query values. Malformed entries are
// reported, not silently dropped; a repeated name keeps its first version.
func ParseInstalled(raw []string) (mods []Installed, errs []string) {
	seen := map[string]bool{}
	for _, e := range raw {
		at := strings.LastIndex(e, "@")
		var name, version string
		if at > 0 {
			name, version = e[:at], e[at+1:]
		}
		if !pkgfmt.ValidSlug(name) || pkgfmt.ValidVersion(version) != nil {
			if len(e) > 120 {
				e = e[:120]
			}
			errs = append(errs, fmt.Sprintf("%q is not a valid name@version", e))
			continue
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		mods = append(mods, Installed{name, version})
	}
	return
}

type updateInfo struct {
	Version             string       `json:"version"`
	Date                string       `json:"date"`
	Note                string       `json:"note"`
	Protocol            string       `json:"protocol"`
	SHA256              string       `json:"sha256"`
	SizeBytes           int64        `json:"size_bytes"`
	DownloadPath        string       `json:"download_path"`
	Notes               []updateNote `json:"notes,omitempty"`
	NeedsNewerQuantbook bool         `json:"needs_newer_quantbook,omitempty"`
}

type updateNote struct {
	Version string `json:"version"`
	Note    string `json:"note"`
}

type updateResult struct {
	Name      string      `json:"name"`
	Title     string      `json:"title"`
	ItemType  string      `json:"item_type"`
	Installed string      `json:"installed"`
	Update    *updateInfo `json:"update"`
	Blocked   *updateInfo `json:"blocked"`
}

func describeUpdate(v store.Version) *updateInfo {
	u := &updateInfo{Version: v.Version, Note: v.Note, Protocol: v.Protocol, DownloadPath: fmt.Sprintf("/v1/packages/%s/%s/download", v.Name, v.Version)}
	d := v.CreatedAt
	if v.ReviewedAt != nil {
		d = *v.ReviewedAt
	}
	u.Date = d.Format("2006-01-02")
	if len(v.Files) == 1 {
		u.SHA256, u.SizeBytes = v.Files[0].SHA256, v.Files[0].Size
	}
	return u
}

// ComputeUpdates answers the node update check: for each installed module,
// `update` is the newest approved version newer than the installed one AND
// compatible with the node's wire protocol; `blocked` is the newest approved
// newer version that is NOT compatible, when it is newer than `update` (the
// node must upgrade Quantbook first). Modules the registry does not know, and
// versions that are pending, rejected or yanked, never appear. channel
// "stable" considers stable versions only; "beta" stable and beta.
func ComputeUpdates(st *store.Store, installed []Installed, nodeProtocol, channel string) ([]updateResult, error) {
	if _, _, err := pkgfmt.ParseProtocol(nodeProtocol); err != nil {
		return nil, fmt.Errorf(`%w: "protocol" must be "major.minor"`, store.ErrInvalid)
	}
	if channel == "" {
		channel = store.ChannelStable
	}
	if channel != store.ChannelStable && channel != store.ChannelBeta {
		return nil, fmt.Errorf("%w: channel must be %q or %q", store.ErrInvalid, store.ChannelStable, store.ChannelBeta)
	}
	results := []updateResult{}
	for _, in := range installed {
		pkg, err := st.GetPackage(in.Name, false)
		if err != nil {
			continue // unknown here (locally built, or never approved): nothing to say
		}
		if pkg.Kind == pkgfmt.KindNode {
			continue
		}
		var newer []store.Version
		for _, v := range pkg.Versions {
			if v.State != store.StateApproved || len(v.Files) == 0 {
				continue
			}
			if channel == store.ChannelStable && v.Channel != store.ChannelStable {
				continue
			}
			if pkgfmt.MustCompare(v.Version, in.Version) > 0 {
				newer = append(newer, v)
			}
		}
		if len(newer) == 0 {
			continue
		}
		sort.Slice(newer, func(i, j int) bool { return pkgfmt.MustCompare(newer[i].Version, newer[j].Version) > 0 })
		var compatible []store.Version
		for _, v := range newer {
			if pkgfmt.ProtocolCompatible(v.Protocol, nodeProtocol) {
				compatible = append(compatible, v)
			}
		}
		top := newer[0]
		res := updateResult{Name: in.Name, ItemType: pkg.Kind, Installed: in.Version}
		var m struct {
			Name string `json:"name"`
		}
		_ = jsonUnmarshal(top.Manifest, &m)
		res.Title = m.Name
		if len(compatible) > 0 {
			best := compatible[0]
			u := describeUpdate(best)
			for _, v := range compatible {
				u.Notes = append(u.Notes, updateNote{Version: v.Version, Note: v.Note})
			}
			res.Update = u
		}
		if res.Update == nil || pkgfmt.MustCompare(top.Version, res.Update.Version) > 0 {
			b := describeUpdate(top)
			b.NeedsNewerQuantbook = true
			res.Blocked = b
		}
		results = append(results, res)
	}
	return results, nil
}

// updates: GET /v1/updates?module=name@version&module=…&protocol=1.1[&channel=]
func (s *Server) updates(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.need(w, r, store.ScopeRead); !ok {
		return
	}
	q := r.URL.Query()
	mods, errs := ParseInstalled(q["module"])
	if len(mods) > MaxModulesPerUpdateRequest {
		s.fail(w, fmt.Errorf("%w: at most %d modules per request", store.ErrInvalid, MaxModulesPerUpdateRequest))
		return
	}
	res, err := ComputeUpdates(s.st, mods, q.Get("protocol"), q.Get("channel"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if errs == nil {
		errs = []string{}
	}
	writeJSON(w, 200, map[string]any{"protocol": q.Get("protocol"), "updates": res, "errors": errs})
}

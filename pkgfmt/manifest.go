package pkgfmt

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

// SchemaJSON is the embedded copy of the manifest schema. It is kept
// byte-identical to the published schema/manifest.schema.json.
//
//go:embed manifest.schema.json
var SchemaJSON []byte

const schemaURL = "https://schema.quantbook.app/manifest.schema.json"

// MaxManifestBytes bounds a manifest.json.
const MaxManifestBytes = 1 << 20

// Manifest is a decoded manifest.json.
type Manifest struct {
	Name        string            `json:"name"`
	Author      string            `json:"author,omitempty"`
	ItemType    string            `json:"itemType"`
	Category    string            `json:"category,omitempty"`
	Version     string            `json:"version"`
	Protocol    string            `json:"protocol"`
	Summary     string            `json:"summary"`
	Description string            `json:"description"`
	Entry       string            `json:"entry,omitempty"`
	Platforms   map[string]string `json:"platforms,omitempty"`
	Venues      []string          `json:"venues,omitempty"`
	License     string            `json:"license,omitempty"`
	Requires    string            `json:"requires,omitempty"`
	Runtime     string            `json:"runtime,omitempty"`
	SourceURL   string            `json:"sourceUrl,omitempty"`
	VersionNote string            `json:"versionNote,omitempty"`
	Kind        string            `json:"kind,omitempty"`
	Models      []ModelInfo       `json:"models,omitempty"`
	Admin       *AdminInfo        `json:"admin,omitempty"`
	DataFormat  int               `json:"data_format,omitempty"`
	UI          *UIInfo           `json:"ui,omitempty"`
}

// UIInfo is a manifest "ui" object: a web interface the service contributes.
type UIInfo struct {
	Entry     string   `json:"entry"`
	Title     string   `json:"title,omitempty"`
	Subscribe []string `json:"subscribe,omitempty"`
	Publish   []string `json:"publish,omitempty"`
}

// UIRoot is the package-relative directory (with trailing "/") that holds the
// interface's files, or "" when the manifest declares none.
func (m Manifest) UIRoot() string {
	if m.UI == nil {
		return ""
	}
	return path.Dir(m.UI.Entry) + "/"
}

// AdminInfo is a manifest "admin" object.
type AdminInfo struct {
	Port int    `json:"port"`
	Path string `json:"path"`
}

// ModelInfo is one selectable model of an agent service.
type ModelInfo struct {
	ID      string `json:"id"`
	Label   string `json:"label,omitempty"`
	Default bool   `json:"default,omitempty"`
}

// Slug is the package identifier derived from the manifest's name.
func (m Manifest) Slug() string { return Slugify(m.Name) }

var (
	schemaOnce sync.Once
	schema     *jsonschema.Schema
	schemaErr  error
)

func compiledSchema() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		c := jsonschema.NewCompiler()
		c.Draft = jsonschema.Draft2020
		if err := c.AddResource(schemaURL, bytes.NewReader(SchemaJSON)); err != nil {
			schemaErr = err
			return
		}
		schema, schemaErr = c.Compile(schemaURL)
	})
	return schema, schemaErr
}

// ValidateJSON checks raw against the manifest schema and returns every
// problem found, as messages naming the offending field.
func ValidateJSON(raw []byte) []string {
	var doc any
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil {
		return []string{"manifest.json is not valid JSON: " + err.Error()}
	}
	if _, ok := doc.(map[string]any); !ok {
		return []string{"manifest.json must be a JSON object"}
	}
	sch, err := compiledSchema()
	if err != nil {
		return []string{"internal error: manifest schema: " + err.Error()}
	}
	verr := sch.Validate(doc)
	if verr == nil {
		return nil
	}
	ve, ok := verr.(*jsonschema.ValidationError)
	if !ok {
		return []string{verr.Error()}
	}
	seen := map[string]bool{}
	var msgs []string
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			loc := e.InstanceLocation
			if loc == "" {
				loc = "/"
			}
			msg := loc + ": " + e.Message
			if !seen[msg] {
				seen[msg] = true
				msgs = append(msgs, msg)
			}
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	sort.Strings(msgs)
	return msgs
}

// ParseManifest validates raw against the schema and the rules a schema
// cannot express, applies the per-kind entry default, and returns the
// decoded manifest. The error lists every problem.
func ParseManifest(raw []byte) (Manifest, error) {
	if len(raw) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("manifest.json exceeds %d bytes", MaxManifestBytes)
	}
	if msgs := ValidateJSON(raw); len(msgs) > 0 {
		return Manifest{}, fmt.Errorf("invalid manifest.json: %s", strings.Join(msgs, "; "))
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, fmt.Errorf("manifest.json: %w", err)
	}
	if err := CheckSlug(m.Slug()); err != nil {
		return Manifest{}, fmt.Errorf("manifest.json: \"name\" %q: %w", m.Name, err)
	}
	if len(m.Platforms) == 0 && strings.TrimSpace(m.Entry) == "" {
		switch m.ItemType {
		case KindService:
			m.Entry = "bin"
		case KindLogic:
			m.Entry = "main.lua"
		}
	}
	return m, nil
}

// ResolveEntry returns the package-relative path of the file to run on the
// given platform. Without a "platforms" map it is Entry unchanged.
func (m Manifest) ResolveEntry(goos, goarch string) (string, error) {
	if len(m.Platforms) == 0 {
		return m.Entry, nil
	}
	key := goos + "-" + goarch
	if p, ok := m.Platforms[key]; ok {
		return p, nil
	}
	avail := make([]string, 0, len(m.Platforms))
	for k := range m.Platforms {
		avail = append(avail, k)
	}
	sort.Strings(avail)
	return "", fmt.Errorf("this package ships %s, host is %s", strings.Join(avail, ", "), key)
}

// EntryPaths lists every package-relative path the manifest names as a
// runnable entry (the single Entry, or every value of Platforms).
func (m Manifest) EntryPaths() []string {
	if len(m.Platforms) > 0 {
		out := make([]string, 0, len(m.Platforms))
		for _, p := range m.Platforms {
			out = append(out, p)
		}
		sort.Strings(out)
		return out
	}
	if m.Entry != "" {
		return []string{m.Entry}
	}
	return nil
}

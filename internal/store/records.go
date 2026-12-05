// Package store is the registry's metadata database (BadgerDB): packages,
// versions, files, download counters, the change feed and the audit log.
// Package bytes never live here — files reference content-addressed blobs by
// digest (internal/blob). All writes go through one writer lock, so the
// state machine, the immutability rule and the change-feed numbering are
// serial and race-free; reads use snapshots and never block.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Version states. The lifecycle is
//
//	pending → approved | rejected
//	approved → yanked
//	yanked → approved   (unyank)
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateRejected = "rejected"
	StateYanked   = "yanked"
)

// Channels.
const (
	ChannelStable = "stable"
	ChannelBeta   = "beta"
)

// Errors returned by the store; use errors.Is. ErrInvalid, ErrConflict and
// ErrIllegalTransition wrap a message describing the offending input.
var (
	ErrNotFound          = errors.New("not found")
	ErrInvalid           = errors.New("invalid input")
	ErrConflict          = errors.New("conflict")
	ErrIllegalTransition = errors.New("illegal state transition")
)

func invalidf(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}
func conflictf(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrConflict, fmt.Sprintf(format, a...))
}

// Package is a named package of one kind.
type Package struct {
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Version is one immutable version of a package.
type Version struct {
	Name       string          `json:"name"`
	Kind       string          `json:"kind"`
	Version    string          `json:"version"`
	State      string          `json:"state"`
	Channel    string          `json:"channel"`
	Protocol   string          `json:"protocol"`
	Publisher  string          `json:"publisher,omitempty"`
	Note       string          `json:"note,omitempty"`
	Manifest   json.RawMessage `json:"manifest"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
	Reviewer   string          `json:"reviewer,omitempty"`
	ReviewedAt *time.Time      `json:"reviewed_at,omitempty"`
	ReviewNote string          `json:"review_note,omitempty"`
	YankReason string          `json:"yank_reason,omitempty"`
	YankedAt   *time.Time      `json:"yanked_at,omitempty"`

	// Derived on read, never stored.
	Files     []File `json:"files,omitempty"`
	Downloads uint64 `json:"downloads"`
}

// File is one downloadable file of a version, keyed by target (and optional
// variant).
type File struct {
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Target    string    `json:"target"`
	Variant   string    `json:"variant,omitempty"`
	Filename  string    `json:"filename"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	Signature string    `json:"signature,omitempty"`
	CreatedAt time.Time `json:"created_at"`

	// Derived on read, never stored.
	Downloads uint64 `json:"downloads"`
}

// Key is the file's identity within its version: the target, plus
// "+<variant>" when it has one.
func (f File) Key() string { return FileKey(f.Target, f.Variant) }

// FileKey builds the in-version file key. '+' cannot occur in a valid target
// or variant, so keys are unambiguous.
func FileKey(target, variant string) string {
	if variant == "" {
		return target
	}
	return target + "+" + variant
}

// Change is one entry of the change feed.
type Change struct {
	Seq     uint64    `json:"seq"`
	Time    time.Time `json:"time"`
	Op      string    `json:"op"`
	Name    string    `json:"name"`
	Version string    `json:"version,omitempty"`
	FileKey string    `json:"file,omitempty"`
	Actor   string    `json:"actor,omitempty"`
}

// Change ops.
const (
	OpVersion = "version" // a version (and possibly its first file) was created
	OpFile    = "file"    // a file was added to an existing version
	OpSign    = "signature"
	OpApprove = "approve"
	OpReject  = "reject"
	OpYank    = "yank"
	OpUnyank  = "unyank"
	OpDelete  = "delete"
	OpImport  = "import" // a full version record was imported (copy, migration)
)

// AuditEntry records one mutation: who did what to what.
type AuditEntry struct {
	Seq     uint64    `json:"seq"`
	Time    time.Time `json:"time"`
	Actor   string    `json:"actor,omitempty"`
	Action  string    `json:"action"`
	Name    string    `json:"name,omitempty"`
	Version string    `json:"version,omitempty"`
	FileKey string    `json:"file,omitempty"`
	Detail  string    `json:"detail,omitempty"`
}

// Release is the canonical release descriptor of a file: the exact fields a
// detached signature covers. Its encoding is deterministic.
type Release struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Kind     string `json:"kind"`
	Target   string `json:"target"`
	Variant  string `json:"variant"`
	Channel  string `json:"channel"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	Protocol string `json:"protocol"`
	// DataFormat is the manifest's data_format (node releases), so a signature
	// also covers it. Omitted when the manifest has none, which leaves every
	// module's descriptor byte-for-byte unchanged.
	DataFormat int `json:"data_format,omitempty"`
}

// Descriptor returns the canonical release descriptor bytes of file f of
// version v. The registry stores a detached signature over these bytes but
// never verifies it.
func Descriptor(v Version, f File) []byte {
	b, _ := json.Marshal(Release{
		Name: v.Name, Version: v.Version, Kind: v.Kind, Target: f.Target, Variant: f.Variant,
		Channel: v.Channel, SHA256: f.SHA256, Size: f.Size, Protocol: v.Protocol,
		DataFormat: manifestDataFormat(v.Manifest),
	})
	return b
}

// manifestDataFormat reads the optional positive-integer data_format from a
// manifest; 0 (omitted from the descriptor) when absent.
func manifestDataFormat(manifest json.RawMessage) int {
	var m struct {
		DataFormat int `json:"data_format"`
	}
	if json.Unmarshal(manifest, &m) != nil || m.DataFormat < 1 {
		return 0
	}
	return m.DataFormat
}

func validState(s string) bool {
	return s == StatePending || s == StateApproved || s == StateRejected || s == StateYanked
}

// legalTransition lists the allowed state changes and the operation each is recorded as.
var legalTransition = map[[2]string]string{
	{StatePending, StateApproved}: OpApprove,
	{StatePending, StateRejected}: OpReject,
	{StateApproved, StateYanked}:  OpYank,
	{StateYanked, StateApproved}:  OpUnyank,
}

// Public reports whether a version in this state is shown to anonymous
// readers and counted by listings (approved, and yanked ones as yanked).
func Public(state string) bool { return state == StateApproved || state == StateYanked }

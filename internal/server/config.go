package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/quantbooklabs/registry/internal/backup"

	"gopkg.in/yaml.v3"
)

// Review modes.
const (
	ReviewRequired = "required" // new versions start pending until a reviewer approves
	ReviewNone     = "none"     // new versions are published straight to approved
)

// Config is registry.yml.
type Config struct {
	// Listen is the address to serve on.
	Listen string `yaml:"listen"`
	// DataDir holds blobs/ and meta/.
	DataDir string `yaml:"data_dir"`
	// PublicRead lets anonymous callers read approved packages. Only
	// meaningful when an admin key is set; without one everything is open.
	PublicRead *bool `yaml:"public_read"`
	// Review is "required" (default) or "none".
	Review string `yaml:"review"`
	// AdminKey is the root credential; REGISTRY_ADMIN_KEY wins over this. When
	// empty the registry runs open: no credential is needed for anything.
	AdminKey string `yaml:"admin_key"`
	// TLSCert/TLSKey serve HTTPS directly; leave empty behind a reverse proxy.
	TLSCert string `yaml:"tls_cert"`
	TLSKey  string `yaml:"tls_key"`
	// TrustProxy takes the client address for rate limiting from
	// X-Forwarded-For (set it only behind a proxy you control).
	TrustProxy bool   `yaml:"trust_proxy"`
	Limits     Limits `yaml:"limits"`
	// Backup takes a snapshot on a schedule.
	Backup *BackupJob `yaml:"backup"`
	// Copy pushes new packages to another registry on a schedule.
	Copy *CopyJob `yaml:"copy"`
}

// BackupJob is the scheduled snapshot.
type BackupJob struct {
	// URL is file:///dir/registry-{ts}.tar or an https:// URL (a presigned
	// object-store URL, WebDAV, …) receiving a PUT. {ts} becomes the UTC time.
	URL string `yaml:"url"`
	// Interval is a Go duration such as 24h.
	Interval string `yaml:"interval"`
}

// CopyJob is the scheduled incremental copy.
type CopyJob struct {
	// URL is the destination registry.
	URL string `yaml:"url"`
	// TokenEnv names the environment variable holding the destination's admin
	// credential.
	TokenEnv string `yaml:"token_env"`
	Interval string `yaml:"interval"`
}

// Limits bound what a client can make the registry do.
type Limits struct {
	// MaxUploadMB caps one upload's streamed bytes (per-token caps can only
	// lower it).
	MaxUploadMB int64 `yaml:"max_upload_mb"`
	// MaxUncompressedMB caps a module package's decompressed size.
	MaxUncompressedMB int64 `yaml:"max_uncompressed_mb"`
	// MinFreeMB is the free-disk floor; uploads are refused below it.
	MinFreeMB int64 `yaml:"min_free_mb"`
	// AnonRatePerMinute limits requests without a credential, per client
	// address (-1 disables).
	AnonRatePerMinute int `yaml:"anon_rate_per_minute"`
}

// Defaults fills unset fields and validates.
func (c *Config) Defaults() error {
	if c.Listen == "" {
		c.Listen = ":8090"
	}
	if c.DataDir == "" {
		c.DataDir = "./data"
	}
	if c.Review == "" {
		c.Review = ReviewRequired
	}
	if c.Review != ReviewRequired && c.Review != ReviewNone {
		return fmt.Errorf(`review must be %q or %q, got %q`, ReviewRequired, ReviewNone, c.Review)
	}
	if c.PublicRead == nil {
		t := true
		c.PublicRead = &t
	}
	if v := os.Getenv("REGISTRY_ADMIN_KEY"); v != "" {
		c.AdminKey = v
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return fmt.Errorf("tls_cert and tls_key must be set together")
	}
	l := &c.Limits
	if l.MaxUploadMB == 0 {
		l.MaxUploadMB = 512
	}
	if l.MaxUncompressedMB == 0 {
		l.MaxUncompressedMB = 512
	}
	if l.MinFreeMB == 0 {
		l.MinFreeMB = 256
	}
	if l.AnonRatePerMinute == 0 {
		l.AnonRatePerMinute = 600
	}
	if l.MaxUploadMB < 0 || l.MaxUncompressedMB < 0 || l.MinFreeMB < 0 || l.AnonRatePerMinute < -1 {
		return fmt.Errorf("limits must not be negative (anon_rate_per_minute: -1 disables)")
	}
	if b := c.Backup; b != nil {
		if _, err := backup.ValidateTarget(b.URL); err != nil {
			return fmt.Errorf("backup.url: %w", err)
		}
		if _, err := parseInterval(b.Interval); err != nil {
			return fmt.Errorf("backup.interval: %w", err)
		}
	}
	if j := c.Copy; j != nil {
		if _, err := backup.ValidateTarget(j.URL); err != nil || j.URL[:4] == "file" {
			return fmt.Errorf("copy.url must be an https:// registry URL (http only for loopback)")
		}
		if _, err := parseInterval(j.Interval); err != nil {
			return fmt.Errorf("copy.interval: %w", err)
		}
	}
	return nil
}

func parseInterval(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Minute {
		return 0, fmt.Errorf("must be a duration of at least 1m, like 24h (got %q)", s)
	}
	return d, nil
}

// LoadConfig reads and validates a registry.yml. Unknown keys are an error so
// a typo cannot silently leave a setting at its default.
func LoadConfig(path string) (Config, error) {
	var c Config
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Defaults(); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

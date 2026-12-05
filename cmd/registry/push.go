package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/quantbooklabs/registry/client"
	"github.com/quantbooklabs/registry/internal/pack"
	"github.com/quantbooklabs/registry/pkgfmt"
)

// Exit codes, stable so CI can react to them.
const (
	exitOK       = 0
	exitFail     = 1 // anything else: network, I/O, server error
	exitUsage    = 2
	exitConflict = 3 // the registry holds different content for that version (409)
	exitAuth     = 4 // missing, invalid or insufficient credential (401/403)
	exitInvalid  = 5 // the content or request was refused (400/413/422/507) or failed local validation
)

func init() {
	register(command{"push", "pack (if needed) and upload modules to a registry", runPush})
	register(command{"release", "upload a node release: its manifest and one binary per target", runRelease})
}

// exitFor maps an error to an exit code.
func exitFor(err error) int {
	var ae *client.APIError
	if errors.As(err, &ae) {
		switch ae.Status {
		case 409:
			return exitConflict
		case 401, 403:
			return exitAuth
		case 400, 413, 422, 507:
			return exitInvalid
		}
	}
	var inv invalidInput
	if errors.As(err, &inv) {
		return exitInvalid
	}
	return exitFail
}

// invalidInput marks a local validation failure (exit code 5).
type invalidInput struct{ error }

func (e invalidInput) Unwrap() error { return e.error }

func credential() string {
	for _, k := range []string{"REGISTRY_TOKEN", "REGISTRY_ADMIN_KEY"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

type uploadReport struct {
	Action  string `json:"action"` // published | unchanged
	Source  string `json:"source"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Kind    string `json:"kind"`
	State   string `json:"state"`
	Channel string `json:"channel"`
	Target  string `json:"target,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Size    int64  `json:"size,omitempty"`
}

func reportOf(src string, r client.PublishResult) uploadReport {
	a := "unchanged"
	if r.Created {
		a = "published"
	}
	return uploadReport{a, src, r.Name, r.Version, r.Kind, r.State, r.Channel, r.Target, r.SHA256, r.Size}
}

func printReport(asJSON bool, r uploadReport) {
	if asJSON {
		b, _ := json.Marshal(r)
		fmt.Println(string(b))
		return
	}
	note := ""
	if r.Action == "unchanged" {
		note = " (already published, identical)"
	}
	t := ""
	if r.Target != "" && r.Kind == pkgfmt.KindNode {
		t = " " + r.Target
	}
	fmt.Printf("%-9s %s %s%s [%s, %s]%s\n", r.Action, r.Name, r.Version, t, r.State, r.Channel, note)
}

func fileDigest(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func runPush(args []string) int {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	base := fs.String("registry", envOr("REGISTRY_URL", ""), "registry URL (env REGISTRY_URL)")
	channel := fs.String("channel", "", `"stable" (default) or "beta"`)
	approve := fs.Bool("approve", false, "approve at publish time (needs a credential with the review scope)")
	plat := fs.String("platforms", "", `for module directories: "<goos>-<goarch>" list, or "host" (default: linux-amd64,linux-arm64)`)
	asJSON := fs.Bool("json", false, "print one JSON object per upload")
	bins := kvFlag{}
	fs.Var(bins, "bin", "prebuilt executable for a platform, <platform>=<path> (single module directory only)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: registry push -registry URL [-channel c] [-approve] [-platforms spec] [-bin plat=path] [-json] <module dir | package.zip>...")
		fmt.Fprintln(os.Stderr, "\nA directory is packed first (like `registry pack`); a .zip is uploaded as is.")
		fmt.Fprintln(os.Stderr, "The credential comes from REGISTRY_TOKEN (or REGISTRY_ADMIN_KEY).")
		fmt.Fprintln(os.Stderr, "\nexit codes: 0 ok (including nothing to do), 1 failure, 2 usage, 3 conflict, 4 auth, 5 content refused")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *base == "" || fs.NArg() == 0 {
		fs.Usage()
		return exitUsage
	}
	if len(bins) > 0 && fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "error: -bin applies to a single module directory")
		return exitUsage
	}
	var platforms []string
	if *plat != "" || len(bins) == 0 {
		var err error
		if platforms, err = pack.ResolvePlatforms(*plat, runtime.GOOS, runtime.GOARCH); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitUsage
		}
	}

	c := client.New(*base, credential())
	ctx := context.Background()
	code := exitOK
	for _, src := range fs.Args() {
		if err := pushOne(ctx, c, src, *channel, *approve, platforms, bins, *asJSON); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", src, err)
			if code == exitOK {
				code = exitFor(err)
			}
		}
	}
	return code
}

func pushOne(ctx context.Context, c *client.Client, src, channel string, approve bool, platforms []string, bins kvFlag, asJSON bool) error {
	st, err := os.Stat(src)
	if err != nil {
		return err
	}
	zipPath := src
	if st.IsDir() {
		tmp, err := os.MkdirTemp("", "registry-push-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		res, err := pack.Module(src, pack.Options{OutDir: tmp, Platforms: platforms, Binaries: bins})
		if err != nil {
			return invalidInput{err}
		}
		zipPath = res.OutPath
	}
	sum, size, err := fileDigest(zipPath)
	if err != nil {
		return err
	}
	f, err := os.Open(zipPath)
	if err != nil {
		return err
	}
	defer f.Close()
	res, err := c.Publish(ctx, f, size, client.UploadOptions{Channel: channel, SHA256: sum, Approve: approve})
	if err != nil {
		return err
	}
	printReport(asJSON, reportOf(src, res))
	return nil
}

// releaseFile is one binary of a node release: target[@variant]=path.
type releaseFile struct{ target, variant, path string }

func parseReleaseFile(s string) (releaseFile, error) {
	i := strings.Index(s, "=")
	if i <= 0 || i == len(s)-1 {
		return releaseFile{}, fmt.Errorf("want <target>[@<variant>]=<path>, got %q", s)
	}
	rf := releaseFile{path: s[i+1:]}
	rf.target, rf.variant, _ = strings.Cut(s[:i], "@")
	if !pkgfmt.ValidTarget(rf.target) || rf.target == pkgfmt.TargetAny || !pkgfmt.ValidVariant(rf.variant) {
		return releaseFile{}, fmt.Errorf("invalid target or variant in %q (targets look like linux-arm64)", s)
	}
	return rf, nil
}

func runRelease(args []string) int {
	fs := flag.NewFlagSet("release", flag.ContinueOnError)
	base := fs.String("registry", envOr("REGISTRY_URL", ""), "registry URL (env REGISTRY_URL)")
	channel := fs.String("channel", "", `"stable" (default) or "beta"`)
	approve := fs.Bool("approve", false, "approve at publish time (needs a credential with the review scope)")
	manifestPath := fs.String("manifest", "", "the release's manifest.json (itemType node)")
	asJSON := fs.Bool("json", false, "print one JSON object per upload")
	keyPath := fs.String("key", envOr("REGISTRY_SIGN_KEY", ""), "sign every uploaded file with this key file (env REGISTRY_SIGN_KEY; see `registry keygen`)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: registry release -registry URL -manifest manifest.json [-channel c] [-approve] [-key keyfile] [-json] <target>[@<variant>]=<binary>...")
		fmt.Fprintln(os.Stderr, "\nexample: registry release -registry $R -manifest m.json linux-amd64=./node-amd64 linux-arm64=./node-arm64 linux-arm64@commercial=./node-arm64-c")
		fmt.Fprintln(os.Stderr, "Uploads the manifest, then each binary. Re-running with identical content changes nothing.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *base == "" || *manifestPath == "" || fs.NArg() == 0 {
		fs.Usage()
		return exitUsage
	}
	var files []releaseFile
	for _, a := range fs.Args() {
		rf, err := parseReleaseFile(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitUsage
		}
		files = append(files, rf)
	}
	raw, err := os.ReadFile(*manifestPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFail
	}
	m, err := pkgfmt.ParseManifest(raw)
	if err == nil && m.ItemType != pkgfmt.KindNode {
		err = fmt.Errorf(`manifest itemType is %q, a release needs "node"`, m.ItemType)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitInvalid
	}

	var signer ed25519.PrivateKey
	if *keyPath != "" {
		if signer, err = loadKeyFile(*keyPath); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitInvalid
		}
	}
	c := client.New(*base, credential())
	ctx := context.Background()
	opt := client.UploadOptions{Channel: *channel, Approve: *approve}
	res, err := c.PutNodeManifest(ctx, m.Slug(), m.Version, raw, opt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL manifest: %v\n", err)
		return exitFor(err)
	}
	printReport(*asJSON, reportOf(*manifestPath, res))
	code := exitOK
	for _, rf := range files {
		err := releaseOne(ctx, c, m, rf, opt, *asJSON)
		if err == nil && signer != nil {
			err = signFile(ctx, c, signer, m.Slug(), m.Version, rf.target, rf.variant)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", rf.target, err)
			if code == exitOK {
				code = exitFor(err)
			}
		}
	}
	return code
}

func releaseOne(ctx context.Context, c *client.Client, m pkgfmt.Manifest, rf releaseFile, opt client.UploadOptions, asJSON bool) error {
	sum, size, err := fileDigest(rf.path)
	if err != nil {
		return err
	}
	f, err := os.Open(rf.path)
	if err != nil {
		return err
	}
	defer f.Close()
	o := opt
	o.SHA256 = sum
	res, err := c.PutNodeFile(ctx, m.Slug(), m.Version, rf.target, rf.variant, f, size, o)
	if err != nil {
		return err
	}
	r := reportOf(filepath.Base(rf.path), res)
	printReport(asJSON, r)
	return nil
}

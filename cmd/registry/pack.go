package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/quantbooklabs/registry/internal/pack"
)

func init() {
	register(command{"pack", "build module zips from source directories", runPack})
}

type kvFlag map[string]string

func (k kvFlag) String() string { return "" }
func (k kvFlag) Set(v string) error {
	i := strings.Index(v, "=")
	if i <= 0 || i == len(v)-1 {
		return fmt.Errorf("want <platform>=<path>, got %q", v)
	}
	k[v[:i]] = v[i+1:]
	return nil
}

func runPack(args []string) int {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	out := fs.String("o", "dist", "output directory")
	plat := fs.String("platforms", "", `comma-separated "<goos>-<goarch>" list, or "host" (default: linux-amd64,linux-arm64)`)
	bins := kvFlag{}
	fs.Var(bins, "bin", "prebuilt executable for a platform, <platform>=<path> (repeatable); packed instead of compiling")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: registry pack [-o dir] [-platforms spec] [-bin platform=path]... [dir...]")
		fmt.Fprintln(os.Stderr, "\nWith no dir, every module under ./cmd that has a manifest.json is packed.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var platforms []string
	if *plat != "" || len(bins) == 0 {
		var err error
		platforms, err = pack.ResolvePlatforms(*plat, runtime.GOOS, runtime.GOARCH)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	}
	dirs := fs.Args()
	if len(dirs) == 0 {
		var err error
		dirs, err = pack.Discover("cmd")
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		if len(dirs) == 0 {
			fmt.Fprintln(os.Stderr, "no manifest.json found under cmd/")
			return 1
		}
	}
	if len(bins) > 0 && len(dirs) != 1 {
		fmt.Fprintln(os.Stderr, "error: -bin applies to a single module directory")
		return 2
	}

	failed := false
	for _, dir := range dirs {
		res, err := pack.Module(dir, pack.Options{OutDir: *out, Platforms: platforms, Binaries: bins})
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL %-28s %v\n", dir, err)
			failed = true
			continue
		}
		p := strings.Join(res.Platforms, ",")
		if p == "" {
			p = "-"
		}
		fmt.Printf("ok   %-28s %-24s %-8s %-40s %6dKB  %s\n", res.Dir, res.Slug, res.Version, p, res.Size/1024, res.OutPath)
		fmt.Printf("     protocol %s  sha256 %s\n", res.Protocol, res.SHA256)
	}
	if failed {
		return 1
	}
	return 0
}

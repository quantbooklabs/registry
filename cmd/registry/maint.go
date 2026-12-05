package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/quantbooklabs/registry/client"
	"github.com/quantbooklabs/registry/internal/backup"
	"github.com/quantbooklabs/registry/internal/blob"
	"github.com/quantbooklabs/registry/internal/store"
)

func init() {
	register(command{"backup", "snapshot the registry to a file, file:// or https:// target", runBackup})
	register(command{"restore", "unpack a snapshot into an empty data directory (offline)", runRestore})
	register(command{"copy", "incrementally copy packages into another registry", runCopy})
	register(command{"verify", "re-hash every stored file against the metadata", runVerify})
	register(command{"gc", "remove stored files nothing references", runGC})
}

func adminClient(base string) *client.Client {
	cred := os.Getenv("REGISTRY_ADMIN_KEY")
	if cred == "" {
		cred = os.Getenv("REGISTRY_TOKEN")
	}
	return client.New(base, cred)
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

func runBackup(args []string) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	base := fs.String("registry", envOr("REGISTRY_URL", "http://127.0.0.1:8090"), "registry URL (env REGISTRY_URL)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: registry backup [-registry URL] <target>")
		fmt.Fprintln(os.Stderr, "\n<target> is file:///path/snap.tar or https://… (written/PUT by the registry itself;")
		fmt.Fprintln(os.Stderr, "{ts} in it becomes the UTC time), or a plain local path (the snapshot is downloaded")
		fmt.Fprintln(os.Stderr, "to this machine). Needs the admin credential in REGISTRY_ADMIN_KEY.")
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fs.Usage()
		return exitUsage
	}
	target := fs.Arg(0)
	c := adminClient(*base)
	ctx := context.Background()

	if u, err := url.Parse(target); err == nil && (u.Scheme == "file" || u.Scheme == "http" || u.Scheme == "https") {
		res, err := c.Admin(ctx, "backup", nil, map[string]string{"url": target})
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitFor(err)
		}
		fmt.Printf("backed up %v bytes (%v blobs) to %v\n", res["bytes"], res["blobs"], res["target"])
		return exitOK
	}
	tmp := target + ".partial"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFail
	}
	n, err := c.DownloadBackup(ctx, f)
	f.Close()
	if err == nil {
		err = os.Rename(tmp, target)
	}
	if err != nil {
		os.Remove(tmp)
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFor(err)
	}
	fmt.Printf("backed up %d bytes to %s\n", n, target)
	return exitOK
}

func runRestore(args []string) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	dir := fs.String("data-dir", "", "data directory to restore into (must be empty or absent)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: registry restore -data-dir <dir> <snapshot.tar | ->")
		fmt.Fprintln(os.Stderr, "\nRun with the registry stopped. Every file is re-hashed while it is unpacked.")
	}
	if err := fs.Parse(args); err != nil || *dir == "" || fs.NArg() != 1 {
		fs.Usage()
		return exitUsage
	}
	in := os.Stdin
	if fs.Arg(0) != "-" {
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitFail
		}
		defer f.Close()
		in = f
	}
	stats, err := backup.Restore(in, *dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFail
	}
	fmt.Printf("restored %d blobs (%d bytes) and %d bytes of metadata into %s\n", stats.Blobs, stats.BlobBytes, stats.MetaBytes, *dir)
	return exitOK
}

func runCopy(args []string) int {
	fs := flag.NewFlagSet("copy", flag.ContinueOnError)
	base := fs.String("registry", envOr("REGISTRY_URL", "http://127.0.0.1:8090"), "the source registry, which does the copying (env REGISTRY_URL)")
	tokenEnv := fs.String("token-env", "REGISTRY_COPY_TOKEN", "environment variable holding the destination's admin credential")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: registry copy [-registry SOURCE] [-token-env NAME] <destination registry URL>")
		fmt.Fprintln(os.Stderr, "\nThe source registry pushes everything that changed since the last copy to this")
		fmt.Fprintln(os.Stderr, "destination (its position is remembered per destination). Blobs the destination")
		fmt.Fprintln(os.Stderr, "already holds are not sent again. Source credential: REGISTRY_ADMIN_KEY.")
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fs.Usage()
		return exitUsage
	}
	res, err := adminClient(*base).Admin(context.Background(), "copy", nil, map[string]string{"url": fs.Arg(0), "token": os.Getenv(*tokenEnv)})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFor(err)
	}
	if *asJSON {
		printJSON(res)
		return exitOK
	}
	fmt.Printf("copied: %v changes, %v versions imported, %v unchanged, %v deleted; %v blobs sent (%v bytes), %v skipped\n",
		res["changes"], res["versions_imported"], res["versions_unchanged"], res["versions_deleted"], res["blobs_sent"], res["bytes_sent"], res["blobs_skipped"])
	return exitOK
}

// openLocal opens a data directory directly (the registry must be stopped).
func openLocal(dir string) (*store.Store, *blob.Store, error) {
	bs, err := blob.Open(filepath.Join(dir, "blobs"))
	if err != nil {
		return nil, nil, err
	}
	st, err := store.Open(filepath.Join(dir, "meta"))
	if err != nil {
		return nil, nil, fmt.Errorf("%w (is the registry still running? use -registry instead)", err)
	}
	return st, bs, nil
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	base := fs.String("registry", "", "ask a running registry (env REGISTRY_URL is not consulted)")
	dir := fs.String("data-dir", "", "or open a data directory directly (the registry must be stopped)")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if err := fs.Parse(args); err != nil || (*base == "") == (*dir == "") {
		fmt.Fprintln(os.Stderr, "usage: registry verify (-registry URL | -data-dir DIR) [-json]")
		return exitUsage
	}
	var rep backup.VerifyReport
	if *dir != "" {
		st, bs, err := openLocal(*dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitFail
		}
		defer st.Close()
		if rep, err = backup.Verify(st, bs); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitFail
		}
	} else {
		res, err := adminClient(*base).Admin(context.Background(), "verify", nil, nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitFor(err)
		}
		b, _ := json.Marshal(res)
		json.Unmarshal(b, &rep)
	}
	if *asJSON {
		printJSON(rep)
	} else {
		fmt.Printf("checked %d blobs (%d bytes) and %d file records; %d unreferenced blobs\n", rep.BlobsChecked, rep.BytesChecked, rep.FilesChecked, rep.Orphans)
		for _, p := range rep.Problems {
			fmt.Printf("%-13s %s  %s  %s\n", strings.ToUpper(p.Kind), p.Digest, p.Detail, strings.Join(p.Files, "; "))
		}
		if rep.OK {
			fmt.Println("ok")
		}
	}
	if !rep.OK {
		return exitFail
	}
	return exitOK
}

func runGC(args []string) int {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	base := fs.String("registry", "", "ask a running registry")
	dir := fs.String("data-dir", "", "or open a data directory directly (the registry must be stopped)")
	minAge := fs.Duration("min-age", time.Hour, "keep unreferenced blobs uploaded more recently than this (an upload may be about to be published)")
	dry := fs.Bool("dry-run", false, "report what would be removed without removing it")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if err := fs.Parse(args); err != nil || (*base == "") == (*dir == "") {
		fmt.Fprintln(os.Stderr, "usage: registry gc (-registry URL | -data-dir DIR) [-min-age 1h] [-dry-run] [-json]")
		return exitUsage
	}
	var rep backup.GCReport
	if *dir != "" {
		st, bs, err := openLocal(*dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitFail
		}
		defer st.Close()
		if rep, err = backup.GC(st, bs, backup.GCOptions{MinAge: *minAge, DryRun: *dry}); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitFail
		}
	} else {
		q := url.Values{"min_age": {minAge.String()}}
		if *dry {
			q.Set("dry_run", "1")
		}
		res, err := adminClient(*base).Admin(context.Background(), "gc", q, nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitFor(err)
		}
		b, _ := json.Marshal(res)
		json.Unmarshal(b, &rep)
	}
	if *asJSON {
		printJSON(rep)
		return exitOK
	}
	verb := "removed"
	if rep.DryRun {
		verb = "would remove"
	}
	fmt.Printf("%s %d unreferenced blobs (%d bytes); %d referenced kept, %d too young to remove\n", verb, rep.Removed, rep.BytesFreed, rep.Referenced, rep.KeptYoung)
	return exitOK
}

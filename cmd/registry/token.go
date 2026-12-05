package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/quantbooklabs/registry/client"
)

func init() {
	register(command{"token", "create, list or revoke API tokens (needs the admin key)", runToken})
}

func runToken(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: registry token create|list|revoke [-registry url] ...")
		return 2
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("token "+sub, flag.ContinueOnError)
	base := fs.String("registry", envOr("REGISTRY_URL", "http://127.0.0.1:8090"), "registry URL (env REGISTRY_URL)")
	var name, scopes, prefix, kinds string
	var maxMB int64
	var delegate bool
	var expires time.Duration
	if sub == "create" {
		fs.StringVar(&name, "name", "", "token name (recorded as the actor in the audit log)")
		fs.StringVar(&scopes, "scopes", "read", "comma-separated scopes: read, publish, review, admin")
		fs.StringVar(&prefix, "prefix", "", "restrict to package names starting with this")
		fs.StringVar(&kinds, "kinds", "", "restrict to package kinds (comma-separated: service, logic, node)")
		fs.Int64Var(&maxMB, "max-upload-mb", 0, "per-upload size cap in MB (0 = server limit)")
		fs.BoolVar(&delegate, "delegate", false, "may state the acting user with X-Registry-Actor")
		fs.DurationVar(&expires, "expires", 0, "lifetime, e.g. 720h (0 = never)")
	}
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	cred := os.Getenv("REGISTRY_ADMIN_KEY")
	if cred == "" {
		cred = os.Getenv("REGISTRY_TOKEN")
	}
	c := client.New(*base, cred)
	ctx := context.Background()

	switch sub {
	case "create":
		req := client.TokenRequest{Name: name, Scopes: splitList(scopes), Prefix: prefix, Kinds: splitList(kinds), MaxBytes: maxMB << 20, Delegate: delegate, ExpiresIn: int64(expires.Seconds())}
		t, err := c.CreateToken(ctx, req)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "created token %s (%s); the secret below is shown once\n", t.ID, strings.Join(t.Scopes, ","))
		fmt.Println(t.Secret)
	case "list":
		toks, err := c.ListTokens(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		for _, t := range toks {
			state := "active"
			switch {
			case t.RevokedAt != nil:
				state = "revoked"
			case t.ExpiresAt != nil && time.Now().After(*t.ExpiresAt):
				state = "expired"
			}
			fmt.Printf("%-14s %-8s %-28s %s\n", t.ID, state, strings.Join(t.Scopes, ","), t.Name)
		}
	case "revoke":
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: registry token revoke [-registry url] <id>")
			return 2
		}
		if _, err := c.RevokeToken(ctx, fs.Arg(0)); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		fmt.Println("revoked", fs.Arg(0))
	default:
		fmt.Fprintf(os.Stderr, "unknown token command %q\n", sub)
		return 2
	}
	return 0
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

package main

import (
	"context"
	"crypto/ed25519"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/quantbooklabs/registry/client"
	"github.com/quantbooklabs/registry/pkgfmt"
)

func init() {
	register(command{"keygen", "create a release signing key pair", runKeygen})
	register(command{"sign", "sign a file's release descriptor and attach the signature", runSign})
}

// loadKeyFile reads a private key file (one base64 line).
func loadKeyFile(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := pkgfmt.ParsePrivateKey(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// signFile fetches one file's descriptor, signs it and attaches the signature.
// Signing again with the same key is a no-op (the signature is deterministic).
func signFile(ctx context.Context, c *client.Client, key ed25519.PrivateKey, name, version, target, variant string) error {
	desc, err := c.Descriptor(ctx, name, version, target, variant)
	if err != nil {
		return fmt.Errorf("fetching the descriptor: %w", err)
	}
	if err := c.PutSignature(ctx, name, version, target, variant, pkgfmt.SignDescriptor(key, desc)); err != nil {
		return fmt.Errorf("attaching the signature: %w", err)
	}
	fmt.Printf("signed   %s %s %s\n", name, version, strings.TrimSuffix(target+"@"+variant, "@"))
	return nil
}

func runKeygen(args []string) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("o", "", "write the private key to this file (mode 0600; refuses to overwrite)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: registry keygen -o release.key")
		fmt.Fprintln(os.Stderr, "Prints the public key to pin in nodes (release_public_keys); keep the key file offline.")
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *out == "" {
		fs.Usage()
		return exitUsage
	}
	priv, pub, err := pkgfmt.GenerateKey()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFail
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFail
	}
	_, werr := f.WriteString(priv + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		fmt.Fprintln(os.Stderr, "error:", werr)
		return exitFail
	}
	pk, _ := pkgfmt.ParsePublicKey(pub)
	fmt.Printf("private key: %s\npublic key:  %s\nkey id:      %s\n", *out, pub, pkgfmt.KeyID(pk))
	return exitOK
}

func runSign(args []string) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	base := fs.String("registry", envOr("REGISTRY_URL", ""), "registry URL (env REGISTRY_URL); omit with -descriptor to sign offline")
	keyPath := fs.String("key", envOr("REGISTRY_SIGN_KEY", ""), "private key file (env REGISTRY_SIGN_KEY)")
	descFile := fs.String("descriptor", "", "sign this descriptor file and print the signature (no registry needed)")
	name := fs.String("name", "quantbook-node", "package name")
	version := fs.String("version", "", "package version")
	target := fs.String("target", "", "file target, e.g. linux-amd64")
	variant := fs.String("variant", "", "file variant, e.g. commercial")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: registry sign -key release.key -registry URL -version V -target T [-variant X]")
		fmt.Fprintln(os.Stderr, "       registry sign -key release.key -descriptor descriptor.json   (prints the signature)")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *keyPath == "" {
		fs.Usage()
		return exitUsage
	}
	key, err := loadKeyFile(*keyPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitInvalid
	}
	if *descFile != "" {
		raw, err := os.ReadFile(*descFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitFail
		}
		fmt.Println(pkgfmt.SignDescriptor(key, raw))
		return exitOK
	}
	if *base == "" || *version == "" || *target == "" {
		fs.Usage()
		return exitUsage
	}
	if err := signFile(context.Background(), client.New(*base, credential()), key, *name, *version, *target, *variant); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFor(err)
	}
	return exitOK
}

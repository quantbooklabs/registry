package pkgfmt

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Detached release signatures.
//
// The registry stores, but never verifies, one signature per file, made over the
// file's *release descriptor* — the bytes served by
// GET …/files/{target}/descriptor with surrounding whitespace removed (the
// document itself has no trailing newline). The convention for the opaque
// signature string is
//
//	ed25519:<key id>:<standard base64 of the 64-byte signature>
//
// where the key id is the first 16 hex digits of the SHA-256 of the raw 32-byte
// public key. The id lets a verifier holding several keys (a rotation) pick the
// right one without trying them all. Private keys are 64-byte ed25519 keys
// stored as one line of standard base64.
const SignatureScheme = "ed25519"

// KeyID identifies a public key in a signature string.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// SignDescriptor signs descriptor (whitespace-trimmed) and returns the
// signature string.
func SignDescriptor(priv ed25519.PrivateKey, descriptor []byte) string {
	sig := ed25519.Sign(priv, trimDescriptor(descriptor))
	pub := priv.Public().(ed25519.PublicKey)
	return SignatureScheme + ":" + KeyID(pub) + ":" + base64.StdEncoding.EncodeToString(sig)
}

// ErrBadSignature is returned for a malformed or non-verifying signature.
var ErrBadSignature = errors.New("invalid release signature")

// VerifyDescriptor checks sig over descriptor against whichever of keys the
// signature names and returns that key's id.
func VerifyDescriptor(keys []ed25519.PublicKey, descriptor []byte, sig string) (string, error) {
	parts := strings.Split(strings.TrimSpace(sig), ":")
	if len(parts) != 3 || parts[0] != SignatureScheme {
		return "", fmt.Errorf("%w: expected %s:<key id>:<base64>", ErrBadSignature, SignatureScheme)
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(raw) != ed25519.SignatureSize {
		return "", fmt.Errorf("%w: bad signature encoding", ErrBadSignature)
	}
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && KeyID(k) == parts[1] {
			if !ed25519.Verify(k, trimDescriptor(descriptor), raw) {
				return "", fmt.Errorf("%w: does not match the descriptor", ErrBadSignature)
			}
			return parts[1], nil
		}
	}
	return "", fmt.Errorf("%w: signed by key %s, which is not trusted", ErrBadSignature, parts[1])
}

func trimDescriptor(b []byte) []byte { return []byte(strings.TrimSpace(string(b))) }

// GenerateKey returns a new key pair: the private key as one base64 line (the
// key file's content) and the public key as base64.
func GenerateKey() (privB64, pubB64 string, err error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub), nil
}

// ParsePrivateKey reads a key file's content.
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("not a base64 ed25519 private key")
	}
	return ed25519.PrivateKey(raw), nil
}

// ParsePublicKey reads a base64 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("not a base64 ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

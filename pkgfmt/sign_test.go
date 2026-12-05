package pkgfmt

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type vector struct {
	PublicKey  string `json:"public_key"`
	KeyID      string `json:"key_id"`
	Descriptor string `json:"descriptor"`
	Signature  string `json:"signature"`
}

func loadVector(t *testing.T) (vector, ed25519.PublicKey) {
	t.Helper()
	raw, err := os.ReadFile("testdata/signature/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(v.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return v, pub
}

// The shared vector is verified by every implementation of the signature
// format (this package, and the node's own verifier in the Quantbook repo).
func TestSharedSignatureVector(t *testing.T) {
	v, pub := loadVector(t)
	if KeyID(pub) != v.KeyID {
		t.Fatalf("key id = %s, want %s", KeyID(pub), v.KeyID)
	}
	id, err := VerifyDescriptor([]ed25519.PublicKey{pub}, []byte(v.Descriptor), v.Signature)
	if err != nil || id != v.KeyID {
		t.Fatalf("vector does not verify: %v %q", err, id)
	}
	// The served document ends in a newline; the signed bytes do not.
	if _, err := VerifyDescriptor([]ed25519.PublicKey{pub}, []byte(v.Descriptor+"\n"), v.Signature); err != nil {
		t.Fatalf("a trailing newline must not matter: %v", err)
	}
}

func TestSignVerifyRoundTripAndRejections(t *testing.T) {
	privB64, pubB64, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := ParsePrivateKey(privB64)
	pub, _ := ParsePublicKey(pubB64)
	otherPriv, otherPub, _ := GenerateKey()
	_ = otherPriv
	op, _ := ParsePublicKey(otherPub)

	desc := []byte(`{"name":"quantbook-node","version":"1.0.0"}`)
	sig := SignDescriptor(priv, desc)
	if !strings.HasPrefix(sig, "ed25519:"+KeyID(pub)+":") {
		t.Fatalf("signature format: %s", sig)
	}
	if _, err := VerifyDescriptor([]ed25519.PublicKey{pub}, desc, sig); err != nil {
		t.Fatal(err)
	}
	// Rotation: any trusted key may match, the id picks it.
	if _, err := VerifyDescriptor([]ed25519.PublicKey{op, pub}, desc, sig); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	for name, c := range map[string]struct {
		keys []ed25519.PublicKey
		desc []byte
		sig  string
	}{
		"tampered descriptor": {[]ed25519.PublicKey{pub}, []byte(`{"name":"quantbook-node","version":"1.0.1"}`), sig},
		"untrusted key":       {[]ed25519.PublicKey{op}, desc, sig},
		"no keys":             {nil, desc, sig},
		"wrong scheme":        {[]ed25519.PublicKey{pub}, desc, strings.Replace(sig, "ed25519", "rsa", 1)},
		"truncated":           {[]ed25519.PublicKey{pub}, desc, sig[:len(sig)-8]},
		"empty":               {[]ed25519.PublicKey{pub}, desc, ""},
		"bad base64":          {[]ed25519.PublicKey{pub}, desc, "ed25519:" + KeyID(pub) + ":!!!"},
	} {
		if _, err := VerifyDescriptor(c.keys, c.desc, c.sig); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParsePrivateKey("nope"); err == nil {
		t.Error("garbage private key accepted")
	}
}

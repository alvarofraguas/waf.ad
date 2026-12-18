// Package keys holds the two public keys a release ships: telemetry.pub,
// the key a host seals its telemetry to (SPEC.md section 6.11), and
// rules-auto.pub, the key automated rules updates are verified with
// (section 11.6). scripts/release.sh puts them in every release from here.
package keys

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"testing"

	"web-edge-agent/telemetry/seal"
)

// The keys of a release are these bytes. A key is replaced by changing its
// file and its value here in one commit, and by nothing else: a file that
// changed alone fails this test.
var pinned = map[string]string{
	"telemetry.pub":  "39539197091f26020288746407d5ed24c9eeb21eb49d9c326f5a64b0fdb9d520",
	"rules-auto.pub": "361da7c1f48e99b1b2557dd4a489902b7f144b493443d44385d90562d4f8ea53",
}

// telemetryKeyNumber is the number of the telemetry key, which every sealed
// message names. A new key has a new number.
const telemetryKeyNumber = 2

func TestKeysAreThePinnedOnes(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, e := range entries {
		if e.Name() == "keys_test.go" {
			continue
		}
		want, ok := pinned[e.Name()]
		if !ok || !e.Type().IsRegular() {
			t.Errorf("%s is no key of a release", e.Name())
			continue
		}
		data, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != want {
			t.Errorf("%s has SHA-256 %x, and %s is pinned: a key is replaced with its pin, in one commit", e.Name(), sum, want)
		}
		found++
	}
	if found != len(pinned) {
		t.Fatalf("%d of the %d keys of a release are here", found, len(pinned))
	}
}

// Each key is read by the code that reads it on a host.
func TestKeysAreRead(t *testing.T) {
	key, err := seal.ReadKeyFile("telemetry.pub")
	if err != nil || key.Number != telemetryKeyNumber || key.Public == nil {
		t.Fatalf("telemetry.pub: key number %d, %v", key.Number, err)
	}
	if _, err := seal.Seal(key.Public, key.Number, make([]byte, 1<<10)); err != nil {
		t.Fatalf("telemetry.pub seals nothing: %v", err)
	}
	// The automation key: a PEM block of an ed25519 public key, as the
	// agent and packsign read a public key.
	data, err := os.ReadFile("rules-auto.pub")
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 {
		t.Fatal("rules-auto.pub is not one PEM public key and nothing else")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if pub, ok := parsed.(ed25519.PublicKey); err != nil || !ok || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("rules-auto.pub is not an ed25519 public key: %v", err)
	}
}

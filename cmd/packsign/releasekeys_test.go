package main

import (
	"path/filepath"
	"testing"
)

// The automation key a release ships is read as "verify-auto-rules -pub"
// reads a key.
func TestTheAutomationKeyOfARelease(t *testing.T) {
	pub, err := readPublicKey(filepath.Join("..", "..", "deploy", "keys", "rules-auto.pub"))
	if err != nil || len(pub) != 32 {
		t.Fatalf("deploy/keys/rules-auto.pub: %v", err)
	}
}

package agent

import (
	"path/filepath"
	"testing"

	tseal "web-edge-agent/telemetry/seal"
)

// The keys a release ships are read as the agent reads them on a host.
func TestTheKeysOfAReleaseAreRead(t *testing.T) {
	dir := filepath.Join("..", "..", "deploy", "keys")
	keys, err := readKeyFile(filepath.Join(dir, FileAutoRulesKey))
	if err != nil || len(keys) != 1 {
		t.Fatalf("%s: %d keys, %v", FileAutoRulesKey, len(keys), err)
	}
	if key, err := tseal.ReadKeyFile(filepath.Join(dir, "telemetry.pub")); err != nil || key.Number == 0 {
		t.Fatalf("telemetry.pub: %v", err)
	}
}

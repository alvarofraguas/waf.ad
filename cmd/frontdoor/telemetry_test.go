package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"web-edge-agent/internal/frontdoor"
)

// The level of "telemetry" is what the agent left in the state directory,
// read each time a pack is loaded. With no file, and with a file that is
// not the agent's, it is 0.
func TestTelemetryLevelFromTheStateDirectory(t *testing.T) {
	h := newStartHost(t)
	h.put(sealed(t, h.key, 7, nil))
	var stderr bytes.Buffer
	level := func() int {
		t.Helper()
		cfg, _, _, err := loadAtStart(h.o, &stderr)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Telemetry
	}
	if got := level(); got != frontdoor.TelemetryOff {
		t.Fatalf("level %d with no file", got)
	}
	path := filepath.Join(h.state, frontdoor.FileTelemetry)
	for _, want := range []int{1, 2, 0} {
		if err := os.WriteFile(path, frontdoor.TelemetryFile(want), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := level(); got != want {
			t.Fatalf("level %d, want %d", got, want)
		}
	}
	if err := os.WriteFile(path, []byte(`{"level":9}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := level(); got != frontdoor.TelemetryOff {
		t.Fatalf("level %d from a file that is not the agent's", got)
	}
}

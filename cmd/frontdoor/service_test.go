package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/service"
)

// Finding P-O17: a front door started with a pack that does not verify
// leaves a readable reason. A Windows service has no standard error, so the
// installer starts it with -log-file; the reason is a timed line in that
// capped file. This is the same path the service takes: package service,
// then serve.
func TestUnverifiablePackLeavesAReason(t *testing.T) {
	dir := t.TempDir()
	writeKey(t, dir, "signing.pub")
	other := writeKey(t, dir, "other.pub")
	packPath := filepath.Join(dir, "host.pack")
	if err := os.WriteFile(packPath, sealed(t, other, 7, nil), 0o644); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "logs", "frontdoor.log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o750); err != nil {
		t.Fatal(err)
	}
	args := []string{service.LogFlag, logPath,
		"-listen", "127.0.0.1:0", "-backend", "127.0.0.1:9", "-host", "web-fixture-01",
		"-pack", packPath, "-pub", filepath.Join(dir, "signing.pub"), "-state", dir, "-wait-for-port"}
	var console bytes.Buffer
	if code := service.Main("frontdoor", args, &console, serve); code != 1 {
		t.Fatalf("exit status %d, want 1", code)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(data))
	if strings.Count(line, "\n") != 0 || !strings.Contains(line, "Z frontdoor: ") || !strings.Contains(line, pack.ErrUnknownKey.Error()) {
		t.Fatalf("the log holds %q, want one timed line with the reason %q", data, pack.ErrUnknownKey)
	}
	if !strings.Contains(console.String(), pack.ErrUnknownKey.Error()) {
		t.Fatalf("the console lost the reason: %q", console.String())
	}

	// A file that is no pack at all, and a missing one, say so as well.
	for name, content := range map[string][]byte{"garbage": []byte("not a pack"), "missing": nil} {
		if content == nil {
			os.Remove(packPath)
		} else if err := os.WriteFile(packPath, content, 0o644); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(logPath)
		if code := service.Main("frontdoor", args, &console, serve); code != 1 {
			t.Fatalf("%s: exit status %d, want 1", name, code)
		}
		after, _ := os.ReadFile(logPath)
		if added := string(after[len(before):]); !strings.Contains(added, "Z frontdoor: ") || len(strings.TrimSpace(added)) < 40 {
			t.Fatalf("%s: the log gained %q, want a reason", name, added)
		}
	}
}

package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// "agent status" says whether the host has the automation key, and what
// follows when it has none: no automated rules update is taken.
func TestStatusSaysWhetherAutomatedUpdatesAreTaken(t *testing.T) {
	s := newSender(t, 2)
	status := func() string {
		t.Helper()
		if err := s.a.Save(); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := Status(s.f.dir, &out, t0); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	has := func(line string) {
		t.Helper()
		if text := status(); !strings.Contains(text, line+"\n") {
			t.Fatalf("status lacks %q:\n%s", line, text)
		}
	}
	path := filepath.Join(s.f.dir, FileAutoRulesKey)
	os.Remove(path)
	has("automation key: none (rules-auto.pub is not there): no automated rules update is taken")
	if err := os.WriteFile(path, []byte("not a key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	has("automation key: rules-auto.pub cannot be used: no automated rules update is taken")
	os.Remove(path)
	keyFile(t, s.f.dir, FileAutoRulesKey)
	has("automation key: present")
}

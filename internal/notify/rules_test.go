package notify

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"web-edge-agent/internal/agent/wire"
)

// The notifier reads the published rules update and hands it on as it is.
// It does not judge it: a file it could not read is an answer with nothing.
func TestRulesGot(t *testing.T) {
	s, now := newSources(t), t0
	n, log := adviser(t, s, &now)
	if !strings.HasPrefix(n.advice.rules, "https://") {
		t.Fatalf("the published address is %q", n.advice.rules)
	}
	file := []byte(`{"format":"wea-rules/1","body":"Zml4dHVyZQ==","sig":"Zml4dHVyZQ=="}`)
	s.mu.Lock()
	s.body["/core.rules"] = string(file)
	s.mu.Unlock()
	n.advice.rules = s.srv.URL + "/core.rules"
	read := func() wire.RulesGot {
		t.Helper()
		line := n.rulesGot(context.Background(), wire.RulesGet{Type: wire.TypeRulesGet, V: wire.Version, ID: 6, Have: 2})
		m, err := wire.DecodeFromNotifier(bytes.TrimSpace(line))
		got, ok := m.(wire.RulesGot)
		if err != nil || !ok || got.ID != 6 {
			t.Fatalf("answer: %+v, %v", m, err)
		}
		return got
	}
	got := read()
	if data, err := got.Bytes(); !got.Read || err != nil || !bytes.Equal(data, file) {
		t.Fatalf("the file: read=%v, %d bytes, %v", got.Read, len(data), err)
	}
	// Not there, too large, or not over https: an answer with nothing.
	for _, address := range []string{s.srv.URL + "/missing.rules", s.srv.URL + "/large.rules", "http://example.test/core.rules"} {
		s.mu.Lock()
		s.body["/large.rules"] = strings.Repeat("x", wire.MaxRules+1)
		s.mu.Unlock()
		n.advice.rules = address
		if got := read(); got.Read || got.Data != "" {
			t.Fatalf("%s: answered with a file", address)
		}
	}
	if strings.Contains(log.String(), "Zml4dHVyZQ") {
		t.Fatal("the log quotes the file")
	}
}

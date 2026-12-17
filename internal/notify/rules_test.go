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
	if !strings.HasPrefix(rulesAddress, "https://") || !strings.HasPrefix(rulesOwnAddress, "https://") {
		t.Fatalf("the published addresses are %q and %q", rulesOwnAddress, rulesAddress)
	}
	if fresh, err := New(Config{}); err != nil || fresh.advice.rulesOwn != rulesOwnAddress || fresh.advice.rules != rulesAddress {
		t.Fatalf("a notifier reads %q, then %q", fresh.advice.rulesOwn, fresh.advice.rules)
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

// The file is asked of the project's own name first, and of the repository
// only when that fails or answers anything but 200. Either request is a
// plain GET with nothing of the host in it (the fixture server refuses any
// other), and the file is handed on as it is, wherever it came from.
func TestRulesFromTheProjectsOwnNameFirst(t *testing.T) {
	s, now := newSources(t), t0
	n, log := adviser(t, s, &now)
	own, repo := []byte(`{"format":"wea-rules/1","body":"b3du","sig":"b3du"}`), []byte(`{"format":"wea-rules/1","body":"cmVwbw==","sig":"cmVwbw=="}`)
	read := func() []byte {
		t.Helper()
		line := n.rulesGot(context.Background(), wire.RulesGet{Type: wire.TypeRulesGet, V: wire.Version, ID: 8, Have: 41})
		m, err := wire.DecodeFromNotifier(bytes.TrimSpace(line))
		got, ok := m.(wire.RulesGot)
		if err != nil || !ok || got.ID != 8 {
			t.Fatalf("answer: %+v, %v", m, err)
		}
		if !got.Read {
			return nil
		}
		data, err := got.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	asked := func() []string {
		s.mu.Lock()
		defer s.mu.Unlock()
		out := s.asked
		s.asked = nil
		return out
	}
	set := func(path, body string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if body == "" {
			delete(s.body, path)
		} else {
			s.body[path] = body
		}
	}
	set("/v1/rules", string(own))
	set("/core.rules", string(repo))
	if got := read(); !bytes.Equal(got, own) {
		t.Fatalf("read %q", got)
	}
	// One request, to the first address, and nothing in it but the path:
	// not the sequence the agent has, not a version, not a name.
	if got := asked(); len(got) != 1 || got[0] != "/v1/rules" {
		t.Fatalf("asked %q", got)
	}
	// The own name fails (503 here), is not there, redirects, or gives too
	// much: the repository is asked.
	for name, breakIt := range map[string]func(){
		"down":      func() { s.mu.Lock(); s.down["/v1/rules"] = true; s.mu.Unlock() },
		"not there": func() { set("/v1/rules", "") },
		"too large": func() { set("/v1/rules", strings.Repeat("x", wire.MaxRules+1)) },
		"not https": func() { n.advice.rulesOwn = "http://example.org/v1/rules" },
	} {
		breakIt()
		if got := read(); !bytes.Equal(got, repo) {
			t.Fatalf("%s: read %q", name, got)
		}
		got := asked()
		if got[len(got)-1] != "/core.rules" || len(got) > 2 {
			t.Fatalf("%s: asked %q", name, got)
		}
		s.mu.Lock()
		delete(s.down, "/v1/rules")
		s.mu.Unlock()
		set("/v1/rules", string(own))
		n.advice.rulesOwn = s.srv.URL + "/v1/rules"
	}
	// Neither gives it: an answer with nothing.
	set("/v1/rules", "")
	set("/core.rules", "")
	if got := read(); got != nil {
		t.Fatalf("read %q from nowhere", got)
	}
	if text := log.String(); strings.Contains(text, "b3du") || strings.Contains(text, "cmVwbw") || strings.Contains(text, s.srv.URL) {
		t.Fatalf("the log quotes a file or an address:\n%s", text)
	}
}

package notify

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
	// The automated update is another file at another address, handed on
	// the same way.
	if rulesAutoAddress != "https://in.waf.ad/v1/rules-auto" || rulesAutoAddress == rulesOwnAddress {
		t.Fatalf("the published address of the automated update is %q", rulesAutoAddress)
	}
	if fresh, err := New(Config{}); err != nil || fresh.advice.rulesAuto != rulesAutoAddress {
		t.Fatalf("a notifier reads the automated update at %q", fresh.advice.rulesAuto)
	}
	auto := []byte(`{"format":"wea-rules-auto/1","body":"Zml4dHVyZQ==","sig":"Zml4dHVyZQ=="}`)
	s.mu.Lock()
	s.body["/v1/rules-auto"] = string(auto)
	s.mu.Unlock()
	n.advice.rulesAuto = s.srv.URL + "/v1/rules-auto"
	line := n.rulesGot(context.Background(), wire.RulesGet{Type: wire.TypeRulesGet, V: wire.Version, ID: 7, Have: 2, Auto: true})
	m, err := wire.DecodeFromNotifier(bytes.TrimSpace(line))
	if got, ok := m.(wire.RulesGot); err != nil || !ok || got.ID != 7 || !got.Read {
		t.Fatalf("answer for the automated update: %+v, %v", m, err)
	} else if data, _ := got.Bytes(); !bytes.Equal(data, auto) {
		t.Fatalf("the automated update: %d bytes", len(data))
	}
	n.advice.rulesAuto = s.srv.URL + "/missing.rules"
	line = n.rulesGot(context.Background(), wire.RulesGet{Type: wire.TypeRulesGet, V: wire.Version, ID: 8, Auto: true})
	if m, err := wire.DecodeFromNotifier(bytes.TrimSpace(line)); err != nil || m.(wire.RulesGot).Read {
		t.Fatalf("an automated update that is not published: %+v, %v", m, err)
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
	// The release-key update has two addresses, asked in this order.
	for _, f := range []struct {
		name      string
		auto      bool
		own, repo string
		address   *string
	}{
		{"the rules update", false, "/v1/rules", "/core.rules", &n.advice.rulesOwn},
	} {
		t.Run(f.name, func(t *testing.T) {
			own, repo := []byte(`{"format":"wea-rules/1","body":"b3du","sig":"b3du"}`), []byte(`{"format":"wea-rules/1","body":"cmVwbw==","sig":"cmVwbw=="}`)
			read := func() []byte {
				t.Helper()
				line := n.rulesGot(context.Background(), wire.RulesGet{Type: wire.TypeRulesGet, V: wire.Version, ID: 8, Have: 41, Auto: f.auto})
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
			asked() // what the case before this one asked
			set(f.own, string(own))
			set(f.repo, string(repo))
			if got := read(); !bytes.Equal(got, own) {
				t.Fatalf("read %q", got)
			}
			// One request, to the first address, and nothing in it but the path:
			// not the sequence the agent has, not a version, not a name.
			if got := asked(); len(got) != 1 || got[0] != f.own {
				t.Fatalf("asked %q", got)
			}
			// The own name fails (503 here), is not there, redirects, or gives too
			// much: the repository is asked.
			for name, breakIt := range map[string]func(){
				"down":      func() { s.mu.Lock(); s.down[f.own] = true; s.mu.Unlock() },
				"not there": func() { set(f.own, "") },
				"too large": func() { set(f.own, strings.Repeat("x", wire.MaxRules+1)) },
				"not https": func() { *f.address = "http://example.org" + f.own },
			} {
				breakIt()
				if got := read(); !bytes.Equal(got, repo) {
					t.Fatalf("%s: read %q", name, got)
				}
				got := asked()
				if got[len(got)-1] != f.repo || len(got) > 2 {
					t.Fatalf("%s: asked %q", name, got)
				}
				s.mu.Lock()
				delete(s.down, f.own)
				s.mu.Unlock()
				set(f.own, string(own))
				*f.address = s.srv.URL + f.own
			}
			// Neither gives it: an answer with nothing.
			set(f.own, "")
			set(f.repo, "")
			if got := read(); got != nil {
				t.Fatalf("read %q from nowhere", got)
			}
			if text := log.String(); strings.Contains(text, "b3du") || strings.Contains(text, "cmVwbw") || strings.Contains(text, s.srv.URL) {
				t.Fatalf("the log quotes a file or an address:\n%s", text)
			}
		})
	}
}

// The automated update is read from the project's own address and from
// nowhere else: no second address is asked when the first does not give
// the file. One plain GET with nothing of the host in it.
func TestAutomatedRulesFromTheProjectsAddressOnly(t *testing.T) {
	s, now := newSources(t), t0
	n, log := adviser(t, s, &now)
	own, repo := `{"format":"wea-rules-auto/1","body":"b3du","sig":"b3du"}`, `{"format":"wea-rules-auto/1","body":"cmVwbw==","sig":"cmVwbw=="}`
	set := func(path, body string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if body == "" {
			delete(s.body, path)
		} else {
			s.body[path] = body
		}
	}
	asked := func() []string {
		s.mu.Lock()
		defer s.mu.Unlock()
		out := s.asked
		s.asked = nil
		return out
	}
	read := func() []byte {
		t.Helper()
		line := n.rulesGot(context.Background(), wire.RulesGet{Type: wire.TypeRulesGet, V: wire.Version, ID: 9, Have: 41, Auto: true})
		m, err := wire.DecodeFromNotifier(bytes.TrimSpace(line))
		got, ok := m.(wire.RulesGot)
		if err != nil || !ok || got.ID != 9 {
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
	// Another file stands where the release-key update has its second
	// address: it is not read.
	set("/v1/rules-auto", own)
	set("/auto.rules", repo)
	set("/core.rules", repo)
	asked()
	if got := read(); string(got) != own {
		t.Fatalf("read %q", got)
	}
	if got := asked(); len(got) != 1 || got[0] != "/v1/rules-auto" {
		t.Fatalf("asked %q", got)
	}
	// The project's address does not give it: nothing is read, and
	// nothing else is asked.
	set("/v1/rules-auto", "")
	if got := read(); got != nil {
		t.Fatalf("read %q with no file at the project's address", got)
	}
	if got := asked(); len(got) != 1 || got[0] != "/v1/rules-auto" {
		t.Fatalf("asked %q", got)
	}
	// The release-key update keeps its order: the own name first.
	set("/v1/rules", `{"format":"wea-rules/1","body":"b3du","sig":"b3du"}`)
	n.rulesGot(context.Background(), wire.RulesGet{Type: wire.TypeRulesGet, V: wire.Version, ID: 10})
	if got := asked(); len(got) != 1 || got[0] != "/v1/rules" {
		t.Fatalf("the rules update asked %q", got)
	}
	if text := log.String(); strings.Contains(text, "b3du") || strings.Contains(text, "cmVwbw") || strings.Contains(text, s.srv.URL) ||
		!strings.Contains(text, "the published automated rules update was not read from the project's address") || strings.Contains(text, "repository") {
		t.Fatalf("the log:\n%s", text)
	}
	if strings.Contains(rulesAutoAddress, "github") {
		t.Fatalf("the automated update is read at %q", rulesAutoAddress)
	}
}

// A redirect the project's address answers with is not followed: the file
// it names is not asked for, at this server or at another, and nothing is
// passed on as the automated update.
func TestAutomatedRulesFollowNoRedirect(t *testing.T) {
	s, now := newSources(t), t0
	n, _ := adviser(t, s, &now)
	elsewhere := 0
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere++
		w.Write([]byte(`{"format":"wea-rules-auto/1","body":"b3du","sig":"b3du"}`))
	}))
	defer other.Close()
	file := `{"format":"wea-rules-auto/1","body":"b3du","sig":"b3du"}`
	for _, to := range []string{"/moved", other.URL + "/v1/rules-auto"} {
		s.mu.Lock()
		s.body["/moved"] = file
		s.body["/v1/rules-auto"] = redirectsTo + to
		s.asked = nil
		s.mu.Unlock()
		line := n.rulesGot(context.Background(), wire.RulesGet{Type: wire.TypeRulesGet, V: wire.Version, ID: 9, Have: 41, Auto: true})
		m, err := wire.DecodeFromNotifier(bytes.TrimSpace(line))
		got, ok := m.(wire.RulesGot)
		if err != nil || !ok || got.ID != 9 {
			t.Fatalf("answer: %+v, %v", m, err)
		}
		if got.Read {
			t.Fatalf("a redirect to %s was passed on as the update", to)
		}
		if asked := s.requests(); len(asked) != 1 || asked[0] != "/v1/rules-auto" {
			t.Fatalf("a redirect to %s: asked %q", to, asked)
		}
	}
	if elsewhere != 0 {
		t.Fatalf("another server was asked %d times", elsewhere)
	}
}

// The notifier follows no redirect whatever client it is given: one with a
// redirect policy of its own, which would follow, is used with the
// notifier's, and the client that was given is left as it was.
func TestNoRedirectIsFollowedWithAClientThatWould(t *testing.T) {
	s, now := newSources(t), t0
	given := *s.srv.Client()
	followed := 0
	given.CheckRedirect = func(*http.Request, []*http.Request) error {
		followed++
		return nil
	}
	n, err := New(Config{HTTP: &given, Log: &bytes.Buffer{}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	n.advice.rulesOwn, n.advice.rules, n.advice.rulesAuto = s.srv.URL+"/v1/rules", s.srv.URL+"/core.rules", s.srv.URL+"/v1/rules-auto"
	s.mu.Lock()
	s.body["/moved"] = `{"format":"wea-rules-auto/1","body":"b3du","sig":"b3du"}`
	s.body["/v1/rules-auto"] = redirectsTo + "/moved"
	s.mu.Unlock()
	line := n.rulesGot(context.Background(), wire.RulesGet{Type: wire.TypeRulesGet, V: wire.Version, ID: 9, Have: 41, Auto: true})
	m, err := wire.DecodeFromNotifier(bytes.TrimSpace(line))
	if got, ok := m.(wire.RulesGot); err != nil || !ok || got.Read {
		t.Fatalf("answer: %+v, %v", m, err)
	}
	if asked := s.requests(); len(asked) != 1 || asked[0] != "/v1/rules-auto" || followed != 0 {
		t.Fatalf("asked %q, and the policy of the client was asked %d times", asked, followed)
	}
	if given.CheckRedirect == nil || given.CheckRedirect(nil, nil) != nil {
		t.Fatal("the client that was given was changed")
	}
}

func TestProRulesChannelAndFallback(t *testing.T) {
	const proTok = "pro-subscriber-secret-42"
	proBody := []byte(`{"format":"wea-rules/1","body":"cHJv","sig":"cHJv"}`)
	proAutoBody := []byte(`{"format":"wea-rules-auto/1","body":"cHJvLWF1dG8=","sig":"cHJv"}`)
	commBody := []byte(`{"format":"wea-rules/1","body":"Y29tbQ==","sig":"Y29tbQ=="}`)

	var communityGotAuth bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/pro/rules":
			if r.Header.Get("Authorization") != "Bearer "+proTok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Write(proBody)
		case "/v1/pro/rules-auto":
			if r.Header.Get("Authorization") != "Bearer "+proTok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Write(proAutoBody)
		case "/v1/rules":
			if r.Header.Get("Authorization") != "" {
				communityGotAuth = true
			}
			w.Write(commBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var log bytes.Buffer
	n, err := New(Config{HTTP: srv.Client(), Log: &log, Now: func() time.Time { return t0 }, RulesToken: proTok})
	if err != nil {
		t.Fatal(err)
	}
	n.advice.rulesPro = srv.URL + "/v1/pro/rules"
	n.advice.rulesProAuto = srv.URL + "/v1/pro/rules-auto"
	n.advice.rulesOwn = srv.URL + "/v1/rules"
	n.advice.rules = srv.URL + "/missing"

	// Valid Pro token reads Pro rules and Pro auto rules.
	line := n.rulesGot(context.Background(), wire.RulesGet{Type: wire.TypeRulesGet, V: wire.Version, ID: 1, Have: 1})
	m, err := wire.DecodeFromNotifier(bytes.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	if data, err := m.(wire.RulesGot).Bytes(); err != nil || !bytes.Equal(data, proBody) {
		t.Fatalf("pro rules=%q err=%v", data, err)
	}
	line = n.rulesGot(context.Background(), wire.RulesGet{Type: wire.TypeRulesGet, V: wire.Version, ID: 2, Have: 1, Auto: true})
	m, err = wire.DecodeFromNotifier(bytes.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	if data, err := m.(wire.RulesGot).Bytes(); err != nil || !bytes.Equal(data, proAutoBody) {
		t.Fatalf("pro auto=%q err=%v", data, err)
	}

	// Expired/wrong Pro token falls back cleanly to Community WITHOUT sending
	// Authorization, and never logs the token secret.
	n.cfg.RulesToken = "expired-token-secret"
	line = n.rulesGot(context.Background(), wire.RulesGet{Type: wire.TypeRulesGet, V: wire.Version, ID: 3, Have: 1})
	m, err = wire.DecodeFromNotifier(bytes.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	if data, err := m.(wire.RulesGot).Bytes(); err != nil || !bytes.Equal(data, commBody) {
		t.Fatalf("fallback=%q err=%v", data, err)
	}
	if communityGotAuth {
		t.Fatal("bearer token leaked to Community fallback endpoint")
	}
	if strings.Contains(log.String(), "expired-token-secret") || strings.Contains(log.String(), proTok) {
		t.Fatalf("token leaked into log:\n%s", log.String())
	}
}

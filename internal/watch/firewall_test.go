package watch_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/center"
	"web-edge-agent/internal/watch"
)

func TestBanStoreAggregationGuardrailsAndPersistence(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	allow, err := watch.ParseAllowlist([]string{"198.51.100.10", "2001:db8:abcd::/48"})
	if err != nil {
		t.Fatal(err)
	}
	policy := watch.BanPolicy{
		Threshold: 5,
		Window:    15 * time.Minute,
		TTL:       time.Hour,
		MaxBans:   2,
		Allowlist: allow,
	}
	store, err := watch.OpenBanStore(dir, policy, now)
	if err != nil {
		t.Fatal(err)
	}

	// Protected IPs (allowlist, loopback, RFC1918) are never banned even if severe.
	ch, err := store.Record("web-01", []wire.SourceSignal{
		{IP: "198.51.100.10", Rule: "sqli.union", Hits: 100, Severe: true},
		{IP: "2001:db8:abcd::5", Rule: "sqli.union", Hits: 100, Severe: true},
		{IP: "127.0.0.1", Rule: "sqli.union", Hits: 100, Severe: true},
		{IP: "10.0.0.5", Rule: "sqli.union", Hits: 100, Severe: true},
	}, now)
	if err != nil || len(ch) != 0 || len(store.Active(now)) != 0 {
		t.Fatalf("protected IPs were banned: ch=%+v active=%+v err=%v", ch, store.Active(now), err)
	}

	// Below threshold across one host: stays candidate, not banned yet.
	ch, err = store.Record("web-01", []wire.SourceSignal{
		{IP: "203.0.113.9", Rule: "sqli.union", Hits: 3},
	}, now)
	if err != nil || len(ch) != 0 || len(store.Active(now)) != 0 {
		t.Fatalf("promoted early: ch=%+v active=%+v err=%v", ch, store.Active(now), err)
	}

	// Second host adds 2 more hits within window -> crosses threshold (5) and bans!
	ch, err = store.Record("web-02", []wire.SourceSignal{
		{IP: "203.0.113.9", Rule: "ssti.jinja", Hits: 2},
	}, now.Add(2*time.Minute))
	if err != nil || len(ch) != 1 || ch[0].Kind != "ban" || ch[0].Entry.IP != "203.0.113.9" || ch[0].Entry.Hits != 5 {
		t.Fatalf("expected promotion: ch=%+v err=%v", ch, err)
	}
	if got := strings.Join(ch[0].Entry.Hosts, ","); got != "web-01,web-02" {
		t.Fatalf("hosts=%q want web-01,web-02", got)
	}

	// Severe signal (e.g. hold_service / block_ip) promotes immediately on 1 hit.
	ch, err = store.Record("web-03", []wire.SourceSignal{
		{IP: "2001:db8:9999::7", Rule: "exec.shell-from-web", Hits: 1, Severe: true},
	}, now.Add(3*time.Minute))
	if err != nil || len(ch) != 1 || ch[0].Kind != "ban" || !ch[0].Entry.Severe {
		t.Fatalf("expected immediate severe ban: ch=%+v err=%v", ch, err)
	}

	// MaxBans=2: adding a 3rd ban evicts the earliest-expiring one (203.0.113.9).
	ch, err = store.Record("web-03", []wire.SourceSignal{
		{IP: "198.51.100.77", Rule: "rce.cmd", Hits: 1, Severe: true},
	}, now.Add(4*time.Minute))
	if err != nil || len(ch) != 2 || ch[0].Kind != "expire" || ch[0].Entry.IP != "203.0.113.9" || ch[1].Kind != "ban" || ch[1].Entry.IP != "198.51.100.77" {
		t.Fatalf("expected eviction + ban: ch=%+v err=%v", ch, err)
	}

	// Persistence across reload.
	reloaded, err := watch.OpenBanStore(dir, policy, now.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	active := reloaded.Active(now.Add(5 * time.Minute))
	if len(active) != 2 || active[0].IP != "198.51.100.77" || active[1].IP != "2001:db8:9999::7" {
		t.Fatalf("reloaded bans=%+v", active)
	}

	// Expiry clears entries after TTL.
	exp, err := reloaded.Expire(now.Add(2 * time.Hour))
	if err != nil || len(exp) != 2 || len(reloaded.Active(now.Add(2*time.Hour))) != 0 {
		t.Fatalf("expire=%+v err=%v", exp, err)
	}
}

func TestFeedHandlerAuthFormatsAndETag(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	store, err := center.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	w, err := watch.Open(dir, store, now)
	if err != nil {
		t.Fatal(err)
	}
	w.Now = func() time.Time { return now }
	cfg := &watch.FirewallConfig{FeedUser: "fw", FeedToken: "s3cr3t-feed-token"}
	if err := w.EnableFirewalls(cfg, now); err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	if _, err := w.Bans.ManualBan("203.0.113.9", time.Hour, "sqli.union", now); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Bans.ManualBan("2001:db8::42", time.Hour, "rce.cmd", now); err != nil {
		t.Fatal(err)
	}

	// Disabled feed returns 404.
	disabled := w.FeedHandler("fw", "")
	rec := httptest.NewRecorder()
	disabled.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/feed/ips.txt", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled feed status=%d want 404", rec.Code)
	}

	h := w.FeedHandler("fw", "s3cr3t-feed-token")

	// Missing auth -> 401.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/feed/ips.txt", nil))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("unauth status=%d hdr=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// Wrong Basic password -> 401.
	req := httptest.NewRequest(http.MethodGet, "/v1/feed/ips.txt", nil)
	req.SetBasicAuth("fw", "wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong auth status=%d", rec.Code)
	}

	// Valid Basic Auth -> ips.txt with ETag + 304 on If-None-Match.
	req = httptest.NewRequest(http.MethodGet, "/v1/feed/ips.txt", nil)
	req.SetBasicAuth("fw", "s3cr3t-feed-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ips.txt status=%d", rec.Code)
	}
	if got := rec.Body.String(); got != "2001:db8::42\n203.0.113.9\n" {
		t.Fatalf("ips.txt body=%q", got)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag")
	}
	req304 := httptest.NewRequest(http.MethodGet, "/v1/feed/ips.txt", nil)
	req304.Header.Set("Authorization", "Bearer s3cr3t-feed-token")
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("If-None-Match status=%d want 304", rec304.Code)
	}

	// ipv4.txt and ipv6.txt split families cleanly.
	reqV4 := httptest.NewRequest(http.MethodGet, "/v1/feed/ipv4.txt", nil)
	reqV4.Header.Set("Authorization", "Bearer s3cr3t-feed-token")
	recV4 := httptest.NewRecorder()
	h.ServeHTTP(recV4, reqV4)
	if recV4.Code != http.StatusOK || recV4.Body.String() != "203.0.113.9\n" {
		t.Fatalf("ipv4.txt status=%d body=%q", recV4.Code, recV4.Body.String())
	}

	reqV6 := httptest.NewRequest(http.MethodGet, "/v1/feed/ipv6.txt", nil)
	reqV6.Header.Set("Authorization", "Bearer s3cr3t-feed-token")
	recV6 := httptest.NewRecorder()
	h.ServeHTTP(recV6, reqV6)
	if recV6.Code != http.StatusOK || recV6.Body.String() != "2001:db8::42\n" {
		t.Fatalf("ipv6.txt status=%d body=%q", recV6.Code, recV6.Body.String())
	}

	// bans.json returns structured entries.
	reqJSON := httptest.NewRequest(http.MethodGet, "/v1/feed/bans.json", nil)
	reqJSON.Header.Set("Authorization", "Bearer s3cr3t-feed-token")
	recJSON := httptest.NewRecorder()
	h.ServeHTTP(recJSON, reqJSON)
	if recJSON.Code != http.StatusOK || !strings.Contains(recJSON.Body.String(), `"count": 2`) {
		t.Fatalf("bans.json status=%d body=%s", recJSON.Code, recJSON.Body.String())
	}
}

func TestFirewallPushDrivers(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var calls []string

	// 1. FortiGate mock
	fgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer fg-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		calls = append(calls, "fg:"+r.Method+" "+r.URL.RequestURI()+" "+string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer fgSrv.Close()

	// 2. OPNsense mock
	opnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "opn-key" || p != "opn-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, "opn:"+r.Method+" "+r.URL.Path+" "+string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"done"}`))
	}))
	defer opnSrv.Close()

	// 3. MikroTik mock
	mtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "wafad" || p != "mt-pass" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, "mt:"+r.Method+" "+r.URL.RequestURI()+" "+string(body))
		mu.Unlock()
		if r.Method == http.MethodGet {
			w.Write([]byte(`[{".id":"*3C","address":"203.0.113.9","list":"wafad_blocked"}]`))
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer mtSrv.Close()

	// 4. Signed webhook mock
	hmacSecret := "wh-hmac-secret"
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer wh-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mac := hmac.New(sha256.New, []byte(hmacSecret))
		mac.Write(body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if r.Header.Get("X-WAFAD-Signature-256") != wantSig {
			t.Errorf("webhook signature=%q want %q", r.Header.Get("X-WAFAD-Signature-256"), wantSig)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Errorf("webhook json: %v", err)
		}
		mu.Lock()
		calls = append(calls, "wh:"+payload["event"].(string)+" "+payload["ip"].(string))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer whSrv.Close()

	cfgPath := filepath.Join(t.TempDir(), "firewall.json")
	cfgJSON := `{
		"threshold": 5,
		"ttl": "1h",
		"feed_token_env": "TEST_FEED_TOKEN",
		"targets": [
			{"name":"edge-fg","kind":"fortigate","url":"` + fgSrv.URL + `","vdom":"root","token_env":"FG_TOK","allow_http":true},
			{"name":"edge-opn","kind":"opnsense","url":"` + opnSrv.URL + `","alias":"wafad_blocked","api_key_env":"OPN_KEY","api_secret_env":"OPN_SEC","allow_http":true},
			{"name":"edge-mt","kind":"mikrotik","url":"` + mtSrv.URL + `","list":"wafad_blocked","username":"wafad","password_env":"MT_PASS","allow_http":true},
			{"name":"edge-wh","kind":"webhook","url":"` + whSrv.URL + `","token_env":"WH_TOK","hmac_secret_env":"WH_HMAC","allow_http":true}
		]
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"TEST_FEED_TOKEN": "feed-tok",
		"FG_TOK":          "fg-secret",
		"OPN_KEY":         "opn-key",
		"OPN_SEC":         "opn-secret",
		"MT_PASS":         "mt-pass",
		"WH_TOK":          "wh-token",
		"WH_HMAC":         hmacSecret,
	}
	cfg, err := watch.LoadFirewallConfig(cfgPath, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}

	var pushErrs []error
	disp, err := watch.NewFirewallDispatcher(cfg.Targets, nil, func(_ watch.BanChange, _, _ string, err error) {
		if err != nil {
			pushErrs = append(pushErrs, err)
		}
	}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer disp.Close()

	ban := watch.BanChange{
		Kind: "ban",
		Entry: watch.BanEntry{
			IP:        "203.0.113.9",
			Rule:      "ssti.jinja",
			Hits:      7,
			Hosts:     []string{"web-01"},
			ExpiresAt: now.Add(time.Hour),
		},
	}
	disp.DispatchSync(context.Background(), ban)

	unban := watch.BanChange{Kind: "unban", Entry: ban.Entry}
	disp.DispatchSync(context.Background(), unban)

	if len(pushErrs) != 0 {
		t.Fatalf("unexpected push errors: %v", pushErrs)
	}

	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"fg:POST /api/v2/monitor/user/banned/add_users?vdom=root",
		`"expiry":3600`,
		"fg:POST /api/v2/monitor/user/banned/clear_users?vdom=root",
		"opn:POST /api/firewall/alias_util/add/wafad_blocked",
		"opn:POST /api/firewall/alias_util/delete/wafad_blocked",
		"mt:PUT /rest/ip/firewall/address-list",
		`"timeout":"3600s"`,
		"mt:DELETE /rest/ip/firewall/address-list/*3C",
		"wh:ban 203.0.113.9",
		"wh:unban 203.0.113.9",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing expected call %q in:\n%s", want, joined)
		}
	}
}

func TestWatcherEventLogWritesBanAndConditionEvents(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	store, err := center.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	w, err := watch.Open(dir, store, now)
	if err != nil {
		t.Fatal(err)
	}
	w.Now = func() time.Time { return now }
	w.EnableEventLog()
	if err := w.EnableFirewalls(&watch.FirewallConfig{Threshold: 1}, now); err != nil {
		t.Fatal(err)
	}
	if err := w.Report("web-01", wire.Report{
		Sources: []wire.SourceSignal{{IP: "203.0.113.55", Rule: "sqli.union", Hits: 1, Severe: true}},
	}, now); err != nil {
		t.Fatal(err)
	}
	w.Close()

	data, err := os.ReadFile(filepath.Join(dir, watch.EventLogFile))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, `"event.dataset":"wafad.ban"`) || !strings.Contains(text, `"source.ip":"203.0.113.55"`) {
		t.Fatalf("unexpected events.jsonl:\n%s", text)
	}
}

func TestParseAllowlistRejectsInvalid(t *testing.T) {
	p, err := watch.ParseAllowlist([]string{"203.0.113.1", "198.51.100.0/24"})
	if err != nil || len(p) != 2 || p[0] != netip.MustParsePrefix("203.0.113.1/32") {
		t.Fatalf("got %+v err=%v", p, err)
	}
	if _, err := watch.ParseAllowlist([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected error on invalid allowlist entry")
	}
}

func TestMaxBansEnvAndFeedLimit(t *testing.T) {
	cfg := &watch.FirewallConfig{}
	if err := cfg.Resolve(func(k string) string {
		if k == watch.EnvMaxBans {
			return "50000"
		}
		if k == watch.EnvFeedToken {
			return "tok"
		}
		return ""
	}); err != nil {
		t.Fatal(err)
	}
	pol, err := cfg.Policy()
	if err != nil || pol.MaxBans != 50000 {
		t.Fatalf("policy=%+v err=%v", pol, err)
	}

	// Out-of-bounds max_bans is rejected.
	bad := &watch.FirewallConfig{MaxBans: watch.MaxAllowedBans + 1}
	if _, err := bad.Policy(); err == nil {
		t.Fatal("expected error on oversized max_bans")
	}

	// ?limit=1 returns the highest-priority (severe/manual/newest) entry.
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	store, err := center.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	w, err := watch.Open(dir, store, now)
	if err != nil {
		t.Fatal(err)
	}
	w.Now = func() time.Time { return now }
	if err := w.EnableFirewalls(&watch.FirewallConfig{Threshold: 1, FeedToken: "tok"}, now); err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	w.Bans.Record("web-01", []wire.SourceSignal{
		{IP: "203.0.113.1", Rule: "sqli", Hits: 1, Severe: false},
		{IP: "203.0.113.2", Rule: "exec.shell", Hits: 1, Severe: true},
	}, now)

	h := w.FeedHandler("wafad", "tok")
	req := httptest.NewRequest(http.MethodGet, "/v1/feed/ips.txt?limit=1", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "203.0.113.2\n" {
		t.Fatalf("limit=1 status=%d body=%q", rec.Code, rec.Body.String())
	}

	badReq := httptest.NewRequest(http.MethodGet, "/v1/feed/ips.txt?limit=0", nil)
	badReq.Header.Set("Authorization", "Bearer tok")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("limit=0 status=%d want 400", badRec.Code)
	}
}

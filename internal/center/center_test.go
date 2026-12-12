package center_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/center"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

const (
	hostA = "web-fixture-01"
	hostB = "web-fixture-02"
)

var linux = center.HostInfo{
	OS:       "Debian 12",
	Services: []string{"nginx.service", "fixture.service"},
	UnitMap:  map[string][]string{"fixture-site": {"fixture.service", "fixture-db.service"}},
}

// rig is one center on a loopback listener with its data directory.
type rig struct {
	t     *testing.T
	dir   string
	store *center.Store
	ca    *center.CA
	srv   *httptest.Server
	now   time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, dir: t.TempDir(), now: time.Now()}
	if err := center.InitCA(r.dir, []string{"127.0.0.1", "center.fixture.example"}, r.now); err != nil {
		t.Fatal(err)
	}
	var err error
	if r.store, err = center.OpenStore(r.dir); err != nil {
		t.Fatal(err)
	}
	if r.ca, err = center.LoadCA(r.dir); err != nil {
		t.Fatal(err)
	}
	cfg, err := center.TLSConfig(r.dir, r.ca)
	if err != nil {
		t.Fatal(err)
	}
	api := &center.Server{Store: r.store, CA: r.ca, Now: func() time.Time { return r.now }}
	r.srv = httptest.NewUnstartedServer(api.Handler())
	r.srv.TLS = cfg
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	return r
}

// client returns an HTTP client that pins the center's authority, as the
// installer does, and presents cert when it has one.
func (r *rig) client(cert *tls.Certificate) *http.Client {
	cfg := &tls.Config{RootCAs: r.ca.Pool(), MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	tr := &http.Transport{TLSClientConfig: cfg}
	r.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func (r *rig) token(host string) string {
	r.t.Helper()
	tok, err := r.store.MintToken(host, time.Hour, r.now)
	if err != nil {
		r.t.Fatal(err)
	}
	return tok
}

func hostKey(t testing.TB) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		// The name in the request is ignored by the center.
		Subject: pkix.Name{CommonName: "name-chosen-by-the-caller"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, csr
}

func do(t testing.TB, c *http.Client, method, url string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

// enroll runs the whole enrollment for host and returns its client
// certificate. The private key is made here and never sent.
func (r *rig) enroll(host string) *tls.Certificate {
	r.t.Helper()
	key, csr := hostKey(r.t)
	status, body := do(r.t, r.client(nil), "POST", r.srv.URL+"/v1/enroll",
		center.EnrollRequest{Token: r.token(host), CSR: csr, HostInfo: linux})
	if status != http.StatusOK {
		r.t.Fatalf("enroll %s: status %d: %s", host, status, body)
	}
	return r.clientCert(key, body, host)
}

func (r *rig) clientCert(key *ecdsa.PrivateKey, body []byte, host string) *tls.Certificate {
	r.t.Helper()
	var resp center.EnrollResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		r.t.Fatal(err)
	}
	if resp.Host != host || resp.CA != string(r.ca.CertPEM()) {
		r.t.Fatalf("enroll response names host %q", resp.Host)
	}
	block, _ := pem.Decode([]byte(resp.Certificate))
	if block == nil {
		r.t.Fatal("no certificate in the enroll response")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		r.t.Fatal(err)
	}
	if leaf.Subject.CommonName != host || leaf.IsCA ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		r.t.Fatalf("issued certificate is not a client certificate for %s", host)
	}
	return &tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key, Leaf: leaf}
}

func TestEnrollIssuesAClientCertificateAndStoresTheHost(t *testing.T) {
	r := newRig(t)
	cert := r.enroll(hostA)

	info := linux
	info.PackSequence = 7
	status, body := do(t, r.client(cert), "POST", r.srv.URL+"/v1/checkin", info)
	if status != http.StatusOK {
		t.Fatalf("checkin: status %d: %s", status, body)
	}
	var resp center.CheckInResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Host != hostA || resp.State != center.HostOK || resp.PackSequence != 0 {
		t.Fatalf("checkin response %+v", resp)
	}
	h, err := r.store.Host(hostA)
	if err != nil {
		t.Fatal(err)
	}
	if h.OS != "Debian 12" || len(h.Services) != 2 || len(h.UnitMap["fixture-site"]) != 2 || h.PackSequence != 7 {
		t.Fatalf("stored host %+v", h)
	}
	if h.CertSHA256 != center.Fingerprint(cert.Leaf) {
		t.Fatal("the host record does not hold the issued certificate's fingerprint")
	}
}

func TestEnrollmentTokenRules(t *testing.T) {
	r := newRig(t)
	anon := r.client(nil)
	enroll := func(token string, csr []byte) int {
		status, _ := do(t, anon, "POST", r.srv.URL+"/v1/enroll",
			center.EnrollRequest{Token: token, CSR: csr, HostInfo: linux})
		return status
	}
	_, csr := hostKey(t)

	if got := enroll("not-a-token", csr); got != http.StatusForbidden {
		t.Errorf("unknown token: status %d", got)
	}
	if got := enroll("", csr); got != http.StatusForbidden {
		t.Errorf("empty token: status %d", got)
	}

	// A bad request does not spend the token; a good one does, once.
	tok := r.token(hostA)
	if got := enroll(tok, []byte("not a certificate request")); got != http.StatusBadRequest {
		t.Errorf("bad CSR: status %d", got)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := enroll(tok, rsaCSR); got != http.StatusBadRequest {
		t.Errorf("RSA CSR: status %d", got)
	}
	if got := enroll(tok, csr); got != http.StatusOK {
		t.Fatalf("first use: status %d", got)
	}
	if got := enroll(tok, csr); got != http.StatusForbidden {
		t.Errorf("second use of a token: status %d", got)
	}

	// An expired token is refused.
	old, err := r.store.MintToken(hostB, time.Minute, r.now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got := enroll(old, csr); got != http.StatusForbidden {
		t.Errorf("expired token: status %d", got)
	}
	if _, err := r.store.Host(hostB); !errors.Is(err, center.ErrUnknownHost) {
		t.Errorf("a refused enrollment created a host: %v", err)
	}

	// The token is not on disk, only its hash.
	entries, _ := os.ReadDir(filepath.Join(r.dir, "tokens"))
	fresh := r.token(hostB)
	filepath.WalkDir(r.dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			data, _ := os.ReadFile(path)
			if bytes.Contains(data, []byte(fresh)) || bytes.Contains([]byte(path), []byte(fresh)) {
				t.Errorf("%s holds an enrollment token in the clear", path)
			}
		}
		return nil
	})
	if len(entries) != 0 {
		t.Errorf("%d spent or expired tokens are still stored", len(entries))
	}

	for _, bad := range []string{"", "Web-01", "../x", "a/b", ".hidden", "a b"} {
		if _, err := r.store.MintToken(bad, time.Hour, r.now); !errors.Is(err, center.ErrBadHost) {
			t.Errorf("host name %q: %v", bad, err)
		}
	}
}

func TestEveryCallAfterEnrollmentIsMutualTLS(t *testing.T) {
	r := newRig(t)
	certA := r.enroll(hostA)
	calls := []struct{ method, path string }{
		{"POST", "/v1/checkin"}, {"POST", "/v1/cases"}, {"GET", "/v1/pack"},
	}

	// No certificate.
	for _, c := range calls {
		if status, _ := do(t, r.client(nil), c.method, r.srv.URL+c.path, linux); status != http.StatusUnauthorized {
			t.Errorf("%s %s without a certificate: status %d", c.method, c.path, status)
		}
	}

	// A certificate from another authority does not get through TLS.
	otherDir := t.TempDir()
	if err := center.InitCA(otherDir, []string{"127.0.0.1"}, r.now); err != nil {
		t.Fatal(err)
	}
	otherCA, err := center.LoadCA(otherDir)
	if err != nil {
		t.Fatal(err)
	}
	key, csr := hostKey(t)
	foreign, err := otherCA.IssueClient(hostA, csr, r.now)
	if err != nil {
		t.Fatal(err)
	}
	foreignCert := &tls.Certificate{Certificate: [][]byte{foreign.Raw}, PrivateKey: key}
	if resp, err := r.client(foreignCert).Post(r.srv.URL+"/v1/checkin", "application/json", bytes.NewReader([]byte("{}"))); err == nil {
		resp.Body.Close()
		t.Errorf("a certificate from another authority was served: status %d", resp.StatusCode)
	}

	// The center's own server certificate is not a host.
	serverPair, err := tls.LoadX509KeyPair(filepath.Join(r.dir, "server.crt"), filepath.Join(r.dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := r.client(&serverPair).Post(r.srv.URL+"/v1/checkin", "application/json", bytes.NewReader([]byte("{}"))); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("the server certificate was accepted as a host")
		}
	}

	// A client that does not pin this authority refuses the center.
	plain := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: otherCA.Pool()}}}
	if resp, err := plain.Get(r.srv.URL + "/v1/pack"); err == nil {
		resp.Body.Close()
		t.Error("a client pinning another authority trusted the center")
	}

	// Enrolling again replaces the certificate; the old one stops working.
	if status, _ := do(t, r.client(certA), "POST", r.srv.URL+"/v1/checkin", linux); status != http.StatusOK {
		t.Fatalf("checkin with the issued certificate: status %d", status)
	}
	certA2 := r.enroll(hostA)
	if status, _ := do(t, r.client(certA), "POST", r.srv.URL+"/v1/checkin", linux); status != http.StatusForbidden {
		t.Errorf("replaced certificate: status %d", status)
	}
	if status, _ := do(t, r.client(certA2), "POST", r.srv.URL+"/v1/checkin", linux); status != http.StatusOK {
		t.Errorf("new certificate: status %d", status)
	}

	// Renewing replaces the certificate the host asked with: the renewed
	// one speaks for the host, the old one no longer does.
	key, csr = hostKey(t)
	status, body := do(t, r.client(certA2), "POST", r.srv.URL+"/v1/renew", center.RenewRequest{CSR: csr})
	if status != http.StatusOK {
		t.Fatalf("renew: status %d: %s", status, body)
	}
	certA3 := r.clientCert(key, body, hostA)
	if status, _ := do(t, r.client(certA3), "POST", r.srv.URL+"/v1/checkin", linux); status != http.StatusOK {
		t.Errorf("renewed certificate: status %d", status)
	}
	if status, _ := do(t, r.client(certA2), "POST", r.srv.URL+"/v1/checkin", linux); status != http.StatusForbidden {
		t.Errorf("certificate replaced by renewal: status %d", status)
	}
	certA2 = certA3

	// Revoke.
	if err := r.store.Revoke(hostA); err != nil {
		t.Fatal(err)
	}
	for _, c := range calls {
		if status, _ := do(t, r.client(certA2), c.method, r.srv.URL+c.path, linux); status != http.StatusForbidden {
			t.Errorf("%s %s after revoke: status %d", c.method, c.path, status)
		}
	}
}

func TestHostState(t *testing.T) {
	r := newRig(t)
	cert := r.enroll(hostA)
	c := r.client(cert)
	checkin := func(bypassed bool) string {
		t.Helper()
		info := linux
		info.Bypassed = bypassed
		status, body := do(t, c, "POST", r.srv.URL+"/v1/checkin", info)
		if status != http.StatusOK {
			t.Fatalf("checkin: status %d: %s", status, body)
		}
		var resp center.CheckInResponse
		json.Unmarshal(body, &resp)
		return resp.State
	}
	if got := checkin(false); got != center.HostOK {
		t.Fatalf("state %q", got)
	}
	h, _ := r.store.Host(hostA)
	if got := r.store.State(h, r.now.Add(center.DefaultSilentAfter+time.Second)); got != center.HostSilent {
		t.Errorf("a host that stopped checking in is %q", got)
	}
	// First front-door failure: bypassed, and back on its own.
	if got := checkin(true); got != center.HostBypassed {
		t.Errorf("state %q", got)
	}
	if got := checkin(false); got != center.HostOK {
		t.Errorf("after the first failure the host returns on its own, got %q", got)
	}
	// Second failure: the agent's own report no longer ends it.
	if got := checkin(true); got != center.HostBypassed {
		t.Errorf("state %q", got)
	}
	if got := checkin(false); got != center.HostBypassed {
		t.Errorf("after a second failure the agent's own report ended bypassed: %q", got)
	}
	// Enrolling again does not end it either.
	c = r.client(r.enroll(hostA))
	if got := checkin(false); got != center.HostBypassed {
		t.Errorf("a new enrollment ended bypassed: %q", got)
	}
	if err := r.store.ReturnHost(hostA); err != nil {
		t.Fatal(err)
	}
	if got := checkin(false); got != center.HostOK {
		t.Errorf("the operator decision did not end bypassed: %q", got)
	}

	// Malformed reports are refused.
	for name, info := range map[string]center.HostInfo{
		"no os":        {},
		"control byte": {OS: "Debian\n12"},
		"bad service":  {OS: "Debian 12", Services: []string{"a b; c"}},
		"bad unit":     {OS: "Debian 12", UnitMap: map[string][]string{"site": {"$(x)"}}},
	} {
		if status, _ := do(t, c, "POST", r.srv.URL+"/v1/checkin", info); status != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, status)
		}
	}
}

func caseAt(now time.Time) center.CaseRecord {
	return center.CaseRecord{
		ID: 1, Rule: "fixture.path-marker", Unit: "fixture.service", Action: cases.Reject,
		State: cases.Containing, Reason: "pattern fixture.path-marker matched at the front door",
		OpenedAt: now, UpdatedAt: now,
	}
}

func TestCasesAreRecordedAgainstTheTransitionTable(t *testing.T) {
	r := newRig(t)
	a, b := r.client(r.enroll(hostA)), r.client(r.enroll(hostB))
	url := r.srv.URL + "/v1/cases"
	post := func(c *http.Client, v any) int {
		t.Helper()
		status, _ := do(t, c, "POST", url, v)
		return status
	}

	c := caseAt(r.now)
	if got := post(a, c); got != http.StatusNoContent {
		t.Fatalf("new case: status %d", got)
	}
	c.State = cases.Contained
	c.UpdatedAt = r.now.Add(time.Second)
	c.History = []center.Step{{From: cases.Containing, To: cases.Contained, Cause: cases.CauseActionSucceeded, At: c.UpdatedAt}}
	if got := post(a, c); got != http.StatusNoContent {
		t.Fatalf("contained: status %d", got)
	}
	contained := c

	// A stale report is ignored, not stored.
	stale := caseAt(r.now)
	if got := post(a, stale); got != http.StatusNoContent {
		t.Fatalf("stale report: status %d", got)
	}
	got, err := r.store.Cases(hostA)
	if err != nil || len(got) != 1 || got[0].State != cases.Contained {
		t.Fatalf("stored cases %+v, %v", got, err)
	}

	c.State = cases.Resolved
	c.UpdatedAt = r.now.Add(2 * time.Second)
	c.History = append(c.History, center.Step{From: cases.Contained, To: cases.Resolved, Cause: cases.CauseOperatorAcknowledged, At: c.UpdatedAt})
	if got := post(a, c); got != http.StatusNoContent {
		t.Fatalf("resolved: status %d", got)
	}
	// Resolved is terminal.
	contained.UpdatedAt = r.now.Add(3 * time.Second)
	if got := post(a, contained); got != http.StatusConflict {
		t.Errorf("reopening a resolved case: status %d", got)
	}
	// The id cannot be reused for another case.
	other := caseAt(r.now)
	other.Rule = "login.abuse"
	if got := post(a, other); got != http.StatusConflict {
		t.Errorf("id reuse: status %d", got)
	}

	// Each host's cases are filed under the name in its certificate.
	if list, _ := r.store.Cases(hostB); len(list) != 0 {
		t.Fatalf("host B has %d cases", len(list))
	}
	if got := post(b, caseAt(r.now)); got != http.StatusNoContent {
		t.Fatalf("host B case: status %d", got)
	}
	if list, _ := r.store.Cases(hostA); len(list) != 1 || list[0].State != cases.Resolved {
		t.Fatalf("host B's report changed host A's cases: %+v", list)
	}

	bad := map[string]func(*center.CaseRecord){
		"zero id":             func(c *center.CaseRecord) { c.ID = 0 },
		"rule with a space":   func(c *center.CaseRecord) { c.Rule = "rm -rf" },
		"unit with a shell":   func(c *center.CaseRecord) { c.Unit = "x;reboot" },
		"action not in list":  func(c *center.CaseRecord) { c.Action = "run_command" },
		"action not in build": func(c *center.CaseRecord) { c.Action = cases.LockExtension },
		"unknown state":       func(c *center.CaseRecord) { c.State = "approved" },
		"starts resolved":     func(c *center.CaseRecord) { c.State = cases.Resolved },
		"reason with newline": func(c *center.CaseRecord) { c.Reason = "a\nb" },
		"updated before open": func(c *center.CaseRecord) { c.UpdatedAt = c.OpenedAt.Add(-time.Second) },
		"step not in table": func(c *center.CaseRecord) {
			c.State = cases.Resolved
			c.History = []center.Step{{From: cases.Containing, To: cases.Resolved, Cause: cases.CauseOperatorAcknowledged}}
		},
		"needs_help left by time": func(c *center.CaseRecord) {
			c.State = cases.Resolved
			c.History = []center.Step{{From: cases.NeedsHelp, To: cases.Resolved, Cause: cases.CauseTimedActionEnded}}
		},
		"history ends elsewhere": func(c *center.CaseRecord) {
			c.History = []center.Step{{From: cases.Containing, To: cases.Contained, Cause: cases.CauseActionSucceeded}}
		},
		"steps do not connect": func(c *center.CaseRecord) {
			c.State = cases.Resolved
			c.History = []center.Step{
				{From: cases.Containing, To: cases.Held, Cause: cases.CauseServiceHeld},
				{From: cases.Contained, To: cases.Resolved, Cause: cases.CauseOperatorAcknowledged},
			}
		},
	}
	for name, change := range bad {
		c := caseAt(r.now)
		c.ID = 99
		change(&c)
		if got := post(a, c); got != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, got)
		}
	}

	// A case carries typed fields only. A body, a log line, or a command
	// has no field to travel in.
	for _, extra := range []string{"body", "line", "command", "host"} {
		raw := map[string]any{}
		data, _ := json.Marshal(caseAt(r.now))
		json.Unmarshal(data, &raw)
		raw["id"] = 98
		raw[extra] = "text"
		if got := post(a, raw); got != http.StatusBadRequest {
			t.Errorf("extra field %q: status %d", extra, got)
		}
	}
	if list, _ := r.store.Cases(hostA); len(list) != 1 {
		t.Errorf("a refused report was stored: %d cases", len(list))
	}

	// An oversized body is refused.
	big := caseAt(r.now)
	big.ID = 97
	raw, _ := json.Marshal(big)
	padded := append(bytes.Repeat([]byte(" "), 300<<10), raw...)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(padded))
	resp, err := a.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("oversized body: status %d", resp.StatusCode)
		}
	}
}

// --- packs --------------------------------------------------------------

// operatorKey stands for the workstation signing key. It is made for one
// test and never written into the center's directory.
func operatorKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func parts(t testing.TB, host string) (pack.RulePart, pack.SitePart) {
	t.Helper()
	var rule pack.RulePart
	var site pack.SitePart
	for name, v := range map[string]any{"rule.json": &rule, "site.json": &site} {
		data, err := os.ReadFile(filepath.Join("..", "pack", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, v); err != nil {
			t.Fatal(err)
		}
	}
	site.Host = host
	return rule, site
}

// seal is what packsign does on the workstation.
func seal(t testing.TB, key ed25519.PrivateKey, host string, seq uint64, now time.Time) []byte {
	t.Helper()
	rule, site := parts(t, host)
	raw, err := signer.Seal(key, rule, site, seq, now.Add(90*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fetchPack(t testing.TB, c *http.Client, base string, after uint64) (int, []byte) {
	t.Helper()
	return do(t, c, "GET", base+"/v1/pack?after="+strconv.FormatUint(after, 10), nil)
}

func TestPackStorageAndDistribution(t *testing.T) {
	r := newRig(t)
	pub, key := operatorKey(t)
	a, b := r.client(r.enroll(hostA)), r.client(r.enroll(hostB))

	if status, _ := fetchPack(t, a, r.srv.URL, 0); status != http.StatusNoContent {
		t.Fatalf("no pack stored: status %d", status)
	}
	pack1 := seal(t, key, hostA, 1, r.now)
	info, err := r.store.AddPack(pack1)
	if err != nil {
		t.Fatal(err)
	}
	if info.Host != hostA || info.Sequence != 1 || info.KeyID != pack.KeyID(pub) {
		t.Fatalf("pack info %+v", info)
	}

	// The agent receives the bytes the operator signed, and they verify.
	status, got := fetchPack(t, a, r.srv.URL, 0)
	if status != http.StatusOK || !bytes.Equal(got, pack1) {
		t.Fatalf("status %d; the distributed pack differs from the signed file: %v", status, !bytes.Equal(got, pack1))
	}
	agent, err := pack.NewStore(hostA, "", cases.NewBook(), pub)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := agent.Apply(got, r.now); err != nil || p.Sequence != 1 {
		t.Fatalf("the agent refused a pack the operator signed: %v", err)
	}
	if status, _ := fetchPack(t, a, r.srv.URL, 1); status != http.StatusNoContent {
		t.Errorf("nothing newer: status %d", status)
	}
	if status, _ := do(t, a, "GET", r.srv.URL+"/v1/pack?after=x", nil); status != http.StatusBadRequest {
		t.Errorf("malformed sequence: status %d", status)
	}

	// Host B is never handed host A's pack, whatever it asks for.
	for _, q := range []string{"", "?after=0", "?host=" + hostA, "?after=0&host=" + hostA} {
		if status, body := do(t, b, "GET", r.srv.URL+"/v1/pack"+q, nil); status != http.StatusNoContent || len(body) != 0 {
			t.Errorf("host B asked %q: status %d, %d bytes", q, status, len(body))
		}
	}

	// A pack that is not newer is refused and the stored one stays.
	if _, err := r.store.AddPack(pack1); !errors.Is(err, center.ErrPackSequence) {
		t.Errorf("same sequence: %v", err)
	}
	pack3 := seal(t, key, hostA, 3, r.now)
	if _, err := r.store.AddPack(pack3); err != nil {
		t.Fatal(err)
	}
	if _, err := r.store.AddPack(seal(t, key, hostA, 2, r.now)); !errors.Is(err, center.ErrPackSequence) {
		t.Errorf("lower sequence: %v", err)
	}
	status, got = fetchPack(t, a, r.srv.URL, 1)
	if status != http.StatusOK || !bytes.Equal(got, pack3) {
		t.Fatalf("status %d after an upgrade", status)
	}
	if p, err := agent.Apply(got, r.now); err != nil || p.Sequence != 3 {
		t.Fatalf("the agent refused the newer pack: %v", err)
	}

	// The check-in tells the agent which sequence number is waiting.
	status, body := do(t, a, "POST", r.srv.URL+"/v1/checkin", linux)
	var resp center.CheckInResponse
	json.Unmarshal(body, &resp)
	if status != http.StatusOK || resp.PackSequence != 3 {
		t.Errorf("checkin: status %d, pack sequence %d", status, resp.PackSequence)
	}

	// Files that are not whole packs are not stored.
	var env pack.Envelope
	json.Unmarshal(pack3, &env)
	unsigned := env
	unsigned.Rule.Sig, unsigned.Site.Sig = nil, nil
	unsignedRaw, _ := json.Marshal(unsigned)
	for name, raw := range map[string][]byte{
		"empty":    nil,
		"not json": []byte("pack"),
		"unsigned": unsignedRaw,
		"too big":  bytes.Repeat([]byte("x"), pack.MaxSize+1),
	} {
		if _, err := r.store.AddPack(raw); !errors.Is(err, center.ErrPackRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

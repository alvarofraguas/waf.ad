package notify

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
)

// sources stands in for the public security data: one HTTPS server that
// holds the four files, written by hand in the formats of the real ones.
// Nothing in these tests calls a live service.
type sources struct {
	t   *testing.T
	srv *httptest.Server
	mu  sync.Mutex
	// asked holds each request as "path?query".
	asked []string
	// down names the paths that answer 503, and body replaces the file of
	// a path.
	down map[string]bool
	body map[string]string
}

func updatesFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "updates", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// redirectsTo starts the body of an address that answers with a redirect to
// what follows it.
const redirectsTo = "redirect:"

func newSources(t *testing.T) *sources {
	t.Helper()
	s := &sources{t: t, down: map[string]bool{}, body: map[string]string{
		"/kev.json":     updatesFixture(t, "kev.json"),
		"/DSA/list":     updatesFixture(t, "debian-dsa-list.txt"),
		"/DLA/list":     updatesFixture(t, "debian-dla-list.txt"),
		"/notices.json": updatesFixture(t, "ubuntu-notices.json"),
	}}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		asked := r.URL.Path
		if r.URL.RawQuery != "" {
			asked += "?" + r.URL.RawQuery
		}
		s.asked = append(s.asked, asked)
		if r.Method != http.MethodGet || r.ContentLength > 0 {
			t.Errorf("a request that is not a plain GET: %s %s", r.Method, r.URL)
		}
		for name := range r.Header {
			switch name {
			case "Accept", "Accept-Encoding", "User-Agent":
			default:
				t.Errorf("the request carries the header %s", name)
			}
		}
		body, ok := s.body[r.URL.Path]
		if s.down[r.URL.Path] || !ok {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		if to, ok := strings.CutPrefix(body, redirectsTo); ok {
			// The address answers with a redirect.
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *sources) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.asked...)
}

// adviser is a notifier with no bot token whose sources are the fixture
// server.
func adviser(t *testing.T, s *sources, now *time.Time) (*Notifier, *bytes.Buffer) {
	t.Helper()
	log := &bytes.Buffer{}
	n, err := New(Config{HTTP: s.srv.Client(), Log: log, Now: func() time.Time { return *now }})
	if err != nil {
		t.Fatal(err)
	}
	n.advice.kev, n.advice.dsa, n.advice.dla, n.advice.ubuntu = s.srv.URL+"/kev.json", s.srv.URL+"/DSA/list", s.srv.URL+"/DLA/list", s.srv.URL+"/notices.json"
	// Nothing in a test reaches the project's own addresses.
	n.advice.rulesOwn, n.advice.rules, n.advice.telemetry = s.srv.URL+"/v1/rules", s.srv.URL+"/core.rules", s.srv.URL+"/v1/batch"
	n.advice.rulesAuto = s.srv.URL + "/v1/rules-auto"
	return n, log
}

func ask(t *testing.T, n *Notifier, m wire.Advise) wire.Advised {
	t.Helper()
	line := n.advised(context.Background(), m)
	got, err := wire.DecodeFromNotifier(bytes.TrimSpace(line))
	reply, ok := got.(wire.Advised)
	if err != nil || !ok || reply.ID != m.ID || len(reply.Packages) != len(m.Packages) {
		t.Fatalf("the answer %q: %v", line, err)
	}
	return reply
}

func debianQuestion() wire.Advise {
	return wire.Advise{ID: 41, Distro: "debian", Release: "bookworm", Packages: []wire.AdvisePackage{
		{Name: "apache2", Installed: "2.4.71-1~deb12u1", Candidate: "2.4.72-1~deb12u1"},
		{Name: "glibc", Installed: "2.36-9+deb12u14", Candidate: "2.36-9+deb12u15"},
		{Name: "dbus", Installed: "1.14.10-1~deb12u1", Candidate: "1.14.10-1~deb12u2"},
		{Name: "fixture-none", Installed: "1.0-1", Candidate: "1.0-2"},
	}}
}

// A Debian host: the CVE ids come from the security team's two lists, the
// exploited ones from the catalogue. The lists are plain downloads: no
// request carries a package, a version or anything else of the host.
func TestAdviseDebian(t *testing.T) {
	s, now := newSources(t), t0
	n, _ := adviser(t, s, &now)
	reply := ask(t, n, debianQuestion())
	if !reply.KEV || reply.KEVAt != t0.Unix() {
		t.Fatalf("the list was read: %+v", reply)
	}
	want := []wire.AdvisedPackage{
		{Looked: true, CVEs: []string{"CVE-2026-1111", "CVE-2026-2222"}, Exploited: []string{"CVE-2026-1111"}},
		{Looked: true, CVEs: []string{"CVE-2026-3333"}},
		{Looked: true, CVEs: []string{"CVE-2026-4444"}},
		{Looked: true},
	}
	if !reflect.DeepEqual(reply.Packages, want) {
		t.Fatalf("packages: %+v", reply.Packages)
	}
	if got := s.requests(); !reflect.DeepEqual(got, []string{"/kev.json", "/DSA/list", "/DLA/list"}) {
		t.Fatalf("requests: %v", got)
	}
	// Inside 12 hours nothing is downloaded again; after them all is.
	now = t0.Add(11 * time.Hour)
	ask(t, n, debianQuestion())
	if got := s.requests(); len(got) != 3 {
		t.Fatalf("requests inside 12 hours: %v", got)
	}
	now = t0.Add(13 * time.Hour)
	if reply := ask(t, n, debianQuestion()); reply.KEVAt != now.Unix() {
		t.Fatalf("the list was not read again: %+v", reply)
	}
	if got := s.requests(); len(got) != 6 {
		t.Fatalf("requests after 12 hours: %v", got)
	}
}

// An Ubuntu host: the security notices API is asked by release and source
// package, and by nothing else.
func TestAdviseUbuntu(t *testing.T) {
	s, now := newSources(t), t0
	n, _ := adviser(t, s, &now)
	q := wire.Advise{ID: 42, Distro: "ubuntu", Release: "jammy", Packages: []wire.AdvisePackage{
		{Name: "apache2", Installed: "2.4.52-1ubuntu4.19", Candidate: "2.4.52-1ubuntu4.20"},
		{Name: "apache2", Installed: "2.4.52-1ubuntu4.19", Candidate: "2.4.52-1ubuntu4.20"},
	}}
	reply := ask(t, n, q)
	want := wire.AdvisedPackage{Looked: true, CVEs: []string{"CVE-2026-1111", "CVE-2026-2222"}, Exploited: []string{"CVE-2026-1111"}}
	if !reflect.DeepEqual(reply.Packages[0], want) || !reflect.DeepEqual(reply.Packages[1], want) {
		t.Fatalf("packages: %+v", reply.Packages)
	}
	// Two binary packages of one source package cost one call.
	got := s.requests()
	if len(got) != 2 || got[0] != "/kev.json" || got[1] != "/notices.json?details=apache2&limit=20&order=newest&release=jammy" {
		t.Fatalf("requests: %v", got)
	}
	for _, r := range got {
		for _, private := range []string{"4.19", "4.20", "web-fixture", "203.0.113", "192.0.2"} {
			if strings.Contains(r, private) {
				t.Errorf("the request %s carries %s", r, private)
			}
		}
	}
	// The service is down: the package is answered as not looked up.
	s.down["/notices.json"] = true
	q.Packages = []wire.AdvisePackage{{Name: "fixture-other", Installed: "1.0-1", Candidate: "1.0-2"}}
	if reply := ask(t, n, q); !reply.KEV || reply.Packages[0].Looked || len(reply.Packages[0].CVEs) != 0 {
		t.Fatalf("a package that could not be looked up: %+v", reply)
	}
}

// A host whose package manager gave the CVE ids: nothing is looked up, the
// ids are only matched against the catalogue.
func TestAdviseWithOwnIDs(t *testing.T) {
	s, now := newSources(t), t0
	n, _ := adviser(t, s, &now)
	q := wire.Advise{ID: 43, Packages: []wire.AdvisePackage{
		{Name: "fixture-tls.x86_64", Installed: "1:3.0.7-25.el9_3", Candidate: "1:3.0.7-28.el9_4", CVEs: []string{"CVE-2026-10002", "CVE-2026-10001"}},
		{Name: "fixture-httpd.x86_64", Installed: "2.4.57-8.el9", Candidate: "2.4.57-11.el9_4.1"},
	}}
	reply := ask(t, n, q)
	want := []wire.AdvisedPackage{
		{Looked: true, CVEs: []string{"CVE-2026-10001", "CVE-2026-10002"}, Exploited: []string{"CVE-2026-10001"}},
		{},
	}
	if !reflect.DeepEqual(reply.Packages, want) {
		t.Fatalf("packages: %+v", reply.Packages)
	}
	if got := s.requests(); !reflect.DeepEqual(got, []string{"/kev.json"}) {
		t.Fatalf("requests: %v", got)
	}
}

// A source that cannot be read is said in the answer and never guessed.
func TestAdviseSourcesDown(t *testing.T) {
	s, now := newSources(t), t0
	n, log := adviser(t, s, &now)
	s.down["/kev.json"] = true
	reply := ask(t, n, debianQuestion())
	if reply.KEV || reply.KEVAt != 0 || !reply.Packages[0].Looked || len(reply.Packages[0].CVEs) != 2 || len(reply.Packages[0].Exploited) != 0 {
		t.Fatalf("without the catalogue: %+v", reply)
	}
	if !strings.Contains(log.String(), "known exploited vulnerabilities was not read") {
		t.Fatalf("log: %s", log)
	}

	// One of the two Debian lists is down: no package is looked up.
	s2 := newSources(t)
	n2, log2 := adviser(t, s2, &now)
	s2.down["/DLA/list"] = true
	reply = ask(t, n2, debianQuestion())
	for i, p := range reply.Packages {
		if p.Looked || len(p.CVEs) != 0 || len(p.Exploited) != 0 {
			t.Fatalf("package %d without the lists: %+v", i, p)
		}
	}
	if !reply.KEV || !strings.Contains(log2.String(), "Debian advisory lists were not read") {
		t.Fatalf("reply %+v, log %s", reply, log2)
	}

	// A page that is not the list (a sign-in page, an error document).
	s3 := newSources(t)
	n3, _ := adviser(t, s3, &now)
	s3.body["/DSA/list"] = "<html><body>Sign in</body></html>"
	s3.body["/kev.json"] = `{"message": "moved"}`
	reply = ask(t, n3, debianQuestion())
	if reply.KEV || reply.Packages[0].Looked {
		t.Fatalf("pages that are not the data: %+v", reply)
	}
}

func TestFetchIsHTTPSAndBounded(t *testing.T) {
	s, now := newSources(t), t0
	n, _ := adviser(t, s, &now)
	ctx := context.Background()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("a plain-http address was requested: %s", r.URL)
	}))
	defer plain.Close()
	for _, address := range []string{plain.URL + "/kev.json", "ftp://example.test/kev.json", "//example.test/kev.json", "https://user@example.test/kev.json", "kev.json", ""} {
		if _, err := n.fetch(ctx, address, 1<<20, time.Second); !errors.Is(err, errNotHTTPS) {
			t.Errorf("%q: %v", address, err)
		}
	}
	if len(s.requests()) != 0 {
		t.Fatalf("requests: %v", s.requests())
	}
	// A body longer than the bound is an error, not a shorter list.
	if _, err := n.fetch(ctx, s.srv.URL+"/kev.json", 32, time.Second); err == nil {
		t.Fatal("a body longer than the bound was kept")
	}
	if data, err := n.fetch(ctx, s.srv.URL+"/kev.json", 1<<20, time.Second); err != nil || len(data) != len(s.body["/kev.json"]) {
		t.Fatalf("the whole body: %d bytes, %v", len(data), err)
	}
	// A catalogue on a plain-http address is not read.
	n.advice.kev = plain.URL + "/kev.json"
	if reply := ask(t, n, debianQuestion()); reply.KEV {
		t.Fatalf("the catalogue was read over plain http: %+v", reply)
	}
}

// The question and the answer on the notifier's connection to the agent.
func TestAdviseOnTheWire(t *testing.T) {
	s, now := newSources(t), t0
	n, _ := adviser(t, s, &now)
	a := runNotifier(t, n)
	a.next()
	line, err := wire.EncodeAdvise(debianQuestion())
	if err != nil {
		t.Fatal(err)
	}
	a.write(line)
	reply, ok := a.next().(wire.Advised)
	if !ok || reply.ID != 41 || len(reply.Packages) != 4 || !reflect.DeepEqual(reply.Packages[0].Exploited, []string{"CVE-2026-1111"}) {
		t.Fatalf("answer: %+v", reply)
	}
}

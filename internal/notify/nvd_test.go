package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
)

// The vulnerability database of these tests is the fixture server: one page
// written by hand in the format of the NVD CVE API 2.0. Nothing here calls
// a live service.
const nvdPath = "/rest/json/cves/2.0"

func looker(t *testing.T, s *sources, now *time.Time) (*Notifier, *bytes.Buffer) {
	t.Helper()
	s.body[nvdPath] = updatesFixture(t, "nvd-cves.json")
	n, log := adviser(t, s, now)
	n.nvd.address, n.nvd.gap = s.srv.URL+nvdPath, 0
	return n, log
}

func look(t *testing.T, n *Notifier, m wire.CVELookup) wire.CVELooked {
	t.Helper()
	line := n.cveLooked(context.Background(), m)
	got, err := wire.DecodeFromNotifier(bytes.TrimSpace(line))
	reply, ok := got.(wire.CVELooked)
	if err != nil || !ok || reply.ID != m.ID || len(reply.Products) != len(m.Products) {
		t.Fatalf("the answer %q: %v", line, err)
	}
	return reply
}

func serverQuestion() wire.CVELookup {
	return wire.CVELookup{ID: 51, Classes: []string{"CWE-22", "CWE-23", "CWE-36"}, Products: []wire.LookupProduct{
		{Vendor: "apache", Name: "http_server", Version: "2.4.71"},
	}}
}

// The answer holds the ids whose entry names the version as vulnerable and
// is filed under an asked weakness id, the known exploited one first. One
// call is made for the product: it carries the product name and the
// version, and nothing else of the host or of the question.
func TestCVELookup(t *testing.T) {
	s, now := newSources(t), t0
	n, _ := looker(t, s, &now)
	reply := look(t, n, serverQuestion())
	want := []wire.LookedProduct{{Looked: true, CVEs: []wire.LookedCVE{
		{ID: "CVE-2026-1111", CWE: "CWE-22", Exploited: true},
		{ID: "CVE-2026-2222", CWE: "CWE-23"},
	}}}
	if !reply.KEV || !reflect.DeepEqual(reply.Products, want) {
		t.Fatalf("answer: %+v", reply)
	}
	asked := s.requests()
	if len(asked) != 2 || asked[0] != "/kev.json" {
		t.Fatalf("requests: %v", asked)
	}
	u, err := url.Parse(asked[1])
	if err != nil || u.Path != nvdPath {
		t.Fatalf("the call: %v", asked[1])
	}
	q := u.Query()
	if len(q) != 3 || q.Get("cpeName") != "cpe:2.3:a:apache:http_server:2.4.71:*:*:*:*:*:*:*" || q.Get("resultsPerPage") != "100" || q.Get("startIndex") != "0" {
		t.Fatalf("the call: %v", q)
	}
	if strings.Contains(asked[1], "CWE") {
		t.Fatalf("the call names a weakness id: %v", asked[1])
	}

	// Another kind of attack is answered from what was kept: no call.
	other := serverQuestion()
	other.ID, other.Classes = 52, []string{"CWE-89"}
	reply = look(t, n, other)
	if want := []wire.LookedCVE{{ID: "CVE-2026-10002", CWE: "CWE-89"}}; !reflect.DeepEqual(reply.Products[0].CVEs, want) {
		t.Fatalf("another class: %+v", reply.Products)
	}
	now = t0.Add(5 * time.Hour)
	look(t, n, serverQuestion())
	if got := s.requests(); len(got) != 2 {
		t.Fatalf("requests inside 6 hours: %v", got)
	}
	now = t0.Add(7 * time.Hour)
	look(t, n, serverQuestion())
	if got := s.requests(); len(got) != 3 {
		t.Fatalf("requests after 6 hours: %v", got)
	}
	// A kind nothing is filed under: looked up, and nothing to name.
	none := serverQuestion()
	none.Classes = []string{"CWE-918"}
	if reply := look(t, n, none); !reply.Products[0].Looked || len(reply.Products[0].CVEs) != 0 {
		t.Fatalf("no vulnerability of the class: %+v", reply.Products)
	}
}

// Without the catalogue nothing is marked exploited; without the database
// the product is not looked up. After a refusal of the database nothing is
// asked of it for a while, and each further refusal doubles the pause.
func TestCVELookupSourcesDown(t *testing.T) {
	s, now := newSources(t), t0
	n, log := looker(t, s, &now)
	s.down["/kev.json"] = true
	reply := look(t, n, serverQuestion())
	if reply.KEV || len(reply.Products[0].CVEs) != 2 || reply.Products[0].CVEs[0].Exploited || reply.Products[0].CVEs[1].Exploited {
		t.Fatalf("without the catalogue: %+v", reply)
	}
	if !strings.Contains(log.String(), "known exploited vulnerabilities was not read") {
		t.Fatalf("log: %s", log)
	}

	s2, now2 := newSources(t), t0
	n2, log2 := looker(t, s2, &now2)
	s2.down[nvdPath] = true
	two := serverQuestion()
	two.Products = append(two.Products, wire.LookupProduct{Vendor: "apache", Name: "tomcat", Version: "10.1.6"})
	reply = look(t, n2, two)
	if !reply.KEV || reply.Products[0].Looked || reply.Products[1].Looked {
		t.Fatalf("without the database: %+v", reply)
	}
	// The second product was not asked: the pause already holds.
	if got := s2.requests(); len(got) != 2 {
		t.Fatalf("requests: %v", got)
	}
	if got := log2.String(); strings.Count(got, "the vulnerability database was not read") != 1 || strings.Contains(got, "unavailable") {
		t.Fatalf("log: %s", got)
	}
	s2.down[nvdPath] = false
	now2 = t0.Add(14 * time.Minute)
	if reply := look(t, n2, serverQuestion()); reply.Products[0].Looked || len(s2.requests()) != 2 {
		t.Fatalf("inside the pause: %+v, %v", reply, s2.requests())
	}
	now2 = t0.Add(16 * time.Minute)
	if reply := look(t, n2, serverQuestion()); !reply.Products[0].Looked || len(reply.Products[0].CVEs) != 2 {
		t.Fatalf("after the pause: %+v", reply)
	}
	// A reply that is not the format is not an answer.
	s2.body[nvdPath] = `{"format":"other"}`
	now2 = t0.Add(24 * time.Hour)
	if reply := look(t, n2, serverQuestion()); reply.Products[0].Looked {
		t.Fatalf("a reply in another format: %+v", reply)
	}
}

// An answer of more than one page is read page by page, up to the bound on
// calls for one product; past it the product is not looked up.
func TestCVELookupPages(t *testing.T) {
	var mu sync.Mutex
	var starts []string
	total := 250
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != nvdPath {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		starts = append(starts, r.URL.Query().Get("startIndex"))
		var start int
		fmt.Sscanf(r.URL.Query().Get("startIndex"), "%d", &start)
		type match struct {
			Vulnerable bool   `json:"vulnerable"`
			Criteria   string `json:"criteria"`
		}
		type entry struct {
			CVE map[string]any `json:"cve"`
		}
		var list []entry
		for i := start; i < start+100 && i < total; i++ {
			list = append(list, entry{CVE: map[string]any{
				"id": fmt.Sprintf("CVE-2026-1%04d", i), "vulnStatus": "Analyzed",
				"weaknesses":     []any{map[string]any{"description": []any{map[string]string{"lang": "en", "value": "CWE-22"}}}},
				"configurations": []any{map[string]any{"nodes": []any{map[string]any{"cpeMatch": []match{{true, "cpe:2.3:a:apache:http_server:2.4.71:*:*:*:*:*:*:*"}}}}}},
			}})
		}
		json.NewEncoder(w).Encode(map[string]any{"format": "NVD_CVE", "totalResults": total, "startIndex": start, "vulnerabilities": list})
	}))
	t.Cleanup(srv.Close)
	now := t0
	n, err := New(Config{HTTP: srv.Client(), Log: &bytes.Buffer{}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	n.advice.kev, n.nvd.address, n.nvd.gap = srv.URL+"/kev.json", srv.URL+nvdPath, 0
	reply := look(t, n, serverQuestion())
	// 250 ids were read; one answer holds the newest 64.
	if p := reply.Products[0]; reply.KEV || !p.Looked || len(p.CVEs) != wire.MaxLookedCVEs || p.CVEs[0].ID != "CVE-2026-10249" {
		t.Fatalf("answer: %+v", reply)
	}
	if !reflect.DeepEqual(starts, []string{"0", "100", "200"}) {
		t.Fatalf("pages: %v", starts)
	}
	mu.Lock()
	total, starts = 5000, nil
	mu.Unlock()
	now = t0.Add(7 * time.Hour)
	if reply := look(t, n, serverQuestion()); reply.Products[0].Looked || len(starts) != maxNVDPages {
		t.Fatalf("past the bound: %+v after %d calls", reply.Products[0].Looked, len(starts))
	}
}

// The calls are spaced out: the second waits for the gap.
func TestCVELookupGap(t *testing.T) {
	s, now := newSources(t), t0
	n, _ := looker(t, s, &now)
	n.nvd.gap = 150 * time.Millisecond
	two := serverQuestion()
	two.Products = append(two.Products, wire.LookupProduct{Vendor: "apache", Name: "tomcat", Version: "10.1.6"})
	began := time.Now()
	look(t, n, two)
	if took := time.Since(began); took < 150*time.Millisecond || len(s.requests()) != 3 {
		t.Fatalf("two calls took %v: %v", took, s.requests())
	}
}

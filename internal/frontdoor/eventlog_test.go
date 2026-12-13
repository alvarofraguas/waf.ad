package frontdoor

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"web-edge-agent/internal/eventlog"
	"web-edge-agent/internal/pack"
)

// logged runs requests through a site whose pack sets "event-log" to mode,
// and returns the lines of its event file.
func logged(t *testing.T, mode uint64, run func(s *site)) []map[string]any {
	t.Helper()
	path := filepath.Join(t.TempDir(), EventLogName)
	l := eventlog.Open(path)
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["event-log"] = mode }, func(o *Options) { o.EventLog = l })
	run(s)
	l.Close()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		m := map[string]any{}
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("a line is not JSON: %q", sc.Text())
		}
		out = append(out, m)
	}
	return out
}

func traffic(s *site) {
	want(s.t.(*testing.T), s.do(srcA, get("/")), 200)
	want(s.t.(*testing.T), s.do(srcA, get("/fixture-marker-path")), 403)
	// The hit queue folds this one into the record above; the file has it.
	want(s.t.(*testing.T), s.do(srcA, get("/fixture-marker-path")), 403)
	want(s.t.(*testing.T), s.do(srcB, get("/page")), 200)
}

// Section 13.2: the event file is off unless the pack turns it on; 1 writes
// each hit, 2 writes each request as well.
func TestEventLogModes(t *testing.T) {
	if lines := logged(t, EventLogOff, traffic); len(lines) != 0 {
		t.Fatalf("off: %d lines", len(lines))
	}

	hits := logged(t, EventLogHits, traffic)
	if len(hits) != 2 {
		t.Fatalf("hits: %d lines: %v", len(hits), hits)
	}
	for _, l := range hits {
		if l["event.dataset"] != "wafad.hit" || l["event.kind"] != "alert" || l["rule.id"] != "fixture.path-marker" ||
			l["event.action"] != "reject" || l["source.ip"] != srcA || l["url.path"] != "/fixture-marker-path" ||
			l["http.request.method"] != "GET" || l["observer.product"] != "WAF.ad" {
			t.Fatalf("hit line: %v", l)
		}
		if ts, _ := l["@timestamp"].(string); len(ts) != 24 || !strings.HasSuffix(ts, "Z") {
			t.Fatalf("time: %v", l["@timestamp"])
		}
		// The host is the one the pack is for, as in the agent's lines.
		if name, _ := l["host.name"].(string); name == "" {
			t.Fatalf("hit line without the host: %v", l)
		}
	}

	all := logged(t, EventLogAll, traffic)
	var requests, alerts, rejected int
	for _, l := range all {
		switch l["event.dataset"] {
		case "wafad.hit":
			alerts++
		case "wafad.request":
			requests++
			status, _ := l["http.response.status_code"].(float64)
			switch l["event.outcome"] {
			case "rejected":
				rejected++
				if status != 403 || l["wafad.rejected"] != true {
					t.Fatalf("rejected request line: %v", l)
				}
			case "forwarded":
				if status != 200 {
					t.Fatalf("forwarded request line: %v", l)
				}
			default:
				t.Fatalf("request line: %v", l)
			}
		default:
			t.Fatalf("line of another dataset: %v", l)
		}
	}
	if requests != 4 || alerts != 2 || rejected != 2 {
		t.Fatalf("all: %d requests, %d hits, %d rejected", requests, alerts, rejected)
	}
}

// A line holds the request line and the answer, and nothing a client sent
// besides: no header, no body.
func TestEventLogHoldsNoHeaderOrBody(t *testing.T) {
	const secret = "fixture-header-value-4711"
	lines := logged(t, EventLogAll, func(s *site) {
		req := []byte("POST /form HTTP/1.1\r\nHost: www.fixture.example\r\nX-Fixture: " + secret + "\r\nContent-Length: 25\r\n\r\n" + secret)
		s.do(srcA, req)
	})
	if len(lines) == 0 {
		t.Fatal("no line")
	}
	for _, l := range lines {
		raw, _ := json.Marshal(l)
		if strings.Contains(string(raw), secret) {
			t.Fatalf("a line holds what the client sent: %s", raw)
		}
	}
}

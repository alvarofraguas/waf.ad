package agent

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

func caseLines(t *testing.T, a *Agent) []map[string]any {
	t.Helper()
	// Close writes what is queued; the agent opens the file again at need.
	a.events.Close()
	a.events = nil
	f, err := os.Open(filepath.Join(a.dir, FileEvents))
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

// Section 13.2: with "event-log" set, each case is one line when it opens
// and one each time what it says changes, and not one per pass.
func TestCasesAreWrittenToTheEventFile(t *testing.T) {
	on := func(_ *pack.RulePart, s *pack.SitePart) {
		if s.Thresholds == nil {
			s.Thresholds = map[string]uint64{}
		}
		s.Thresholds[ThresholdEventLog] = 1
	}
	w := newWired(t, "linux", ordersSite, on)
	w.hit(t, "/orders.php", 1)
	w.a.Flush(t0.Add(2 * time.Second))
	w.a.Flush(t0.Add(3 * time.Second))
	lines := caseLines(t, w.a)
	var hit map[string]any
	for _, l := range lines {
		if l["rule.id"] == "sqli.fixture-marker" {
			if hit != nil {
				t.Fatalf("the same case was written twice: %v", lines)
			}
			hit = l
		}
	}
	if hit == nil {
		t.Fatalf("no line for the case: %v", lines)
	}
	if hit["event.dataset"] != "wafad.case" || hit["event.action"] != "reject" || hit["source.ip"] != "203.0.113.9" ||
		hit["wafad.case.state"] == "" || hit["host.name"] == "" || hit["observer.product"] != "WAF.ad" {
		t.Fatalf("case line: %v", hit)
	}

	off := newWired(t, "linux", ordersSite, nil)
	off.hit(t, "/orders.php", 1)
	off.a.Flush(t0.Add(2 * time.Second))
	if lines := caseLines(t, off.a); len(lines) != 0 {
		t.Fatalf("a pack that does not ask for the file got %d lines", len(lines))
	}
}

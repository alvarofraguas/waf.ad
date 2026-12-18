package frontdoor

import (
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

// An automated pattern that refuses acts wherever its match may stand in
// what is read: beside a field that is never read, in a value too long to be
// counted and in one past the last value that is counted. It is withheld
// only where a value that is never read holds the match by itself; a
// pattern of the pack refuses there too.
func TestAutomatedPatternActsWhereItIsNotCounted(t *testing.T) {
	const (
		autoID, packID = "auto.sqli-fixture-acts", "fixture.acts"
		autoMark       = "<fixture|acts>"
		packMark       = "<fixture|pack>"
	)
	form := "application/x-www-form-urlencoded"
	for _, level := range []int{TelemetryOff, TelemetrySend} {
		s := newSite(t, nil)
		p := fixturePack(t)
		added := []pack.Pattern{{ID: autoID, Where: "body", Match: []byte(autoMark)}}
		p.Rule.Patterns = append(p.Rule.Patterns, added...)
		p.Rule.Patterns = append(p.Rule.Patterns, pack.Pattern{ID: packID, Where: "body", Match: []byte(packMark)})
		cfg, err := FromPack(p)
		if err != nil {
			t.Fatal(err)
		}
		cfg.SetAuto(1, added)
		cfg.Telemetry = level
		s.cfg = cfg
		s.srv.SetConfig(cfg)
		a, k := url.QueryEscape(autoMark), url.QueryEscape(packMark)
		want(t, s.do(srcA, post("/search", form, []byte("note="+a))), 200)
		want(t, s.do(srcA, get(refusedQuery)), 403)
		s.advance(24 * time.Hour)
		s.srv.Tick()
		if got := s.srv.probation.state(autoID); got != ProbationRefuse {
			t.Fatalf("level %d: the pattern after a day: %s", level, got)
		}
		n := 0
		do := func(what, body string, status int) {
			t.Helper()
			n++
			if got := s.do("203.0.113."+strconv.Itoa(60+n), post("/search", form, []byte(body))); got.Status != status {
				t.Errorf("level %d, %s: status %d, want %d", level, what, got.Status, status)
			}
		}
		do("a value by itself", "note="+a, 403)
		do("beside a field never read", "note="+a+"&password=x", 403)
		do("in a long value beside a field never read", "note="+strings.Repeat("a", 4100)+a+"&password=x", 403)
		do("past the values that are counted, beside a field never read", strings.Repeat("a=1&", 64)+"note="+a+"&password=x", 403)
		do("in a long value", "note="+strings.Repeat("a", 4100)+a, 403)
		// Withheld: the field that is never read holds the match by itself.
		do("in a field never read", "note=1&password="+a, 200)
		do("a pattern of the pack in a field never read", "note=1&password="+k, 403)
		// In a field never read and in one that is read: it acts.
		do("in both", "note="+a+"&password="+a, 403)
	}
}

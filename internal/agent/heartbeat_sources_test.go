package agent

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// Verifies that attacker source IPs reach wea-watch via Heartbeat.Sources
// even when notice-summary-minutes > 0 folds Telegram notices into count-only
// summaries and even when repeat hits accumulate on an already-open case.
func TestHeartbeatSourcesBypassSummarySuppression(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, func(_ *pack.RulePart, s *pack.SitePart) {
		if s.Thresholds == nil {
			s.Thresholds = map[string]uint64{}
		}
		s.Thresholds["notice-summary-minutes"] = 60
	})
	a := f.open()
	defer a.Close()

	link := &captured{}
	connect(t, a, link, t0)
	a.binaryHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	site := a.cfg.Sites[0]
	attacker := netip.MustParseAddr("91.187.75.249")

	// First reject hit opens a case (suppressed into summary by notice-summary-minutes=60).
	a.fileHit(site, &frontdoor.Record{
		Time:   t0,
		Flags:  frontdoor.FlagHit,
		Rule:   "sqli.quote-operator",
		Action: string(cases.Reject),
		Source: attacker,
		Count:  2,
	})
	// Repeat reject hits on the same case inside the duplicate window must still be counted.
	a.fileHit(site, &frontdoor.Record{
		Time:   t0.Add(5 * time.Second),
		Flags:  frontdoor.FlagHit,
		Rule:   "sqli.quote-operator",
		Action: string(cases.Reject),
		Source: attacker,
		Count:  3,
	})
	// Alert-only and loopback hits must NOT be reported for perimeter banning.
	a.fileHit(site, &frontdoor.Record{
		Time:   t0.Add(6 * time.Second),
		Flags:  frontdoor.FlagHit,
		Rule:   "response.frame",
		Action: string(cases.AlertOnly),
		Source: netip.MustParseAddr("203.0.113.10"),
		Count:  10,
	})
	a.fileHit(site, &frontdoor.Record{
		Time:   t0.Add(7 * time.Second),
		Flags:  frontdoor.FlagHit,
		Rule:   "sqli.quote-operator",
		Action: string(cases.Reject),
		Source: netip.MustParseAddr("127.0.0.1"),
		Count:  10,
	})

	a.beat(t0.Add(2 * time.Minute))

	var gotHB *wire.Heartbeat
	for _, line := range link.lines {
		m, err := wire.DecodeFromAgent(bytes.TrimSpace(line))
		if err != nil {
			continue
		}
		if hb, ok := m.(wire.Heartbeat); ok {
			gotHB = &hb
		}
	}
	if gotHB == nil {
		t.Fatal("expected a Heartbeat line to be written")
	}
	if len(gotHB.Sources) != 1 {
		t.Fatalf("Heartbeat.Sources = %+v, want 1 entry for 91.187.75.249", gotHB.Sources)
	}
	if gotHB.Sources[0].IP != "91.187.75.249" || gotHB.Sources[0].Hits != 5 || gotHB.Sources[0].Rule != "sqli.quote-operator" {
		t.Fatalf("unexpected source signal: %+v", gotHB.Sources[0])
	}
	// Drained after successful write.
	if rem := a.snapshotWatchSources(); len(rem) != 0 {
		t.Fatalf("watchSources not drained after beat: %+v", rem)
	}
}

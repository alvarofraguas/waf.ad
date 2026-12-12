// Package wiretest gives tests a valid heartbeat to start from. The agent
// side that fills a real one is not built yet; the notifier and the fleet
// watcher are tested with this one. It is imported by tests only.
package wiretest

import (
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
)

// At is the time the fixture heartbeat carries.
var At = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

// Heartbeat returns a heartbeat of a healthy host that passes validation.
// The values are fixtures: the hash is not the hash of any binary.
func Heartbeat(host string) wire.Heartbeat {
	return wire.Heartbeat{
		Type:         wire.TypeHeartbeat,
		V:            wire.Version,
		Host:         host,
		Version:      "1.0.0-fixture",
		BinaryHash:   strings.Repeat("ab", 32),
		PackSequence: 7,
		ExecFeed:     wire.FeedOK,
		AuditRules:   wire.FeedOK,
		DBAudit:      wire.FeedOff,
		Bypass:       wire.BypassOff,
		Cases:        []wire.Count{{Name: "open", N: 2}, {Name: "needs_help", N: 1}},
		Integrity:    wire.IntegrityOK,
		At:           At.Unix(),
	}
}

// Line returns the line the agent would write for h, newline included.
func Line(t testing.TB, h wire.Heartbeat) []byte {
	t.Helper()
	line, err := wire.EncodeHeartbeat(h)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// Report returns the report body the notifier would send for h.
func Report(t testing.TB, h *wire.Heartbeat, pollConflict bool) []byte {
	t.Helper()
	body, err := wire.EncodeReport(wire.Report{Heartbeat: h, PollConflict: pollConflict})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

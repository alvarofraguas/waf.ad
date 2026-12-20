package wire_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/agent/wire/wiretest"
)

const host = "web-fixture-01"

func TestHeartbeatRoundTrip(t *testing.T) {
	line := wiretest.Line(t, wiretest.Heartbeat(host))
	if line[len(line)-1] != '\n' || len(line) > wire.MaxLine {
		t.Fatalf("not one line within the limit: %d bytes", len(line))
	}
	m, err := wire.DecodeFromAgent(bytes.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	h, ok := m.(wire.Heartbeat)
	if !ok || h.Host != host || h.PackSequence != 7 || h.Integrity != wire.IntegrityOK || len(h.Cases) != 2 || h.Bypass != wire.BypassOff {
		t.Fatalf("round trip changed the heartbeat: %+v", m)
	}
	// A heartbeat is not a message the agent accepts back.
	if _, err := wire.DecodeFromNotifier(bytes.TrimSpace(line)); !errors.Is(err, wire.ErrDropped) {
		t.Fatalf("the agent side accepted a heartbeat: %v", err)
	}
}

// with returns the fixture heartbeat line with one member replaced or added.
func with(t *testing.T, member, value string) string {
	t.Helper()
	line := strings.TrimSpace(string(wiretest.Line(t, wiretest.Heartbeat(host))))
	i := strings.Index(line, `"`+member+`":`)
	if i < 0 {
		return strings.TrimSuffix(line, "}") + `,"` + member + `":` + value + "}"
	}
	rest := line[i+len(member)+3:]
	end := strings.IndexAny(rest, ",}")
	if strings.HasPrefix(rest, "[") {
		end = strings.Index(rest, "]") + 1
	} else if strings.HasPrefix(rest, `"`) {
		end = strings.Index(rest[1:], `"`) + 2
	}
	return line[:i] + `"` + member + `":` + value + rest[end:]
}

func TestHeartbeatValidation(t *testing.T) {
	if _, err := wire.DecodeHeartbeat([]byte(with(t, "pack_sequence", "8"))); err != nil {
		t.Fatalf("the helper breaks a valid heartbeat: %v", err)
	}
	long := strings.Repeat("x", wire.MaxLine)
	for name, line := range map[string]string{
		"unknown field":        with(t, "command", `"id"`),
		"unknown nested field": with(t, "cases", `[{"name":"open","n":1,"path":"/etc"}]`),
		"oversize":             with(t, "version", `"`+long+`"`),
		"oversize padding":     strings.TrimSpace(string(wiretest.Line(t, wiretest.Heartbeat(host)))) + strings.Repeat(" ", wire.MaxLine),
		"long version":         with(t, "version", `"`+strings.Repeat("v", 65)+`"`),
		"no host":              with(t, "host", `""`),
		"host with a newline":  with(t, "host", `"web\nrule: x"`),
		"no version":           with(t, "version", `""`),
		"short hash":           with(t, "binary_hash", `"abcd"`),
		"hash not hex":         with(t, "binary_hash", `"`+strings.Repeat("zz", 32)+`"`),
		"hash upper case":      with(t, "binary_hash", `"`+strings.Repeat("AB", 32)+`"`),
		"unknown feed status":  with(t, "exec_feed", `"restart it"`),
		"unknown audit status": with(t, "audit_rules", `""`),
		"unknown db status":    with(t, "db_audit", `"on"`),
		"unknown bypass":       with(t, "bypass", `"maybe"`),
		"unknown integrity":    with(t, "integrity", `"fine"`),
		"unknown case state":   with(t, "cases", `[{"name":"exploded","n":1}]`),
		"repeated case state":  with(t, "cases", `[{"name":"open","n":1},{"name":"open","n":2}]`),
		"negative count":       with(t, "cases", `[{"name":"open","n":-1}]`),
		"negative pack":        with(t, "pack_sequence", "-1"),
		"no time":              with(t, "at", "0"),
		"wrong version":        with(t, "v", "2"),
		"wrong type":           with(t, "type", `"notice"`),
		"trailing message":     with(t, "v", "1") + with(t, "v", "1"),
		"array":                "[" + with(t, "v", "1") + "]",
		"not json":             "heartbeat ok",
		"empty":                "",
	} {
		if _, err := wire.DecodeHeartbeat([]byte(line)); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("%s: got %v, want ErrDropped", name, err)
		}
		if name == "wrong type" {
			continue // another type is another message, decided by its own rules
		}
		if m, err := wire.DecodeFromAgent([]byte(line)); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("%s: DecodeFromAgent took it: %+v, %v", name, m, err)
		}
	}
}

func TestEncodeHeartbeatRefusesWhatDecodeWould(t *testing.T) {
	h := wiretest.Heartbeat(host)
	h.Integrity = "tampered"
	if _, err := wire.EncodeHeartbeat(h); !errors.Is(err, wire.ErrDropped) {
		t.Fatalf("got %v", err)
	}
	h = wiretest.Heartbeat(host)
	h.Cases = nil
	line, err := wire.EncodeHeartbeat(h)
	if err != nil || !bytes.Contains(line, []byte(`"cases":[]`)) {
		t.Fatalf("no case counts: %s, %v", line, err)
	}
}

func TestReportRoundTripAndValidation(t *testing.T) {
	h := wiretest.Heartbeat(host)
	body := wiretest.Report(t, &h, true)
	r, err := wire.DecodeReport(body)
	if err != nil || r.Heartbeat == nil || r.Heartbeat.Host != host || !r.PollConflict {
		t.Fatalf("got %+v, %v", r, err)
	}
	only := wiretest.Report(t, nil, true)
	if r, err := wire.DecodeReport(only); err != nil || r.Heartbeat != nil || !r.PollConflict {
		t.Fatalf("a report with no heartbeat: %+v, %v", r, err)
	}
	text := string(body)
	for name, bad := range map[string]string{
		"unknown field":           strings.TrimSuffix(text, "}") + `,"run":"id"}`,
		"unknown heartbeat field": strings.Replace(text, `"host":`, `"install":"pkg","host":`, 1),
		"bad heartbeat":           strings.Replace(text, `"integrity":"ok"`, `"integrity":"sure"`, 1),
		"oversize":                text + strings.Repeat(" ", wire.MaxReport),
		"wrong version":           strings.Replace(text, `"type":"report","v":1`, `"type":"report","v":9`, 1),
		"a bare heartbeat":        strings.TrimSpace(string(wiretest.Line(t, h))),
		"two reports":             text + text,
		"empty":                   "",
	} {
		if bad == text {
			t.Fatalf("%s: the case does not change the report", name)
		}
		if _, err := wire.DecodeReport([]byte(bad)); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("%s: got %v, want ErrDropped", name, err)
		}
	}
}

func FuzzDecodeReport(f *testing.F) {
	h := wiretest.Heartbeat(host)
	f.Add(wiretest.Report(f, &h, false))
	f.Add(wiretest.Report(f, nil, true))
	f.Add([]byte(`{"type":"report","v":1,"heartbeat":null,"poll_conflict":false}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		r, err := wire.DecodeReport(body)
		if err != nil {
			return
		}
		// What was accepted can be sent again and is accepted again.
		again, err := wire.EncodeReport(r)
		if err != nil {
			t.Fatalf("accepted report cannot be encoded: %v", err)
		}
		if _, err := wire.DecodeReport(again); err != nil {
			t.Fatalf("encoded report is refused: %v", err)
		}
	})
}

func TestReportSourceSignals(t *testing.T) {
	h := wiretest.Heartbeat(host)
	body, err := wire.EncodeReport(wire.Report{
		Heartbeat: &h,
		Sources: []wire.SourceSignal{
			{IP: "203.0.113.9", Rule: "sqli.union", Hits: 5},
			{IP: "2001:db8::1", Rule: "exec.shell", Hits: 1, Severe: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := wire.DecodeReport(body)
	if err != nil || len(r.Sources) != 2 || !r.Sources[1].Severe {
		t.Fatalf("round trip: %+v err=%v", r, err)
	}

	for name, sigs := range map[string][]wire.SourceSignal{
		"bad ip":     {{IP: "not-an-ip", Rule: "sqli.union", Hits: 1}},
		"mapped v6":  {{IP: "::ffff:203.0.113.9", Rule: "sqli.union", Hits: 1}},
		"zoned v6":   {{IP: "fe80::1%eth0", Rule: "sqli.union", Hits: 1}},
		"zero hits":  {{IP: "203.0.113.9", Rule: "sqli.union", Hits: 0}},
		"empty rule": {{IP: "203.0.113.9", Rule: "", Hits: 1}},
		"duplicate":  {{IP: "203.0.113.9", Rule: "a", Hits: 1}, {IP: "203.0.113.9", Rule: "b", Hits: 2}},
	} {
		if _, err := wire.EncodeReport(wire.Report{Sources: sigs}); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("%s: got %v, want ErrDropped", name, err)
		}
	}
}

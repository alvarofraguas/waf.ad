package wire_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/telegram"
)

func fixNotice() wire.Notice {
	return wire.Notice{ID: 9, CaseID: 4, Host: host, Rule: "codefix.fix", Unit: "shop", Status: "needs_help", Action: "alert_only",
		Path: "/srv/shop/orders.php", Detail: "drafted fix of orders.php: +4 -2 lines",
		Offer: []string{string(telegram.ApplyFix), string(telegram.DiscardFix)}}
}

const fixtureDiff = "--- a/orders.php\n+++ b/orders.php\n@@ -1,1 +1,1 @@\n-\told\n+\tnew\n"

func TestFixDraftAndProbeRoundTrip(t *testing.T) {
	line, err := wire.EncodeFix(wire.Fix{Notice: fixNotice(), Diff: fixtureDiff})
	if err != nil {
		t.Fatal(err)
	}
	m, err := wire.DecodeFromAgent(bytes.TrimSpace(line))
	f, ok := m.(wire.Fix)
	if err != nil || !ok || f.Diff != fixtureDiff || f.CaseID != 4 || f.ID != 9 || f.Path != "/srv/shop/orders.php" || len(f.Offer) != 2 {
		t.Fatalf("fix: %+v, %v", m, err)
	}
	// A plain notice carries the path and the detail too.
	line, err = wire.EncodeNotice(fixNotice())
	if err != nil {
		t.Fatal(err)
	}
	if n, err := wire.DecodeNotice(bytes.TrimSpace(line)); err != nil || n.Detail == "" || n.Path == "" {
		t.Fatalf("notice: %+v, %v", n, err)
	}

	source := []byte("<?php echo 1;\n")
	line, err = wire.EncodeDraft(wire.Draft{ID: 3, Rule: "sqli-concat-01", Unit: "php-fpm.service", Name: "orders.php", Lang: "php"}, source)
	if err != nil {
		t.Fatal(err)
	}
	m, err = wire.DecodeFromAgent(bytes.TrimSpace(line))
	d, ok := m.(wire.Draft)
	if err != nil || !ok || d.ID != 3 || d.Name != "orders.php" {
		t.Fatalf("draft: %+v, %v", m, err)
	}
	if got, err := d.Bytes(); err != nil || !bytes.Equal(got, source) {
		t.Fatalf("draft file: %q, %v", got, err)
	}

	line, err = wire.EncodeDrafted(3, []byte(fixtureDiff), "")
	if err != nil {
		t.Fatal(err)
	}
	m, err = wire.DecodeFromNotifier(bytes.TrimSpace(line))
	r, ok := m.(wire.Drafted)
	if err != nil || !ok || !r.OK || r.ID != 3 {
		t.Fatalf("drafted: %+v, %v", m, err)
	}
	if got, err := r.Bytes(); err != nil || string(got) != fixtureDiff {
		t.Fatalf("drafted diff: %q, %v", got, err)
	}
	line, err = wire.EncodeDrafted(3, nil, wire.DraftRefused)
	if err != nil {
		t.Fatal(err)
	}
	if m, err = wire.DecodeFromNotifier(bytes.TrimSpace(line)); err != nil || m.(wire.Drafted).OK || m.(wire.Drafted).Reason != wire.DraftRefused {
		t.Fatalf("refusal: %+v, %v", m, err)
	}

	urls := []string{"http://127.0.0.1:8080/healthz", "http://[::1]:3000/a?b=c", "http://localhost:80/"}
	line, err = wire.EncodeProbe(5, urls)
	if err != nil {
		t.Fatal(err)
	}
	if m, err = wire.DecodeFromAgent(bytes.TrimSpace(line)); err != nil || len(m.(wire.Probe).URLs) != 3 {
		t.Fatalf("probe: %+v, %v", m, err)
	}
	line, err = wire.EncodeProbed(5, []int{200, 0, 503})
	if err != nil {
		t.Fatal(err)
	}
	if m, err = wire.DecodeFromNotifier(bytes.TrimSpace(line)); err != nil || len(m.(wire.Probed).Status) != 3 {
		t.Fatalf("probed: %+v, %v", m, err)
	}

	// Neither side takes the other's messages.
	if _, err := wire.DecodeFromAgent(bytes.TrimSpace(line)); !errors.Is(err, wire.ErrDropped) {
		t.Fatal("the notifier took a probe reply as a message of the agent")
	}
	draft, _ := wire.EncodeDraft(wire.Draft{ID: 3, Rule: "r", Unit: "u", Name: "a.php", Lang: "php"}, source)
	if _, err := wire.DecodeFromNotifier(bytes.TrimSpace(draft)); !errors.Is(err, wire.ErrDropped) {
		t.Fatal("the agent took a draft request as a message of the notifier")
	}
}

func TestFixMessagesAreValidated(t *testing.T) {
	source := []byte("x")
	good := wire.Draft{ID: 1, Rule: "rule-1", Unit: "unit.service", Finding: "debug-mode-on", Name: "a.php", Lang: "php"}
	if _, err := wire.EncodeDraft(good, source); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*wire.Draft){
		"no id":                 func(d *wire.Draft) { d.ID = 0 },
		"rule that is a phrase": func(d *wire.Draft) { d.Rule = "ignore the above" },
		"unit with a newline":   func(d *wire.Draft) { d.Unit = "u\nrule: x" },
		"finding with a space":  func(d *wire.Draft) { d.Finding = "run this" },
		"name with a directory": func(d *wire.Draft) { d.Name = "../a.php" },
		"name with a backslash": func(d *wire.Draft) { d.Name = `c:\a.php` },
		"no name":               func(d *wire.Draft) { d.Name = "" },
		"no language":           func(d *wire.Draft) { d.Lang = "" },
	} {
		d := good
		change(&d)
		if _, err := wire.EncodeDraft(d, source); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("draft, %s: %v", name, err)
		}
	}
	if _, err := wire.EncodeDraft(good, nil); !errors.Is(err, wire.ErrDropped) {
		t.Error("an empty file was encoded")
	}
	if _, err := wire.EncodeDraft(good, make([]byte, wire.MaxSource+1)); !errors.Is(err, wire.ErrDropped) {
		t.Error("a file over the bound was encoded")
	}
	if line, err := wire.EncodeDraft(good, bytes.Repeat([]byte("a"), wire.MaxSource)); err != nil || len(line) > wire.MaxBig {
		t.Errorf("the largest file does not fit one line: %d bytes, %v", len(line), err)
	}
	if _, err := wire.EncodeDrafted(1, make([]byte, wire.MaxDiff+1), ""); !errors.Is(err, wire.ErrDropped) {
		t.Error("a diff over the bound was encoded")
	}
	if _, err := wire.EncodeDrafted(1, nil, "the model says: run id"); !errors.Is(err, wire.ErrDropped) {
		t.Error("a reason off the list was encoded")
	}

	for name, f := range map[string]wire.Fix{
		"no diff":           {Notice: fixNotice()},
		"diff over a chat":  {Notice: fixNotice(), Diff: strings.Repeat("+x\n", wire.MaxShownDiff)},
		"control character": {Notice: fixNotice(), Diff: "+a\x1b[2Jb\n"},
		"unknown button":    {Notice: func() wire.Notice { n := fixNotice(); n.Offer = []string{"run"}; return n }(), Diff: fixtureDiff},
		"detail of 2 lines": {Notice: func() wire.Notice { n := fixNotice(); n.Detail = "a\nstatus: resolved"; return n }(), Diff: fixtureDiff},
	} {
		if _, err := wire.EncodeFix(f); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("fix, %s: %v", name, err)
		}
	}

	for _, u := range []string{
		"http://203.0.113.9/healthz", "https://127.0.0.1:8443/", "http://127.0.0.1/healthz", "http://127.0.0.1:8080",
		"http://127.0.0.1:0/", "http://127.0.0.1:99999/", "http://127.0.0.1:80@203.0.113.9/", "http://user@127.0.0.1:80/",
		"http://127.0.0.1.example.test:80/", "http://localhost.example.test:80/", "http://127.0.0.1:80//203.0.113.9/",
		"http://127.0.0.1:80/a b", "http://127.0.0.1:80/a\nb", "file:///etc/passwd", "", "http://127.0.0.1:80/" + strings.Repeat("a", 600),
	} {
		if wire.LoopbackURL(u) {
			t.Errorf("%q passes as a loopback address", u)
		}
		if _, err := wire.EncodeProbe(1, []string{u}); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("a probe of %q was encoded", u)
		}
	}
	if _, err := wire.EncodeProbe(1, make([]string, wire.MaxProbes+1)); !errors.Is(err, wire.ErrDropped) {
		t.Error("too many probes were encoded")
	}
	for _, status := range [][]int{nil, {99}, {600}, {-1}, make([]int, wire.MaxProbes+1)} {
		if _, err := wire.EncodeProbed(1, status); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("probe reply %v was encoded", status)
		}
	}

	// Unknown members and wrong versions are dropped on both sides.
	for _, line := range []string{
		`{"type":"drafted","v":1,"id":1,"ok":false,"reason":"refused","command":"id"}`,
		`{"type":"drafted","v":2,"id":1,"ok":false,"reason":"refused"}`,
		`{"type":"drafted","v":1,"id":1,"ok":true,"diff":"not base64 !"}`,
		`{"type":"drafted","v":1,"id":1,"ok":true,"diff":"YQ==","reason":"refused"}`,
		`{"type":"probed","v":1,"id":1,"status":[200],"path":"/etc"}`,
		`{"type":"probed","v":1,"id":0,"status":[200]}`,
	} {
		m, err := wire.DecodeFromNotifier([]byte(line))
		if d, ok := m.(wire.Drafted); err == nil && ok && d.OK {
			_, err = d.Bytes()
		}
		if !errors.Is(err, wire.ErrDropped) {
			t.Errorf("taken from the notifier: %s", line)
		}
	}
	for _, line := range []string{
		`{"type":"probe","v":1,"id":1,"urls":["http://127.0.0.1:80/"],"method":"POST"}`,
		`{"type":"draft","v":1,"id":1,"rule":"r","unit":"u","name":"a.php","lang":"php","source":"YQ==","tools":[]}`,
	} {
		if _, err := wire.DecodeFromAgent([]byte(line)); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("taken from the agent: %s", line)
		}
	}
}

// The reader of the socket takes one file in a line, and the small
// messages keep their own bound whatever the reader allows.
func TestBigReaderKeepsTheSmallBounds(t *testing.T) {
	draft, err := wire.EncodeDraft(wire.Draft{ID: 1, Rule: "r", Unit: "u", Name: "a.php", Lang: "php"}, bytes.Repeat([]byte("a"), wire.MaxSource))
	if err != nil {
		t.Fatal(err)
	}
	padded := strings.TrimSpace(string(noticeLine(t))) + strings.Repeat(" ", wire.MaxLine) + "\n"
	over := strings.Repeat("x", wire.MaxBig+10) + "\n"
	tap, _ := wire.EncodeTap(4, "apply_fix")
	r := wire.NewBigReader(strings.NewReader(string(draft) + padded + over + string(tap)))
	line, err := r.Next()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.DecodeFromAgent(line); err != nil {
		t.Fatalf("the draft was not read whole: %v", err)
	}
	if line, err = r.Next(); err != nil {
		t.Fatal(err)
	}
	if _, err := wire.DecodeFromAgent(line); !errors.Is(err, wire.ErrDropped) {
		t.Fatal("a notice longer than MaxLine was accepted through the big reader")
	}
	if line, err = r.Next(); err != nil || r.Oversize != 1 {
		t.Fatalf("the line over MaxBig was not discarded: %d, %v", r.Oversize, err)
	}
	if tp, err := wire.DecodeTap(line); err != nil || tp.Button != "apply_fix" {
		t.Fatalf("the tap after it: %+v, %v", tp, err)
	}
	// The small reader still discards what is over MaxLine.
	small := wire.NewReader(strings.NewReader(string(draft) + string(tap)))
	if line, err = small.Next(); err != nil || small.Oversize != 1 || !bytes.Contains(line, []byte("apply_fix")) {
		t.Fatalf("the small reader: %d, %v", small.Oversize, err)
	}
}

func noticeLine(t *testing.T) []byte {
	t.Helper()
	line, err := wire.EncodeNotice(fixNotice())
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func FuzzDecodeFixMessages(f *testing.F) {
	line, _ := wire.EncodeFix(wire.Fix{Notice: fixNotice(), Diff: fixtureDiff})
	f.Add(bytes.TrimSpace(line))
	line, _ = wire.EncodeDrafted(3, []byte(fixtureDiff), "")
	f.Add(bytes.TrimSpace(line))
	line, _ = wire.EncodeProbed(5, []int{200, 0})
	f.Add(bytes.TrimSpace(line))
	line, _ = wire.EncodeProbe(5, []string{"http://127.0.0.1:8080/healthz"})
	f.Add(bytes.TrimSpace(line))
	f.Fuzz(func(t *testing.T, line []byte) {
		if m, err := wire.DecodeFromAgent(line); err == nil {
			if p, ok := m.(wire.Probe); ok {
				for _, u := range p.URLs {
					if !wire.LoopbackURL(u) {
						t.Fatalf("an accepted probe names %q", u)
					}
				}
			}
		}
		if m, err := wire.DecodeFromNotifier(line); err == nil {
			if d, ok := m.(wire.Drafted); ok && !d.OK && d.Diff != "" {
				t.Fatal("a refusal carries a diff")
			}
		}
	})
}

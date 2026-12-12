package wire

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func notice() Notice {
	return Notice{CaseID: 3, Host: "web-fixture-01", Rule: "login.abuse", Unit: "fixture-site",
		Status: "contained", Action: "reject_auth", Source: "203.0.113.9", Offer: []string{"acknowledge"}}
}

func TestNoticeRoundTrip(t *testing.T) {
	line, err := EncodeNotice(notice())
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeNotice(line[:len(line)-1])
	if err != nil {
		t.Fatal(err)
	}
	if got.CaseID != 3 || got.Rule != "login.abuse" || got.Offer[0] != "acknowledge" || got.V != Version {
		t.Fatalf("round trip changed the notice: %+v", got)
	}
}

func TestTapRoundTrip(t *testing.T) {
	line, err := EncodeTap(9, "acknowledge")
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeTap(line[:len(line)-1])
	if err != nil || got.CaseID != 9 || got.Button != "acknowledge" {
		t.Fatalf("got %+v, %v", got, err)
	}
}

// The agent accepts one message from the notifier: a tap with a known
// button id. Everything else is dropped.
func TestUnknownMessagesAreDropped(t *testing.T) {
	for name, line := range map[string]string{
		"not json":         `approve case 3`,
		"unknown type":     `{"type":"run","v":1,"case_id":3,"button":"acknowledge"}`,
		"notice as tap":    `{"type":"notice","v":1,"case_id":3,"button":"acknowledge"}`,
		"wrong version":    `{"type":"tap","v":2,"case_id":3,"button":"acknowledge"}`,
		"unknown button":   `{"type":"tap","v":1,"case_id":3,"button":"run_command"}`,
		"no case":          `{"type":"tap","v":1,"case_id":0,"button":"acknowledge"}`,
		"extra member":     `{"type":"tap","v":1,"case_id":3,"button":"acknowledge","command":"id"}`,
		"extra item":       `{"type":"tap","v":1,"case_id":3,"button":"approve_install","item":"other-package"}`,
		"trailing message": `{"type":"tap","v":1,"case_id":3,"button":"acknowledge"}{"type":"tap","v":1,"case_id":4,"button":"acknowledge"}`,
		"array":            `[{"type":"tap","v":1,"case_id":3,"button":"acknowledge"}]`,
		"negative case":    `{"type":"tap","v":1,"case_id":-3,"button":"acknowledge"}`,
		"empty":            ``,
	} {
		if _, err := DecodeTap([]byte(line)); !errors.Is(err, ErrDropped) {
			t.Errorf("%s: got %v, want ErrDropped", name, err)
		}
	}
}

func TestBadNoticesAreDropped(t *testing.T) {
	for name, change := range map[string]func(*Notice){
		"control byte":   func(n *Notice) { n.Rule = "a\nb" },
		"unknown state":  func(n *Notice) { n.Status = "approved" },
		"unknown action": func(n *Notice) { n.Action = "run_shell" },
		"unknown button": func(n *Notice) { n.Offer = []string{"run_command"} },
		"twice a button": func(n *Notice) { n.Offer = []string{"acknowledge", "acknowledge"} },
		"no host":        func(n *Notice) { n.Host = "" },
		"long field":     func(n *Notice) { n.Unit = strings.Repeat("u", 300) },
		// S-25: runes that reorder or break the line are not plain text.
		"bidi override":  func(n *Notice) { n.Path = "a\u202egnp.php" },
		"line separator": func(n *Notice) { n.Detail = "a\u2028b" },
		"C1 control":     func(n *Notice) { n.Item = "a\u0085b" },
		"version":        func(n *Notice) { n.Version = "1\n2" },
	} {
		n := notice()
		change(&n)
		if _, err := EncodeNotice(n); !errors.Is(err, ErrDropped) {
			t.Errorf("%s: got %v, want ErrDropped", name, err)
		}
	}
}

// An oversize line is discarded whole and the next message is still read.
func TestReaderDropsOversizeLines(t *testing.T) {
	good, _ := EncodeTap(5, "acknowledge")
	big := `{"type":"tap","v":1,"case_id":5,"button":"` + strings.Repeat("a", 3*MaxLine) + `"}` + "\n"
	r := NewReader(strings.NewReader(big + string(good) + big + string(good) + "tail without newline"))
	for i := 0; i < 2; i++ {
		line, err := r.Next()
		if err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if tap, err := DecodeTap(line); err != nil || tap.CaseID != 5 {
			t.Fatalf("line %d: %+v, %v", i, tap, err)
		}
	}
	if _, err := r.Next(); err != io.EOF {
		t.Fatalf("after the last line: %v", err)
	}
	if r.Oversize != 2 {
		t.Fatalf("oversize count %d, want 2", r.Oversize)
	}
	if _, err := DecodeTap([]byte(strings.Repeat(" ", MaxLine+1))); !errors.Is(err, ErrDropped) {
		t.Fatalf("decoder accepted an oversize line: %v", err)
	}
}

func FuzzDecode(f *testing.F) {
	good, _ := EncodeTap(5, "acknowledge")
	f.Add(good)
	line, _ := EncodeNotice(notice())
	f.Add(line)
	f.Add([]byte(`{"type":"tap"`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if tap, err := DecodeTap(data); err == nil && (tap.CaseID == 0 || !ValidButton(tap.Button)) {
			t.Fatalf("accepted %+v", tap)
		}
		DecodeNotice(data)
		r := NewReader(strings.NewReader(string(data)))
		for {
			line, err := r.Next()
			if err != nil {
				break
			}
			if len(line) > MaxLine {
				t.Fatalf("line of %d bytes", len(line))
			}
		}
	})
}

// The delivery messages round-trip, each side decodes only the other side's
// messages, and none of them has room for a path, a body or a command.
func TestDeliveryMessages(t *testing.T) {
	d := Digest{ID: 4, Host: "web-fixture-01", Source: "203.0.113.9", Cases: 99, Requests: 101, First: 1796551200, Last: 1796551249,
		Categories: []Count{{Name: "sqli", N: 49}, {Name: "traversal", N: 50}}}
	line, err := EncodeDigest(d)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeFromAgent(bytes.TrimSpace(line))
	if g, ok := got.(Digest); err != nil || !ok || g.ID != 4 || g.Cases != 99 || len(g.Categories) != 2 {
		t.Fatalf("digest round trip: %+v, %v", got, err)
	}
	b := Backlog{ID: 5, Host: "web-fixture-01", Cases: 3, States: []Count{{Name: "contained", N: 2}, {Name: "open", N: 1}},
		Categories: []Count{{Name: "sqli", N: 3}}}
	if line, err = EncodeBacklog(b); err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeFromAgent(bytes.TrimSpace(line)); err != nil || got.(Backlog).Cases != 3 {
		t.Fatalf("backlog round trip: %+v, %v", got, err)
	}
	ack, _ := EncodeAck(4)
	hello, _ := EncodeHello(true)
	tap, _ := EncodeTap(1, "acknowledge")
	if m, err := DecodeFromNotifier(bytes.TrimSpace(ack)); err != nil || m.(Ack).ID != 4 {
		t.Fatalf("ack round trip: %+v, %v", m, err)
	}
	if m, err := DecodeFromNotifier(bytes.TrimSpace(hello)); err != nil || !m.(Hello).Sending {
		t.Fatalf("hello round trip: %+v, %v", m, err)
	}
	if m, err := DecodeFromNotifier(bytes.TrimSpace(tap)); err != nil || m.(Tap).Button != "acknowledge" {
		t.Fatalf("tap: %+v, %v", m, err)
	}
	if _, err := EncodeAck(0); err == nil {
		t.Error("an ack without a queue id was encoded")
	}
	d.Cases = 0
	if _, err := EncodeDigest(d); err == nil {
		t.Error("a digest of no cases was encoded")
	}
	b.States = []Count{{Name: "running", N: 3}}
	if _, err := EncodeBacklog(b); err == nil {
		t.Error("a backlog summary with an unknown case state was encoded")
	}
	for name, l := range map[string]string{
		"digest to the agent":   string(bytes.TrimSpace(line)),
		"ack with a path":       `{"type":"ack","v":1,"id":4,"path":"/etc/fixture"}`,
		"ack without an id":     `{"type":"ack","v":1}`,
		"hello with a command":  `{"type":"hello","v":1,"sending":true,"run":"fixture"}`,
		"hello of a later wire": `{"type":"hello","v":2,"sending":true}`,
	} {
		if _, err := DecodeFromNotifier([]byte(l)); !errors.Is(err, ErrDropped) {
			t.Errorf("%s was accepted from the notifier: %v", name, err)
		}
	}
	for name, l := range map[string]string{
		"tap to the notifier":          string(bytes.TrimSpace(tap)),
		"digest with a path":           `{"type":"digest","v":1,"id":4,"host":"h","source":"203.0.113.9","cases":1,"requests":1,"first":1,"last":1,"categories":[],"path":"/x"}`,
		"digest row with a line break": `{"type":"digest","v":1,"id":4,"host":"h","source":"203.0.113.9","cases":1,"requests":1,"first":1,"last":1,"categories":[{"name":"a\nb","n":1}]}`,
	} {
		if _, err := DecodeFromAgent([]byte(l)); !errors.Is(err, ErrDropped) {
			t.Errorf("%s was accepted from the agent: %v", name, err)
		}
	}
}

// A tap may carry an id, and the agent's answer to it is "tapped": the id
// and the case, nothing else. The notifier takes it from the agent; the
// agent does not take it from the notifier.
func TestTapIDAndTapped(t *testing.T) {
	line, err := EncodeTapID(1<<63+5, 7, "acknowledge")
	if err != nil {
		t.Fatal(err)
	}
	tap, err := DecodeTap(bytes.TrimSpace(line))
	if err != nil || tap.ID != 1<<63+5 || tap.CaseID != 7 || tap.Button != "acknowledge" {
		t.Fatalf("tap %+v, %v", tap, err)
	}
	if plain, _ := EncodeTap(7, "acknowledge"); bytes.Contains(plain, []byte(`"id"`)) {
		t.Fatalf("a tap with no id carries one: %s", plain)
	}
	line, err = EncodeTapped(tap.ID, tap.CaseID)
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecodeFromAgent(bytes.TrimSpace(line))
	if got, ok := m.(Tapped); err != nil || !ok || got.ID != tap.ID || got.CaseID != 7 {
		t.Fatalf("tapped %+v, %v", m, err)
	}
	if _, err := DecodeFromNotifier(bytes.TrimSpace(line)); !errors.Is(err, ErrDropped) {
		t.Fatalf("the agent took a tapped line: %v", err)
	}
	if _, err := EncodeTapped(0, 7); err == nil {
		t.Fatal("a tapped with no tap id was encoded")
	}
	if _, err := EncodeTapped(5, 0); err == nil {
		t.Fatal("a tapped with no case id was encoded")
	}
	for name, bad := range map[string]string{
		"no id":         `{"type":"tapped","v":1,"case_id":7}`,
		"no case":       `{"type":"tapped","v":1,"id":5}`,
		"wrong version": `{"type":"tapped","v":2,"id":5,"case_id":7}`,
		"extra member":  `{"type":"tapped","v":1,"id":5,"case_id":7,"button":"acknowledge"}`,
	} {
		if _, err := DecodeFromAgent([]byte(bad)); !errors.Is(err, ErrDropped) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A report carries what Telegram says of the bot, from a closed list.
func TestReportBotState(t *testing.T) {
	for _, state := range []string{"", BotTokenRejected, BotChatRefused} {
		body, err := EncodeReport(Report{Bot: state})
		if err != nil {
			t.Fatal(err)
		}
		if r, err := DecodeReport(body); err != nil || r.Bot != state {
			t.Fatalf("%q: %+v, %v", state, r, err)
		}
	}
	if _, err := EncodeReport(Report{Bot: "run this"}); !errors.Is(err, ErrDropped) {
		t.Fatalf("an unknown bot state was encoded: %v", err)
	}
	if _, err := DecodeReport([]byte(`{"type":"report","v":1,"poll_conflict":false,"bot":"run this"}`)); !errors.Is(err, ErrDropped) {
		t.Fatalf("an unknown bot state was decoded: %v", err)
	}
}

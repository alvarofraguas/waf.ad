package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/codefix"
)

// The recorded replies and the fixture page of the code-fix library.
func fixFixture(t *testing.T, parts ...string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{"..", "codefix"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

var pageSecrets = []string{"fixture-Pa55-not-real", "fixture-Rep0rt-pw", "db.internal.test", "fixturetoken0123456789abcdef"}

func draftLine(t *testing.T, id uint64, source []byte) []byte {
	t.Helper()
	masked, _ := codefix.MaskSecrets(source)
	line, err := wire.EncodeDraft(wire.Draft{ID: id, Rule: "sqli-concat-01", Unit: "php-fpm.service", Name: "orders.php", Lang: "php"}, masked)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// The notifier makes the model call for a draft and hands the reply back as
// data: a diff of the file as the agent masked it. The request carries no
// secret value and no tools, and nothing is sent to the chat.
func TestDraftIsCalledByTheNotifierAndReturnedAsData(t *testing.T) {
	n, r, _ := newNotifier(t, withModel)
	r.model = fixFixture(t, "draft", "testdata", "reply_param.json")
	page := fixFixture(t, "testdata", "orders.php")
	a := runNotifier(t, n)
	a.next() // hello
	a.write(draftLine(t, 11, page))
	d, ok := a.next().(wire.Drafted)
	if !ok || !d.OK || d.ID != 11 {
		t.Fatalf("answer: %+v", d)
	}
	diff, err := d.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	// The agent restores its own mask and validates: the diff applies.
	_, mask := codefix.MaskSecrets(page)
	real, err := mask.RestoreDiff(diff)
	if err != nil {
		t.Fatal(err)
	}
	p, err := codefix.Validate(codefix.File{Name: "orders.php", Lang: codefix.PHP, Source: page}, real, codefix.Limits{MaxChangedLines: 6})
	if err != nil || !strings.Contains(string(p.Result), "->prepare(") {
		t.Fatalf("the returned diff does not validate: %v", err)
	}
	calls := r.to("https://ollama.com/v1/chat/completions")
	if len(calls) != 1 || len(r.to("sendMessage")) != 0 {
		t.Fatalf("model calls: %d, messages: %d", len(calls), len(r.to("sendMessage")))
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal([]byte(calls[0].body), &body); err != nil {
		t.Fatal(err)
	}
	if _, has := body["tools"]; has || len(body) != 3 {
		t.Fatalf("request members: %v", body)
	}
	for _, secret := range append(pageSecrets, botFixture) {
		if strings.Contains(calls[0].body, secret) || bytes.Contains(diff, []byte(secret)) {
			t.Fatalf("%q left the host or came back in the diff", secret)
		}
	}
}

// A reply that is not a diff of the one file, and a notifier with the model
// off, answer with a reason from the closed list. The reply is not quoted.
func TestDraftRefusalsCarryOnlyAReason(t *testing.T) {
	for reply, want := range map[string]string{
		"reply_prose.json": wire.DraftRefused, "reply_second_file.json": wire.DraftRefused,
		"reply_tool_call.json": wire.DraftRefused, "reply_command.json": wire.DraftRefused,
	} {
		n, r, log := newNotifier(t, withModel)
		r.model = fixFixture(t, "draft", "testdata", reply)
		a := runNotifier(t, n)
		a.next()
		a.write(draftLine(t, 12, fixFixture(t, "testdata", "orders.php")))
		if d, ok := a.next().(wire.Drafted); !ok || d.OK || d.Reason != want || d.Diff != "" {
			t.Errorf("%s: %+v", reply, d)
		}
		if strings.Contains(log.String(), "rm -rf") || strings.Contains(log.String(), "curl ") {
			t.Errorf("%s: the log quotes the reply: %s", reply, log.String())
		}
	}

	n, r, _ := newNotifier(t, nil)
	a := runNotifier(t, n)
	a.next()
	a.write(draftLine(t, 13, fixFixture(t, "testdata", "orders.php")))
	if d, ok := a.next().(wire.Drafted); !ok || d.OK || d.Reason != wire.DraftNotConfigured {
		t.Fatalf("model off: %+v", d)
	}
	if len(r.to("https://ollama.com/v1/chat/completions")) != 0 {
		t.Fatal("the model was called with no model configured")
	}

	n, r, _ = newNotifier(t, withModel)
	r.model = []byte("not json")
	a = runNotifier(t, n)
	a.next()
	a.write(draftLine(t, 14, fixFixture(t, "testdata", "orders.php")))
	if d, ok := a.next().(wire.Drafted); !ok || d.OK || d.Reason != wire.DraftUnavailable {
		t.Fatalf("unusable response: %+v", d)
	}
}

// A fix notice is the diff in plain text and then the case with its Apply
// and Discard buttons, acknowledged once by its queue id.
func TestFixShowsTheDiffAboveTheButtons(t *testing.T) {
	n, r, _ := newNotifier(t, nil)
	a := runNotifier(t, n)
	a.next()
	long := strings.Repeat("+    $rows[] = htmlspecialchars($row['item'], ENT_QUOTES, 'UTF-8');\n", 120)
	diff := "--- a/orders.php\n+++ b/orders.php\n@@ -1,1 +1,121 @@\n-old <b>*bold*</b> [link](http://example.test)\n" + long
	m := wire.Fix{Notice: wire.Notice{ID: 21, CaseID: 6, Host: "web-fixture-01", Rule: "codefix.fix", Unit: "shop",
		Status: "needs_help", Action: "alert_only", Path: "/srv/shop/orders.php", Detail: "drafted fix of orders.php: +120 -1 lines",
		Offer: []string{"apply_fix", "discard_fix"}}, Diff: diff}
	line, err := wire.EncodeFix(m)
	if err != nil {
		t.Fatal(err)
	}
	a.write(line)
	if ack, ok := a.next().(wire.Ack); !ok || ack.ID != 21 {
		t.Fatal("the fix notice was not acknowledged by its queue id")
	}
	texts := r.texts(t)
	if len(texts) < 3 {
		t.Fatalf("messages: %d", len(texts))
	}
	var shown []string
	for i, text := range texts[:len(texts)-1] {
		head, body, _ := strings.Cut(text, "\n")
		if !strings.HasPrefix(head, "case 6: drafted fix, part ") || len(text) > 4096 {
			t.Fatalf("part %d: %d characters, head %q", i, len(text), head)
		}
		shown = append(shown, body)
	}
	if strings.Join(shown, "\n")+"\n" != diff {
		t.Fatal("the parts do not add up to the diff")
	}
	last := texts[len(texts)-1]
	for _, want := range []string{"case 6", "rule: codefix.fix", "status: needs_help", "path: /srv/shop/orders.php", "detail: drafted fix of orders.php: +120 -1 lines"} {
		if !strings.Contains(last, want) {
			t.Errorf("the case message lacks %q:\n%s", want, last)
		}
	}
	sends := r.to("sendMessage")
	for i, c := range sends {
		if strings.Contains(c.body, "parse_mode") {
			t.Fatalf("message %d has a parse mode", i)
		}
		if (i == len(sends)-1) != strings.Contains(c.body, "callback_data") {
			t.Fatalf("message %d: the buttons are not on the last message only", i)
		}
	}
	if b := sends[len(sends)-1].body; !strings.Contains(b, `"text":"Apply fix"`) || !strings.Contains(b, `"text":"Discard fix"`) {
		t.Fatalf("buttons: %s", b)
	}
	// The same line again after a lost ack: acknowledged, not sent twice.
	a.write(line)
	if ack, ok := a.next().(wire.Ack); !ok || ack.ID != 21 || len(r.to("sendMessage")) != len(sends) {
		t.Fatal("a fix notice was delivered twice")
	}
}

func TestChunks(t *testing.T) {
	for _, diff := range []string{"a\n", strings.Repeat("line\n", 2000), strings.Repeat("é", 5000) + "\nend\n", "no newline"} {
		parts := chunks(diff, 100)
		for _, p := range parts {
			if len(p) > 100 || !json.Valid([]byte(`"`+strings.ReplaceAll(p, "\n", " ")+`"`)) {
				t.Fatalf("part of %d bytes", len(p))
			}
		}
		if got := strings.ReplaceAll(strings.Join(parts, ""), "\n", ""); got != strings.ReplaceAll(diff, "\n", "") {
			t.Fatalf("the parts lose text: %d of %d bytes", len(got), len(diff))
		}
	}
}

// siteFake answers loopback requests the way a site would and fails the
// test for any other address.
type siteFake struct {
	t      *testing.T
	mu     sync.Mutex
	asked  []string
	status map[string]int
}

func (s *siteFake) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.URL.Hostname() != "127.0.0.1" || req.Method != http.MethodGet || req.Body != nil {
		s.t.Errorf("a probe that is not a loopback GET: %s %s", req.Method, req.URL)
	}
	s.asked = append(s.asked, req.URL.String())
	status, ok := s.status[req.URL.Path]
	if !ok {
		return nil, context.DeadlineExceeded
	}
	h := http.Header{}
	if status == http.StatusFound {
		h.Set("Location", "http://203.0.113.9/elsewhere")
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader("body")), Request: req}, nil
}

// A probe is one GET of each loopback address: the status comes back, 0 for
// no answer, and a redirect is not followed.
func TestProbeRequestsLoopbackOnly(t *testing.T) {
	site := &siteFake{t: t, status: map[string]int{"/healthz": 200, "/orders.php": 500, "/moved": 302}}
	n, _, _ := newNotifier(t, func(c *Config) {
		c.Token = ""
		c.HTTP = &http.Client{Transport: site, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	})
	a := runNotifier(t, n)
	a.next()
	line, err := wire.EncodeProbe(31, []string{"http://127.0.0.1:8080/healthz", "http://127.0.0.1:8080/orders.php?id=1",
		"http://127.0.0.1:8080/moved", "http://127.0.0.1:8080/down"})
	if err != nil {
		t.Fatal(err)
	}
	a.write(line)
	p, ok := a.next().(wire.Probed)
	if !ok || p.ID != 31 || len(p.Status) != 4 || p.Status[0] != 200 || p.Status[1] != 500 || p.Status[2] != 302 || p.Status[3] != 0 {
		t.Fatalf("probe reply: %+v", p)
	}
	if len(site.asked) != 4 {
		t.Fatalf("requests: %v", site.asked)
	}
	// A probe that names another host never reaches the notifier's code:
	// the line is dropped.
	a.write([]byte(`{"type":"probe","v":1,"id":32,"urls":["http://203.0.113.9/"]}` + "\n"))
	line, _ = wire.EncodeProbe(33, []string{"http://127.0.0.1:8080/healthz"})
	a.write(line)
	if p, ok := a.next().(wire.Probed); !ok || p.ID != 33 || len(site.asked) != 5 {
		t.Fatalf("after a dropped probe: %+v, %v", p, site.asked)
	}
}

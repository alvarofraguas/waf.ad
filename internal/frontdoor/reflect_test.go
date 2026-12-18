package frontdoor

import (
	"strings"
	"testing"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

func TestElementsWithText(t *testing.T) {
	for value, want := range map[string][]string{
		"<q>fixture note</q>":                   {"<q>fixture note</q>"},
		"before <q>fixture note</q> after":      {"<q>fixture note</q>"},
		"<h1>fixture":                           {"<h1>fixture"},
		`<a class="x">fixture note</a><br>`:     {`<a class="x">fixture note</a>`},
		"<doc><name><q>fixture note</q></name>": {"<q>fixture note</q>"},
		"<q>x</q>":                              {"<q>x</q>"},
		"<title>":                               nil,
		"<div><p></p></div>":                    nil,
		"<q> </q>":                              nil,
		"<b>x":                                  nil, // shorter than is looked for
		"a < b and b > c":                       nil,
		"1<2 text":                              nil,
		"<q>" + strings.Repeat("n", 200) + "</q>":  {"<q>" + strings.Repeat("n", reflectMax-3)},
		"<" + strings.Repeat("q", 80) + ">fixture": nil,
	} {
		got := elements(nil, []byte(value))
		if len(got) != len(want) {
			t.Errorf("%q: %q, want %q", value, got, want)
			continue
		}
		for i := range got {
			if string(got[i]) != want[i] {
				t.Errorf("%q: %q, want %q", value, got, want)
			}
		}
	}
}

func TestReflectionAcrossParts(t *testing.T) {
	page := "<html><body><p>You said: <q>fixture note</q></p></body></html>"
	at := strings.Index(page, "<q>")
	for cut := at - 2; cut <= at+len("<q>fixture note</q>")+2; cut++ {
		r := (*reflection)(nil).remember([]Field{{Name: "msg", Value: []byte("<q>fixture note</q>")}}, false)
		if r == nil {
			t.Fatal("nothing remembered")
		}
		found := r.scan([]byte(page[:cut])) >= 0 || r.scan([]byte(page[cut:])) >= 0
		if !found {
			t.Fatalf("cut at %d: not found", cut)
		}
	}
	r := (*reflection)(nil).remember([]Field{{Name: "msg", Value: []byte("<q>fixture note</q>")}}, false)
	for _, part := range []string{"<html><p>&lt;q&gt;fixture note&lt;/q&gt;</p>", "<q>fix", "ture", " note<", "/q >"} {
		if r.scan([]byte(part)) >= 0 {
			t.Fatalf("found in %q", part)
		}
	}
	if (*reflection)(nil).remember([]Field{{Name: "q", Value: []byte("plain words & more")}}, false) != nil {
		t.Fatal("a value with no markup was remembered")
	}
}

// Markup the query carries that the page writes back as markup is refused;
// a page that encodes it answers as it always did.
func TestMarkupWrittenBack(t *testing.T) {
	form := func(path, body string) []byte {
		return post(path, "application/x-www-form-urlencoded", []byte(body))
	}
	routes := func(s *site) {
		s.web.route("/echo", canned("200 OK", "<html><body><p>You said: <q>fixture note</q></p></body></html>", "Content-Type: text/html"))
		s.web.route("/safe", canned("200 OK", "<html><head><title>Results</title></head><body><p>You said: &lt;q&gt;fixture note&lt;/q&gt;</p></body></html>", "Content-Type: text/html"))
		s.web.route("/text", canned("200 OK", "You said: <q>fixture note</q>", "Content-Type: text/plain"))
	}
	s := newSite(t, nil)
	routes(s)
	for _, target := range []string{
		"/echo?msg=%3Cq%3Efixture%20note%3C%2Fq%3E",
		"/echo?doc=%3Cdoc%3E%26lt%3Bq%26gt%3Bfixture%20note%26lt%3B%2Fq%26gt%3B%3C%2Fdoc%3E",
	} {
		one := newSite(t, nil)
		routes(one)
		if r := one.do(srcA, get(target)); r.Status == 200 || strings.Contains(r.Body, "<q>fixture note</q>") {
			t.Fatalf("%s: relayed (%d %q)", target, r.Status, r.Body)
		}
		if ev, ok := one.event(RuleReflected); !ok || ev.Action != cases.Reject || ev.Path != "/echo" {
			t.Fatalf("%s: xss.reflected-markup = %+v, %v", target, ev, ok)
		}
	}
	// Encoded by the page, not HTML, or not what the request carried.
	for _, target := range []string{
		"/safe?msg=%3Cq%3Efixture%20note%3C%2Fq%3E",
		"/text?msg=%3Cq%3Efixture%20note%3C%2Fq%3E",
		"/safe?q=%3Ctitle%3E",
		"/echo?msg=fixture%20note",
		"/echo?msg=%3Cq%3Eanother%20note%3C%2Fq%3E",
	} {
		r := s.do(srcB, get(target))
		want(t, r, 200)
		if !strings.Contains(r.Body, "You said") {
			t.Fatalf("%s: body %q", target, r.Body)
		}
	}
	if s.count(RuleReflected) != 0 || s.count(RuleReflectedBody) != 0 {
		t.Fatalf("reported %d and %d times", s.count(RuleReflected), s.count(RuleReflectedBody))
	}

	// From a body it is reported once for the path and relayed, until the
	// pack arms it.
	for i := 0; i < 2; i++ {
		r := s.do(srcB, form("/echo", "note=%3Cq%3Efixture+note%3C%2Fq%3E"))
		want(t, r, 200)
		if !strings.Contains(r.Body, "<q>fixture note</q>") {
			t.Fatalf("body %q", r.Body)
		}
	}
	if ev, ok := s.event(RuleReflectedBody); !ok || ev.Action != cases.AlertOnly || s.count(RuleReflectedBody) != 1 {
		t.Fatalf("xss.reflected-markup-body = %+v, %v, %d times", ev, ok, s.count(RuleReflectedBody))
	}
	a := newSite(t, func(p *pack.Pack) { p.Site.Arming[RuleReflectedBody] = cases.Reject })
	routes(a)
	for i := 0; i < 2; i++ {
		if r := a.do(srcA, form("/echo", "note=%3Cq%3Efixture+note%3C%2Fq%3E")); r.Status == 200 && strings.Contains(r.Body, "<q>fixture note</q>") {
			t.Fatalf("armed, response %d: relayed whole (%q)", i+1, r.Body)
		}
	}
}

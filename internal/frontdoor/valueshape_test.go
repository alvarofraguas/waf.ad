package frontdoor

import (
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

func TestShortName(t *testing.T) {
	for v, want := range map[string]bool{
		"REPORT~1.DOC":              true,
		"/files/report~1.doc":       true,
		`\files\PROGRA~1\app`:       true,
		"/files/PROGRA~2/app":       true,
		"SETTIN~1":                  true,
		"settin~3.js&next=1":        true,
		"ab~1.c":                    true,
		"a~1.doc":                   false, // one name character
		"about ~1.5 km":             false,
		"length~1.5 km":             false,
		"package~1.2.3":             false, // a version range
		"~1.2.3":                    false,
		"/~1234/index.html":         false,
		"report~0.doc":              false,
		"report~1.docx":             false, // no short name has four
		"report~1x":                 false,
		"report~1.":                 false,
		"":                          false,
		"plain/path/to/report.doc":  false,
		"https://example.test/~ann": false,
	} {
		if got := shortName([]byte(v)); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}

func TestAddressChain(t *testing.T) {
	for v, want := range map[string]bool{
		"192.0.2.1&name":                 true,
		"192.0.2.1&&name":                true,
		"192.0.2.1 & name -a":            true,
		"192.0.2.1|name":                 true,
		"192.0.2.1||name":                true,
		"192.0.2.1;name":                 true,
		"192.0.2.1&name /t":              true,
		`192.0.2.1&c:\dir\name.exe`:      true,
		"192.0.2.1&^na^me":               true,
		`192.0.2.1&"name"`:               true,
		"192.0.2.1`name`":                true,
		"192.0.2.1$(name)":               true,
		" localhost&name":                true,
		"LOCALHOST | name":               true,
		"host.example&name":              true,
		"host.example && name arg":       true,
		"192.0.2.1":                      false,
		"localhost":                      false,
		"host.example":                   false,
		"192.0.2.1;192.0.2.2":            false, // a list of addresses
		"192.0.2.1 & 192.0.2.2":          false,
		"192.0.2.1, name":                false,
		"192.0.2.1 name":                 false,
		"192.0.2.1&":                     false,
		"host.example;name":              false, // parts a name from a label
		"report.pdf|Summary":             false,
		"page.example&next=1":            false, // a query in a value
		"host.example&utm_source=letter": false,
		"1.5&more":                       false, // not an address
		"R&D":                            false,
		"Tom & Jerry":                    false,
		"black&white":                    false,
		"https://host.example/a&b":       false,
		"version 1.2.3.4 & later":        false,
		"":                               false,
	} {
		if got := addressChain([]byte(v)); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}

func TestQuoteOperator(t *testing.T) {
	for v, want := range map[string]bool{
		"name'||fn(2)||'":         true,
		"name' || fn(2) || '":     true,
		"name'/**/||/**/fn(2)":    true,
		"name'&&fn(2)&&'":         true,
		"'||1=1||'":               true,
		"name'||'":                true,
		"it's 'x'||y":             true, // the third quote
		"name'\r\n||(select 1)":   true,
		"a=='x'||b=='y'":          false, // strings of the value's own
		"if (a == 'x' && b) {}":   false,
		"name'|fn(2)":             false,
		"name' or 1":              false,
		"a || b && c":             false,
		"don't":                   false,
		"rock'n'roll || jazz":     false,
		"name'/* never closed ||": false,
		"":                        false,
	} {
		if got := quoteOperator([]byte(v)); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}

func TestExternalEntity(t *testing.T) {
	for v, want := range map[string]bool{
		`<!DOCTYPE r [<!ENTITY x SYSTEM "note.txt">]>`:           true,
		`<!DOCTYPE r [<!entity x system 'note.txt'>]>`:           true,
		"<!DOCTYPE r [<!ENTITY\tx\r\n  SYSTEM\n\"note.txt\">]>":  true,
		`<!DOCTYPE r [<!ENTITY x PUBLIC "id" "note.txt">]>`:      true,
		`<!DOCTYPE r [<!ENTITY % p SYSTEM "note.dtd">]>`:         true,
		`<!DOCTYPE r [<!ENTITY x SYSTEM"note.txt">]>`:            true,
		`<!ENTITY a "1"><!ENTITY b SYSTEM "note.txt">`:           true,
		`<!DOCTYPE r [<!ENTITY x "a value">]>`:                   false,
		`<!DOCTYPE r [<!ENTITY system "a value">]>`:              false,
		`<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0//EN" "x">`: false,
		`<!ENTITYx SYSTEM "note.txt">`:                           false,
		`the SYSTEM "x" entity`:                                  false,
		`<!ENTITY x systematic "y">`:                             false,
		``:                                                       false,
	} {
		if got := externalEntity([]byte(v)); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}

// A pattern for the start of a value finds the value in a form, in a
// multipart part and in a JSON string alike.
func TestStartOfValueInEveryBodyKind(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Rule.Patterns = append(p.Rule.Patterns, pack.Pattern{ID: "fixture.value-start-body", Where: "body", Match: []byte("=/fixture-root/")})
	})
	part := func(v string) []byte {
		return []byte("--b\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n" + v + "\r\n--b--\r\n")
	}
	const multi = "multipart/form-data; boundary=b"
	want(t, s.do(srcA, post("/upload", "application/x-www-form-urlencoded", []byte("file=/fixture-root/a"))), 403)
	want(t, s.do(srcA, post("/upload", multi, part("/fixture-root/a"))), 403)
	want(t, s.do(srcA, post("/upload", multi, part("/Fixture-Root//a"))), 403)
	want(t, s.do(srcA, post("/upload", "application/json", []byte(`{"file":"/fixture-root/a"}`))), 403)
	want(t, s.do(srcA, post("/upload", "application/json", []byte(`{"file":"\/fixture-root\/a"}`))), 403)
	if n := len(s.web.got()); n != 0 {
		t.Fatalf("%d requests reached the web server", n)
	}
	// Not at the start of a value: the pattern does not apply.
	want(t, s.do(srcA, post("/upload", multi, part("a/fixture-root/a"))), 200)
	want(t, s.do(srcA, post("/upload", "application/json", []byte(`{"file":"a/fixture-root/a"}`))), 200)
}

// The value shapes are refused wherever a value travels, and a rule can be
// set to alert only like any other.
func TestValueShapesAreRefused(t *testing.T) {
	s := newSite(t, nil)
	const form = "application/x-www-form-urlencoded"
	const entity = `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "note.txt">]><r>&x;</r>`
	for name, req := range map[string][]byte{
		"short name in the path":   get("/files/REPORT~1.DOC"),
		"short name in the query":  get("/download?file=report~1.doc"),
		"encoded twice":            get("/download?file=report%257E1.doc"),
		"short name in a form":     post("/download", form, []byte("file=REPORT~1.DOC")),
		"short name in JSON":       post("/download", "application/json", []byte(`{"file":"docs/REPORT~1.DOC"}`)),
		"entity in an XML body":    post("/import", "text/xml", []byte(entity)),
		"entity in a form value":   post("/import", form, []byte("xml=%3C!ENTITY+x+SYSTEM+%22note.txt%22%3E")),
		"entity in a part":         post("/import", "multipart/form-data; boundary=b", []byte("--b\r\nContent-Disposition: form-data; name=\"xml\"\r\n\r\n"+entity+"\r\n--b--\r\n")),
		"entity in UTF-16":         post("/import", "text/xml; charset=utf-16le", utf16le(entity)),
		"rooted server file":       get("/download?file=/data/log/attempts.jsonl"),
		"rooted server file, part": post("/download", "multipart/form-data; boundary=b", []byte("--b\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n/data/keys/signing.key\r\n--b--\r\n")),
		"entity in the query":      get("/import?xml=%3C!ENTITY%20x%20PUBLIC%20%22i%22%20%22note.txt%22%3E"),
	} {
		if r := s.do(srcA, req); r.Status != 403 {
			t.Errorf("%s: status %d", name, r.Status)
		}
	}
	if n := len(s.web.got()); n != 0 {
		t.Fatalf("%d requests reached the web server", n)
	}
	want(t, s.do(srcA, get("/download?file=report.doc&v=pkg~1.2.3")), 200)
	want(t, s.do(srcA, get("/login?ReturnUrl=%2fAccount%2fdefault.aspx")), 200)
	want(t, s.do(srcA, post("/import", "text/xml", []byte(`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "a value">]><r>&x;</r>`))), 200)

	alert := newSite(t, func(p *pack.Pack) {
		p.Site.Arming[RuleShortName] = cases.AlertOnly
	})
	want(t, alert.do(srcA, get("/download?file=report~1.doc")), 200)
}

func TestRootedFile(t *testing.T) {
	for v, want := range map[string]bool{
		"/data/log/attempts.jsonl":   true,
		`\data\keys\signing.key`:     true,
		"/Data/App/Settings.CONFIG":  true,
		"/app/store/main.sqlite":     true,
		"/x/y.log":                   true,
		"/account/index.php":         false,
		"/default.aspx":              false,
		"/Account/Login.aspx":        false,
		"/docs/report.pdf":           false,
		"/downloads/setup.exe":       false,
		"/attempts.jsonl":            false, // one segment: a file of the site's own folder
		"//cdn.example.test/a/b.log": false,
		"/search?q=a.log":            false,
		"/a b/c.log":                 false,
		"logs/attempts.jsonl":        false,
		"/a/b.log/c":                 false,
		"/a/b.":                      false,
		"/a/b":                       false,
		"":                           false,
	} {
		if got := rootedFile([]byte(v)); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}

// A source the rules keep refusing is shut out for a time: its tries are
// bounded. Another source is served, and so is this one afterwards.
func TestSourceThatKeepsTryingIsShutOut(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["source-refused-requests"] = 3
		p.Site.Thresholds["source-refused-seconds"] = 60
		p.Site.Thresholds["source-shut-seconds"] = 300
	})
	bad := get("/download?file=report~1.doc")
	for i := 0; i < 4; i++ {
		want(t, s.do(srcA, bad), 403)
	}
	// Shut out: an ordinary request is refused too.
	want(t, s.do(srcA, get("/")), 403)
	want(t, s.do(srcB, get("/")), 200)
	if n := s.count(RuleCapRefused); n != 1 {
		t.Fatalf("%d cap.refused events, want 1", n)
	}
	s.advance(301 * time.Second)
	want(t, s.do(srcA, get("/")), 200)

	// Under the number, and with the threshold at 0, nothing is shut.
	quiet := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["source-refused-requests"] = 0 })
	for i := 0; i < 150; i++ {
		quiet.do(srcA, bad)
		quiet.advance(time.Second)
	}
	want(t, quiet.do(srcA, get("/")), 200)
}

// The two shapes are judged on a value of the query and of every kind of
// body, and a value that is not one reaches the web server.
func TestAddressChainAndQuoteOperatorRules(t *testing.T) {
	s := newSite(t, nil)
	const form = "application/x-www-form-urlencoded"
	part := func(v string) []byte {
		return []byte("--b\r\nContent-Disposition: form-data; name=\"host\"\r\n\r\n" + v + "\r\n--b--\r\n")
	}
	want(t, s.do(srcA, post("/tools/check", form, []byte("host=192.0.2.1%26name"))), 403)
	want(t, s.do(srcA, post("/tools/check", form, []byte("host=192.0.2.1%7Cname+-a"))), 403)
	want(t, s.do(srcA, post("/tools/check", "multipart/form-data; boundary=b", part("192.0.2.1&name"))), 403)
	want(t, s.do(srcA, post("/tools/check", "application/json", []byte(`{"host":"localhost&name"}`))), 403)
	want(t, s.do(srcA, get("/tools/check?host=192.0.2.1%26name")), 403)
	if ev, ok := s.event(RuleAddressChain); !ok || ev.Action != cases.Reject {
		t.Fatalf("cmdi.address-chain = %+v, %v", ev, ok)
	}
	want(t, s.do(srcB, post("/search", form, []byte("q=name%27%7C%7Cfn%282%29%7C%7C%27"))), 403)
	want(t, s.do(srcB, post("/search", "application/json", []byte(`{"q":"name' /**/ && fn(2)"}`))), 403)
	want(t, s.do(srcB, get("/search?q=name%27%7C%7C%27")), 403)
	// Pentest SQLi bypass variants: stacked ';SELECT 1-- and boolean blind ' AND <col>=1--
	want(t, s.do(srcB, post("/rowhouse/login", form, []byte("username=admin%27%3BSELECT+1--&password=x"))), 403)
	want(t, s.do(srcB, post("/rowhouse/login", form, []byte("username=admin%27+AND+zzzz%3D1--&password=x"))), 403)
	want(t, s.do(srcB, post("/rowhouse/login", form, []byte("username=admin%27+AND+sleep%3D1--&password=x"))), 403)
	want(t, s.do(srcB, post("/rowhouse/login", form, []byte("username=admin%27+OR+x%3Ex--&password=x"))), 403)
	if ev, ok := s.event(RuleQuoteOperator); !ok || ev.Action != cases.Reject {
		t.Fatalf("sqli.quote-operator = %+v, %v", ev, ok)
	}
	if n := len(s.web.got()); n != 0 {
		t.Fatalf("%d requests reached the web server", n)
	}
	for _, body := range []string{
		"host=192.0.2.1",
		"host=192.0.2.1%3B192.0.2.2",
		"host=host.example",
		"title=Tom+%26+Jerry&dept=R%26D",
		"next=page.example%26tab%3D2",
		"code=a%3D%3D%27x%27%7C%7Cb%3D%3D%27y%27",
		"note=don%27t+stop",
		"note=O%27Brien+and+Smith",
		"note=don%27t+and+x%3D1",
		"note=%27quoted%27+and+x%3D1",
	} {
		want(t, s.do(srcC, post("/form", form, []byte(body))), 200)
	}
}

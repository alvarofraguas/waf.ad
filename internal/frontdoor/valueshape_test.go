package frontdoor

import (
	"testing"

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
		"short name in the path":  get("/files/REPORT~1.DOC"),
		"short name in the query": get("/download?file=report~1.doc"),
		"encoded twice":           get("/download?file=report%257E1.doc"),
		"short name in a form":    post("/download", form, []byte("file=REPORT~1.DOC")),
		"short name in JSON":      post("/download", "application/json", []byte(`{"file":"docs/REPORT~1.DOC"}`)),
		"entity in an XML body":   post("/import", "text/xml", []byte(entity)),
		"entity in a form value":  post("/import", form, []byte("xml=%3C!ENTITY+x+SYSTEM+%22note.txt%22%3E")),
		"entity in a part":        post("/import", "multipart/form-data; boundary=b", []byte("--b\r\nContent-Disposition: form-data; name=\"xml\"\r\n\r\n"+entity+"\r\n--b--\r\n")),
		"entity in UTF-16":        post("/import", "text/xml; charset=utf-16le", utf16le(entity)),
		"entity in the query":     get("/import?xml=%3C!ENTITY%20x%20PUBLIC%20%22i%22%20%22note.txt%22%3E"),
	} {
		if r := s.do(srcA, req); r.Status != 403 {
			t.Errorf("%s: status %d", name, r.Status)
		}
	}
	if n := len(s.web.got()); n != 0 {
		t.Fatalf("%d requests reached the web server", n)
	}
	want(t, s.do(srcA, get("/download?file=report.doc&v=pkg~1.2.3")), 200)
	want(t, s.do(srcA, post("/import", "text/xml", []byte(`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "a value">]><r>&x;</r>`))), 200)

	alert := newSite(t, func(p *pack.Pack) {
		p.Site.Arming[RuleShortName] = cases.AlertOnly
	})
	want(t, alert.do(srcA, get("/download?file=report~1.doc")), 200)
}

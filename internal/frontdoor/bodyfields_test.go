package frontdoor

import (
	"bytes"
	"testing"
	"unicode/utf16"

	"web-edge-agent/internal/pack"
)

// utf16le is s in UTF-16, little end first, with no byte order mark.
func utf16le(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// Review S-09: the body is split by its media type, read as the web server
// reads it, not by a word somewhere in the Content-Type value.
func TestBodyMediaTypeIsParsed(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["forbidden-fields:/profile"] = []string{"is_admin"}
	})
	for _, ct := range []string{
		"application/x-www-form-urlencoded; x=json",
		"application/x-www-form-urlencoded;charset=utf-8;note=application/json",
		"Application/X-WWW-Form-Urlencoded",
	} {
		want(t, s.do(srcA, post("/profile", ct, []byte("display=fixture&is_admin=1"))), 403)
	}
	for _, ct := range []string{"application/json", "application/vnd.api+json; charset=utf-8", "text/json"} {
		want(t, s.do(srcA, post("/profile", ct, []byte(`{"display":"fixture","is_admin":true}`))), 403)
	}
	if n := len(s.web.got()); n != 0 {
		t.Fatalf("%d requests with a forbidden field reached the web server", n)
	}
	want(t, s.do(srcA, post("/profile", "application/x-www-form-urlencoded; x=json", []byte("display=fixture"))), 200)
}

func TestMediaType(t *testing.T) {
	for ct, wantMT := range map[string]string{
		"":                                    "",
		"application/json":                    "application/json",
		" Application/JSON ; charset=utf-8":   "application/json",
		"application/x-www-form-urlencoded;":  "application/x-www-form-urlencoded",
		"text/plain; x=json":                  "text/plain",
		`multipart/form-data; boundary="a;b"`: "multipart/form-data",
	} {
		if got := mediaType(ct); got != wantMT {
			t.Errorf("mediaType(%q) = %q, want %q", ct, got, wantMT)
		}
	}
}

// Review S-09: ASP.NET reads field names without regard to case, and PHP
// turns spaces and dots in a name into "_" and reads "name[]" as "name".
func TestFieldNamesMatchedAsTheWebServerReadsThem(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["forbidden-fields:/profile"] = []string{"is_admin"}
	})
	form := "application/x-www-form-urlencoded"
	for _, body := range []string{
		"IS_ADMIN=1", "Is_Admin=1", "is.admin=1", "is+admin=1", "is%20admin=1", "is_admin[]=1",
		"is_admin[x]=1", "+is_admin=1", "is[admin=1",
	} {
		want(t, s.do(srcA, post("/profile", form, []byte("display=fixture&"+body))), 403)
	}
	want(t, s.do(srcA, post("/profile", "application/json", []byte(`{"IsAdmin":0,"IS_ADMIN":1}`))), 403)
	want(t, s.do(srcA, post("/profile?Is.Admin=1", form, []byte("display=fixture"))), 403)
	want(t, s.do(srcA, post("/profile", form, []byte("display=fixture&is_administrator=1"))), 200)

	fields := []Field{{Name: "UserName", Value: []byte("alice")}}
	if got := fieldValue(fields, []string{"username"}); got != "alice" {
		t.Fatalf("account from a field named in another case = %q", got)
	}
	if got := fieldValue([]Field{{Name: "user.name", Value: []byte("bob")}}, []string{"user_name"}); got != "bob" {
		t.Fatalf("account from a PHP-folded name = %q", got)
	}
}

// Review S-09: IIS and ASP.NET decode %uXXXX in form data.
func TestPercentUInBodyIsDecoded(t *testing.T) {
	s := newSite(t, nil)
	form := "application/x-www-form-urlencoded"
	for _, body := range []string{
		"a=fixture%u0020marker%u0020%u003cbody%u003e",
		"a=%U0066ixture marker <body>",
		"a=fixture%25u0020marker <body>", // %u after one decoding
	} {
		want(t, s.do(srcA, post("/form", form, []byte(body))), 403)
	}
	got, _ := percentDecode(nil, []byte("%u0041%uD83D%u12%u12345%uzz"), false, true)
	if string(got) != "A�%u12ሴ5%uzz" {
		t.Fatalf("percentDecode = %q", got)
	}
	// An escape cut by a window edge is carried to the next window.
	for cut := 0; cut <= 6; cut++ {
		src := []byte("%u0041")
		out, n := percentDecode(nil, src[:cut], false, false)
		out, _ = percentDecode(out, append(src[n:cut:cut], src[cut:]...), false, true)
		if string(out) != "A" {
			t.Fatalf("cut at %d: %q", cut, out)
		}
	}
}

// Review S-09: a body in a character set whose text is not ASCII-compatible
// is read in that set, or refused when the front door cannot read it.
func TestBodyCharset(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["forbidden-fields:/profile"] = []string{"is_admin"}
	})
	// UTF-16 hides the pattern from a byte match; it is read decoded.
	for _, ct := range []string{"text/plain; charset=utf-16", "text/plain; charset=UTF-16LE", "text/plain; charset=unicode"} {
		want(t, s.do(srcA, post("/form", ct, utf16le("a=fixture marker <body>"))), 403)
	}
	be := []byte{0xFE, 0xFF}
	for _, u := range utf16.Encode([]rune("a=fixture marker <body>")) {
		be = append(be, byte(u>>8), byte(u))
	}
	want(t, s.do(srcA, post("/form", "text/plain; charset=utf-16", be)), 403)
	want(t, s.do(srcA, post("/profile", "application/x-www-form-urlencoded; charset=utf-16", utf16le("is_admin=1"))), 403)
	if n := len(s.web.got()); n != 0 {
		t.Fatalf("%d UTF-16 bodies with a pattern reached the web server", n)
	}
	// A benign UTF-16 body is forwarded as it was sent.
	benign := utf16le("a=benign fixture text")
	want(t, s.do(srcA, post("/form", "application/x-www-form-urlencoded; charset=utf-16", benign)), 200)
	if got := s.web.got(); len(got) != 1 || !bytes.Equal(got[0].Body, benign) {
		t.Fatal("a UTF-16 body was not forwarded as sent")
	}
	// A set the front door does not read (EBCDIC, UTF-7) is refused.
	for _, cs := range []string{"ibm037", "IBM500", "utf-7", "cp875", "x-unknown"} {
		r := s.do(srcA, post("/form", "application/x-www-form-urlencoded; charset="+cs, []byte("a=1")))
		want(t, r, 415)
	}
	if _, ok := s.event(RuleCharset); !ok {
		t.Fatal("no request.charset event")
	}
	// ASCII-compatible sets and no body at all pass.
	for _, cs := range []string{"utf-8", "ISO-8859-1", "windows-1252", "us-ascii", "Shift_JIS", "\"utf-8\""} {
		want(t, s.do(srcA, post("/form", "application/x-www-form-urlencoded; charset="+cs, []byte("a=1"))), 200)
	}
	want(t, s.do(srcA, get("/page", "Content-Type: text/plain; charset=ibm037")), 200)
	// A UTF-16 body too large to hold cannot be read: refused.
	large := utf16le(string(bytes.Repeat([]byte("benign "), 10000)))
	want(t, s.do(srcA, post("/form", "text/plain; charset=utf-16", large)), 415)
}

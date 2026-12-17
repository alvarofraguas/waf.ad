package operator

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"testing/iotest"

	"web-edge-agent/internal/frontdoor"
)

// Each edge-fix request in its one spelling, applied once and answered.
func TestEdgeFixRequests(t *testing.T) {
	for _, c := range []struct {
		verb             Verb
		kind, arg, value string
		line             string
	}{
		{DenyPath, frontdoor.FixDenyPath, "/Admin/Tools/*", "", "deny-path /admin/tools/*\n"},
		{RemoveDenyPath, frontdoor.FixDenyPath, "/admin/tools/*", "", "remove-deny-path /admin/tools/*\n"},
		{StripHeader, frontdoor.FixStripHeader, "X-Powered-By", "", "strip-header x-powered-by\n"},
		{RemoveStripHeader, frontdoor.FixStripHeader, "x-powered-by", "", "remove-strip-header x-powered-by\n"},
		{AddHeader, frontdoor.FixAddHeader, "x-frame-options", "DENY", "add-header X-Frame-Options DENY\n"},
		{AddHeader, frontdoor.FixAddHeader, "X-Content-Type-Options", "nosniff", "add-header X-Content-Type-Options nosniff\n"},
		{AddHeader, frontdoor.FixAddHeader, "Referrer-Policy", "no-referrer", "add-header Referrer-Policy no-referrer\n"},
		{AddHeader, frontdoor.FixAddHeader, "Strict-Transport-Security", "max-age=31536000; includeSubDomains",
			"add-header Strict-Transport-Security max-age=31536000; includeSubDomains\n"},
		{AddHeader, frontdoor.FixAddHeader, "Content-Security-Policy", "frame-ancestors 'none'",
			"add-header Content-Security-Policy frame-ancestors 'none'\n"},
		{RemoveAddHeader, frontdoor.FixAddHeader, "content-security-policy", "", "remove-add-header Content-Security-Policy\n"},
	} {
		req, err := EncodeFix(c.verb, c.kind, c.arg, c.value)
		if err != nil || string(req) != c.line || len(req) > MaxFixRequest {
			t.Fatalf("%s: encoded %q, %v", c.verb, req, err)
		}
		var got []Request
		// The request arrives a byte at a time.
		cn := &conn{Reader: iotest.OneByteReader(bytes.NewReader(req))}
		r, ok := ServeAny(cn, func(r *Request) ([]frontdoor.EdgeFix, bool) {
			got = append(got, *r)
			return nil, true
		})
		if !ok || len(got) != 1 || got[0].Verb != r.Verb || got[0].Fix != r.Fix || got[0].Source != r.Source || r.Verb != c.verb || r.Fix.Kind != c.kind || r.Source.IsValid() || cn.out.String() != Reply {
			t.Fatalf("%s: applied %v, %+v, answered %q", c.verb, ok, got, cn.out.String())
		}
		if r.Verb.Removes() != strings.HasPrefix(string(c.verb), "remove-") {
			t.Fatalf("%s: Removes() = %v", c.verb, r.Verb.Removes())
		}
		// A request that was not applied is not answered.
		cn = &conn{Reader: bytes.NewReader(req)}
		if _, ok := ServeAny(cn, func(*Request) ([]frontdoor.EdgeFix, bool) { return nil, false }); ok || cn.out.Len() != 0 {
			t.Fatalf("%s: a request that was not applied was answered %q", c.verb, cn.out.String())
		}
	}
	// The longest template fits.
	long := "/" + strings.Repeat("a", frontdoor.MaxFixTemplate-1)
	if req, err := EncodeFix(RemoveDenyPath, frontdoor.FixDenyPath, long, ""); err != nil || len(req) > MaxFixRequest {
		t.Fatalf("the longest template does not fit: %d bytes, %v", len(req), err)
	}
	// A verb does not carry another kind of fix.
	if _, err := EncodeFix(DenyPath, frontdoor.FixStripHeader, "server", ""); err == nil {
		t.Fatal("a verb was encoded with another kind")
	}
	if _, err := EncodeFix(List, "", "", ""); err == nil {
		t.Fatal("list was encoded as a fix")
	}
}

// The address requests still pass through the same entry, under their own
// bound.
func TestAnyTakesAddressRequests(t *testing.T) {
	src := netip.MustParseAddr("203.0.113.9")
	for _, v := range []Verb{Unblock, Refuse, Admit} {
		req, err := EncodeAny(Request{Verb: v, Source: src})
		if err != nil || string(req) != string(v)+" 203.0.113.9\n" {
			t.Fatalf("%s: %q, %v", v, req, err)
		}
		cn := &conn{Reader: bytes.NewReader(req)}
		r, ok := ServeAny(cn, func(*Request) ([]frontdoor.EdgeFix, bool) { return nil, true })
		if !ok || r.Verb != v || r.Source != src || r.Fix != (frontdoor.EdgeFix{}) || cn.out.String() != Reply {
			t.Fatalf("%s: %+v, %v, answered %q", v, r, ok, cn.out.String())
		}
	}
	padded := "unblock 203.0.113.9" + strings.Repeat(" ", MaxRequest) + "\n"
	if _, err := DecodeAny([]byte(padded)); err == nil {
		t.Fatal("an address request over its own bound was accepted")
	}
}

// Everything that is not exactly a request of the list is dropped: nothing
// is applied and nothing is answered.
func TestOtherEdgeFixRequestsAreDropped(t *testing.T) {
	for name, req := range map[string]string{
		"empty":                    "",
		"newline only":             "\n",
		"no newline":               "deny-path /admin",
		"another verb":             "allow-path /admin\n",
		"reload":                   "reload\n",
		"list with an argument":    "list all\n",
		"list, trailing space":     "list \n",
		"upper case verb":          "DENY-PATH /admin\n",
		"no template":              "deny-path \n",
		"the whole site":           "deny-path /*\n",
		"the root":                 "deny-path /\n",
		"a relative path":          "deny-path admin\n",
		"another spelling":         "deny-path /Admin\n",
		"a trailing slash":         "deny-path /admin/\n",
		"two templates":            "deny-path /admin /backup\n",
		"two spaces":               "deny-path  /admin\n",
		"carriage return":          "deny-path /admin\r\n",
		"second request":           "deny-path /admin\ndeny-path /backup\n",
		"trailing bytes":           "deny-path /admin\nx",
		"a NUL":                    "deny-path /admin\x00\n",
		"a tab":                    "deny-path /ad\tmin\n",
		"oversize template":        "deny-path /" + strings.Repeat("a", MaxFixRequest) + "\n",
		"oversize, no line":        strings.Repeat("d", 4*MaxFixRequest),
		"a framing header":         "strip-header content-length\n",
		"the content type":         "strip-header content-type\n",
		"the session cookie":       "strip-header set-cookie\n",
		"header, another spelling": "strip-header Server\n",
		"header with a value":      "strip-header server nginx\n",
		"header with a colon":      "strip-header server:\n",
		"a header off the list":    "add-header X-Custom yes\n",
		"a cookie":                 "add-header Set-Cookie session=fixture\n",
		"a redirect":               "add-header Location https://other.example/\n",
		"a value off the list":     "add-header X-Frame-Options ALLOWALL\n",
		"a second header":          "add-header X-Frame-Options DENY\r\nX-Injected: 1\n",
		"an open policy":           "add-header Content-Security-Policy default-src *\n",
		"a policy with a tail":     "add-header Content-Security-Policy frame-ancestors 'none'; script-src *\n",
		"hsts switched off":        "add-header Strict-Transport-Security max-age=0\n",
		"hsts preload":             "add-header Strict-Transport-Security max-age=31536000; preload\n",
		"hsts, leading zeros":      "add-header Strict-Transport-Security max-age=0086400\n",
		"add, no value":            "add-header X-Frame-Options\n",
		"add, lower-case name":     "add-header x-frame-options DENY\n",
		"removal with a value":     "remove-add-header X-Frame-Options DENY\n",
		"removal off the list":     "remove-add-header Set-Cookie\n",
		"json":                     `{"deny-path":"/admin"}` + "\n",
		"a command":                "deny-path /admin;reboot now\n",
	} {
		called := 0
		c := &conn{Reader: strings.NewReader(req)}
		if _, ok := ServeAny(c, func(*Request) ([]frontdoor.EdgeFix, bool) { called++; return nil, true }); ok || called != 0 || c.out.Len() != 0 {
			t.Errorf("%s: applied %v, called %d times, answered %q", name, ok, called, c.out.String())
		}
	}
}

func TestReadAnyIsBounded(t *testing.T) {
	r := &counting{r: strings.NewReader(strings.Repeat("a", 1<<20))}
	if _, err := ReadAny(r); err == nil {
		t.Fatal("an endless request was accepted")
	}
	if r.n > MaxFixRequest {
		t.Fatalf("%d bytes were read, the limit is %d", r.n, MaxFixRequest)
	}
}

// entry is an in-memory front door end of the entry for the Ask functions.
type entry struct {
	fixes []frontdoor.EdgeFix
	in    bytes.Buffer
	out   bytes.Buffer
	done  bool
}

func (e *entry) Write(p []byte) (int, error) { return e.in.Write(p) }

func (e *entry) Read(p []byte) (int, error) {
	if !e.done {
		e.done = true
		c := &conn{Reader: bytes.NewReader(e.in.Bytes())}
		ServeAny(c, func(*Request) ([]frontdoor.EdgeFix, bool) { return e.fixes, true })
		e.out = c.out
	}
	// Answer a few bytes at a time.
	if len(p) > 7 {
		p = p[:7]
	}
	return e.out.Read(p)
}

func TestAskFixAndList(t *testing.T) {
	e := &entry{}
	if err := AskFix(e, DenyPath, frontdoor.FixDenyPath, "/Admin", ""); err != nil || e.in.String() != "deny-path /admin\n" {
		t.Fatalf("sent %q, %v", e.in.String(), err)
	}
	if err := AskFix(&entry{}, AddHeader, frontdoor.FixAddHeader, "X-Custom", "yes"); err == nil {
		t.Fatal("a fix off the list was sent")
	}
	silent := &conn{Reader: strings.NewReader("")}
	if err := AskFix(silent, StripHeader, frontdoor.FixStripHeader, "server", ""); err == nil {
		t.Fatal("silence was taken for an answer")
	}

	var all []frontdoor.EdgeFix
	for i := 0; i < frontdoor.MaxEdgeFixes-2; i++ {
		f, err := frontdoor.NewEdgeFix(frontdoor.FixDenyPath, fmt.Sprintf("/%s/%d", strings.Repeat("d", 200), i), "")
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, f)
	}
	hsts, _ := frontdoor.NewEdgeFix(frontdoor.FixAddHeader, "Strict-Transport-Security", "max-age=600; includeSubDomains")
	strip, _ := frontdoor.NewEdgeFix(frontdoor.FixStripHeader, "Server", "")
	all = append(all, hsts, strip)
	for _, fixes := range [][]frontdoor.EdgeFix{nil, all[:1], all} {
		got, err := AskList(&entry{fixes: fixes})
		if err != nil || fmt.Sprint(got) != fmt.Sprint(fixes) {
			t.Fatalf("list of %d: got %d, %v", len(fixes), len(got), err)
		}
	}
	// An answer that is not a list of fixes is not taken for one.
	for name, answer := range map[string]string{
		"nothing":         "",
		"no end":          "deny-path /admin\n",
		"a removal":       "remove-deny-path /admin\nok\n",
		"not a fix":       "unblock 203.0.113.9\nok\n",
		"off the list":    "add-header Set-Cookie a=b\nok\n",
		"endless":         strings.Repeat("deny-path /admin\n", MaxListReply),
		"over the number": strings.Repeat("deny-path /admin\n", frontdoor.MaxEdgeFixes+1) + "ok\n",
	} {
		c := &conn{Reader: strings.NewReader(answer)}
		if got, err := AskList(c); err == nil {
			t.Errorf("%s: taken for a list of %d", name, len(got))
		}
	}
}

// FuzzDecodeAny: whatever arrives, a request that is accepted is one of the
// list, and writing it again gives the same bytes.
func FuzzDecodeAny(f *testing.F) {
	for _, seed := range []string{
		"unblock 203.0.113.9\n", "refuse 2001:db8::1\n", "admit 203.0.113.9\n", "list\n",
		"deny-path /admin/*\n", "remove-deny-path /files/{name}\n", "strip-header server\n",
		"remove-strip-header x-powered-by\n", "add-header X-Frame-Options DENY\n",
		"add-header Strict-Transport-Security max-age=31536000; includeSubDomains\n",
		"add-header Content-Security-Policy frame-ancestors 'self'\n", "remove-add-header Referrer-Policy\n",
		"add-header X-Frame-Options DENY\r\nSet-Cookie: a=b\n", "deny-path /*\n", "", "\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		r, err := DecodeAny(line)
		if err != nil {
			if r.Verb != "" || r.Source.IsValid() || r.Fix != (frontdoor.EdgeFix{}) {
				t.Fatalf("a dropped request left %+v", r)
			}
			return
		}
		if len(line) > MaxFixRequest || bytes.ContainsAny(line[:len(line)-1], "\r\n\x00") {
			t.Fatalf("accepted %q", line)
		}
		again, err := EncodeAny(r)
		if err != nil || !bytes.Equal(again, line) {
			t.Fatalf("%q decoded to %+v, which encodes to %q, %v", line, r, again, err)
		}
		if r.Fix.Kind == frontdoor.FixAddHeader && !r.Verb.Removes() {
			if _, err := frontdoor.NewEdgeFix(r.Fix.Kind, r.Fix.Arg, r.Fix.Value); err != nil {
				t.Fatalf("accepted a header off the list: %+v", r.Fix)
			}
		}
	})
}

// The miss-path request: a rule family and a path template, in one spelling.
func TestMissPathRequest(t *testing.T) {
	req, err := EncodeMissPath("cmdi", "/Reach.php")
	if err != nil || string(req) != "miss-path cmdi /reach.php\n" {
		t.Fatalf("encoded %q, %v", req, err)
	}
	var got []Request
	cn := &conn{Reader: iotest.OneByteReader(bytes.NewReader(req))}
	r, ok := ServeAny(cn, func(r *Request) ([]frontdoor.EdgeFix, bool) {
		got = append(got, *r)
		return nil, true
	})
	if !ok || len(got) != 1 || r.Verb != MissPath || r.Family != "cmdi" || r.Fix.Kind != frontdoor.FixDenyPath || r.Fix.Arg != "/reach.php" || cn.out.String() != Reply {
		t.Fatalf("applied %v, %+v, answered %q", ok, got, cn.out.String())
	}
	if again, err := EncodeAny(r); err != nil || !bytes.Equal(again, req) {
		t.Fatalf("EncodeAny wrote %q, %v", again, err)
	}
	if err := AskMissPath(&conn{Reader: bytes.NewReader([]byte(Reply))}, "cmdi", "/reach.php"); err != nil {
		t.Fatal(err)
	}
	if err := AskMissPath(&conn{Reader: bytes.NewReader(nil)}, "cmdi", "/reach.php"); err == nil {
		t.Fatal("no answer was taken as applied")
	}
	// The longest request fits.
	long := "/" + strings.Repeat("a", frontdoor.MaxFixTemplate-1)
	if req, err := EncodeMissPath(strings.Repeat("f", 32), long); err != nil || len(req) > MaxFixRequest {
		t.Fatalf("the longest request does not fit: %d bytes, %v", len(req), err)
	}
	for _, bad := range []string{
		"miss-path cmdi\n", "miss-path  /reach.php\n", "miss-path Cmdi /reach.php\n", "miss-path cmdi.x /reach.php\n",
		"miss-path cmdi /Reach.php\n", "miss-path cmdi reach.php\n", "miss-path cmdi /reach.php extra\n",
		"miss-path " + strings.Repeat("f", 33) + " /reach.php\n", "miss-path cmdi /reach.php",
	} {
		if r, err := DecodeAny([]byte(bad)); err == nil {
			t.Errorf("%q was read as %+v", bad, r)
		}
	}
	if _, err := EncodeMissPath("", "/reach.php"); err == nil {
		t.Fatal("a request with no family was encoded")
	}
}

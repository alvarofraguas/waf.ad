package frontdoor

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

func TestParserRefusals(t *testing.T) {
	host := "Host: www.fixture.example\r\n"
	cases := []struct {
		name, raw string
		status    int // 0 = accepted
	}{
		{"plain", "GET / HTTP/1.1\r\n" + host + "\r\n", 0},
		{"leading empty line", "\r\nGET / HTTP/1.1\r\n" + host + "\r\n", 0},
		{"host with port", "GET / HTTP/1.1\r\nHost: WWW.fixture.example:8443\r\n\r\n", 0},
		{"absolute form", "GET http://www.fixture.example/a?b=1 HTTP/1.1\r\n" + host + "\r\n", 0},
		{"options star", "OPTIONS * HTTP/1.1\r\n" + host + "\r\n", 0},
		{"chunked any case", "POST / HTTP/1.1\r\n" + host + "Transfer-Encoding: Chunked\r\n\r\n0\r\n\r\n", 0},
		{"length zero", "POST / HTTP/1.1\r\n" + host + "Content-Length: 0\r\n\r\n", 0},
		{"two lengths, equal", "POST / HTTP/1.1\r\n" + host + "Content-Length: 1\r\nContent-Length: 1\r\n\r\na", 400},
		{"length list", "POST / HTTP/1.1\r\n" + host + "Content-Length: 1, 1\r\n\r\na", 400},
		{"signed length", "POST / HTTP/1.1\r\n" + host + "Content-Length: +1\r\n\r\na", 400},
		{"empty length", "POST / HTTP/1.1\r\n" + host + "Content-Length:\r\n\r\n", 400},
		{"length and chunked", "POST / HTTP/1.1\r\n" + host + "Transfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\na", 400},
		{"two codings", "POST / HTTP/1.1\r\n" + host + "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400},
		{"coding identity", "POST / HTTP/1.1\r\n" + host + "Transfer-Encoding: identity\r\n\r\n", 400},
		{"coding with tab", "POST / HTTP/1.1\r\n" + host + "Transfer-Encoding: \tchunked\v\r\n\r\n0\r\n\r\n", 400},
		{"chunked on 1.0", "POST / HTTP/1.0\r\n" + host + "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400},
		{"space before colon", "POST / HTTP/1.1\r\n" + host + "Content-Length : 1\r\n\r\na", 400},
		{"folded header", "GET / HTTP/1.1\r\n" + host + "X-A: 1\r\n 2\r\n\r\n", 400},
		{"bare line feed", "GET / HTTP/1.1\n" + host + "\r\n", 400},
		{"bare carriage return", "GET / HTTP/1.1\r\n" + host + "X-A: a\rb\r\n\r\n", 400},
		{"null in value", "GET / HTTP/1.1\r\n" + host + "X-A: a\x00b\r\n\r\n", 400},
		{"no host", "GET / HTTP/1.1\r\n\r\n", 400},
		{"two hosts", "GET / HTTP/1.1\r\n" + host + host + "\r\n", 400},
		{"another site", "GET / HTTP/1.1\r\nHost: other.example\r\n\r\n", 421},
		{"host suffix", "GET / HTTP/1.1\r\nHost: www.fixture.example.other.example\r\n\r\n", 421},
		{"host with user", "GET / HTTP/1.1\r\nHost: www.fixture.example@other.example\r\n\r\n", 400},
		{"target and host disagree", "GET http://other.example/ HTTP/1.1\r\n" + host + "\r\n", 400},
		{"space in target", "GET /a b HTTP/1.1\r\n" + host + "\r\n", 400},
		{"control in target", "GET /a\x01 HTTP/1.1\r\n" + host + "\r\n", 400},
		{"fragment", "GET /a#b HTTP/1.1\r\n" + host + "\r\n", 400},
		{"authority form", "CONNECT www.fixture.example:443 HTTP/1.1\r\n" + host + "\r\n", 405},
		{"relative target", "GET a/b HTTP/1.1\r\n" + host + "\r\n", 400},
		{"http 2 preface", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 505},
		{"http 0.9", "GET /\r\n", 400},
		{"bad method", "G(T / HTTP/1.1\r\n" + host + "\r\n", 400},
		{"encoded line feed in path", "GET /a%0Ab HTTP/1.1\r\n" + host + "\r\n", 400},
		{"twice encoded return in query", "GET /?a=%250D HTTP/1.1\r\n" + host + "\r\n", 400},
		{"encoded line feed in header", "GET / HTTP/1.1\r\n" + host + "Cookie: a=%0a\r\n\r\n", 400},
		{"body over maximum", "POST / HTTP/1.1\r\n" + host + "Content-Length: 65537\r\n\r\n", 413},
		{"line too long", "GET /" + strings.Repeat("a", readBufferSize) + " HTTP/1.1\r\n" + host + "\r\n", 431},
		{"head too large", "GET / HTTP/1.1\r\n" + host + strings.Repeat("X-A: "+strings.Repeat("a", 8000)+"\r\n", 9) + "\r\n", 431},
		{"too many fields", "GET / HTTP/1.1\r\n" + host + strings.Repeat("X-A: 1\r\n", maxHeaders) + "\r\n", 431},
		{"websocket with body", "GET /s HTTP/1.1\r\n" + host + "Upgrade: websocket\r\nConnection: upgrade\r\nContent-Length: 1\r\n\r\na", 400},
		{"unknown expectation", "POST / HTTP/1.1\r\n" + host + "Expect: 200-ok\r\nContent-Length: 0\r\n\r\n", 417},
	}
	for _, c := range cases {
		_, _, err := parseAll([]byte(c.raw))
		var rej *RejectError
		switch {
		case c.status == 0 && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.status != 0 && !errors.As(err, &rej):
			t.Errorf("%s: err = %v, want a refusal with %d", c.name, err, c.status)
		case c.status != 0 && rej.Status != c.status:
			t.Errorf("%s: status %d (%s), want %d", c.name, rej.Status, rej.Reason, c.status)
		}
	}

	// A cut-off head is a broken connection, not a request.
	for _, raw := range []string{"GET / HT", "GET / HTTP/1.1\r\n" + host, "POST / HTTP/1.1\r\n" + host + "Content-Length: 5\r\n\r\nab"} {
		if _, _, err := parseAll([]byte(raw)); err != io.ErrUnexpectedEOF {
			t.Errorf("%q: err = %v", raw, err)
		}
	}
	if _, _, err := parseAll(nil); err != io.EOF {
		t.Errorf("empty connection: err = %v", err)
	}

	// Chunk framing.
	for raw, ok := range map[string]bool{
		"3\r\nabc\r\n0\r\n\r\n":                 true,
		"3;ext=1\r\nabc\r\n0\r\nX-T: 1\r\n\r\n": true,
		"3\r\nabcd\r\n0\r\n\r\n":                false,
		"3\nabc\n0\n\n":                         false,
		"0x3\r\nabc\r\n0\r\n\r\n":               false,
		"-3\r\nabc\r\n0\r\n\r\n":                false,
		" 3\r\nabc\r\n0\r\n\r\n":                false,
		"\r\n0\r\n\r\n":                         false,
		"ffffffffffffffff\r\n":                  false,
	} {
		_, body, err := parseAll([]byte("POST / HTTP/1.1\r\n" + host + "Transfer-Encoding: chunked\r\n\r\n" + raw))
		if ok != (err == nil) || (ok && string(body) != "abc") {
			t.Errorf("chunks %q: body %q, err %v", raw, body, err)
		}
	}
}

func TestResponseParser(t *testing.T) {
	read := func(raw, method string) (*Response, string, error) {
		br := bufio.NewReader(strings.NewReader(raw))
		resp, err := ReadResponse(br, method)
		if err != nil {
			return nil, "", err
		}
		body, err := io.ReadAll(responseBody(br, resp))
		return resp, string(body), err
	}
	resp, body, err := read("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA", "GET")
	if err != nil || body != "ok" || resp.Close || resp.ContentLength != 2 {
		t.Fatalf("%+v %q %v", resp, body, err)
	}
	resp, body, err = read("HTTP/1.0 200 OK\nServer: old\n\nuntil close", "GET")
	if err != nil || body != "until close" || !resp.Close || resp.ContentLength != -1 {
		t.Fatalf("%+v %q %v", resp, body, err)
	}
	if resp, body, err = read("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", "HEAD"); err != nil || body != "" || !resp.NoBody {
		t.Fatalf("%+v %q %v", resp, body, err)
	}
	if resp, _, _ = read("HTTP/1.1 200\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", "GET"); resp == nil || !resp.Close {
		t.Fatalf("no reason phrase: %+v", resp)
	}
	for _, raw := range []string{
		"", "HTTP/2 200 OK\r\n\r\n", "HTTP/1.1 OK\r\n\r\n", "HTTP/1.1 20 OK\r\n\r\n", "HTTP/1.1 200 OK\r\nBad Header: 1\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", "HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", "HTTP/1.1 200 OK\r\nX: a\x00b\r\n\r\n", "HTTP/1.1 200 OK\r\nX: 1\r\n",
	} {
		if resp, _, err := read(raw, "GET"); err == nil {
			t.Errorf("%q: accepted as %+v", raw, resp)
		}
	}
}

func TestNormalizer(t *testing.T) {
	for in, want := range map[string]string{
		"a%20b":                  "a b",
		"a%2520b":                "a b",
		"a%252520b":              "a%20b", // twice, not until nothing is left
		"%zz%4":                  "%zz%4",
		"a+b":                    "a b",
		"%2B":                    "+",
		"%25%32%30":              " ",
		"fixture%2520marker":     "fixture marker",
		"%253Cbody%253E%00%2500": "<body>\x00\x00",
	} {
		if got := decodeTwice([]byte(in), true); string(got) != want {
			t.Errorf("decodeTwice(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		`a\u003cb\u003E`:   "a<b>",
		`\n\t\"\\\/`:       "\n\t\"\\/",
		`\ud83d\ude00`:     "\U0001F600",
		`\ud83dx`:          "\uFFFDx",
		`\u00zz\q\`:        `\u00zz\q\`,
		`plain "text"`:     `plain "text"`,
		`\u0066ixture`:     "fixture",
		`\ud83d\u0041tail`: "\uFFFDAtail",
	} {
		if got, _ := jsonUnescape(nil, []byte(in), true); string(got) != want {
			t.Errorf("jsonUnescape(%q) = %q, want %q", in, got, want)
		}
	}
	fields := func(list []Field) string {
		var b strings.Builder
		for _, f := range list {
			fmt.Fprintf(&b, "%s=%s|", f.Name, f.Value)
		}
		return b.String()
	}
	if got := fields(formFields([]byte("a=1&b=x%20y&&c&d=%2B+;e=="))); got != "a=1|b=x y|c=|d=+ |e==|" {
		t.Errorf("formFields: %s", got)
	}
	if got := fields(jsonFields([]byte(`{"user":"al\u0069ce","n":42,"deep":{"list":["x",true]},"empty":""}`))); got != "user=|user=alice|n=|n=42|deep=|list=|list=x|list=true|empty=|empty=|" {
		t.Errorf("jsonFields: %s", got)
	}
	multipart := "preamble\r\n--XX\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nline one\r\nline two\r\n" +
		"--XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nfile body\r\n--XX--\r\nepilogue"
	if got := fields(multipartFields([]byte(multipart), multipartBoundary(`multipart/form-data; boundary="XX"`))); got != "note=line one\r\nline two|file=file body|filename=a.txt|" {
		t.Errorf("multipartFields: %q", got)
	}
	for _, in := range []string{"Zml4dHVyZQ==", "Zml4dHVyZQ", " Zml4dHVyZQ= "} {
		if out, ok := decodeBase64([]byte(in)); !ok || string(out) != "fixture" {
			t.Errorf("decodeBase64(%q) = %q, %v", in, out, ok)
		}
	}
	if out, ok := decodeBase64([]byte("-_-_")); !ok || !bytes.Equal(out, []byte{0xfb, 0xff, 0xbf}) {
		t.Errorf("URL alphabet: %x %v", out, ok)
	}
	if _, ok := decodeBase64([]byte("not base64!")); ok {
		t.Error("decodeBase64 accepted text")
	}

	// A compressed body the front door can decode is inspected.
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	zw.Write(marker)
	zw.Close()
	if out, ok := inflate(zipped.Bytes(), "gzip", 1<<10); !ok || !bytes.Equal(out, marker) {
		t.Errorf("inflate = %q, %v", out, ok)
	}
	if out, ok := inflate(zipped.Bytes(), "gzip", 4); !ok || len(out) != 4 {
		t.Errorf("inflate past its limit: %q, %v", out, ok)
	}
	if _, ok := inflate(zipped.Bytes(), "br", 1<<10); ok {
		t.Error("inflate claimed an encoding it cannot decode")
	}
	s := newSite(t, nil)
	want(t, s.do(srcA, post("/form", "text/plain", zipped.Bytes(), "Content-Encoding: gzip")), 403)

	// Marked paths are matched on what the web server would serve.
	cfg, _ := FromPack(fixturePack(t))
	for path, marked := range map[string]bool{
		"/export": true, "/EXPORT": true, "//export/": true, "/a/../export": true, "/./export": true,
		"/%65xport": true, "/%2565xport": true, "/export;jsessionid=1": true, `\export`: true,
		"/export/file": false, "/exports": false, "/": false, "/a/export": false,
	} {
		if got := len(cfg.pathRules(candidatePaths(path))) > 0; got != marked {
			t.Errorf("path %q marked = %v, want %v", path, got, marked)
		}
	}
}

func TestMatcher(t *testing.T) {
	m := NewMatcher(fixturePack(t).Rule.Patterns)
	hit := func(raw string) string {
		req, _, err := parseAll([]byte(raw))
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		var ids []string
		for _, h := range m.MatchHead(req) {
			ids = append(ids, fmt.Sprintf("%s@%s/%v", h.ID, h.Where, h.Normalized))
		}
		return strings.Join(ids, " ")
	}
	host := " HTTP/1.1\r\nHost: www.fixture.example\r\n"
	for raw, want := range map[string]string{
		"GET /a" + host + "\r\n":                                                       "",
		"GET /x/fixture-marker-path/y" + host + "\r\n":                                 "fixture.path-marker@path/false",
		"GET /x/fixture%2Dmarker%252Dpath" + host + "\r\n":                             "fixture.path-marker@path/true",
		"GET /?q=fixture+marker%3Dquery" + host + "\r\n":                               "fixture.query-marker@query/true",
		"GET /?q=fixture%2520marker%253Dquery" + host + "\r\n":                         "fixture.query-marker@query/true",
		"GET /?fixture-marker-path" + host + "\r\n":                                    "", // a path pattern is not a query pattern
		"GET /a" + host + "user-agent: x fixture-marker-agent y\r\n\r\n":               "fixture.header-marker@header/false",
		"GET /a" + host + "X-Other: fixture-marker-agent\r\n\r\n":                      "", // only the header the pattern names
		"GET /fixture-marker-path" + host + "User-Agent: fixture-marker-agent\r\n\r\n": "fixture.path-marker@path/false fixture.header-marker@header/false",
	} {
		if got := hit(raw); got != want {
			t.Errorf("%q:\n got %q\nwant %q", raw, got, want)
		}
	}

	// Overlapping patterns, and patterns that are suffixes of others.
	a := newAutomaton([][]byte{[]byte("he"), []byte("she"), []byte("hers"), []byte("s"), nil})
	found := map[int32]int{}
	state := int32(0)
	for _, part := range []string{"us", "h", "ers"} {
		state = a.scan(state, []byte(part), func(i int32) { found[i]++ })
	}
	if fmt.Sprint(found) != "map[0:1 1:1 2:1 3:2]" {
		t.Fatalf("automaton hits = %v", found)
	}
}

func TestRing(t *testing.T) {
	mem := make([]byte, RingSize(4, 16))
	r, err := NewRing(mem, 4, 16)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1796547600, 5)
	for i := 0; i < 6; i++ {
		r.Put(&Record{Time: at, Source: mustAddr("2001:db8::1"), Method: "POST", Path: fmt.Sprintf("/p%d", i),
			Rule: "fixture.rule", Action: "reject", Account: "alice", Detail: "d", Count: 1, Capped: bytes.Repeat([]byte("c"), 40)})
	}
	recs := r.Records()
	if len(recs) != 4 || recs[0].Seq != 2 || recs[0].Path != "/p2" || recs[3].Path != "/p5" {
		t.Fatalf("records = %+v", recs)
	}
	got := recs[3]
	if !got.Time.Equal(at) || got.Source != mustAddr("2001:db8::1") || got.Method != "POST" || got.Rule != "fixture.rule" ||
		got.Action != "reject" || got.Account != "alice" || got.Detail != "d" || got.Count != 1 || string(got.Capped) != strings.Repeat("c", 16) {
		t.Fatalf("record = %+v", got)
	}
	// A result for a request the ring has already overwritten is dropped.
	if r.SetResult(0, 200, 0, nil) || !r.SetResult(5, 204, FlagStreamed, []byte("new")) {
		t.Fatal("SetResult wrote to the wrong slot")
	}
	if rec, _ := r.Get(5); rec.Status != 204 || rec.Flags != FlagStreamed || string(rec.Capped) != "new" {
		t.Fatalf("amended record = %+v", rec)
	}
	// A slot that is being written is not a record.
	le.PutUint64(r.slot(4), 2*(4+1)-1)
	if _, ok := r.Get(4); ok || len(r.Records()) != 3 {
		t.Fatal("a half-written slot was read as a record")
	}
	// A length the writer never wrote is refused, not sliced.
	le.PutUint16(r.slot(5)[8+recFixed:], 9999)
	if _, ok := r.Get(5); ok {
		t.Fatal("a corrupt field length was accepted")
	}

	// A restarted front door continues the same buffer; a new shape starts
	// a new one.
	again, err := NewRing(mem, 4, 16)
	if err != nil || again.Next() != 6 {
		t.Fatalf("next after restart = %d, %v", again.Next(), err)
	}
	if n := again.Put(&Record{Path: "/after"}); n != 6 {
		t.Fatalf("record number after restart = %d", n)
	}
	other, err := NewRing(mem, 2, 16)
	if err != nil || other.Next() != 0 || len(other.Records()) != 0 {
		t.Fatalf("a new shape kept old records: %v", err)
	}
	if _, err := NewRing(make([]byte, 10), 4, 16); err == nil {
		t.Fatal("a ring was laid out in memory that is too small")
	}
	if _, err := NewRing(nil, 0, 16); err == nil {
		t.Fatal("a ring with no slots was accepted")
	}

	// The agent reads the same bytes through a shared mapping.
	if runtime.GOOS == "windows" {
		return
	}
	path := filepath.Join(t.TempDir(), "ring")
	shared, unmap, err := MapShared(path, RingSize(4, 16))
	if err != nil {
		t.Fatal(err)
	}
	w, _ := NewRing(shared, 4, 16)
	w.Put(&Record{Path: "/shared", Method: "GET"})
	reader, unmapReader, err := MapShared(path, RingSize(4, 16))
	if err != nil {
		t.Fatal(err)
	}
	rr, _ := NewRing(reader, 4, 16)
	if recs := rr.Records(); len(recs) != 1 || recs[0].Path != "/shared" {
		t.Fatalf("records through the second mapping = %+v", recs)
	}
	unmapReader()
	unmap()
}

func TestHold(t *testing.T) {
	h := NewHold(100)
	if !h.Reserve(60) || h.Reserve(41) || !h.Reserve(40) || h.Reserve(1) || h.Reserve(-1) {
		t.Fatal("the hold budget did not hold")
	}
	h.Release(40)
	h.Release(1000)
	if h.Used() != 0 || !h.Reserve(100) {
		t.Fatalf("used = %d", h.Used())
	}
}

// Section 8: the patterns that are alert_only.
func TestLoginCounterPatterns(t *testing.T) {
	cfg, _ := FromPack(fixturePack(t))
	cfg.TrustedNetworks = mustPrefixes("198.51.100.0/24")
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	src := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}) }
	rules := func(events []AuthEvent) string {
		var out []string
		for _, e := range events {
			out = append(out, e.Rule)
		}
		return strings.Join(out, " ")
	}

	// Five or more sources failing the same account, 20 failures in 24 hours.
	a := NewAuth([]byte("fixture-table-key"))
	var seen string
	for i := 0; i < 20; i++ {
		now = now.Add(10 * time.Minute)
		seen += rules(a.Failure(cfg, "alice", src(i%5), now, true))
	}
	if seen != RuleLoginAccount {
		t.Fatalf("events = %q", seen)
	}
	if a.Blocked(cfg, src(0), now) {
		t.Fatal("four failures spread over hours refused a source")
	}
	// A login for that account then succeeds.
	if got := rules(a.Success(cfg, "Alice", src(9), now)); got != RuleLoginAfter+" "+RuleLoginNewSource {
		t.Fatalf("success events = %q", got)
	}
	// A correct password from a source that has already succeeded for that
	// account is not a case.
	if got := rules(a.Success(cfg, "alice", src(9), now.Add(29*24*time.Hour))); got != "" {
		t.Fatalf("known source raised %q", got)
	}
	if got := rules(a.Success(cfg, "alice", src(9), now.Add(60*24*time.Hour))); got != RuleLoginNewSource {
		t.Fatalf("after the known-source memory: %q", got)
	}
	if got := rules(a.Success(cfg, "alice", mustAddr("198.51.100.9"), now)); got != "" {
		t.Fatalf("trusted network raised %q", got)
	}

	// Twenty or more sources each under the per-source count, against ten
	// or more accounts, in one hour.
	a = NewAuth([]byte("fixture-table-key"))
	seen = ""
	for i := 0; i < 40; i++ {
		seen += rules(a.Failure(cfg, fmt.Sprintf("user%d", i%10), src(i%20), now.Add(time.Duration(i)*time.Minute), true))
	}
	if seen != RuleLoginSpray {
		t.Fatalf("events = %q", seen)
	}

	// Ten failures in five minutes, not ten failures ever.
	a = NewAuth([]byte("fixture-table-key"))
	for i := 0; i < 30; i++ {
		if ev := a.Failure(cfg, "", src(1), now.Add(time.Duration(i)*time.Minute), true); len(ev) != 0 {
			t.Fatalf("one failure a minute crossed the threshold: %+v", ev)
		}
	}
	// The trusted network is never refused, and an IPv6 source is counted
	// by its /64.
	for i := 0; i < 12; i++ {
		a.Failure(cfg, "", mustAddr("198.51.100.9"), now, true)
		a.Failure(cfg, "", netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i+1)), now, true)
	}
	if a.Blocked(cfg, mustAddr("198.51.100.9"), now) || !a.Blocked(cfg, mustAddr("2001:db8:1:2:ffff::1"), now) || a.Blocked(cfg, mustAddr("2001:db8:1:3::1"), now) {
		t.Fatal("trusted network or /64 counting is wrong")
	}
	// An operator button removes a reject_auth.
	a.Unblock(mustAddr("2001:db8:1:2::1"))
	if a.Blocked(cfg, mustAddr("2001:db8:1:2::7"), now) {
		t.Fatal("unblock left the source refused")
	}
	// When the operator arms alert_only instead, the source is reported
	// and not refused.
	for i := 0; i < 10; i++ {
		a.Failure(cfg, "", src(77), now, false)
	}
	if a.Blocked(cfg, src(77), now) {
		t.Fatal("an unarmed threshold refused a source")
	}
}

// A reset or account-creation path uses the same counters; a second step
// that does not arrive is alert_only.
func TestMarkedPathsAndSecondStep(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.PathMarks["/reset"] = []string{MarkReset}
		p.Site.PathMarks["/login/code"] = []string{MarkSecondStep}
		p.Site.Thresholds["second-step-seconds"] = 120
	})
	form := "application/x-www-form-urlencoded"
	for i := 0; i < 10; i++ {
		want(t, s.do(srcA, post("/reset", form, []byte("username=alice"))), 200)
	}
	want(t, s.do(srcA, post("/reset", form, []byte("username=alice"))), 429)
	want(t, s.do(srcA, loginRequest(t, "alice", "")), 429) // the same counters
	want(t, s.do(srcA, get("/reset")), 200)

	s.web.route("/login", loginSuccess(t, "sid-bob-1"))
	want(t, s.do(srcB, loginRequest(t, "bob", "")), 302)
	want(t, s.do(srcB, post("/login/code", form, []byte("code=000000"))), 200)
	s.advance(3 * time.Minute)
	s.srv.Tick()
	if s.count(RuleSecondStep) != 0 {
		t.Fatal("a second step that arrived was reported missing")
	}
	s.web.route("/login", loginSuccess(t, "sid-carol-1"))
	want(t, s.do(srcC, loginRequest(t, "carol", "")), 302)
	s.advance(time.Minute)
	s.srv.Tick()
	if s.count(RuleSecondStep) != 0 {
		t.Fatal("reported before the operator's window ran out")
	}
	s.advance(2 * time.Minute)
	s.srv.Tick()
	if ev, _ := s.event(RuleSecondStep); s.count(RuleSecondStep) != 1 || ev.Account != "carol" || ev.Source != mustAddr(srcC) {
		t.Fatalf("login.second-step = %+v", ev)
	}
}

// BenchmarkRequest measures one request through the front door to the
// fixture web server over in-memory pipes. It is a measurement, not a gate.
func BenchmarkRequest(b *testing.B) {
	for name, raw := range map[string][]byte{
		"get":       get("/index.html?a=1"),
		"post-64k":  post("/form", "text/plain", bytes.Repeat([]byte("benign fixture text. "), 3000)),
		"post-512k": post("/upload", "application/octet-stream", bytes.Repeat([]byte("0123456789abcdef"), 32<<10)),
	} {
		b.Run(name, func(b *testing.B) {
			s := newSite(b, func(p *pack.Pack) {
				p.Site.Thresholds["max-body-bytes"] = 1 << 20
				p.Site.Thresholds["new-connections-per-second"] = 1 << 20
			})
			c := s.connect(srcA)
			defer c.close()
			b.SetBytes(int64(len(raw)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if r := c.send(raw); r.Status != 200 {
					b.Fatalf("status %d, %v", r.Status, r.Err)
				}
			}
		})
	}
}

// A pattern for header "*" matches the value of every header, as sent and
// decoded; a named-header pattern still matches only its header.
func TestMatcherAnyHeader(t *testing.T) {
	m := NewMatcher([]pack.Pattern{
		{ID: "fixture.any-header", Where: "header", Header: pack.AnyHeader, Match: []byte("fixture-any-marker")},
		{ID: "fixture.ua-header", Where: "header", Header: "User-Agent", Match: []byte("fixture-ua-marker")},
	})
	host := "GET /a HTTP/1.1\r\nHost: www.fixture.example\r\n"
	for raw, want := range map[string]string{
		host + "\r\n": "",
		host + "X-Api-Version: x fixture-any-marker\r\n\r\n":              "fixture.any-header",
		host + "Referer: https://a/?fixture%2Dany%2Dmarker\r\n\r\n":       "fixture.any-header",
		host + "Cookie: s=FIXTURE-ANY-MARKER\r\n\r\n":                     "fixture.any-header",
		host + "X-Other: fixture-ua-marker\r\n\r\n":                       "",
		host + "User-Agent: fixture-ua-marker fixture-any-marker\r\n\r\n": "fixture.ua-header fixture.any-header",
	} {
		req, _, err := parseAll([]byte(raw))
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		var ids []string
		for _, h := range m.MatchHead(req) {
			ids = append(ids, h.ID)
		}
		if got := strings.Join(ids, " "); got != want {
			t.Errorf("%q: got %q want %q", raw, got, want)
		}
	}
}

// A "query-end" pattern matches at the end of the decoded query or of one
// form value, folded, and nowhere else. A "method" pattern matches the
// method exactly as sent.
func TestMatcherQueryEndAndMethod(t *testing.T) {
	m := NewMatcher([]pack.Pattern{
		{ID: "fixture.semi-mark-end", Where: "query-end", Match: []byte(";mk")},
		{ID: "fixture.trace-method", Where: "method", Match: []byte("TRACE")},
	})
	tail := " HTTP/1.1\r\nHost: www.fixture.example\r\n\r\n"
	for raw, want := range map[string]string{
		"GET /a?c=x;mk" + tail:        "fixture.semi-mark-end", // the whole query ends in it
		"GET /a?c=x%3Bmk&p=1" + tail:  "fixture.semi-mark-end", // one value ends in it
		"GET /a?c=x%253BMK" + tail:    "fixture.semi-mark-end", // decoded twice, folded
		"GET /a?c=x;mkb" + tail:       "",                      // the start of a longer word
		"GET /a?c=x%3Bmkb&p=1" + tail: "",
		"GET /a?c=x;mk&p=1" + tail:    "fixture.semi-mark-end", // a server that splits on "&" only sees "x;mk"
		"GET /a?c=x;mkb&p=1" + tail:   "",
		"GET /a;mk" + tail:            "", // the path is not the query
		"TRACE /a" + tail:             "fixture.trace-method",
		"GET /a?m=TRACE" + tail:       "",
		"OPTIONS /a?m=trace" + tail:   "",
	} {
		req, _, err := parseAll([]byte(raw))
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		var ids []string
		for _, h := range m.MatchHead(req) {
			ids = append(ids, h.ID)
		}
		if got := strings.Join(ids, " "); got != want {
			t.Errorf("%q: got %q want %q", raw, got, want)
		}
	}
}

func TestBodyScanEnds(t *testing.T) {
	m := NewMatcher([]pack.Pattern{{ID: "fixture.semi-mark-end", Where: "query-end", Match: []byte(";mk")}})
	for _, c := range []struct {
		body, ct, want string
	}{
		{"c=x;mk", "application/x-www-form-urlencoded", "fixture.semi-mark-end"},       // the whole body ends in it
		{"c=x;mk&p=1", "application/x-www-form-urlencoded", "fixture.semi-mark-end"},   // a value split on "&" alone
		{"c=x%3Bmk&p=1", "application/x-www-form-urlencoded", "fixture.semi-mark-end"}, // a decoded value
		{"c=x%253BMK", "application/x-www-form-urlencoded", "fixture.semi-mark-end"},   // decoded twice, folded
		{`{"c":"x;mk","p":1}`, "application/json", "fixture.semi-mark-end"},            // a JSON field
		{"c=x;mkb&p=1", "application/x-www-form-urlencoded", ""},
		{"c=name;mkdir", "application/x-www-form-urlencoded", ""},
		{`{"c":"x;mkb"}`, "application/json", ""},
	} {
		body := []byte(c.body)
		scan := m.NewBodyScan()
		scan.Write(body)
		scan.Finish()
		scan.Ends(body, bodyFields(body, c.ct))
		var ids []string
		for _, h := range scan.Hits() {
			ids = append(ids, h.ID+"@"+h.Where)
		}
		want := ""
		if c.want != "" {
			want = c.want + "@body"
		}
		if got := strings.Join(ids, " "); got != want {
			t.Errorf("%q: got %q want %q", c.body, got, want)
		}
	}
}

package frontdoor

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
	"web-edge-agent/rulematch"
)

// The three parsers of outside bytes in this package each have a fuzz target
// (SPEC.md section 17): the HTTP re-writer, the normalizer, and the matcher.

var fuzzLimits = Limits{Hosts: map[string]bool{"www.fixture.example": true}, MaxBody: 64 << 10}

func requestSeeds(f *testing.F) [][]byte {
	names, err := filepath.Glob(filepath.Join("testdata", "requests", "*.http"))
	if err != nil || len(names) == 0 {
		f.Fatalf("no request fixtures: %v", err)
	}
	var seeds [][]byte
	for _, name := range names {
		rel, _ := filepath.Rel("testdata", name)
		seeds = append(seeds, fixture(f, filepath.ToSlash(rel), "{user}", "alice", "{cookie}", "sid=fixture"))
	}
	return seeds
}

// parseAll reads one request and its body the way the front door does.
func parseAll(data []byte) (*Request, []byte, error) {
	br := bufio.NewReaderSize(bytes.NewReader(data), readBufferSize)
	req, err := ReadRequest(br, fuzzLimits)
	if err != nil {
		return nil, nil, err
	}
	var body []byte
	if req.HasBody {
		if body, err = io.ReadAll(newBodyReader(br, req.ContentLength, req.Chunked, fuzzLimits.MaxBody)); err != nil {
			return nil, nil, err
		}
	}
	return req, body, nil
}

// FuzzRewrite is the fuzz target for the HTTP parser and re-writer. For any
// bytes a client sends, the front door either refuses the request or writes
// a request with one meaning: this parser and net/http's read the output the
// same way, it carries exactly one framing header, the one the front door
// computed, and writing it again changes nothing.
func FuzzRewrite(f *testing.F) {
	for _, seed := range requestSeeds(f) {
		f.Add(seed)
	}
	f.Add([]byte("POST /a HTTP/1.1\r\nHost: www.fixture.example\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"))
	f.Add([]byte("POST /a HTTP/1.1\r\nHost: www.fixture.example\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc"))
	f.Add([]byte("POST /a HTTP/1.1\r\nHost: www.fixture.example\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n"))
	f.Add([]byte("GET /a HTTP/1.1\r\nHost: www.fixture.example\r\nX-A: 1\r\n continued\r\n\r\n"))
	f.Add([]byte("GET http://www.fixture.example/a?b HTTP/1.1\r\nHost: www.fixture.example\r\n\r\n"))
	f.Add([]byte("OPTIONS * HTTP/1.0\r\nHost: www.fixture.example:8080\r\nConnection: keep-alive\r\n\r\n"))
	f.Add([]byte("GET /a HTTP/1.1\nHost: www.fixture.example\n\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		req, body, err := parseAll(data)
		if err != nil {
			return
		}
		var out bytes.Buffer
		if err := Rewrite(&out, req, bytes.NewReader(body)); err != nil {
			t.Fatal(err)
		}
		written := out.Bytes()

		headEnd := bytes.Index(written, []byte("\r\n\r\n"))
		if headEnd < 0 {
			t.Fatalf("no end of head in %q", written)
		}
		lower := strings.ToLower(string(written[:headEnd]))
		lengths := strings.Count(lower, "\r\ncontent-length:")
		if strings.Contains(lower, "\r\ntransfer-encoding:") || lengths > 1 || (len(body) > 0 && lengths != 1) {
			t.Fatalf("framing headers in %q", written[:headEnd])
		}
		if strings.Count(lower, "\r\nhost:") != 1 {
			t.Fatalf("Host headers in %q", written[:headEnd])
		}
		for _, line := range strings.Split(string(written[:headEnd]), "\r\n") {
			if strings.ContainsAny(line, "\r\n\x00") || line == "" || line[0] == ' ' || line[0] == '\t' {
				t.Fatalf("line %q in the written head", line)
			}
		}

		again, body2, err := parseAll(written)
		if err != nil {
			t.Fatalf("the front door refuses its own output: %v\n%q", err, written)
		}
		if again.Method != req.Method || again.Path != req.Path || again.RawQuery != req.RawQuery ||
			again.Host != req.Host || again.Chunked || !bytes.Equal(body2, body) {
			t.Fatalf("the written request reads differently:\n%q", written)
		}
		var out2 bytes.Buffer
		if err := Rewrite(&out2, again, bytes.NewReader(body2)); err != nil || !bytes.Equal(out2.Bytes(), written) {
			t.Fatalf("re-writing is not stable:\n%q\n%q", written, out2.Bytes())
		}

		// A second, independent parser must read the same request.
		std, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(written)))
		if err != nil {
			if strings.Contains(err.Error(), "invalid URL escape") {
				return // an escape that is not hex is passed on as written
			}
			t.Fatalf("net/http refuses the written request: %v\n%q", err, written)
		}
		stdBody, err := io.ReadAll(std.Body)
		target := req.Path
		if req.HasQuery {
			target += "?" + req.RawQuery
		}
		if err != nil || std.Method != req.Method || std.RequestURI != target || std.Host != req.Host ||
			len(std.TransferEncoding) != 0 || !bytes.Equal(stdBody, body) {
			t.Fatalf("net/http reads the written request differently (%v):\n%q", err, written)
		}
		// Nothing follows the request the front door wrote.
		if rest, _ := io.ReadAll(std.Body); len(rest) != 0 {
			t.Fatal("bytes after the body")
		}
	})
}

// streamed runs a transform over data cut at every split point given.
func streamed(fn func(dst, src []byte, final bool) ([]byte, int), data []byte, cuts ...int) []byte {
	tr := &rulematch.Transform{Fn: fn}
	var out []byte
	last := 0
	for _, cut := range cuts {
		cut = min(max(cut, last), len(data))
		out = append(out, tr.Feed(data[last:cut], false)...)
		last = cut
	}
	out = append(out, tr.Feed(data[last:], false)...)
	return append(out, tr.Feed(nil, true)...)
}

// FuzzNormalize is the fuzz target for the normalizer. It must not panic or
// grow its input, and decoding window by window must give exactly what
// decoding the whole gives, wherever the windows are cut.
func FuzzNormalize(f *testing.F) {
	for _, seed := range requestSeeds(f) {
		f.Add(seed, uint16(7), uint16(40))
	}
	f.Add([]byte("a%2520b%25%32%30c%2"), uint16(3), uint16(9))
	f.Add([]byte(`{"k":"\u003cb\u003e \ud83d\ude00 \ud83d x","n":[1,true,null]}`), uint16(11), uint16(22))
	f.Add([]byte("--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nvalue\r\n--b--\r\n"), uint16(5), uint16(6))
	f.Add([]byte("a=1&b=%zz&&c;d=+%2B"), uint16(0), uint16(1))
	f.Add([]byte("eyJhbGciOiJub25lIn0.e30."), uint16(2), uint16(3))
	// Bytes that are not UTF-8 ahead of a mixed-case attribute name: a fold
	// that changes the length of the slice indexes past its end (WEA-039).
	f.Add([]byte("\xc7 srC"), uint16(0), uint16(0))
	f.Add([]byte(latin1Page), uint16(85), uint16(3))

	f.Fuzz(func(t *testing.T, data []byte, cut1, cut2 uint16) {
		pct := func(dst, src []byte, final bool) ([]byte, int) { return percentDecode(dst, src, true, final) }
		for name, fn := range map[string]func(dst, src []byte, final bool) ([]byte, int){"percent": pct, "json": jsonUnescape} {
			whole, n := fn(nil, data, true)
			if n != len(data) {
				t.Fatalf("%s: consumed %d of %d bytes", name, n, len(data))
			}
			if len(whole) > len(data) {
				t.Fatalf("%s: output grew from %d to %d bytes", name, len(data), len(whole))
			}
			if got := streamed(fn, data, int(cut1), int(cut1)+int(cut2)); !bytes.Equal(got, whole) {
				t.Fatalf("%s: cut at %d and %d:\n%q\nwhole:\n%q", name, cut1, int(cut1)+int(cut2), got, whole)
			}
		}
		if !bytes.ContainsAny(data, "%+") {
			if out, _ := percentDecode(nil, data, true, true); !bytes.Equal(out, data) {
				t.Fatal("percent-decoding changed bytes that hold no escape")
			}
		}
		if bytes.ContainsAny(data, "\r\n") && !decodesToCRLF(string(data)) {
			t.Fatal("a line break as sent was not seen")
		}

		text := string(data)
		for _, fields := range [][]Field{
			formFields(data), jsonFields(data), multipartFields(data, "b"),
			bodyFields(data, "application/json"), bodyFields(data, "multipart/form-data; boundary=b"), bodyFields(data, text),
			cookies([]string{text}),
		} {
			if len(fields) > maxFields {
				t.Fatalf("%d fields", len(fields))
			}
			for _, fd := range fields {
				if len(fd.Value) > len(data) {
					t.Fatal("a field is larger than its source")
				}
			}
		}
		// What the splitters say of the fields beside their names: one
		// entry for each, the same fields as without, and never a loop.
		for _, ct := range []string{"application/json", "multipart/form-data; boundary=b", text} {
			var up []int32
			with := bodyFieldsUp(data, ct, &up)
			if without := bodyFields(data, ct); len(with) != len(without) || len(up) != len(with) {
				t.Fatalf("%q: %d fields, %d without, %d entries", ct, len(with), len(without), len(up))
			}
			for i := range with {
				if up[i] >= int32(i) || up[i] < upUnread {
					t.Fatalf("%q: field %d is said to be inside field %d", ct, i, up[i])
				}
				fieldUnread(with, up, i)
			}
		}
		multipartBoundary(text)
		decodeBase64(data)
		tokenNoAlg(text)
		for _, enc := range []string{"gzip", "deflate", "br"} {
			if out, ok := inflate(data, enc, 1<<16); ok && len(out) > 1<<16 {
				t.Fatal("inflate passed its limit")
			}
		}
		candidatePaths(text)
		hostName(text)
		if folded := lowerASCII(nil, data); len(folded) != len(data) {
			t.Fatalf("the ASCII fold changed the length from %d to %d", len(data), len(folded))
		}
		scriptSrcHost(data)
		var scripts scriptScanner
		scripts.Write(data[:min(int(cut1), len(data))], func(string) {})
		scripts.Write(data[min(int(cut1), len(data)):], func(string) {})
		if len(scripts.carry) > maxScriptTag+8 {
			t.Fatalf("script scanner carries %d bytes", len(scripts.carry))
		}
	})
}

func encodeTwice(data []byte) []byte {
	var once, twice strings.Builder
	for _, b := range data {
		fmt.Fprintf(&once, "%%%02X", b)
	}
	for _, b := range []byte(once.String()) {
		fmt.Fprintf(&twice, "%%%02x", b)
	}
	return []byte(twice.String())
}

// FuzzMatcher is the fuzz target for the matcher. For any patterns and any
// body, a pattern is reported as sent exactly when the body contains it; the
// result does not depend on where the windows are cut; and the same body
// percent-encoded twice is matched too.
func FuzzMatcher(f *testing.F) {
	rule, err := os.ReadFile(filepath.Join("testdata", "rule.json"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte("fixture marker <body>\x00marker\x00er <b"), fixture(f, "requests/plain-pattern.http"), uint16(60))
	f.Add([]byte("aab\x00ab\x00b\x00aaba"), []byte("aaabaabaab"), uint16(4))
	f.Add([]byte("%41\x00+\x00 "), []byte("a+b%2541%20"), uint16(5))
	f.Add(rule, fixture(f, "requests/encoded-pattern.http"), uint16(100))

	f.Fuzz(func(t *testing.T, blob, body []byte, cut uint16) {
		var patterns []pack.Pattern
		for _, lit := range bytes.Split(blob, []byte{0}) {
			if len(lit) == 0 || len(lit) > pack.MaxPattern || len(patterns) == 8 {
				continue
			}
			patterns = append(patterns, pack.Pattern{ID: fmt.Sprintf("p%d", len(patterns)), Where: "body", Match: lit})
		}
		m := NewMatcher(patterns)
		ids := func(s *BodyScan, raw bool) map[string]bool {
			out := map[string]bool{}
			for _, h := range s.Hits() {
				if !raw || !h.Normalized {
					out[h.ID] = true
				}
			}
			return out
		}

		whole := m.NewBodyScan()
		whole.Write(body)
		whole.Finish()
		split := m.NewBodyScan()
		at := min(int(cut), len(body))
		split.Write(body[:at])
		split.Write(body[at:])
		split.Finish()
		single := m.NewBodyScan()
		for i := range body {
			single.Write(body[i : i+1])
		}
		single.Finish()
		encoded := m.NewBodyScan()
		encoded.Write(encodeTwice(body))
		encoded.Finish()

		all := ids(whole, false)
		for _, p := range patterns {
			contains := bytes.Contains(body, p.Match)
			if got := ids(whole, true)[p.ID]; got != contains {
				t.Fatalf("pattern %q in %q: reported %v, contained %v", p.Match, body, got, contains)
			}
			if contains && !ids(encoded, false)[p.ID] {
				t.Fatalf("pattern %q not found in the twice-encoded body", p.Match)
			}
			if all[p.ID] != ids(split, false)[p.ID] || all[p.ID] != ids(single, false)[p.ID] {
				t.Fatalf("pattern %q: the result depends on where the windows are cut (%d)", p.Match, at)
			}
		}
		if len(whole.Hits()) > len(patterns) {
			t.Fatal("a pattern was reported twice")
		}

		// The head matcher takes the same patterns in every location.
		for i := range patterns {
			patterns[i].Where = []string{"path", "query", "header", "method", "host"}[i%5]
			if patterns[i].Where == "header" {
				patterns[i].Header = "X-Fixture"
			}
		}
		req := &Request{Method: "GET", Host: "www.fixture.example", Path: "/" + string(body), RawQuery: string(body), HasQuery: true,
			Headers: []Header{{"X-Fixture", string(body)}}}
		for _, h := range NewMatcher(patterns).MatchHead(req) {
			if h.ID == "" || h.Where == "" {
				t.Fatalf("hit %+v", h)
			}
		}
	})
}

// latin1Page is an ordinary ISO-8859-1 page: accented letters as single
// bytes, which are not UTF-8, and a script tag at the end of the body.
const latin1Page = "<html><body><p>Caf\xe9 cr\xe8me, d\xe9j\xe0 vu, na\xefve, \xfcber</p><script src=\"/js/app.js\"></script>"

// scanHosts runs the script scanner over page cut into two windows at cut.
func scanHosts(page []byte, cut int) []string {
	hosts := []string{}
	var s scriptScanner
	found := func(host string) { hosts = append(hosts, host) }
	s.Write(page[:cut], found)
	s.Write(page[cut:], found)
	return hosts
}

// TestScriptScannerNonUTF8 is the regression guard for WEA-039. Text whose
// Unicode lower case has another length (a byte that is not UTF-8, the
// dotted capital I, the Kelvin sign) must not move the scanner's offsets:
// each page is scanned without a panic, wherever the window is cut, and
// reports the hosts of the same page with that text in ASCII.
func TestScriptScannerNonUTF8(t *testing.T) {
	const tags = `<SCRipt SRC="/js/app.js"></script><scrIPT async sRc="https://CDN.other.example/lib.js"></script><script src=//static.other.example/a.js>`
	want := []string{"cdn.other.example", "static.other.example"}
	for _, tc := range []struct{ name, text, ascii string }{
		{"latin-1", "Caf\xe9 cr\xe8me, d\xe9j\xe0 vu, na\xefve, \xfcber", "Cafe creme, deja vu, naive, uber"},
		{"dotted capital I", strings.Repeat("\u0130", 40), strings.Repeat("I", 40)},
		{"kelvin sign", strings.Repeat("\u212a", 40), strings.Repeat("K", 40)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := []byte("<html><body><p>" + tc.text + "</p>" + tags + tc.text)
			ascii := []byte("<html><body><p>" + tc.ascii + "</p>" + tags + tc.ascii)
			if got := scanHosts(ascii, len(ascii)); fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("ASCII page: hosts %q, want %q", got, want)
			}
			for cut := 0; cut <= len(page); cut++ {
				if got := scanHosts(page, cut); fmt.Sprint(got) != fmt.Sprint(want) {
					t.Fatalf("cut at %d: hosts %q, want %q", cut, got, want)
				}
			}
			// The text inside the tag itself, ahead of the attribute.
			in := []byte("<script data-x=\"" + tc.text + "\" srC=\"https://cdn.other.example/lib.js\"")
			if got := scriptSrcHost(in); got != "cdn.other.example" {
				t.Fatalf("host %q from a tag that holds the text", got)
			}
		})
	}
	// The page of the finding, which names no foreign host.
	for cut := 0; cut <= len(latin1Page); cut++ {
		if got := scanHosts([]byte(latin1Page), cut); len(got) != 0 {
			t.Fatalf("cut at %d: hosts %q from a page with a local script", cut, got)
		}
	}
	if got := scriptSrcHost([]byte("\xc7 srC")); got != "" {
		t.Fatalf("host %q", got)
	}
}

// TestLatin1PageRelayed sends the ISO-8859-1 page through the front door: it
// is relayed byte for byte with status 200, and the front door goes on
// serving afterwards.
func TestLatin1PageRelayed(t *testing.T) {
	s := newSite(t, nil)
	response := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=iso-8859-1\r\nContent-Length: %d\r\n\r\n%s", len(latin1Page), latin1Page)
	s.web.route("/latin1", []byte(response))
	request := []byte("GET /latin1 HTTP/1.1\r\nHost: www.fixture.example\r\n\r\n")
	for i := 0; i < 2; i++ {
		r := s.do("198.51.100.7", request)
		if r.Err != nil || r.Status != 200 {
			t.Fatalf("view %d: status %d, error %v", i, r.Status, r.Err)
		}
		if r.Body != latin1Page {
			t.Fatalf("view %d: the page was changed on the way:\n%q\nwant:\n%q", i, r.Body, latin1Page)
		}
	}
	if n := s.count(RuleScriptHost); n != 0 {
		t.Fatalf("response.script-host raised %d times for a local script", n)
	}
}

// TestLowerASCIISameLength is the property the scanner's offsets rest on:
// for any bytes, the fold has the length of its input, changes only the
// letters A to Z, and leaves the input as it was.
func TestLowerASCIISameLength(t *testing.T) {
	rng := rand.New(rand.NewSource(39))
	scratch := []byte("left over from the last window")
	for i := 0; i < 20000; i++ {
		b := make([]byte, rng.Intn(300))
		rng.Read(b)
		if i%4 == 0 { // text heavy in the runes whose Unicode lower case has another length
			b = b[:0]
			for n := rng.Intn(60); n > 0; n-- {
				b = append(b, []string{"\u0130", "\u212a", "\xe9", "\xc7", "<SCRIPT ", "sRc=", "\u1e9e", "\u023a"}[rng.Intn(8)]...)
			}
		}
		before := append([]byte(nil), b...)
		scratch = lowerASCII(scratch[:0], b)
		if len(scratch) != len(b) {
			t.Fatalf("len(fold(%q)) = %d, want %d", b, len(scratch), len(b))
		}
		if !bytes.Equal(b, before) {
			t.Fatalf("the fold changed its input %q", before)
		}
		for j, c := range b {
			want := c
			if c >= 'A' && c <= 'Z' {
				want = c + 'a' - 'A'
			}
			if scratch[j] != want {
				t.Fatalf("fold(%q)[%d] = %#x, want %#x", b, j, scratch[j], want)
			}
		}
	}
}

package frontdoor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
)

// The rule part of the project, read against two files of packs/testdata:
// refused.txt, the requests it must refuse whatever else changes, and
// ordinary.txt, the values it must let through.

const ruleHost = "www.fixture.example"

func corePatterns(t testing.TB) []pack.Pattern {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "packs", "rules", "core.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rule pack.RulePart
	if err := json.Unmarshal(data, &rule); err != nil {
		t.Fatal(err)
	}
	return rule.Patterns
}

// recordedLine is one line of a recorded request file, in the format of
// packs/testdata/indicators.txt.
type recordedLine struct {
	n       int
	label   string
	target  string // method and target
	headers []string
	body    []byte
	hasBody bool
}

func (r recordedLine) raw() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s HTTP/1.1\r\nHost: %s\r\n", r.target, ruleHost)
	for _, h := range r.headers {
		b.WriteString(h + "\r\n")
	}
	if r.hasBody {
		b.WriteString("Content-Length: " + strconv.Itoa(len(r.body)) + "\r\n")
	}
	b.WriteString("\r\n")
	b.Write(r.body)
	return b.Bytes()
}

func (r recordedLine) contentType() string {
	for _, h := range r.headers {
		if name, value, ok := strings.Cut(h, ":"); ok && strings.EqualFold(name, "Content-Type") {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func readRecorded(t testing.TB, name string) []recordedLine {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "packs", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var out []recordedLine
	for n, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			t.Fatalf("%s:%d: want label, request line", name, n+1)
		}
		r := recordedLine{n: n + 1, label: fields[0], target: fields[1]}
		for _, f := range fields[2:] {
			if rest, ok := strings.CutPrefix(f, "BODY "); ok {
				r.body, r.hasBody = []byte(rest), true
			} else if rest, ok := strings.CutPrefix(f, "BODYESC "); ok {
				body, err := unescapeRecorded(rest)
				if err != nil {
					t.Fatalf("%s:%d: %v", name, n+1, err)
				}
				r.body, r.hasBody = body, true
			} else {
				r.headers = append(r.headers, f)
			}
		}
		out = append(out, r)
	}
	return out
}

// unescapeRecorded reads a BODYESC field: \r, \n, \t, \\ and \xHH.
func unescapeRecorded(s string) ([]byte, error) {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out = append(out, s[i])
			continue
		}
		i++
		if i == len(s) {
			return nil, fmt.Errorf("BODYESC ends in a backslash")
		}
		switch s[i] {
		case 'r':
			out = append(out, '\r')
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case '\\':
			out = append(out, '\\')
		case 'x':
			if i+2 >= len(s) {
				return nil, fmt.Errorf("BODYESC: \\x needs two hex digits")
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return nil, err
			}
			out = append(out, byte(v))
			i += 2
		default:
			return nil, fmt.Errorf("BODYESC: unknown escape \\%c", s[i])
		}
	}
	return out, nil
}

// contentRules returns the rules that refuse a request for what it holds,
// as the front door judges one with no pack setting changed: the signed
// patterns in the head and in the body, read in windows of the given size
// and then held, the value shapes, and the shape of a field name.
func contentRules(t testing.TB, m *Matcher, raw []byte, window int) []string {
	t.Helper()
	br := bufio.NewReader(bytes.NewReader(raw))
	req, err := ReadRequest(br, Limits{Hosts: map[string]bool{ruleHost: true}, MaxBody: 1 << 20})
	if err != nil {
		t.Fatalf("the front door does not parse the request: %v\n%q", err, raw)
	}
	seen := map[string]bool{}
	for _, h := range m.MatchHead(req) {
		seen[h.ID] = true
	}
	queryFields := formFields([]byte(req.RawQuery))
	shapes := valueShapes(nil, decodeTwice([]byte(req.Path), false))
	shapes = valueShapes(shapes, decodeTwice([]byte(req.RawQuery), true))
	for _, f := range queryFields {
		shapes = fieldShapes(shapes, f.Value)
		if oddFieldName(f.Name) {
			seen[RuleFieldName] = true
		}
	}
	body, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > 0 {
		scan := m.NewBodyScan()
		scan.Defer()
		for rest := body; len(rest) > 0; {
			n := min(window, len(rest))
			scan.Write(rest[:n])
			rest = rest[n:]
		}
		scan.Finish()
		ct := req.Get("Content-Type")
		fields := bodyFields(body, ct)
		scan.Ends(body, fields)
		shapes = valueShapes(shapes, body)
		named := mediaType(ct) != "application/x-www-form-urlencoded"
		for _, f := range fields {
			if named {
				scan.Value(f.Value)
			}
			shapes = fieldShapes(shapes, f.Value)
			if !f.Key && namedFields(ct) && oddFieldName(f.Name) {
				seen[RuleFieldName] = true
			}
		}
		if !scan.Excuse(body, fields) {
			scan.Release()
		}
		for _, h := range scan.Hits() {
			seen[h.ID] = true
		}
	}
	for _, rule := range shapes {
		seen[rule] = true
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// spellings are other ways to write the query and a form body of a recorded
// request. A line of refused.txt is refused in each of them, except those
// its label names after a "!".
var spellings = []struct {
	name string
	fn   func(string) string
}{
	{"upper", strings.ToUpper},
	{"twice", func(s string) string { return strings.ReplaceAll(s, "%", "%25") }},
	{"run", func(s string) string { return strings.ReplaceAll(s, "+", "+%09+") }},
	{"comment", func(s string) string { return strings.ReplaceAll(s, "+", "/**/") }},
}

// spelled returns r with its query and its form body written by fn, and
// false when r has neither.
func spelled(r recordedLine, fn func(string) string) (recordedLine, bool) {
	changed := false
	if path, query, ok := strings.Cut(r.target, "?"); ok {
		r.target = path + "?" + fn(query)
		changed = true
	}
	if r.hasBody && mediaType(r.contentType()) == "application/x-www-form-urlencoded" {
		r.body = []byte(fn(string(r.body)))
		changed = true
	}
	return r, changed
}

var refusedWindows = []int{1 << 16, 1, 2, 3, 5, 7, 16}

// TestRefusedRequestsStayRefused is the floor under every change to the
// rule part: each request of refused.txt is refused by some rule, with its
// body read in windows of every size, and in each other spelling its label
// does not except. The label names the rule that refused the line when it
// was recorded; any rule may refuse it now.
func TestRefusedRequestsStayRefused(t *testing.T) {
	m := NewMatcher(corePatterns(t))
	lines := readRecorded(t, "refused.txt")
	if len(lines) < 300 {
		t.Fatalf("refused.txt holds %d requests", len(lines))
	}
	checked := 0
	for _, r := range lines {
		rule, rest, _ := strings.Cut(r.label, " ")
		if rule == "" {
			t.Errorf("refused.txt:%d: no rule in the label", r.n)
		}
		for _, w := range refusedWindows {
			if len(contentRules(t, m, r.raw(), w)) == 0 {
				t.Errorf("refused.txt:%d: forwarded with a window of %d: %s", r.n, w, r.target)
				break
			}
			checked++
			if !r.hasBody {
				break
			}
		}
		for _, sp := range spellings {
			if strings.Contains(rest, "!"+sp.name) {
				continue
			}
			v, ok := spelled(r, sp.fn)
			if !ok {
				continue
			}
			for _, w := range []int{1 << 16, 3} {
				if len(contentRules(t, m, v.raw(), w)) == 0 {
					t.Errorf("refused.txt:%d: forwarded in spelling %q with a window of %d: %s", r.n, sp.name, w, v.target)
					break
				}
				checked++
			}
		}
	}
	t.Logf("refused.txt: %d requests, %d readings", len(lines), checked)
}

// valueEscape writes a value for a query or a form body.
func valueEscape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~':
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}

// ordinaryRequests are the requests one ordinary value is sent as: a query
// value, a form field, a JSON string, a body of plain text and, for a JSON
// document, the body.
func ordinaryRequests(value string) map[string][]byte {
	post := func(contentType, body string) []byte {
		return []byte("POST /form HTTP/1.1\r\nHost: " + ruleHost + "\r\nContent-Type: " + contentType +
			"\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body)
	}
	quoted, _ := json.Marshal(value)
	out := map[string][]byte{
		"query": []byte("GET /search?q=" + valueEscape(value) + " HTTP/1.1\r\nHost: " + ruleHost + "\r\n\r\n"),
		"form":  post("application/x-www-form-urlencoded", "comment="+valueEscape(value)),
		"JSON":  post("application/json", `{"comment":`+string(quoted)+`}`),
		"text":  post("text/plain", value),
	}
	if json.Valid([]byte(value)) && (value[0] == '{' || value[0] == '[') {
		out["JSON body"] = post("application/json", value)
	}
	return out
}

// TestOrdinaryValuesPass is the other floor: no rule refuses a line of
// ordinary.txt, in the query or in a body, read whole or in small windows.
func TestOrdinaryValuesPass(t *testing.T) {
	m := NewMatcher(corePatterns(t))
	data, err := os.ReadFile(filepath.Join("..", "..", "packs", "testdata", "ordinary.txt"))
	if err != nil {
		t.Fatal(err)
	}
	values, bodyOnly := 0, false
	for n, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "# ") {
			// A section whose note says so is for a body only.
			bodyOnly = strings.Contains(line, "(body only")
			continue
		}
		if line == "" {
			continue
		}
		values++
		for place, raw := range ordinaryRequests(line) {
			if bodyOnly && place == "query" {
				continue
			}
			for _, w := range []int{1 << 16, 7} {
				if got := contentRules(t, m, raw, w); len(got) > 0 {
					t.Errorf("ordinary.txt:%d: refused as %s by %v: %s", n+1, place, got, line)
					break
				}
			}
		}
	}
	// The file as one document, as a text editor posts it.
	doc := "POST /form HTTP/1.1\r\nHost: " + ruleHost + "\r\nContent-Type: text/markdown\r\nContent-Length: " +
		strconv.Itoa(len(data)) + "\r\n\r\n" + string(data)
	for _, w := range []int{1 << 16, 7} {
		if got := contentRules(t, m, []byte(doc), w); len(got) > 0 {
			t.Errorf("ordinary.txt as one document, window %d: refused by %v", w, got)
		}
	}
	if values < 400 {
		t.Fatalf("ordinary.txt holds %d values", values)
	}
	t.Logf("ordinary.txt: %d values", values)
}

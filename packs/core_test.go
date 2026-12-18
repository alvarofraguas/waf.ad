// Package packs holds the detection content an operator signs into a pack.
// It ships no Go code: this test is the check that core.json is a valid rule
// part, that ordinary traffic does not match it, and that each category of
// indicator does. Nothing here contacts a site; both corpora are files.
package packs

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
	"web-edge-agent/rulematch"
	"web-edge-agent/telemetry/check"
)

const fixtureHost = "www.fixture.example"

// maxIndicator keeps patterns to short indicator substrings.
const maxIndicator = 32

// categories are the id prefixes of core.json (README.md explains each).
var categories = []string{
	"sqli", "traversal", "ssi", "ssti", "cmdi", "xxe", "ssrf", "xss", "scanner", "secretfile",
	"nosql", "ldap", "xpath", "rfi", "deser", "webshell",
}

// benignKinds are the kinds of ordinary request benign.txt must hold.
var benignKinds = []string{"login", "dashboard", "api", "download", "search", "json", "upload", "directory", "serialized"}

// whereSuffix is the last part of a pattern id for each place it matches.
var whereSuffix = map[string]string{"path": "-path", "query": "-query", "query-end": "-end", "body": "-body", "header": "-ua", "method": "-method"}

var whitespaceRun = regexp.MustCompile(`[ \t\r\n\v\f]+`)

// needsArgument is the folded form of a command pattern the matcher finds
// only with an argument after it: a separator, "type" and a space.
var needsArgument = regexp.MustCompile(`^[|&] ?type $`)

// folded is the case and whitespace folding the matcher applies to a pattern.
func folded(match []byte) string {
	return whitespaceRun.ReplaceAllString(strings.ToLower(string(match)), " ")
}

func category(id string) string {
	c, _, _ := strings.Cut(id, ".")
	return c
}

// loadCore reads core.json the way packsign reads an unsigned part: one JSON
// object, no unknown fields, no sequence and no expiry.
func loadCore(t *testing.T) pack.RulePart {
	t.Helper()
	data, err := os.ReadFile("rules/core.json")
	if err != nil {
		t.Fatal(err)
	}
	var rule pack.RulePart
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rule); err != nil {
		t.Fatalf("core.json: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatal("core.json: trailing data after the JSON object")
	}
	if rule.Sequence != 0 || !rule.Expires.IsZero() {
		t.Fatal("core.json is an unsigned part: packsign sets sequence and expires, the file must not")
	}
	return rule
}

type recorded struct {
	line  int
	label string
	raw   []byte // the request as a client would send it
}

// loadCorpus reads recorded request lines (the format is at the top of each
// file) and writes each one out as an HTTP/1.1 request.
func loadCorpus(t *testing.T, name string) []recorded {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var out []recorded
	for n, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			t.Fatalf("%s:%d: want label, request line", name, n+1)
		}
		var b bytes.Buffer
		fmt.Fprintf(&b, "%s HTTP/1.1\r\nHost: %s\r\n", fields[1], fixtureHost)
		var body []byte
		hasBody := false
		for i, f := range fields[2:] {
			rest, ok := strings.CutPrefix(f, "BODY ")
			escaped := false
			if !ok {
				rest, ok = strings.CutPrefix(f, "BODYESC ")
				escaped = ok
			}
			if ok {
				if i != len(fields)-3 {
					t.Fatalf("%s:%d: BODY must be the last field", name, n+1)
				}
				body, hasBody = []byte(rest), true
				if escaped {
					var err error
					if body, err = unescapeBody(rest); err != nil {
						t.Fatalf("%s:%d: %v", name, n+1, err)
					}
				}
				continue
			}
			b.WriteString(f + "\r\n")
		}
		if hasBody {
			b.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
		}
		b.WriteString("\r\n")
		b.Write(body)
		out = append(out, recorded{line: n + 1, label: fields[0], raw: b.Bytes()})
	}
	return out
}

// unescapeBody reads a BODYESC field: \r, \n, \t, \\ and \xHH stand for the
// byte they name, so one corpus line can hold a multipart body or a binary
// file header. Any other use of a backslash is an error.
func unescapeBody(s string) ([]byte, error) {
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
				return nil, fmt.Errorf("BODYESC: \\x%s is not a byte", s[i+1:i+3])
			}
			out = append(out, byte(v))
			i += 2
		default:
			return nil, fmt.Errorf("BODYESC: unknown escape \\%c", s[i])
		}
	}
	return out, nil
}

// asciiCase changes the case of ASCII letters only, as the matcher's folding
// does, so a pattern that holds bytes outside ASCII keeps them.
func asciiCase(data []byte, upper bool) []byte {
	out := bytes.Clone(data)
	for i, c := range out {
		if upper && c >= 'a' && c <= 'z' {
			out[i] = c - 32
		}
		if !upper && c >= 'A' && c <= 'Z' {
			out[i] = c + 32
		}
	}
	return out
}

// match runs one recorded request through the front door's own parser and
// matcher: the head as sent and normalized, then the body through the rolling
// scan in windows of the given size.
func match(t *testing.T, m *frontdoor.Matcher, r recorded, window int) []frontdoor.Hit {
	t.Helper()
	br := bufio.NewReader(bytes.NewReader(r.raw))
	req, err := frontdoor.ReadRequest(br, frontdoor.Limits{Hosts: map[string]bool{fixtureHost: true}, MaxBody: 1 << 20})
	if err != nil {
		t.Fatalf("line %d: the front door does not parse this request: %v", r.line, err)
	}
	hits := m.MatchHead(req)
	body, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(body)) != req.ContentLength {
		t.Fatalf("line %d: body is %d bytes, declared %d", r.line, len(body), req.ContentLength)
	}
	scan := m.NewBodyScan()
	for len(body) > 0 {
		n := min(window, len(body))
		scan.Write(body[:n])
		body = body[n:]
	}
	scan.Finish()
	return append(hits, scan.Hits()...)
}

func ids(hits []frontdoor.Hit) []string {
	var out []string
	for _, h := range hits {
		out = append(out, h.ID)
	}
	sort.Strings(out)
	return out
}

func TestCoreIsAValidRulePart(t *testing.T) {
	rule := loadCore(t)
	if len(rule.Patterns) == 0 {
		t.Fatal("core.json has no patterns")
	}
	if len(rule.Profiles) != 0 || len(rule.Snapshot) != 0 {
		t.Fatal("core.json carries detection patterns only; profiles and the snapshot belong to the host's own rule part")
	}
	// Validate needs the header packsign adds; give the copy one.
	signedLike := rule
	signedLike.Sequence = 1
	signedLike.Expires = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := signedLike.Validate(); err != nil {
		t.Fatal(err)
	}

	known := map[string]bool{}
	for _, c := range categories {
		known[c] = true
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	perCategory := map[string]int{}
	seen := map[string]string{}
	for _, p := range rule.Patterns {
		c, name, ok := strings.Cut(p.ID, ".")
		if !ok || !known[c] || name == "" || strings.Contains(name, ".") {
			t.Errorf("pattern %q: id must be <category>.<name> with a category from the README", p.ID)
			continue
		}
		perCategory[c]++
		suffix := whereSuffix[p.Where]
		if p.Where == "header" && p.Header == pack.AnyHeader {
			suffix = "-header"
		}
		if suffix == "" || !strings.HasSuffix(name, suffix) {
			t.Errorf("pattern %s: where %q is not path, query, query-end, header, body or method, or the id does not end in it", p.ID, p.Where)
			continue
		}
		if p.Where == "header" && p.Header != "User-Agent" && p.Header != pack.AnyHeader {
			t.Errorf("pattern %s: header %q is not on the list the README documents", p.ID, p.Header)
		}
		if len(p.Match) > maxIndicator {
			t.Errorf("pattern %s: %d bytes; an indicator is at most %d", p.ID, len(p.Match), maxIndicator)
		}
		// The matcher folds case and whitespace, so two patterns that
		// differ only in those are one pattern with two ids.
		key := p.Where + "\x00" + strings.ToLower(p.Header) + "\x00" + folded(p.Match)
		if other := seen[key]; other != "" {
			t.Errorf("pattern %s repeats the bytes of %s once case and whitespace are folded", p.ID, other)
		}
		seen[key] = p.ID
		// The match bytes are base64 in the file; the README is where an
		// operator reads what they sign.
		if base := "`" + c + "." + strings.TrimSuffix(name, suffix) + "`"; !bytes.Contains(readme, []byte(base)) {
			t.Errorf("pattern %s: README.md has no row for %s", p.ID, base)
		}
	}
	for _, c := range categories {
		if perCategory[c] == 0 {
			t.Errorf("category %s has no pattern", c)
		}
	}
}

func TestBenignCorpusHasNoHits(t *testing.T) {
	m := frontdoor.NewMatcher(loadCore(t).Patterns)
	corpus := loadCorpus(t, "benign.txt")
	kinds := map[string]int{}
	falsePositives := 0
	for _, r := range corpus {
		kinds[r.label]++
		for _, window := range []int{1 << 16, 7} {
			if hits := match(t, m, r, window); len(hits) > 0 {
				t.Errorf("benign.txt:%d (%s): false positive %v", r.line, r.label, ids(hits))
				falsePositives++
				break
			}
		}
	}
	for _, k := range benignKinds {
		if kinds[k] == 0 {
			t.Errorf("benign.txt has no %s request", k)
		}
	}
	t.Logf("benign: %d requests, %d with a hit", len(corpus), falsePositives)
	names := make([]string, 0, len(kinds))
	for k := range kinds {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		t.Logf("%-11s %4d", k, kinds[k])
	}
}

func TestIndicatorCorpusHitsEachCategory(t *testing.T) {
	rule := loadCore(t)
	m := frontdoor.NewMatcher(rule.Patterns)
	corpus := loadCorpus(t, "indicators.txt")

	patterns := map[string]int{}
	for _, p := range rule.Patterns {
		patterns[category(p.ID)]++
	}
	lines, hitLines, hitCount := map[string]int{}, map[string]int{}, map[string]int{}
	for _, r := range corpus {
		if patterns[r.label] == 0 {
			t.Errorf("indicators.txt:%d: %q is not a category of core.json", r.line, r.label)
			continue
		}
		lines[r.label]++
		whole := match(t, m, r, 1<<16)
		if split := match(t, m, r, 7); strings.Join(ids(split), " ") != strings.Join(ids(whole), " ") {
			t.Errorf("indicators.txt:%d: hits differ by window size: %v and %v", r.line, ids(whole), ids(split))
		}
		found := false
		for _, h := range whole {
			hitCount[category(h.ID)]++
			found = found || category(h.ID) == r.label
		}
		if !found {
			t.Errorf("indicators.txt:%d: no %s hit, got %v", r.line, r.label, ids(whole))
			continue
		}
		hitLines[r.label]++
	}

	t.Logf("%-11s %8s %10s %9s %5s", "category", "patterns", "indicators", "lines hit", "hits")
	for _, c := range categories {
		if lines[c] == 0 {
			t.Errorf("indicators.txt has no line for category %s", c)
		}
		t.Logf("%-11s %8d %10d %9d %5d", c, patterns[c], lines[c], hitLines[c], hitCount[c])
	}
	t.Logf("%-11s %8d %10d", "total", len(rule.Patterns), len(corpus))
}

// TestFoldedCorpusHitsTheNamedPattern is the check on case, whitespace and
// comment folding: each line of folded.txt names the one pattern it must hit,
// and spells it in a way the bytes as signed do not match.
func TestFoldedCorpusHitsTheNamedPattern(t *testing.T) {
	rule := loadCore(t)
	m := frontdoor.NewMatcher(rule.Patterns)
	known := map[string]pack.Pattern{}
	for _, p := range rule.Patterns {
		known[p.ID] = p
	}
	corpus := loadCorpus(t, "folded.txt")
	if len(corpus) == 0 {
		t.Fatal("folded.txt has no lines")
	}
	for _, r := range corpus {
		p, ok := known[r.label]
		if !ok {
			t.Errorf("folded.txt:%d: %q is not a pattern of core.json", r.line, r.label)
			continue
		}
		if bytes.Contains(r.raw, p.Match) {
			t.Errorf("folded.txt:%d: the line holds the bytes of %s as signed; it does not test folding", r.line, p.ID)
		}
		whole := match(t, m, r, 1<<16)
		if split := match(t, m, r, 7); strings.Join(ids(split), " ") != strings.Join(ids(whole), " ") {
			t.Errorf("folded.txt:%d: hits differ by window size: %v and %v", r.line, ids(whole), ids(split))
		}
		found := false
		for _, h := range whole {
			if h.ID == r.label {
				found = true
				if !h.Normalized {
					t.Errorf("folded.txt:%d: %s was reported as found in the bytes as sent", r.line, h.ID)
				}
			}
		}
		if !found {
			t.Errorf("folded.txt:%d: no %s hit, got %v", r.line, r.label, ids(whole))
		}
	}
	t.Logf("folded: %d lines", len(corpus))
}

// TestCheckPackageMatchesAsTheFrontDoor holds telemetry/check, the package a
// program outside this module asks "would the rules refuse this", to the
// front door's own answer: for every line of the three corpora, the hits of
// the request as the front door parses and matches it, a held body's end
// included, are the hits check.MatchRequest gives, pattern by pattern and
// place by place.
func TestCheckPackageMatchesAsTheFrontDoor(t *testing.T) {
	rule := loadCore(t)
	m := frontdoor.NewMatcher(rule.Patterns)
	raw, err := os.ReadFile("rules/core.json")
	if err != nil {
		t.Fatal(err)
	}
	rules, err := check.Load(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := rules.Patterns(); len(got) != len(rule.Patterns) {
		t.Fatalf("check loads %d patterns, the pack reader %d", len(got), len(rule.Patterns))
	}
	key := func(id, where string) string { return id + " at " + where }
	lines, withHits := 0, 0
	for _, name := range []string{"indicators.txt", "benign.txt", "folded.txt"} {
		for _, r := range loadCorpus(t, name) {
			br := bufio.NewReader(bytes.NewReader(r.raw))
			req, err := frontdoor.ReadRequest(br, frontdoor.Limits{Hosts: map[string]bool{fixtureHost: true}, MaxBody: 1 << 20})
			if err != nil {
				t.Fatalf("%s:%d: %v", name, r.line, err)
			}
			body, err := io.ReadAll(br)
			if err != nil {
				t.Fatal(err)
			}
			var door []string
			for _, h := range m.MatchHead(req) {
				door = append(door, key(h.ID, h.Where))
			}
			if len(body) > 0 {
				scan := m.NewBodyScan()
				scan.Write(body)
				scan.Finish()
				scan.Ends(body, nil)
				for _, h := range scan.Hits() {
					door = append(door, key(h.ID, h.Where))
				}
			}
			asked := check.Request{Method: req.Method, Host: req.Host, Path: req.Path, Query: req.RawQuery, Body: body}
			for _, h := range req.Headers {
				asked.Headers = append(asked.Headers, rulematch.Header{Name: h.Name, Value: h.Value})
			}
			var got []string
			for _, h := range rules.MatchRequest(asked) {
				got = append(got, key(h.ID, h.Where))
			}
			sort.Strings(door)
			sort.Strings(got)
			if strings.Join(got, ", ") != strings.Join(door, ", ") {
				t.Errorf("%s:%d: the front door finds [%s], telemetry/check [%s]", name, r.line, strings.Join(door, ", "), strings.Join(got, ", "))
			}
			// What the rolling match alone finds is in it.
			for _, id := range ids(match(t, m, r, 7)) {
				if !strings.Contains(strings.Join(got, ", ")+" ", id+" at ") {
					t.Errorf("%s:%d: telemetry/check does not find %s", name, r.line, id)
				}
			}
			lines++
			if len(got) > 0 {
				withHits++
			}
		}
	}
	if lines < 250 || withHits < 150 {
		t.Fatalf("%d lines compared, %d of them with a hit", lines, withHits)
	}
	t.Logf("%d lines compared, %d with a hit", lines, withHits)
}

func escapeAll(data []byte) string {
	var b strings.Builder
	for _, c := range data {
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// TestEveryPatternMatchesInAnyCase is the guard for the upper-case duplicates
// this pack no longer carries: every pattern, written in upper case, in lower
// case, with each space widened to a run, and inside an inline comment,
// still hits under its own id in its own place.
func TestEveryPatternMatchesInAnyCase(t *testing.T) {
	rule := loadCore(t)
	m := frontdoor.NewMatcher(rule.Patterns)
	for _, p := range rule.Patterns {
		if strings.Contains(p.ID, "-uc-") {
			t.Errorf("pattern %s: an upper-case duplicate; the matcher folds case", p.ID)
		}
		if strings.TrimSpace(folded(p.Match)) == "" {
			continue // nothing but white space: matched exactly only (README, "Changing the pack")
		}
		if p.Where == "method" {
			// A method is matched as sent: methods are case-sensitive
			// (RFC 9110), and a server answers "trace" as unknown.
			raw := string(p.Match) + " /a HTTP/1.1\r\nHost: " + fixtureHost + "\r\n\r\n"
			hit := false
			for _, h := range match(t, m, recorded{label: p.ID, raw: []byte(raw)}, 1<<16) {
				hit = hit || h.ID == p.ID
			}
			if !hit {
				t.Errorf("pattern %s: no hit on its own method", p.ID)
			}
			continue
		}
		text := p.Match
		if category(p.ID) == "cmdi" && needsArgument.MatchString(folded(text)) {
			// Found with the argument the command needs (README, "How
			// a pattern is matched").
			text = append(bytes.Clone(text), "notes"...)
		}
		spellings := map[string][]byte{
			"upper case":    asciiCase(text, true),
			"lower case":    asciiCase(text, false),
			"spaces as run": bytes.ReplaceAll(asciiCase(text, true), []byte(" "), []byte(" \t ")),
		}
		if p.Where != "query-end" {
			// Inside an inline comment, which the folded copy reads as one
			// space. A pattern for the end of a value cannot stand there:
			// the comment's own end follows it.
			spellings["upper case in a comment"] = []byte("/*" + string(asciiCase(text, true)) + "*/")
			spellings["upper case in a comment with text"] = []byte("/* a " + string(asciiCase(text, true)) + " b */")
			spellings["upper case between comments"] = []byte("/* a */" + string(asciiCase(text, true)) + "/* b */")
		}
		if f := folded(text); p.Where == "query" && category(p.ID) == "xss" && (f == "javascript:" || f == "vbscript:") {
			// A script scheme of the query is judged by its place: after
			// a word and a space, with a space after its colon, it is a
			// word of a sentence (README, "How a pattern is matched").
			delete(spellings, "upper case in a comment with text")
		}
		for name, spelled := range spellings {
			var raw string
			switch p.Where {
			case "path":
				raw = "GET /a" + escapeAll(spelled) + " HTTP/1.1\r\nHost: " + fixtureHost + "\r\n\r\n"
			case "query", "query-end":
				raw = "GET /a?v=" + escapeAll(spelled) + " HTTP/1.1\r\nHost: " + fixtureHost + "\r\n\r\n"
			case "header":
				raw = "GET /a HTTP/1.1\r\nHost: " + fixtureHost + "\r\n" + p.Header + ": a" + escapeAll(spelled) + "\r\n\r\n"
			case "body":
				body := "v=" + escapeAll(spelled)
				raw = "POST /a HTTP/1.1\r\nHost: " + fixtureHost + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
					strconv.Itoa(len(body)) + "\r\n\r\n" + body
			}
			for _, window := range []int{1 << 16, 5} {
				hit := false
				for _, h := range match(t, m, recorded{label: p.ID, raw: []byte(raw)}, window) {
					hit = hit || h.ID == p.ID
				}
				if !hit {
					t.Errorf("pattern %s in %s, window %d: no hit", p.ID, name, window)
				}
			}
		}
	}
}

// TestListing prints every pattern with its bytes, for an operator who wants
// to read what they are about to sign: go test -v -run TestListing ./packs
func TestListing(t *testing.T) {
	if !testing.Verbose() {
		t.Skip("run with -v to list the patterns")
	}
	for _, p := range loadCore(t).Patterns {
		where := p.Where
		if p.Header != "" {
			where += " " + p.Header
		}
		t.Logf("%-36s %-18s %q", p.ID, where, p.Match)
	}
}

// The site shows the number of patterns in each category. The numbers on the
// four language pages are the numbers of core.json.
func TestSiteShowsTheCountsOfCoreJSON(t *testing.T) {
	raw, err := os.ReadFile("rules/core.json")
	if err != nil {
		t.Fatal(err)
	}
	var core struct {
		Patterns []struct {
			ID string `json:"id"`
		} `json:"patterns"`
	}
	if err := json.Unmarshal(raw, &core); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, p := range core.Patterns {
		counts[strings.SplitN(p.ID, ".", 2)[0]]++
	}
	item := regexp.MustCompile(`data-family="([a-z]+)" data-count="([0-9]+)"`)
	for _, page := range []string{"index.html", "ca/index.html", "es/index.html", "fr/index.html"} {
		html, err := os.ReadFile("../site/" + page)
		if err != nil {
			t.Fatal(err)
		}
		shown := map[string]int{}
		for _, m := range item.FindAllStringSubmatch(string(html), -1) {
			shown[m[1]], _ = strconv.Atoi(m[2])
		}
		for family, n := range counts {
			if shown[family] != n {
				t.Errorf("site/%s shows %d patterns for %s, core.json has %d", page, shown[family], family, n)
			}
		}
		if len(shown) != len(counts) {
			t.Errorf("site/%s shows %d categories, core.json has %d", page, len(shown), len(counts))
		}
		if total := fmt.Sprintf(">%d ", len(core.Patterns)); !strings.Contains(string(html), total) {
			t.Errorf("site/%s does not give the total of %d patterns", page, len(core.Patterns))
		}
	}
}

var tagPattern = regexp.MustCompile(`^<([a-z][a-z0-9:._-]*)( ?)([^ >][^>]*)?(>?)$`)

// TestTagPatternsHoldForEverySpellingOfTheTag: HTML lets a tag be written
// in more ways than a pattern lists. After the name a "/" stands where a
// space would, as do a tab, a line break and a form feed, alone or several;
// the name is in any case; the attributes come in any order. Every pattern
// that names a tag hits under its own id for each of them.
func TestTagPatternsHoldForEverySpellingOfTheTag(t *testing.T) {
	rule := loadCore(t)
	m := frontdoor.NewMatcher(rule.Patterns)
	tags := 0
	for _, p := range rule.Patterns {
		parts := tagPattern.FindStringSubmatch(string(p.Match))
		if parts == nil || p.Where != "query" && p.Where != "body" {
			continue
		}
		tags++
		name, rest, closed := parts[1], parts[3], parts[4] == ">"
		mixed := strings.ToUpper(name[:1]) + name[1:]
		var spellings []string
		switch {
		case closed:
			// A tag with no attribute.
			for _, sep := range []string{"/", " ", "\t", "\f", " / "} {
				spellings = append(spellings, "<"+name+sep+">", "<"+strings.ToUpper(name)+sep+">")
			}
			// With attributes, one of them with a value.
			spellings = append(spellings, "<"+name+` class="a">`, "<"+strings.ToUpper(name)+"/ID=a data-b>", "<"+name+" data-b\tstyle = 'c > d'>")
		default:
			if rest == "" {
				rest = "z=1"
			}
			for _, sep := range []string{"/", "\t", "\n", "\f", "//", "/\t/", "\n\f \t"} {
				spellings = append(spellings, "<"+name+sep+rest, "<"+strings.ToUpper(name)+sep+strings.ToUpper(rest), "<"+mixed+sep+rest)
			}
			if parts[3] != "" {
				// An attribute the pattern names, after another one.
				spellings = append(spellings, "<"+name+" y=1 "+rest, "<"+name+"/y=\"1\"/"+rest, "<"+strings.ToUpper(name)+"\ty='1'\n"+strings.ToUpper(rest),
					"<"+name+" y "+rest, "<"+name+" x=1 y=\"a > b\" "+rest)
			}
		}
		for _, spelled := range spellings {
			var raw string
			switch p.Where {
			case "query":
				raw = "GET /a?v=" + escapeAll([]byte(spelled)) + " HTTP/1.1\r\nHost: " + fixtureHost + "\r\n\r\n"
				if strings.ContainsAny(spelled, "\r\n") {
					continue // a line break in a query is refused before any pattern
				}
			case "body":
				body := "v=" + escapeAll([]byte(spelled))
				raw = "POST /a HTTP/1.1\r\nHost: " + fixtureHost + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
					strconv.Itoa(len(body)) + "\r\n\r\n" + body
			}
			for _, window := range []int{1 << 16, 5} {
				hit := false
				for _, h := range match(t, m, recorded{label: p.ID, raw: []byte(raw)}, window) {
					hit = hit || h.ID == p.ID
				}
				if !hit {
					t.Errorf("pattern %s, written %q, window %d: no hit", p.ID, spelled, window)
				}
			}
		}
	}
	if tags < 40 {
		t.Fatalf("only %d tag patterns found in core.json", tags)
	}

	// An event handler attribute after a "/" or with white space around
	// its "=", and text that is not a tag.
	for value, want := range map[string]string{
		`<q a="1"/onerror=z>`:  "xss.event-onerror",
		"<q/onload = z>":       "xss.event-onload",
		"<q a=1 onfocus\t=z>":  "xss.event-onfocus",
		"<q/ONMOUSEOVER=z>":    "xss.event-onmouseover",
		"a x<y/z b":            "",
		"1 < 2 / 3":            "",
		"<3 and a/onerror=1":   "",
		"if a<b and c>d then":  "",
		"see /docs/onload=yes": "",
		"z = x<<s | y>>t":      "",
		"<I WITH GRAVE> 8A.53": "",
		"T<S extends string>":  "",
		"if a<b and c>d or e":  "",
	} {
		for _, place := range []string{"query", "body"} {
			raw := "GET /a?v=" + escapeAll([]byte(value)) + " HTTP/1.1\r\nHost: " + fixtureHost + "\r\n\r\n"
			if place == "body" {
				body := "v=" + escapeAll([]byte(value))
				raw = "POST /a HTTP/1.1\r\nHost: " + fixtureHost + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
					strconv.Itoa(len(body)) + "\r\n\r\n" + body
			}
			got := ids(match(t, m, recorded{raw: []byte(raw)}, 1<<16))
			if want == "" && len(got) != 0 {
				t.Errorf("%q in the %s: hit %v", value, place, got)
			}
			if want != "" && !strings.Contains(strings.Join(got, " "), want+"-"+place) {
				t.Errorf("%q in the %s: no %s hit, got %v", value, place, want, got)
			}
		}
	}
}

// BenchmarkMatch measures the match of one request against core.json: the
// head of a GET with a query, and a form body of four kilobytes, without and
// with an inline comment in it. It is a measurement, not a gate.
func BenchmarkMatch(b *testing.B) {
	data, err := os.ReadFile("rules/core.json")
	if err != nil {
		b.Fatal(err)
	}
	var rule pack.RulePart
	if err := json.Unmarshal(data, &rule); err != nil {
		b.Fatal(err)
	}
	m := frontdoor.NewMatcher(rule.Patterns)
	head := &frontdoor.Request{Method: "GET", Host: fixtureHost, Path: "/shop/items", RawQuery: "category=shoes&sort=price&page=2&q=red+running+shoes+size+42"}
	text := strings.Repeat("title=Quarterly+report&note=The+figures+for+the+third+quarter+are+attached%2C+see+page+4.&", 46)
	for name, body := range map[string][]byte{
		"body-4k":         []byte(text),
		"body-4k-comment": []byte(text[:2000] + "a=/*+draft+*/&" + text[2000:]),
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				scan := m.NewBodyScan()
				scan.Write(body)
				scan.Finish()
				if len(scan.Hits()) != 0 {
					b.Fatalf("hits %v", scan.Hits())
				}
			}
		})
	}
	b.Run("head", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if hits := m.MatchHead(head); len(hits) != 0 {
				b.Fatalf("hits %v", hits)
			}
		}
	})
	commented := *head
	commented.RawQuery += "&note=a+/*+draft+*/+b"
	b.Run("head-comment", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if hits := m.MatchHead(&commented); len(hits) != 0 {
				b.Fatalf("hits %v", hits)
			}
		}
	})
}

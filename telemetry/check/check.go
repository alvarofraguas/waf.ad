// Package check answers one question about a rule part: which of its
// patterns does this value match, at this place of a request. The answer is
// the front door's: the matching is package rulematch, the code the front
// door runs, with the same decoding, the same folding and the same meaning
// of each place (SPEC.md sections 6.5 and 6.6).
//
// A rule part is read in the format of packs/rules/core.json. Nothing here
// verifies a signature: the package says what a list of patterns matches,
// not whether the list is to be trusted.
//
// The package imports nothing of this module but rulematch and
// telemetry/shape.
package check

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	"web-edge-agent/rulematch"
	"web-edge-agent/telemetry/shape"
)

// The places of a request a value can be matched at.
const (
	Method = "method"
	Host   = "host"
	Path   = "path"
	Query  = "query"
	Body   = "body"
	Header = "header"
)

const (
	// maxPatterns and maxMatch are the bounds a pack holds a rule part to.
	maxPatterns = 4096
	maxMatch    = 1024
	// maxFile is more than a rule part of maxPatterns patterns is.
	maxFile = 16 << 20
)

// Rules is the patterns of one rule part, compiled.
type Rules struct {
	patterns []rulematch.Pattern
	matcher  *rulematch.Matcher
	// headers are the header names the patterns give, folded, and
	// "cookie": the names a value is tried under when none is given.
	headers []string
}

func idOK(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}

func headerOK(name string) bool {
	if name == rulematch.AnyHeader {
		return true
	}
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// New compiles a list of patterns. It holds them to what a pack holds a
// rule part to: an id of lower-case letters, digits and "._-", given once;
// a place of method, host, path, query, query-end, body or header; a header
// name for a header pattern and only there; 1 to 1024 bytes to match.
func New(patterns []rulematch.Pattern) (*Rules, error) {
	if len(patterns) > maxPatterns {
		return nil, fmt.Errorf("check: %d patterns; a rule part holds at most %d", len(patterns), maxPatterns)
	}
	seen := map[string]bool{}
	names := map[string]bool{"cookie": true}
	for _, p := range patterns {
		if !idOK(p.ID) || seen[p.ID] {
			return nil, fmt.Errorf("check: pattern id %q is malformed or repeated", p.ID)
		}
		seen[p.ID] = true
		switch p.Where {
		case Method, Host, Path, Query, "query-end", Body, Header:
		default:
			return nil, fmt.Errorf("check: pattern %s: unknown place %q", p.ID, p.Where)
		}
		if (p.Where == Header) != (p.Header != "") || p.Header != "" && !headerOK(p.Header) {
			return nil, fmt.Errorf("check: pattern %s: a header name is required for a header pattern and only there", p.ID)
		}
		if len(p.Match) == 0 || len(p.Match) > maxMatch {
			return nil, fmt.Errorf("check: pattern %s: match must be 1 to %d bytes", p.ID, maxMatch)
		}
		if p.Where == Header && p.Header != rulematch.AnyHeader {
			names[rulematch.HeaderKey(p.Header)] = true
		}
	}
	r := &Rules{patterns: append([]rulematch.Pattern(nil), patterns...), matcher: rulematch.NewMatcher(patterns)}
	for name := range names {
		r.headers = append(r.headers, name)
	}
	sort.Strings(r.headers)
	return r, nil
}

// Load reads a rule part: one JSON object whose "patterns" is a list of
//
//	{"id": "sqli.union-select-query", "where": "query", "match": "dW5pb24gc2VsZWN0"}
//
// with "match" in base64 and "header" beside it for a header pattern. The
// other fields of a rule part ("sequence", "expires", "profiles",
// "snapshot") may be there and are not read; any other field, and anything
// after the object, is an error.
func Load(data []byte) (*Rules, error) {
	var part struct {
		Sequence json.RawMessage `json:"sequence"`
		Expires  json.RawMessage `json:"expires"`
		Profiles json.RawMessage `json:"profiles"`
		Snapshot json.RawMessage `json:"snapshot"`
		Patterns []struct {
			ID     string `json:"id"`
			Where  string `json:"where"`
			Header string `json:"header"`
			Match  []byte `json:"match"`
		} `json:"patterns"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&part); err != nil {
		return nil, fmt.Errorf("check: rule part: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("check: rule part: trailing data after the JSON object")
	}
	patterns := make([]rulematch.Pattern, len(part.Patterns))
	for i, p := range part.Patterns {
		patterns[i] = rulematch.Pattern{ID: p.ID, Where: p.Where, Header: p.Header, Match: p.Match}
	}
	return New(patterns)
}

// LoadFile reads the rule part in the file at path (see Load).
func LoadFile(path string) (*Rules, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, fmt.Errorf("check: rule part: larger than %d bytes", maxFile)
	}
	return Load(data)
}

// Patterns returns a copy of the list of patterns.
func (r *Rules) Patterns() []rulematch.Pattern {
	return append([]rulematch.Pattern(nil), r.patterns...)
}

// Vocabulary is the vocabulary these patterns give: the reviewed keywords
// and the words of the patterns. The vocabulary of a version of the product
// (shape.Product) is the one of the rule part published with it.
func (r *Rules) Vocabulary() *shape.Vocabulary {
	lits := make([][]byte, len(r.patterns))
	for i, p := range r.patterns {
		lits[i] = p.Match
	}
	return shape.NewVocabulary(lits)
}

// ids is the pattern ids of hits, each once, sorted.
func ids(lists ...[]rulematch.Hit) []string {
	seen := map[string]bool{}
	var out []string
	for _, hits := range lists {
		for _, h := range hits {
			if !seen[h.ID] {
				seen[h.ID] = true
				out = append(out, h.ID)
			}
		}
	}
	sort.Strings(out)
	return out
}

// body matches a whole body as the front door matches one it holds: the
// rolling match over the bytes in every normalized form, then the
// "query-end" patterns at the end of the body read as a form and of each
// value in fields.
func (r *Rules) body(body []byte, fields []rulematch.Field, values ...[]byte) []rulematch.Hit {
	scan := r.matcher.NewBodyScan()
	scan.Write(body)
	scan.Finish()
	scan.Ends(body, fields)
	for _, v := range values {
		scan.Value(v)
	}
	return scan.Hits()
}

// Match returns the ids of the patterns that data matches when it is the
// whole of one part of a request, as that part was sent:
//
//	method   the method; matched as sent only
//	host     the host; matched as sent only
//	path     the raw path: as sent, and decoded twice and then folded
//	query    the raw query, without its "?": as sent, decoded twice and
//	         folded, each of its values, and the "query-end" patterns at
//	         the end of the query and of each value
//	body     the body: as sent, decoded twice, with JSON escapes read, those
//	         folded, and the "query-end" patterns at its end read as a form
//	header   the value of a header, under every header name the patterns
//	         give and as a cookie; MatchHeader takes one name and
//	         MatchHeaderKind the kind of header a miss carries
//
// The ids are sorted and each is there once. A "query-end" pattern is
// reported for the query or the body it ended. An unknown place is an error.
func (r *Rules) Match(place string, data []byte) ([]string, error) {
	head := r.matcher.Head()
	switch place {
	case Method:
		head.Method(string(data))
	case Host:
		head.Host(string(data))
	case Path:
		head.Path(string(data))
	case Query:
		head.Query(string(data))
	case Header:
		for _, name := range r.headers {
			head.Header(name, string(data))
		}
	case Body:
		return ids(r.body(data, nil)), nil
	default:
		return nil, fmt.Errorf("check: unknown place %q", place)
	}
	return ids(head.Hits()), nil
}

// MatchHeader returns the ids of the patterns the value of the header name
// matches: those for that name and those for every header.
func (r *Rules) MatchHeader(name string, value []byte) []string {
	head := r.matcher.Head()
	head.Header(name, string(value))
	return ids(head.Hits())
}

// MatchHeaderKind returns the ids of the patterns the value of a header of
// a kind matches. The kind is what a miss in a header carries in place of
// the header's name (batch.HeaderKinds), and the value is matched as the
// front door matched the value the shape of such a miss was made from:
//
//	cookie      the value of one cookie, without its name: the patterns
//	            for the Cookie header and those for every header
//	user-agent  the value of the header: the patterns for User-Agent and
//	            those for every header
//	referer     the same for Referer
//	other       the value of any other header. Its name is not known, so
//	            the answer is every pattern that some other header could
//	            match: the patterns for every header, and those for each
//	            header name the patterns give but the three above and the
//	            headers the front door never reads (Set-Cookie,
//	            Authorization, Proxy-Authorization). A header whose name
//	            says it holds a secret is not read either; which names
//	            those are is the front door's to say, so a pattern for
//	            such a name may be in the answer.
//
// The ids are sorted and each is there once. An unknown kind is an error.
func (r *Rules) MatchHeaderKind(kind string, value []byte) ([]string, error) {
	head := r.matcher.Head()
	switch kind {
	case "cookie", "user-agent", "referer":
		head.Header(kind, string(value))
	case "other":
		// A name no pattern gives asks the patterns for every header.
		head.Header("x-other", string(value))
		for _, name := range r.headers {
			switch name {
			case "cookie", "user-agent", "referer", "set-cookie", "authorization", "proxy-authorization":
			default:
				head.Header(name, string(value))
			}
		}
	default:
		return nil, fmt.Errorf("check: unknown kind of header %q", kind)
	}
	return ids(head.Hits()), nil
}

// escape writes value as the value of a form: every byte but letters and
// digits as %XX.
func escape(value []byte) []byte {
	const hex = "0123456789ABCDEF"
	out := make([]byte, 0, 3*len(value))
	for _, c := range value {
		if c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9' {
			out = append(out, c)
			continue
		}
		out = append(out, '%', hex[c>>4], hex[c&15])
	}
	return out
}

// MatchValue returns the ids of the patterns that value matches when it is
// the value of one field, decoded, at place. For the query it is matched as
// the query "v=" and the value written as a form writes it. For the body it
// is matched as that form sent as a body and also as a value that a
// multipart or a JSON body carries. So a pattern that begins with the "=" of
// a field, or that must end the value, matches as it does in a request. For
// any other place MatchValue is Match.
//
// This is the question to ask about a shape: a shape stands for a value.
func (r *Rules) MatchValue(place string, value []byte) ([]string, error) {
	switch place {
	case Query:
		return r.Match(Query, append([]byte("v="), escape(value)...))
	case Body:
		form := append([]byte("v="), escape(value)...)
		return ids(r.body(form, []rulematch.Field{{Name: "v", Value: value}}, value)), nil
	}
	return r.Match(place, value)
}

// Request is the parts of one request, as sent.
type Request struct {
	Method string
	Host   string
	Path   string // raw, as sent
	Query  string // raw, without the "?"
	// Headers are the header fields in the order sent.
	Headers []rulematch.Header
	Body    []byte
}

// MatchRequest returns every hit of the request: its head, then its body.
// Each hit names its pattern and the place it was found at. A pattern is
// there once for the head and once for the body at most.
func (r *Rules) MatchRequest(req Request) []rulematch.Hit {
	hits := r.matcher.MatchHead(&rulematch.Head{Method: req.Method, Host: req.Host, Path: req.Path, RawQuery: req.Query, Headers: req.Headers})
	if len(req.Body) == 0 {
		return hits
	}
	return append(hits, r.body(req.Body, nil)...)
}

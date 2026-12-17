package frontdoor

import (
	"web-edge-agent/internal/pack"
	"web-edge-agent/rulematch"
)

// The matching itself is the public package rulematch: the automaton, the
// normalization ahead of it and what a pattern's place means. The front
// door keeps its own names for it here, and gives it the request it parsed.

type (
	// Hit is one signed pattern found in a request.
	Hit = rulematch.Hit
	// Field is one named value split out of a query, a form, a multipart
	// body, or a JSON document.
	Field = rulematch.Field
	// BodyScan is the rolling match over one body.
	BodyScan = rulematch.BodyScan
	// ViewScan is the match over one more normalized copy of body content.
	ViewScan = rulematch.ViewScan

	automaton = rulematch.Automaton
)

const (
	maxFields  = rulematch.MaxFields
	viewWindow = rulematch.ViewWindow
)

// Matcher matches a request against the signed patterns of a pack. It makes
// no model call and builds nothing from the request.
type Matcher struct{ *rulematch.Matcher }

// NewMatcher compiles the patterns of a pack.
func NewMatcher(patterns []pack.Pattern) *Matcher {
	list := make([]rulematch.Pattern, len(patterns))
	for i, p := range patterns {
		list[i] = rulematch.Pattern{ID: p.ID, Where: p.Where, Header: p.Header, Match: p.Match}
	}
	return &Matcher{rulematch.NewMatcher(list)}
}

// MatchHead matches the method, host, path, query, and the headers the pack
// names, on the bytes as sent and on the normalized copy. The normalized copy
// of the path, the query and a header is matched decoded and then folded;
// the method and the host are matched as sent only.
func (m *Matcher) MatchHead(req *Request) []Hit {
	s := m.Head()
	s.Method(req.Method)
	// A method override header names the method a framework serves the
	// request as (review S-13).
	for _, o := range methodOverrides(req) {
		s.MethodOverride(o)
	}
	s.Host(req.Host)
	s.Path(req.Path)
	s.Query(req.RawQuery)
	if s.HasHeaders() {
		for _, h := range req.Headers {
			s.Header(h.Name, h.Value)
		}
	}
	return s.Hits()
}

func newAutomaton(patterns [][]byte) *automaton { return rulematch.NewAutomaton(patterns) }

func unhex(c byte) (byte, bool) { return rulematch.Unhex(c) }

func percentDecode(dst, src []byte, plus, final bool) ([]byte, int) {
	return rulematch.PercentDecode(dst, src, plus, final)
}

func jsonUnescape(dst, src []byte, final bool) ([]byte, int) {
	return rulematch.JSONUnescape(dst, src, final)
}

func decodeTwice(data []byte, plus bool) []byte { return rulematch.DecodeTwice(data, plus) }

func formFields(data []byte) []Field { return rulematch.FormFields(data) }

func cookieUnquoted(v string) (string, bool) { return rulematch.CookieUnquoted(v) }

func foldBytes(dst, src []byte) []byte { return rulematch.FoldBytes(dst, src) }

func headerKey(name string) string { return rulematch.HeaderKey(name) }

// methodOverrides returns the methods the request's override headers name.
func methodOverrides(req *Request) []string {
	var out []string
	for _, h := range req.Headers {
		if o, ok := rulematch.MethodOverride(h.Name, h.Value); ok {
			out = append(out, o)
		}
	}
	return out
}

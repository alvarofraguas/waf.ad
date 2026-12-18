package frontdoor

import (
	"bytes"
	"strconv"
)

// The shape of a request path, judged without a pattern (section 6.5). A web
// server and the framework behind it do not always agree on where a path
// ends, what a segment of dots means or which character ends a line, and a
// fault of that kind is reached with a path no page of the site has. The
// front door does not know the fault. It knows the shapes: each is its own
// rule, reported when seen and refused when the pack arms it.
//
//	request.path-dots        a segment that is three or more dots
//	request.path-cookieless  a segment in the form of an ASP.NET cookieless
//	                         token, "(S(...))"
//	request.path-separator   a Unicode line or paragraph separator, or NEL
//	request.path-long        a path longer than the site's path-max-bytes
//	request.path-quote       a typographic quote; looked for only when the
//	                         pack arms the rule, a page title may hold one

// pathShape is one shape found in a request: the rule and its detail.
type pathShape struct {
	rule, detail string
}

// pathShapes returns the shapes of the request target, each rule once, in
// the order above. The path is read decoded once and decoded twice, like the
// path marks. max is the longest decoded path the site takes, 0 for no
// limit. quotes says whether typographic quotes are looked for.
func pathShapes(path, query string, max int, quotes bool) []pathShape {
	once, _ := percentDecode(nil, []byte(path), false, true)
	forms := [][]byte{once}
	if twice, _ := percentDecode(nil, once, false, true); !bytes.Equal(twice, once) {
		forms = append(forms, twice)
	}
	var dots, cookieless, separator, quote bool
	for _, f := range forms {
		dots = dots || dotRun(f, false)
		cookieless = cookieless || cookielessSegment(f)
		separator = separator || hasSeparator(f)
		quote = quote || quotes && hasTypographicQuote(f)
	}
	where := "path"
	if !dots && query != "" {
		// A server that splits path and query at another place than the
		// front door reads the segment of dots out of what is the query
		// here. Only that shape is looked for in the query: its text is
		// the visitor's.
		dots = queryDots(query)
		where = "query"
	}
	var out []pathShape
	if dots {
		out = append(out, pathShape{RulePathDots, where})
	}
	if cookieless {
		out = append(out, pathShape{RulePathCookieless, ""})
	}
	if separator {
		out = append(out, pathShape{RulePathSeparator, ""})
	}
	if max > 0 && len(once) > max {
		out = append(out, pathShape{RulePathLong, "bytes=" + strconv.Itoa(len(once))})
	}
	if quote {
		out = append(out, pathShape{RulePathQuote, ""})
	}
	return out
}

// queryDots reports the segment of dots in a query, decoded once or twice.
func queryDots(query string) bool {
	q, _ := percentDecode(nil, []byte(query), false, true)
	if dotRun(q, true) {
		return true
	}
	q2, _ := percentDecode(nil, q, false, true)
	return !bytes.Equal(q2, q) && dotRun(q2, true)
}

func isSlash(c byte) bool { return c == '/' || c == '\\' }

// dotRun reports a run of three or more dots that stands as a whole segment.
// In a path the run lies between two separators, or a separator and an end;
// a matrix parameter and spaces after it do not change that, IIS drops
// them. In a query the run is a whole segment of a value and has a
// separator on at least one side, so the dots that end a sentence are not
// one.
func dotRun(b []byte, query bool) bool {
	for i := 0; i < len(b); i++ {
		if b[i] != '.' {
			continue
		}
		start := i
		for i < len(b) && b[i] == '.' {
			i++
		}
		if i-start < 3 {
			continue
		}
		end := i
		for end < len(b) && b[end] == ' ' {
			end++
		}
		slashBefore := start > 0 && isSlash(b[start-1])
		slashAfter := end < len(b) && isSlash(b[end])
		if !query {
			before := start == 0 || slashBefore
			after := end == len(b) || slashAfter || b[end] == ';'
			if before && after {
				return true
			}
			continue
		}
		before := start == 0 || slashBefore || b[start-1] == '=' || b[start-1] == '&'
		after := end == len(b) || slashAfter || b[end] == '&'
		if before && after && (slashBefore || slashAfter) {
			return true
		}
	}
	return false
}

// cookielessSegment reports a path segment in the form ASP.NET reads as a
// cookieless token and takes out of the path: "(", a letter, "(", a value,
// "))", as in "(S(...))" and "(X(1)S(...))".
func cookielessSegment(b []byte) bool {
	for len(b) > 0 {
		seg := b
		if i := bytes.IndexFunc(b, func(r rune) bool { return r == '/' || r == '\\' }); i >= 0 {
			seg, b = b[:i], b[i+1:]
		} else {
			b = nil
		}
		if len(seg) >= 5 && seg[0] == '(' && isLetter(seg[1]) && seg[2] == '(' && bytes.HasSuffix(seg, []byte("))")) {
			return true
		}
	}
	return false
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// hasSeparator reports U+2028, U+2029 or U+0085: characters a compiler or a
// log reads as the end of a line and no path of a site holds.
func hasSeparator(b []byte) bool {
	return bytes.Contains(b, []byte(" ")) || bytes.Contains(b, []byte(" ")) || bytes.Contains(b, []byte("\u0085"))
}

// hasTypographicQuote reports one of U+2018 to U+201F, the curly quotes some
// languages read as the quotes of a string.
func hasTypographicQuote(b []byte) bool {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == 0xE2 && b[i+1] == 0x80 && b[i+2] >= 0x98 && b[i+2] <= 0x9F {
			return true
		}
	}
	return false
}

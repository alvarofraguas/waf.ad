// Package rulematch is the matching of a request against literal patterns:
// the automaton, the normalization a value goes through before it is matched
// (percent-decoding twice, JSON escapes, the folding of case, white space and
// inline comments, the command line view), and what a pattern's place means
// (SPEC.md sections 6.5 and 6.6).
//
// It is the front door's matcher. It is a public package and imports nothing
// of this module, so that a program outside the module that asks "would the
// rules refuse this value" gets the front door's own answer and not a copy
// of it. It makes no model call and builds nothing from the request.
package rulematch

import "strings"

// AnyHeader as a pattern's header name matches the value of every request
// header.
const AnyHeader = "*"

// Pattern is one literal byte string and the part of a request it is looked
// for in: "method", "host", "path", "query", "query-end", "body" or
// "header". Header is the header name of a "header" pattern, or AnyHeader.
type Pattern struct {
	ID     string
	Where  string
	Header string
	Match  []byte
}

// Header is one header field as parsed.
type Header struct{ Name, Value string }

// Head is the parts of a request head that are matched, as they were sent.
type Head struct {
	Method   string
	Host     string
	Path     string // raw, as sent
	RawQuery string // raw, without the "?"
	Headers  []Header
}

// HeaderKey folds a header name the way a CGI-style server names its
// variable: case is ignored and "_" is "-" (X_Forwarded_For and
// X-Forwarded-For are both HTTP_X_FORWARDED_FOR).
func HeaderKey(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// methodOverrideHeaders name a method a framework serves the request as.
// They are forwarded, and the request is judged as that method too.
var methodOverrideHeaders = []string{"x-http-method-override", "x-http-method", "x-method-override"}

// MethodOverride reports whether the header is one that names a method a
// framework serves the request as, and returns that method in upper case.
func MethodOverride(name, value string) (method string, ok bool) {
	key := HeaderKey(name)
	for _, n := range methodOverrideHeaders {
		if key == n {
			method = strings.ToUpper(strings.TrimSpace(value))
			return method, method != ""
		}
	}
	return "", false
}

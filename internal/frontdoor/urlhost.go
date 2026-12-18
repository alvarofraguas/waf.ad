package frontdoor

import "strings"

// How a browser reads the address it is sent to (the URL standard browsers
// follow). The front door judges the host of a redirect, and it must find
// the host the browser will go to:
//
//   - bytes up to the space at either end are not part of the address, and
//     a tab or a line break is not there wherever it stands;
//   - after a scheme of the web (http, https, ws, wss, ftp) any run of "/"
//     and "\" comes before the host, and so does no slash at all;
//   - with no scheme, two or more of "/" and "\" in any mix at the start
//     come before a host; anything else is a path of the page's own host;
//   - the host ends at "/", "\", "?" or "#", what stands before its last
//     "@" is not the host, and a percent-encoded byte in it is that byte.
const (
	// addrSame: a path, a query or a fragment of the page's own host.
	addrSame = iota
	// addrHost: the address names a host; it may still be one no host can
	// have.
	addrHost
	// addrOpaque: a scheme that is followed by no host ("mailto:").
	addrOpaque
)

// webSchemes are the schemes after which a browser reads a host whatever
// slashes follow.
var webSchemes = map[string]bool{"http": true, "https": true, "ws": true, "wss": true, "ftp": true}

// browserAddress reads ref as a browser does. For addrHost, authority is
// the host and its port as written, percent-decoded; for addrOpaque, scheme
// is the scheme in lower case.
func browserAddress(ref string) (kind int, authority, scheme string) {
	start, end := 0, len(ref)
	for start < end && ref[start] <= ' ' {
		start++
	}
	for end > start && ref[end-1] <= ' ' {
		end--
	}
	ref = ref[start:end]
	if strings.ContainsAny(ref, "\t\r\n") {
		ref = strings.Map(func(r rune) rune {
			if r == '\t' || r == '\r' || r == '\n' {
				return -1
			}
			return r
		}, ref)
	}
	slash := func(c byte) bool { return c == '/' || c == '\\' }
	rest, web := ref, false
	if n := schemeEnd(ref); n > 0 {
		scheme = strings.ToLower(ref[:n])
		rest = ref[n+1:]
		switch {
		case webSchemes[scheme]:
			web = true
		case strings.HasPrefix(rest, "//"):
			// Another scheme has a host only after "//".
			rest = rest[2:]
		default:
			return addrOpaque, "", scheme
		}
	} else {
		run := 0
		for run < len(ref) && slash(ref[run]) {
			run++
		}
		if run < 2 {
			return addrSame, "", ""
		}
		web = true
	}
	if web {
		for len(rest) > 0 && slash(rest[0]) {
			rest = rest[1:]
		}
	}
	stop := "/?#"
	if web {
		stop = `/\?#`
	}
	if i := strings.IndexAny(rest, stop); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	if strings.IndexByte(rest, '%') >= 0 {
		decoded, _ := percentDecode(nil, []byte(rest), false, true)
		rest = string(decoded)
	}
	return addrHost, rest, scheme
}

// schemeEnd is the index of the ":" that ends the scheme ref starts with,
// or 0 when it starts with none: a letter, then letters, digits, "+", "-"
// and ".".
func schemeEnd(ref string) int {
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		switch {
		case c|0x20 >= 'a' && c|0x20 <= 'z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		case i > 0 && c == ':':
			return i
		default:
			return 0
		}
	}
	return 0
}

// maxHostDetail is the most of a host that could not be read that a finding
// carries.
const maxHostDetail = 64

// unreadHost is how a host that could not be read is written in a finding:
// its printable bytes, never empty.
func unreadHost(authority string) string {
	b := make([]byte, 0, maxHostDetail)
	for i := 0; i < len(authority) && len(b) < maxHostDetail; i++ {
		if c := authority[i]; c > ' ' && c < 0x7F {
			b = append(b, c)
		} else {
			b = append(b, '?')
		}
	}
	if len(b) == 0 {
		return "?"
	}
	return string(b)
}

// refreshAddress is the address a Refresh header sends the browser to: what
// follows the time and a ";" or ",", with or without "url=" and quotes. It
// is "" when the header only reloads the page.
func refreshAddress(v string) string {
	i := strings.IndexAny(v, ";,")
	if i < 0 {
		return ""
	}
	v = strings.TrimSpace(v[i+1:])
	if len(v) >= 3 && strings.EqualFold(v[:3], "url") {
		if rest := strings.TrimLeft(v[3:], " \t"); strings.HasPrefix(rest, "=") {
			v = strings.TrimSpace(rest[1:])
		}
	}
	if len(v) > 0 && (v[0] == '"' || v[0] == '\'') {
		q := v[0]
		v = v[1:]
		if end := strings.IndexByte(v, q); end >= 0 {
			v = v[:end]
		}
	}
	return v
}

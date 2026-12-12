package frontdoor

import (
	"bytes"
	"net/url"
	"strings"
	"sync"
)

// finding is one response condition from the table in section 9.
type finding struct {
	Rule   string
	Detail string
}

// onceSet reports a thing the first time it is seen and again only after it
// changed: response conditions are checked once per change, not once per
// request. It is a fixed size; when full, a new key takes the place of one
// recorded before, so a new condition is still reported. Reporting is all it
// decides: an armed reject acts on every response (txn.respRule).
type onceSet struct {
	mu   sync.Mutex
	seen map[string]string
}

const maxOnce = 4096

func newOnceSet() *onceSet { return &onceSet{seen: map[string]string{}} }

// Changed records value for key and reports whether it differs from the
// value recorded before. An empty value means the condition is absent.
func (o *onceSet) Changed(key, value string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	old, ok := o.seen[key]
	if ok && old == value {
		return false
	}
	if !ok {
		if value == "" {
			return false
		}
		if len(o.seen) >= maxOnce {
			for k := range o.seen {
				delete(o.seen, k)
				break
			}
		}
	}
	o.seen[key] = value
	return value != ""
}

// originHost returns the host name and the port of an origin or a URL, in
// the form the pack's lists are stored in (hostPort). The name is "" when
// there is none to read.
func originHost(origin string) (name, port string) {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Host == "" {
		return "", ""
	}
	name, ok := hostName(u.Host)
	if !ok {
		return "", ""
	}
	return name, hostPort(u.Host)
}

// hostKey is how a host is written in a finding and in a list: the name,
// and the port when it is not one of the web's own.
func hostKey(name, port string) string {
	if port == "" {
		return name
	}
	return name + ":" + port
}

// ownOrigin reports whether a host and port are the site itself: one of its
// names, on a port of the web, on the port this request came to, or on a
// port site-hosts lists for the name. Another port of the same name is
// another origin.
func ownOrigin(cfg *Config, req *Request, name, port string) bool {
	if !cfg.Hosts[name] {
		return false
	}
	return port == "" || cfg.Hosts[name+":"+port] || (req != nil && port == hostPort(req.Host))
}

// foreignOrigin returns the Origin or Referer host of a request when it is
// another site. A request with neither is not failed for that reason.
func foreignOrigin(cfg *Config, req *Request) string {
	for _, name := range []string{"Origin", "Referer"} {
		v := req.Get(name)
		if v == "" {
			continue
		}
		host, port := originHost(v)
		if host == "" {
			if name == "Origin" && v != "null" {
				return v
			}
			if name == "Origin" {
				return "null"
			}
			continue
		}
		if !ownOrigin(cfg, req, host, port) && !cfg.CORSOrigins[hostKey(host, port)] {
			return hostKey(host, port)
		}
		return ""
	}
	return ""
}

// redirectHost returns the host a Location header points at when that host
// is outside the site and outside the redirect allowlist.
func redirectHost(cfg *Config, req *Request, location string) string {
	// A browser reads a backslash as a slash.
	loc := strings.ReplaceAll(strings.TrimSpace(location), `\`, "/")
	u, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	if u.Host == "" {
		return ""
	}
	host, ok := hostName(u.Host)
	if !ok {
		return u.Host
	}
	port := hostPort(u.Host)
	if ownOrigin(cfg, req, host, port) || cfg.RedirectHosts[hostKey(host, port)] {
		return ""
	}
	return hostKey(host, port)
}

func isHTML(contentType string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "text/html")
}

func isText(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	return strings.HasPrefix(ct, "text/") || strings.Contains(ct, "html") || strings.Contains(ct, "json") || strings.Contains(ct, "xml")
}

// checkResponseHeaders returns the header conditions of one response.
func checkResponseHeaders(cfg *Config, req *Request, resp *Response) []finding {
	var out []finding
	if loc := resp.Get("Location"); loc != "" {
		if host := redirectHost(cfg, req, loc); host != "" {
			out = append(out, finding{RuleLocation, host})
		}
	}
	if acao := strings.TrimSpace(resp.Get("Access-Control-Allow-Origin")); acao != "" {
		credentials := strings.EqualFold(strings.TrimSpace(resp.Get("Access-Control-Allow-Credentials")), "true")
		switch {
		case acao == "*":
			if credentials {
				out = append(out, finding{RuleCORS, "*"})
			}
		case strings.EqualFold(acao, strings.TrimSpace(req.Get("Origin"))):
			host, port := originHost(acao)
			if !ownOrigin(cfg, req, host, port) && !cfg.CORSOrigins[hostKey(host, port)] {
				if host == "" {
					host = "null"
				}
				out = append(out, finding{RuleCORS, hostKey(host, port)})
			}
		}
	}
	if isHTML(resp.Get("Content-Type")) && resp.Status >= 200 && resp.Status < 300 {
		framed := resp.Get("X-Frame-Options") != ""
		for _, csp := range resp.Values("Content-Security-Policy") {
			if strings.Contains(strings.ToLower(csp), "frame-ancestors") {
				framed = true
			}
		}
		if !framed {
			out = append(out, finding{RuleFrame, "missing"})
		}
	}
	if cfg.HTTPS && resp.Get("Strict-Transport-Security") == "" {
		out = append(out, finding{RuleHSTS, "missing"})
	}
	return out
}

// scriptScanner finds the hosts of script elements in an HTML response as
// the body goes by. It keeps a bounded tail, never the body.
type scriptScanner struct {
	carry []byte
	lower []byte // scratch for the folded copy of one window
}

// lowerASCII appends src to dst with the letters A to Z in lower case and
// every other byte as it is, so the result has the length of src and an
// offset found in it is the same offset in src. A Unicode fold does not
// keep the length: bytes that are not UTF-8 grow to U+FFFD and some letters
// change size, which is how a page in ISO-8859-1 once moved the scanner's
// offsets past the end of the window. HTML names are matched this way too:
// only ASCII letters are case-insensitive in a tag or attribute name.
func lowerASCII(dst, src []byte) []byte {
	n := len(dst)
	dst = append(dst, src...)
	for i, c := range dst[n:] {
		if c >= 'A' && c <= 'Z' {
			dst[n+i] = c + 'a' - 'A'
		}
	}
	return dst
}

const maxScriptTag = 2 << 10

// Write scans the next window and calls found for each script host.
func (s *scriptScanner) Write(p []byte, found func(host string)) {
	buf := p
	if len(s.carry) > 0 {
		buf = append(s.carry, p...)
	}
	s.lower = lowerASCII(s.lower[:0], buf)
	lower := s.lower
	pos := 0
	keep := len(buf)
	for {
		i := bytes.Index(lower[pos:], []byte("<script"))
		if i < 0 {
			// Keep a tail that may be the start of "<script".
			keep = max(len(buf)-6, pos)
			break
		}
		start := pos + i
		end := bytes.IndexByte(lower[start:], '>')
		if end < 0 {
			if len(buf)-start > maxScriptTag {
				keep = len(buf) - 6
			} else {
				keep = start
			}
			break
		}
		if host := scriptSrcHost(buf[start : start+end]); host != "" {
			found(host)
		}
		pos = start + end + 1
	}
	if keep < 0 {
		keep = 0
	}
	s.carry = append(s.carry[:0], buf[keep:]...)
}

// scriptSrcHost returns the host of the src attribute in one script tag, or
// "" when the script is inline or comes from the site itself.
func scriptSrcHost(tag []byte) string {
	lower := lowerASCII(nil, tag)
	pos := 0
	for {
		i := bytes.Index(lower[pos:], []byte("src"))
		if i < 0 {
			return ""
		}
		at := pos + i
		pos = at + 3
		if at == 0 || !(lower[at-1] == ' ' || lower[at-1] == '\t' || lower[at-1] == '\n' || lower[at-1] == '\r' || lower[at-1] == '/' || lower[at-1] == '"' || lower[at-1] == '\'') {
			continue
		}
		rest := bytes.TrimLeft(tag[pos:], " \t\r\n")
		if len(rest) == 0 || rest[0] != '=' {
			continue
		}
		rest = bytes.TrimLeft(rest[1:], " \t\r\n")
		var value []byte
		if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
			end := bytes.IndexByte(rest[1:], rest[0])
			if end < 0 {
				value = rest[1:]
			} else {
				value = rest[1 : 1+end]
			}
		} else if end := bytes.IndexAny(rest, " \t\r\n"); end >= 0 {
			value = rest[:end]
		} else {
			value = rest
		}
		v := strings.ReplaceAll(strings.TrimSpace(string(value)), `\`, "/")
		lv := strings.ToLower(v)
		switch {
		case strings.HasPrefix(lv, "http://"):
			v = v[7:]
		case strings.HasPrefix(lv, "https://"):
			v = v[8:]
		case strings.HasPrefix(lv, "//"):
			v = v[2:]
		default:
			return ""
		}
		if end := strings.IndexAny(v, "/?#"); end >= 0 {
			v = v[:end]
		}
		if at := strings.LastIndexByte(v, '@'); at >= 0 {
			v = v[at+1:]
		}
		if host, ok := hostName(v); ok {
			return host
		}
		return strings.ToLower(v)
	}
}

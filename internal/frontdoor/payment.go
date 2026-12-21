package frontdoor

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"sort"
	"strings"
	"sync"
)

// Payment-page script and security-header tamper monitoring (PCI DSS v4.0.1
// requirements 6.4.3 and 11.6.1). On responses to paths marked MarkPayment,
// frontdoor fingerprints both the effective security headers sent to the
// browser and every <script> element in the HTML response body without
// buffering the page in memory.

const maxPaymentBaselines = 256

type paymentFingerprint struct {
	headers string
	scripts string
}

type paymentBaseline struct {
	mu   sync.Mutex
	seen map[string]paymentFingerprint
}

func newPaymentBaseline() *paymentBaseline {
	return &paymentBaseline{seen: map[string]paymentFingerprint{}}
}

func (b *paymentBaseline) reset() {
	b.mu.Lock()
	clear(b.seen)
	b.mu.Unlock()
}

// check records the first fingerprint seen for path and reports whether
// subsequent responses changed security headers or scripts.
func (b *paymentBaseline) check(path, headerDigest, scriptDigest string) (detail string, changed bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	prev, ok := b.seen[path]
	if !ok {
		if len(b.seen) >= maxPaymentBaselines {
			for k := range b.seen {
				delete(b.seen, k)
				break
			}
		}
		b.seen[path] = paymentFingerprint{headers: headerDigest, scripts: scriptDigest}
		return "", false
	}
	hDiff := prev.headers != headerDigest
	sDiff := scriptDigest != "" && prev.scripts != "" && prev.scripts != scriptDigest
	if !hDiff && !sDiff {
		if prev.scripts == "" && scriptDigest != "" {
			prev.scripts = scriptDigest
			b.seen[path] = prev
		}
		return "", false
	}
	switch {
	case hDiff && sDiff:
		return "security headers and scripts changed", true
	case hDiff:
		return "security headers changed", true
	default:
		return "scripts changed", true
	}
}

var paymentSecHeaders = []string{
	"content-security-policy",
	"strict-transport-security",
	"x-frame-options",
	"x-content-type-options",
}

// paymentHeaderDigest hashes the effective security headers delivered to the
// browser after frontdoor's strip and extra header modifications.
func paymentHeaderDigest(resp *Response, extra []Header, strip map[string]bool) string {
	vals := make(map[string][]string, len(paymentSecHeaders))
	for _, h := range resp.Headers {
		k := strings.ToLower(h.Name)
		if strip[k] {
			continue
		}
		for _, want := range paymentSecHeaders {
			if k == want {
				vals[k] = append(vals[k], strings.TrimSpace(h.Value))
				break
			}
		}
	}
	for _, h := range extra {
		k := strings.ToLower(h.Name)
		for _, want := range paymentSecHeaders {
			if k == want {
				vals[k] = append(vals[k], strings.TrimSpace(h.Value))
				break
			}
		}
	}
	sum := sha256.New()
	for _, k := range paymentSecHeaders {
		sum.Write([]byte(k))
		sum.Write([]byte{0})
		for _, v := range vals[k] {
			sum.Write([]byte(v))
			sum.Write([]byte{1})
		}
		sum.Write([]byte{2})
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// paymentScriptScanner streams an HTML body and collects the inventory of
// external script src values (with integrity if set) and sha256-<base64>
// hashes of inline script bodies.
type paymentScriptScanner struct {
	carry   []byte
	lower   []byte
	inBody  bool
	bodyH   hash.Hash
	entries []string
}

// Write scans the next HTML window. When allow is non-empty, onUnauth is
// called for each script whose src or sha256-... hash is not in allow.
func (s *paymentScriptScanner) Write(p []byte, allow map[string]bool, onUnauth func(item string)) {
	buf := p
	if len(s.carry) > 0 {
		buf = append(s.carry, p...)
	}
	s.lower = lowerASCII(s.lower[:0], buf)
	lower := s.lower
	pos := 0
	keep := len(buf)
	for pos < len(buf) {
		if s.inBody {
			i := bytes.Index(lower[pos:], []byte("</script"))
			if i < 0 {
				// Keep a 7-byte tail that may start "</script".
				flush := max(len(buf)-7, pos)
				if flush > pos {
					s.bodyH.Write(buf[pos:flush])
				}
				keep = flush
				break
			}
			endTag := bytes.IndexByte(lower[pos+i:], '>')
			if endTag < 0 {
				if len(buf)-(pos+i) > 64 {
					s.bodyH.Write(buf[pos : pos+i])
					s.inBody = false
					pos = pos + i + 8
					continue
				}
				if i > 0 {
					s.bodyH.Write(buf[pos : pos+i])
				}
				keep = pos + i
				break
			}
			if i > 0 {
				s.bodyH.Write(buf[pos : pos+i])
			}
			h := "sha256-" + base64.StdEncoding.EncodeToString(s.bodyH.Sum(nil))
			s.entries = append(s.entries, h)
			if len(allow) > 0 && !allow[h] && onUnauth != nil {
				onUnauth(h)
			}
			s.inBody = false
			pos = pos + i + endTag + 1
			continue
		}
		i := bytes.Index(lower[pos:], []byte("<script"))
		if i < 0 {
			keep = max(len(buf)-6, pos)
			break
		}
		start := pos + i
		// Require tag-name boundary after "<script".
		if start+7 < len(lower) {
			next := lower[start+7]
			if next != '>' && next != ' ' && next != '\t' && next != '\r' && next != '\n' && next != '/' {
				pos = start + 7
				continue
			}
		}
		end := bytes.IndexByte(lower[start:], '>')
		if end < 0 {
			if len(buf)-start > maxScriptTag {
				keep = len(buf) - 6
			} else {
				keep = start
			}
			break
		}
		tag := buf[start : start+end]
		src := scriptAttrValue(tag, "src")
		integrity := scriptAttrValue(tag, "integrity")
		pos = start + end + 1
		if src != "" {
			entry := "src:" + src
			if integrity != "" {
				entry += "|integrity:" + integrity
			}
			s.entries = append(s.entries, entry)
			if len(allow) > 0 && !allow[src] && !allow[entry] && (integrity == "" || !allow[integrity]) && onUnauth != nil {
				onUnauth(src)
			}
			continue
		}
		// Inline script: hash the body up to </script>.
		if s.bodyH == nil {
			s.bodyH = sha256.New()
		} else {
			s.bodyH.Reset()
		}
		s.inBody = true
	}
	if keep < 0 {
		keep = 0
	}
	s.carry = append(s.carry[:0], buf[keep:]...)
}

// Digest returns a stable SHA-256 over the sorted script inventory observed.
func (s *paymentScriptScanner) Digest() string {
	list := append([]string(nil), s.entries...)
	sort.Strings(list)
	sum := sha256.New()
	for _, e := range list {
		sum.Write([]byte(e))
		sum.Write([]byte{0})
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// ExtractPaymentScripts scans an HTML document using the exact same streaming
// <script> extractor as frontdoor and returns the deduplicated, sorted
// payment-script-hashes allowlist entries:
//   - inline <script> bodies: "sha256-<base64>"
//   - external <script src="..."> with SRI integrity: "src:<url>|integrity:<sri>"
//   - external <script src="..."> without integrity: "<url>"
func ExtractPaymentScripts(html []byte) []string {
	var sc paymentScriptScanner
	sc.Write(html, nil, nil)
	if len(sc.entries) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(sc.entries))
	out := make([]string, 0, len(sc.entries))
	for _, e := range sc.entries {
		item := e
		if strings.HasPrefix(e, "src:") && !strings.Contains(e, "|integrity:") {
			item = strings.TrimPrefix(e, "src:")
		}
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func scriptAttrValue(tag []byte, attr string) string {
	lower := lowerASCII(nil, tag)
	want := []byte(attr)
	pos := 0
	for {
		i := bytes.Index(lower[pos:], want)
		if i < 0 {
			return ""
		}
		at := pos + i
		pos = at + len(want)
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
		return strings.TrimSpace(string(value))
	}
}

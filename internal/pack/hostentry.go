package pack

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// HostEntry brings one entry of a host or origin list (the host record
// name, site-hosts, cors-origins, redirect, script-hosts) to the form the
// front door looks up: the name in lower case, without a trailing dot, a
// name in another script in the "xn--" form a browser sends, and the port
// apart. Ports 80 and 443 are the default ports of the web and come back
// as "": an entry without a port names them. With scheme, the entry may be
// written as an origin, "https://name" or "http://name:port", with nothing
// after the port but one "/".
//
// The pack check and the front door both read an entry with this function,
// so an entry the check accepts is one the front door matches.
func HostEntry(entry string, scheme bool) (name, port string, err error) {
	v := entry
	if i := strings.Index(v, "://"); i >= 0 {
		if !scheme {
			return "", "", errors.New("is not a host name: write it without the scheme")
		}
		if s := strings.ToLower(v[:i]); s != "http" && s != "https" {
			return "", "", errors.New("is not an http or https origin")
		}
		v = strings.TrimSuffix(v[i+3:], "/")
		if strings.ContainsAny(v, "/?#@") {
			return "", "", errors.New("is an origin with more than scheme, host and port")
		}
	}
	v, err = asciiName(v)
	if err != nil {
		return "", "", err
	}
	name, port, ok := hostParts(v)
	if !ok {
		return "", "", errors.New("is not a host name (letters, digits, '-', '.', '_', or a bracketed IPv6 address, with an optional :port)")
	}
	if port != "" {
		n, _ := strconv.Atoi(port) // digits, at most five
		if n < 1 || n > 65535 {
			return "", "", fmt.Errorf("has port %s, which is not a port", port)
		}
		port = strconv.Itoa(n)
		if n == 80 || n == 443 {
			port = ""
		}
	}
	return name, port, nil
}

// hostParts mirrors the front door's reading of a Host value: a DNS name or
// a bracketed IPv6 literal in lower case, without the trailing dot, and the
// digits of the port when there is one.
func hostParts(h string) (name, port string, ok bool) {
	h = strings.ToLower(h)
	name = h
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return "", "", false
		}
		name, port = h[:end+1], h[end+1:]
		if port != "" {
			if port[0] != ':' || len(port) == 1 {
				return "", "", false
			}
			port = port[1:]
		}
		if len(name) < 4 {
			return "", "", false
		}
		for i := 1; i < len(name)-1; i++ {
			c := name[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == ':' || c == '.') {
				return "", "", false
			}
		}
	} else {
		if i := strings.LastIndexByte(h, ':'); i >= 0 {
			name, port = h[:i], h[i+1:]
			if port == "" {
				return "", "", false
			}
		}
		name = strings.TrimSuffix(name, ".")
		if name == "" || len(name) > 253 {
			return "", "", false
		}
		for i := 0; i < len(name); i++ {
			c := name[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c == '-' || c == '.' || c == '_') {
				return "", "", false
			}
		}
	}
	if len(port) > 5 {
		return "", "", false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return "", "", false
		}
	}
	return name, port, true
}

// asciiName writes each label of a name that holds letters outside ASCII in
// its "xn--" form. Only lower-cased letters and digits are converted: a
// label with a combining mark or a compatibility form of a letter has more
// than one spelling, and which one a browser sends is not decided here, so
// that label is refused and the entry is written in its "xn--" form.
func asciiName(v string) (string, error) {
	ascii := true
	for i := 0; i < len(v); i++ {
		ascii = ascii && v[i] < 0x80
	}
	if ascii {
		return v, nil
	}
	labels := strings.Split(v, ".")
	for i, label := range labels {
		var runes []rune
		plain := true
		for _, r := range label {
			if r == unicode.ReplacementChar {
				return "", errors.New("is not valid UTF-8")
			}
			if r >= 0x80 {
				plain = false
				r = unicode.ToLower(r)
				compat := r >= 0xFB00 && r <= 0xFB4F || r >= 0xFF00 && r <= 0xFFEF || r >= 0x2100 && r <= 0x214F
				if !(unicode.IsLetter(r) || unicode.IsDigit(r)) || unicode.IsUpper(r) || unicode.IsTitle(r) || compat {
					return "", fmt.Errorf("holds %q, which has more than one spelling in a host name: write the name in its xn-- form", r)
				}
			}
			runes = append(runes, r)
		}
		if plain {
			continue
		}
		encoded, ok := punycode(runes)
		if !ok {
			return "", errors.New("is too long for a host name")
		}
		labels[i] = "xn--" + encoded
	}
	return strings.Join(labels, "."), nil
}

// punycode encodes one label (RFC 3492). ASCII letters come out in lower
// case.
func punycode(label []rune) (string, bool) {
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	digit := func(d int) byte {
		if d < 26 {
			return byte('a' + d)
		}
		return byte('0' + d - 26)
	}
	var out []byte
	for _, r := range label {
		if r < 0x80 {
			out = append(out, byte(unicode.ToLower(r)))
		}
	}
	basic := len(out)
	handled := basic
	if basic > 0 {
		out = append(out, '-')
	}
	n, delta, bias := rune(0x80), 0, 72
	for handled < len(label) {
		next := rune(unicode.MaxRune + 1)
		for _, r := range label {
			if r >= n && r < next {
				next = r
			}
		}
		delta += int(next-n) * (handled + 1)
		if delta < 0 || len(out) > 63 {
			return "", false
		}
		n = next
		for _, r := range label {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			q := delta
			for k := base; ; k += base {
				t := min(max(k-bias, tmin), tmax)
				if q < t {
					break
				}
				out = append(out, digit(t+(q-t)%(base-t)))
				q = (q - t) / (base - t)
			}
			out = append(out, digit(q))
			// Adapt the bias (section 6.1).
			if handled == basic {
				delta /= damp
			} else {
				delta /= 2
			}
			delta += delta / (handled + 1)
			k := 0
			for delta > (base-tmin)*tmax/2 {
				delta /= base - tmin
				k += base
			}
			bias = k + (base-tmin+1)*delta/(delta+skew)
			delta = 0
			handled++
		}
		delta++
		n++
	}
	if len(out) > 59 { // 63 with "xn--"
		return "", false
	}
	return string(out), true
}

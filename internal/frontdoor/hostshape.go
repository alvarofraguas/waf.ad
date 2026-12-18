package frontdoor

import (
	"bytes"
	"net/netip"
	"strings"
)

// Two more shapes of a value, judged without a pattern (valueshape.go). An
// address of the machine itself has more spellings than a list of patterns
// holds: 127.0.0.1 is also 127.1, 2130706433, 0x7f.1, 0177.0.0.1 and
// [::ffff:7f00:1]. The front door reads the host of a URL or of a UNC path
// the way the program that opens it does and judges the address it comes
// to.
//
//	ssrf.local-host      a URL whose host is the machine itself or a
//	                     link-local address, however the address is
//	                     written, with or without a name and password
//	                     before it
//	traversal.unc-local  one named value that is a UNC path to the machine
//	                     itself, to a device, or to an administrative
//	                     share of any host
//
// Both are refused by default and can be armed, excepted on a path or
// observed like a pattern.
const (
	RuleLocalHost = "ssrf.local-host"
	RuleUNCLocal  = "traversal.unc-local"
)

// looseIPv4 reads an IPv4 address as inet_aton and a browser do: one to
// four numbers with dots between, each decimal, octal with a leading 0 or
// hexadecimal with 0x, the last one filling the bytes the others leave. A
// dot at the end is allowed.
func looseIPv4(s string) (addr [4]byte, ok bool) {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 48 {
		return addr, false
	}
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return addr, false
	}
	var nums [4]uint64
	for i, p := range parts {
		base := uint64(10)
		switch {
		case len(p) >= 2 && p[0] == '0' && p[1]|0x20 == 'x':
			base, p = 16, p[2:]
		case len(p) >= 2 && p[0] == '0':
			base, p = 8, p[1:]
		case p == "":
			return addr, false
		}
		var n uint64
		for j := 0; j < len(p); j++ {
			d, isHex := unhex(p[j])
			if !isHex || uint64(d) >= base {
				return addr, false
			}
			if n = n*base + uint64(d); n > 0xFFFFFFFF {
				return addr, false
			}
		}
		nums[i] = n
	}
	last := len(parts) - 1
	for i := 0; i < last; i++ {
		if nums[i] > 255 {
			return addr, false
		}
		addr[i] = byte(nums[i])
	}
	if nums[last] >= 1<<(8*uint(4-last)) {
		return addr, false
	}
	for i := 3; i >= last; i-- {
		addr[i] = byte(nums[last])
		nums[last] >>= 8
	}
	return addr, true
}

// localIPv4 reports an address of the machine itself or of its link: the
// loopback network, the unspecified address and the link-local network,
// where a cloud keeps its metadata service.
func localIPv4(a [4]byte) bool {
	return a[0] == 127 || a == [4]byte{} || a[0] == 169 && a[1] == 254
}

// localIPv6 reports the same for an IPv6 address, and for an IPv4 address
// carried in one: mapped, compatible, NAT64 or 6to4.
func localIPv6(s string) bool {
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is6() {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return true
	}
	b := ip.As16()
	var v4 [4]byte
	switch {
	case ip.Is4In6(), bytes.Equal(b[:12], make([]byte, 12)), bytes.Equal(b[:12], []byte{0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0}):
		copy(v4[:], b[12:])
	case b[0] == 0x20 && b[1] == 0x02:
		copy(v4[:], b[2:6])
	default:
		return false
	}
	return localIPv4(v4)
}

// plainHost writes a host as a resolver reads it: lower case, and the
// full-width and circled forms of a letter, a digit or a dot as the ASCII
// character they stand for.
func plainHost(host string) string {
	ascii := true
	for i := 0; i < len(host); i++ {
		if c := host[i]; c >= 0x80 || c >= 'A' && c <= 'Z' {
			ascii = false
			break
		}
	}
	if ascii {
		return host
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		case r == 0x3002 || r == 0xFF0E || r == 0xFF61:
			return '.'
		case r >= 0xFF21 && r <= 0xFF3A:
			return r - 0xFF21 + 'a'
		case r >= 0xFF01 && r <= 0xFF5E:
			return r - 0xFEE0
		case r >= 0x2460 && r <= 0x2468:
			return r - 0x2460 + '1'
		case r == 0x24EA:
			return '0'
		case r >= 0x24B6 && r <= 0x24CF:
			return r - 0x24B6 + 'a'
		case r >= 0x24D0 && r <= 0x24E9:
			return r - 0x24D0 + 'a'
		}
		return r
	}, host)
}

// localHost reports a host, with or without a port, that is the machine
// itself or a link-local address: a name every system gives the loopback
// address, or an address in any spelling.
func localHost(host string) bool {
	host = plainHost(host)
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		return end > 0 && localIPv6(host[1:end])
	}
	if strings.Count(host, ":") > 1 {
		return localIPv6(host)
	}
	if i := strings.IndexByte(host, ':'); i >= 0 {
		for _, c := range host[i+1:] {
			if c < '0' || c > '9' {
				return false
			}
		}
		host = host[:i]
	}
	name := strings.TrimSuffix(host, ".")
	switch name {
	case "localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback":
		return true
	}
	if strings.HasSuffix(name, ".localhost") {
		return true
	}
	a, ok := looseIPv4(host)
	return ok && localIPv4(a)
}

// localAuthority reports an authority, the part of a URL between the
// slashes and the path, that holds a local host. Two programs do not always
// agree on which part of "a@b#@c" is the host, so each part is read.
func localAuthority(authority []byte) bool {
	if len(authority) == 0 || len(authority) > 512 {
		return false
	}
	if bytes.IndexByte(authority, '%') >= 0 {
		authority, _ = percentDecode(nil, authority, false, true)
	}
	for _, part := range bytes.FieldsFunc(authority, func(r rune) bool { return r == '@' || r == '#' }) {
		if localHost(string(part)) {
			return true
		}
	}
	return false
}

func authorityEnd(c byte) bool {
	return c == '/' || c == '\\' || c == '?' || c <= ' ' || c == '"' || c == '\'' || c == '<' || c == '>'
}

func schemeByte(c byte) bool {
	return c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'
}

// localURL reports a URL anywhere in v whose host is local: a scheme of two
// characters or more, ":", one slash or backslash or more, and the host. A
// scheme of the web is followed by a host with no slash as well.
func localURL(v []byte) bool {
	for i := 2; i+1 < len(v); i++ {
		if v[i] != ':' {
			continue
		}
		start := i
		for start > 0 && schemeByte(v[start-1]) {
			start--
		}
		for start < i && (v[start]|0x20 < 'a' || v[start]|0x20 > 'z') {
			start++
		}
		if i-start < 2 {
			continue
		}
		j := i + 1
		for j < len(v) && isSlash(v[j]) {
			j++
		}
		if j == i+1 && !webSchemes[strings.ToLower(string(v[start:i]))] {
			continue
		}
		end := j
		for end < len(v) && !authorityEnd(v[end]) {
			end++
		}
		if localAuthority(v[j:end]) {
			return true
		}
	}
	return false
}

// leadingSlashes returns the number of slashes and backslashes v begins
// with and whether a backslash is one of them.
func leadingSlashes(v []byte) (n int, back bool) {
	for n < len(v) && isSlash(v[n]) {
		back = back || v[n] == '\\'
		n++
	}
	return n, back
}

// adminShare reports the name of a share every Windows system has for its
// administrators: a drive letter and "$", "admin$" or "ipc$".
func adminShare(name []byte) bool {
	if len(name) == 2 && isLetter(name[0]) && name[1] == '$' {
		return true
	}
	return bytes.EqualFold(name, []byte("admin$")) || bytes.EqualFold(name, []byte("ipc$"))
}

// hostPath reads one named value that begins with two slashes or
// backslashes or more, in any mix: a UNC path, which to a browser is also a
// URL without its scheme. It returns the rule the value meets, or "":
//
//   - the host is local: traversal.unc-local when a backslash is among the
//     leading slashes, ssrf.local-host when they are all "/";
//   - the host is "?" or ".", the prefix of a device path: traversal.unc-local;
//   - the share is an administrative share: traversal.unc-local.
//
// "\??\", the same prefix as the system writes it, is a device path too.
func hostPath(v []byte) string {
	if bytes.HasPrefix(v, []byte(`\??\`)) {
		return RuleUNCLocal
	}
	n, back := leadingSlashes(v)
	if n < 2 || n == len(v) {
		return ""
	}
	rest := v[n:]
	end := 0
	for end < len(rest) && !isSlash(rest[end]) {
		end++
	}
	host := rest[:end]
	if end < len(rest) && (string(host) == "?" || string(host) == ".") {
		return RuleUNCLocal
	}
	// The host of a URL ends at "?" as well; a space ends neither.
	auth := host
	if i := bytes.IndexAny(auth, "?"); i >= 0 {
		auth = auth[:i]
	}
	if bytes.IndexFunc(auth, func(r rune) bool { return r <= ' ' }) < 0 && localAuthority(auth) {
		if back {
			return RuleUNCLocal
		}
		return RuleLocalHost
	}
	if end < len(rest) {
		share := rest[end+1:]
		if i := bytes.IndexFunc(share, func(r rune) bool { return r == '/' || r == '\\' }); i >= 0 {
			share = share[:i]
		}
		if adminShare(share) {
			return RuleUNCLocal
		}
	}
	return ""
}

// again is v percent-decoded once more, or nil when that changes nothing:
// a value is also read as a second decoding leaves it.
func again(v []byte) []byte {
	if bytes.IndexByte(v, '%') < 0 {
		return nil
	}
	d, _ := percentDecode(nil, v, false, true)
	if bytes.Equal(d, v) {
		return nil
	}
	return d
}

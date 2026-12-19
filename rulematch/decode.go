package rulematch

import (
	"bytes"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// The normalizer works on a copy. The forwarded request is never changed by
// it (section 6.5).

func Unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// PercentDecode appends the percent-decoding of src to dst. An escape that
// is not two hex digits is kept as written. "%uXXXX", which IIS and ASP.NET
// decode, is the UTF-8 of that code unit; a lone surrogate is
// U+FFFD. With plus, "+" becomes a space. When final is false, an escape cut
// off by the end of src is left unconsumed; the second result is the number
// of bytes consumed. The result is never longer than src.
func PercentDecode(dst, src []byte, plus, final bool) ([]byte, int) {
	if bytes.IndexByte(src, '%') < 0 && (!plus || bytes.IndexByte(src, '+') < 0) {
		return append(dst, src...), len(src)
	}
	dst = slices.Grow(dst, len(src))
	i := 0
	for i < len(src) {
		c := src[i]
		if c == '+' && plus {
			dst = append(dst, ' ')
			i++
			continue
		}
		if c != '%' {
			dst = append(dst, c)
			i++
			continue
		}
		if i+1 < len(src) && (src[i+1] == 'u' || src[i+1] == 'U') {
			r, ok, more := hex4(src[i+2:])
			if ok {
				dst = utf8.AppendRune(dst, r)
				i += 6
				continue
			}
			if more && !final {
				return dst, i
			}
			dst = append(dst, c)
			i++
			continue
		}
		if i+2 >= len(src) && !final {
			if i+1 >= len(src) {
				return dst, i
			}
			if _, ok := Unhex(src[i+1]); ok {
				return dst, i
			}
		}
		if i+2 < len(src) {
			hi, ok1 := Unhex(src[i+1])
			lo, ok2 := Unhex(src[i+2])
			if ok1 && ok2 {
				dst = append(dst, hi<<4|lo)
				i += 3
				continue
			}
		}
		dst = append(dst, c)
		i++
	}
	return dst, i
}

// hex4 reads four hex digits. more is true when src is a prefix that could
// still become four hex digits.
func hex4(src []byte) (r rune, ok, more bool) {
	for i := 0; i < 4; i++ {
		if i >= len(src) {
			return 0, false, true
		}
		v, isHex := Unhex(src[i])
		if !isHex {
			return 0, false, false
		}
		r = r<<4 | rune(v)
	}
	return r, true, false
}

// JSONUnescape appends src to dst with JSON string escapes replaced by the
// bytes they stand for. Anything that is not an escape is kept. When final
// is false, an escape cut off by the end of src is left unconsumed.
func JSONUnescape(dst, src []byte, final bool) ([]byte, int) {
	i := 0
	for i < len(src) {
		c := src[i]
		if c != '\\' {
			dst = append(dst, c)
			i++
			continue
		}
		if i+1 >= len(src) {
			if !final {
				return dst, i
			}
			dst = append(dst, c)
			i++
			continue
		}
		switch e := src[i+1]; e {
		case '"', '\\', '/':
			dst = append(dst, e)
			i += 2
		case 'n':
			dst = append(dst, '\n')
			i += 2
		case 'r':
			dst = append(dst, '\r')
			i += 2
		case 't':
			dst = append(dst, '\t')
			i += 2
		case 'b':
			dst = append(dst, '\b')
			i += 2
		case 'f':
			dst = append(dst, '\f')
			i += 2
		case 'u':
			r, ok, more := hex4(src[i+2:])
			if !ok {
				if more && !final {
					return dst, i
				}
				dst = append(dst, c)
				i++
				continue
			}
			n := 6
			if utf16.IsSurrogate(r) {
				// A high surrogate may be completed by the escape
				// that follows it.
				rest := src[i+6:]
				switch {
				case len(rest) >= 2 && rest[0] == '\\' && rest[1] == 'u':
					r2, ok2, more2 := hex4(rest[2:])
					if !ok2 && more2 && !final {
						return dst, i
					}
					if ok2 {
						if d := utf16.DecodeRune(r, r2); d != utf8.RuneError {
							r, n = d, 12
						}
					}
				case !final && (len(rest) == 0 || (len(rest) == 1 && rest[0] == '\\')):
					return dst, i
				}
			}
			dst = utf8.AppendRune(dst, r)
			i += n
		default:
			dst = append(dst, c)
			i++
		}
	}
	return dst, i
}

// Field is one named value split out of a query, a form, a multipart body,
// or a JSON document.
type Field struct {
	Name  string
	Value []byte
	// Key marks the entry made for the key of a JSON member: it has no
	// value of its own, the member's values follow as entries of the same
	// name. Bare marks a JSON value written without quotes: a number,
	// true, false or null.
	Key, Bare bool
}

const MaxFields = 1024

// FormFields splits application/x-www-form-urlencoded data and unescapes
// each name and value once.
func FormFields(data []byte) []Field {
	var out []Field
	for len(data) > 0 && len(out) < MaxFields {
		var pair []byte
		if i := bytes.IndexAny(data, "&;"); i >= 0 {
			pair, data = data[:i], data[i+1:]
		} else {
			pair, data = data, nil
		}
		if len(pair) == 0 {
			continue
		}
		name, value := pair, []byte(nil)
		if i := bytes.IndexByte(pair, '='); i >= 0 {
			name, value = pair[:i], pair[i+1:]
		}
		n, _ := PercentDecode(nil, name, true, true)
		v, _ := PercentDecode(nil, value, true, true)
		out = append(out, Field{Name: string(n), Value: v})
	}
	return out
}

// CookieUnquoted returns the value of a quoted cookie with its backslash
// escapes read: "\ooo" is the byte with that octal number and "\c" is c.
// Some cookie parsers read a quoted value this way, so the application may
// be handed bytes that are not in the header as sent. ok is false when the
// value is not quoted or has no escape.
func CookieUnquoted(v string) (out string, ok bool) {
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' || strings.IndexByte(v, '\\') < 0 {
		return "", false
	}
	v = v[1 : len(v)-1]
	b := make([]byte, 0, len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c != '\\' || i+1 >= len(v) {
			b = append(b, c)
			continue
		}
		if i+3 < len(v) && v[i+1] >= '0' && v[i+1] <= '3' && isOctal(v[i+2]) && isOctal(v[i+3]) {
			b = append(b, (v[i+1]-'0')<<6|(v[i+2]-'0')<<3|(v[i+3]-'0'))
			i += 3
			continue
		}
		b = append(b, v[i+1])
		i++
	}
	return string(b), true
}

func isOctal(c byte) bool { return c >= '0' && c <= '7' }

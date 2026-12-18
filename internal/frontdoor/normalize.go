package frontdoor

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// The normalizer works on a copy. The forwarded request is never changed by
// it (section 6.5).

func unhex(c byte) (byte, bool) {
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

// percentDecode appends the percent-decoding of src to dst. An escape that
// is not two hex digits is kept as written. "%uXXXX", which IIS and ASP.NET
// decode, is the UTF-8 of that code unit (review S-09); a lone surrogate is
// U+FFFD. With plus, "+" becomes a space. When final is false, an escape cut
// off by the end of src is left unconsumed; the second result is the number
// of bytes consumed. The result is never longer than src.
func percentDecode(dst, src []byte, plus, final bool) ([]byte, int) {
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
			if _, ok := unhex(src[i+1]); ok {
				return dst, i
			}
		}
		if i+2 < len(src) {
			hi, ok1 := unhex(src[i+1])
			lo, ok2 := unhex(src[i+2])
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
		v, isHex := unhex(src[i])
		if !isHex {
			return 0, false, false
		}
		r = r<<4 | rune(v)
	}
	return r, true, false
}

// jsonUnescape appends src to dst with JSON string escapes replaced by the
// bytes they stand for. Anything that is not an escape is kept. When final
// is false, an escape cut off by the end of src is left unconsumed.
func jsonUnescape(dst, src []byte, final bool) ([]byte, int) {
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
	// Key marks the entry jsonFields makes for the key of a JSON member:
	// it has no value of its own, the member's values follow as entries
	// of the same name. Bare marks a JSON value written without quotes: a
	// number, true, false or null.
	Key, Bare bool
}

const maxFields = 1024

// formFields splits application/x-www-form-urlencoded data and unescapes
// each name and value once.
func formFields(data []byte) []Field {
	var out []Field
	for len(data) > 0 && len(out) < maxFields {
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
		n, _ := percentDecode(nil, name, true, true)
		v, _ := percentDecode(nil, value, true, true)
		out = append(out, Field{Name: string(n), Value: v})
	}
	return out
}

// multipartBoundary returns the boundary of a multipart content type.
func multipartBoundary(contentType string) string {
	if !strings.HasPrefix(mediaType(contentType), "multipart/") {
		return ""
	}
	return contentParam(contentType, "boundary")
}

// contentParam returns one parameter of a Content-Type value. A value the
// strict parser refuses is read leniently, parameter by parameter, as web
// servers do: a malformed neighbour does not hide the boundary or the
// character set.
func contentParam(contentType, key string) string {
	if _, params, err := mime.ParseMediaType(contentType); err == nil {
		return params[key]
	}
	_, rest, _ := strings.Cut(contentType, ";")
	for _, p := range strings.Split(rest, ";") {
		k, v, ok := strings.Cut(p, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), key) {
			return strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return ""
}

// multipartFields splits a multipart body into its parts. A part's file
// name, when it has one, is returned as a field named "filename".
func multipartFields(body []byte, boundary string) []Field {
	if boundary == "" || len(boundary) > 200 {
		return nil
	}
	delim := []byte("--" + boundary)
	var out []Field
	start := bytes.Index(body, delim)
	for start >= 0 && len(out) < maxFields {
		rest := body[start+len(delim):]
		if bytes.HasPrefix(rest, []byte("--")) {
			break
		}
		next := bytes.Index(rest, delim)
		part := rest
		if next >= 0 {
			part = rest[:next]
		}
		part = bytes.TrimLeft(part, " \t")
		part = bytes.TrimPrefix(part, []byte("\r"))
		part = bytes.TrimPrefix(part, []byte("\n"))
		head, content := part, []byte(nil)
		if i := bytes.Index(part, []byte("\r\n\r\n")); i >= 0 {
			head, content = part[:i], part[i+4:]
		} else if i := bytes.Index(part, []byte("\n\n")); i >= 0 {
			head, content = part[:i], part[i+2:]
		}
		content = bytes.TrimSuffix(content, []byte("\n"))
		content = bytes.TrimSuffix(content, []byte("\r"))
		name, filename := "", ""
		// The head is read line by line in place: no copy of it is made, so
		// a part with no blank line costs nothing beyond the held body
		// (review S-14).
		for rest := head; len(rest) > 0; {
			var line []byte
			line, rest, _ = bytes.Cut(rest, []byte("\n"))
			k, v, ok := bytes.Cut(bytes.TrimSpace(line), []byte(":"))
			if !ok || len(v) > 4<<10 || !bytes.EqualFold(bytes.TrimSpace(k), []byte("Content-Disposition")) {
				continue
			}
			disposition := string(v)
			name, filename = contentParam(disposition, "name"), contentParam(disposition, "filename")
		}
		out = append(out, Field{Name: name, Value: content})
		if filename != "" {
			out = append(out, Field{Name: "filename", Value: []byte(filename)})
		}
		if next < 0 {
			break
		}
		start += len(delim) + next
	}
	return out
}

// jsonFields walks a JSON document without requiring it to be valid. Every
// string is unescaped. A string that is an object key names the scalar that
// follows it; any other string is returned under the key in force.
func jsonFields(data []byte) []Field {
	var out []Field
	key := ""
	i := 0
	for i < len(data) && len(out) < maxFields {
		c := data[i]
		switch {
		case c == '"':
			j := i + 1
			for j < len(data) && data[j] != '"' {
				if data[j] == '\\' {
					j++
				}
				j++
			}
			if j > len(data) {
				j = len(data)
			}
			s, _ := jsonUnescape(nil, data[i+1:j], true)
			i = j + 1
			k := i
			for k < len(data) && (data[k] == ' ' || data[k] == '\t' || data[k] == '\r' || data[k] == '\n') {
				k++
			}
			if k < len(data) && data[k] == ':' {
				key = string(s)
				out = append(out, Field{Name: key, Key: true})
				i = k + 1
			} else {
				out = append(out, Field{Name: key, Value: s})
			}
		case c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z'):
			j := i
			for j < len(data) && strings.IndexByte(",]} \t\r\n\"", data[j]) < 0 {
				j++
			}
			out = append(out, Field{Name: key, Value: data[i:j], Bare: true})
			i = j
		default:
			i++
		}
	}
	return out
}

// decodeBase64 decodes a value the pack names as base64, in the standard or
// the URL alphabet, with or without padding.
func decodeBase64(v []byte) ([]byte, bool) {
	s := strings.TrimRight(strings.TrimSpace(string(v)), "=")
	if s == "" {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if out, err := enc.DecodeString(s); err == nil {
			return out, true
		}
	}
	return nil, false
}

// inflate decodes a gzip or deflate request body, up to limit bytes. A body
// it cannot decode is not inspected (section 6.5).
func inflate(body []byte, encoding string, limit int64) ([]byte, bool) {
	var r io.Reader
	var err error
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "gzip", "x-gzip":
		r, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate":
		r, err = zlib.NewReader(bytes.NewReader(body))
	default:
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil && len(out) == 0 {
		return nil, false
	}
	return out, true
}

// mediaType is the media type of a Content-Type value, lower case, without
// its parameters: what a web server dispatches on (review S-09).
func mediaType(contentType string) string {
	mt, _, _ := strings.Cut(contentType, ";")
	return strings.ToLower(strings.TrimSpace(mt))
}

// jsonMedia reports a JSON media type: application/json, text/json, and any
// "+json" type.
func jsonMedia(mt string) bool {
	return mt == "application/json" || mt == "text/json" || strings.HasSuffix(mt, "+json")
}

// inflateEach decodes a gzip or deflate request body, up to limit bytes, and
// hands each decoded window to fn as it is decoded: the decoded body is never
// held whole (review S-14). It reports false when the coding is not one it
// reads or the body does not start as one.
func inflateEach(body []byte, encoding string, limit int64, fn func([]byte)) bool {
	var r io.Reader
	var err error
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "gzip", "x-gzip":
		r, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate":
		r, err = zlib.NewReader(bytes.NewReader(body))
	default:
		return false
	}
	if err != nil {
		return false
	}
	r = io.LimitReader(r, limit)
	buf := make([]byte, viewWindow)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			fn(buf[:n])
		}
		if err != nil {
			return true
		}
	}
}

// bodyFields splits a held body by its media type. A body with no usable
// media type is tried as JSON when it looks like JSON, otherwise as a form.
func bodyFields(body []byte, contentType string) []Field {
	mt := mediaType(contentType)
	switch {
	case strings.HasPrefix(mt, "multipart/"):
		return multipartFields(body, multipartBoundary(contentType))
	case jsonMedia(mt):
		return jsonFields(body)
	case mt == "application/x-www-form-urlencoded":
		return formFields(body)
	}
	if t := bytes.TrimLeft(body, " \t\r\n"); len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		return jsonFields(body)
	}
	return formFields(body)
}

// How the front door reads a body in the character set its Content-Type
// names (review S-09).
const (
	// charsetASCII: an ASCII byte is that character, and no other bytes
	// decode to one, so the body is read as it was sent.
	charsetASCII = iota
	// charsetWide: UTF-16 or UTF-32. The body is read after decoding, so it
	// must be held.
	charsetWide
	// charsetUnread: a set the front door does not read (EBCDIC, UTF-7, an
	// unknown name). The request is refused.
	charsetUnread
)

// asciiCharsets are the character sets in which ASCII bytes are ASCII
// characters and a byte above 0x7F never decodes to one: the UTF-8, ISO-8859
// and Windows single-byte sets, and the Asian multi-byte sets whose lead byte
// is above 0x7F.
var asciiCharsets = map[string]bool{
	"utf-8": true, "utf8": true, "us-ascii": true, "ascii": true, "latin1": true, "l1": true,
	"iso-8859-1": true, "iso-8859-2": true, "iso-8859-3": true, "iso-8859-4": true, "iso-8859-5": true,
	"iso-8859-6": true, "iso-8859-7": true, "iso-8859-8": true, "iso-8859-9": true, "iso-8859-10": true,
	"iso-8859-11": true, "iso-8859-13": true, "iso-8859-14": true, "iso-8859-15": true, "iso-8859-16": true,
	"iso8859-1": true, "iso_8859-1": true, "iso-8859-8-i": true,
	"windows-1250": true, "windows-1251": true, "windows-1252": true, "windows-1253": true, "windows-1254": true,
	"windows-1255": true, "windows-1256": true, "windows-1257": true, "windows-1258": true, "windows-874": true,
	"cp1250": true, "cp1251": true, "cp1252": true, "cp1253": true, "cp1254": true, "cp1255": true,
	"cp1256": true, "cp1257": true, "cp1258": true, "cp437": true, "cp850": true, "cp852": true, "cp866": true,
	"ibm437": true, "ibm850": true, "ibm852": true, "ibm866": true,
	"koi8-r": true, "koi8-u": true, "tis-620": true,
	"shift_jis": true, "shift-jis": true, "sjis": true, "windows-31j": true, "cp932": true, "euc-jp": true,
	"euc-kr": true, "ks_c_5601-1987": true, "cp949": true, "gb2312": true, "gbk": true, "gb18030": true,
	"cp936": true, "big5": true, "big5-hkscs": true, "cp950": true,
}

// wideCharsets are the UTF-16 and UTF-32 labels, with the byte order each
// fixes: 'l' little end first, 'b' big end first, 0 by byte order mark.
// .NET reads "utf-16" and "unicode" with no mark little end first, the
// standard big end first; with no mark, both readings are looked at.
var wideCharsets = map[string]struct {
	width int
	order byte
}{
	"utf-16": {2, 0}, "utf16": {2, 0}, "unicode": {2, 0}, "ucs-2": {2, 0}, "iso-10646-ucs-2": {2, 0},
	"utf-16le": {2, 'l'}, "unicodefffe": {2, 'b'}, "utf-16be": {2, 'b'},
	"utf-32": {4, 0}, "utf32": {4, 0}, "utf-32le": {4, 'l'}, "utf-32be": {4, 'b'},
}

// bodyCharset classes the character set a Content-Type value names. No
// charset parameter is read as ASCII-compatible.
func bodyCharset(contentType string) (class int, label string) {
	label = strings.ToLower(strings.TrimSpace(contentParam(contentType, "charset")))
	switch {
	case label == "" || asciiCharsets[label]:
		return charsetASCII, label
	case wideCharsets[label].width != 0:
		return charsetWide, label
	}
	return charsetUnread, label
}

// decodeWide decodes a UTF-16 or UTF-32 body to UTF-8. With no fixed byte
// order and no byte order mark it returns both readings. A unit that is not
// a character becomes U+FFFD.
func decodeWide(body []byte, label string) [][]byte {
	w := wideCharsets[label]
	if w.width == 0 {
		return nil
	}
	order := w.order
	switch {
	case w.width == 2 && bytes.HasPrefix(body, []byte{0xFF, 0xFE}):
		order, body = 'l', body[2:]
	case w.width == 2 && bytes.HasPrefix(body, []byte{0xFE, 0xFF}):
		order, body = 'b', body[2:]
	case w.width == 4 && bytes.HasPrefix(body, []byte{0xFF, 0xFE, 0, 0}):
		order, body = 'l', body[4:]
	case w.width == 4 && bytes.HasPrefix(body, []byte{0, 0, 0xFE, 0xFF}):
		order, body = 'b', body[4:]
	}
	orders := []byte{order}
	if order == 0 {
		orders = []byte{'l', 'b'}
	}
	var out [][]byte
	for _, o := range orders {
		out = append(out, decodeUnits(body, w.width, o == 'l'))
	}
	return out
}

func decodeUnits(body []byte, width int, little bool) []byte {
	out := make([]byte, 0, len(body))
	unit := func(b []byte) uint32 {
		var v uint32
		for i := range width {
			if little {
				v |= uint32(b[i]) << (8 * i)
			} else {
				v = v<<8 | uint32(b[i])
			}
		}
		return v
	}
	for i := 0; i+width <= len(body); i += width {
		r := rune(unit(body[i:]))
		if width == 2 && utf16.IsSurrogate(r) && i+2*width <= len(body) {
			if d := utf16.DecodeRune(r, rune(unit(body[i+width:]))); d != utf8.RuneError {
				r = d
				i += width
			}
		}
		out = utf8.AppendRune(out, r)
	}
	return out
}

// fieldKeys are the names a web server may read a field name as (review
// S-09): in lower case (ASP.NET reads names without regard to case), and as
// PHP names its variable, with leading spaces dropped, an array suffix
// "[...]" dropped, and a space, a dot or an unmatched "[" turned to "_".
func fieldKeys(name string) (lower, php string) {
	lower = strings.ToLower(name)
	n := strings.TrimLeft(lower, " ")
	if i := strings.IndexByte(n, '['); i > 0 && strings.IndexByte(n[i:], ']') > 0 {
		n = n[:i]
	}
	php = strings.Map(func(r rune) rune {
		if r == ' ' || r == '.' || r == '[' {
			return '_'
		}
		return r
	}, n)
	return lower, php
}

// fieldSet is a set of field names the pack lists, matched as the web server
// reads names.
type fieldSet map[string]bool

func newFieldSet(names []string) fieldSet {
	s := fieldSet{}
	for _, n := range names {
		lower, php := fieldKeys(n)
		s[lower], s[php] = true, true
	}
	return s
}

// has reports whether a field of this name is one of the set.
func (s fieldSet) has(name string) bool {
	if len(s) == 0 {
		return false
	}
	lower, php := fieldKeys(name)
	return s[lower] || s[php]
}

// tokenNoAlg reports whether v is a three-part signed token whose header
// names no signature algorithm (section 8). The front door does not hold the
// application's secret and judges nothing else about a token.
func tokenNoAlg(v string) bool {
	v = strings.TrimSpace(v)
	if len(v) > 8<<10 || strings.Count(v, ".") != 2 {
		return false
	}
	head := v[:strings.IndexByte(v, '.')]
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(head, "="))
	if err != nil {
		if raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(head, "=")); err != nil {
			return false
		}
	}
	var header map[string]any
	if json.Unmarshal(raw, &header) != nil || header == nil {
		return false
	}
	alg, _ := header["alg"].(string)
	alg = strings.TrimSpace(alg)
	return alg == "" || strings.EqualFold(alg, "none")
}

// cookies splits Cookie header values into name and value pairs.
func cookies(values []string) []Field {
	var out []Field
	for _, v := range values {
		for _, pair := range strings.Split(v, ";") {
			name, value, _ := strings.Cut(strings.TrimSpace(pair), "=")
			if name != "" && len(out) < maxFields {
				out = append(out, Field{Name: name, Value: []byte(strings.Trim(value, `"`))})
			}
		}
	}
	return out
}

// cookieUnquoted returns the value of a quoted cookie with its backslash
// escapes read: "\ooo" is the byte with that octal number and "\c" is c.
// Some cookie parsers read a quoted value this way, so the application may
// be handed bytes that are not in the header as sent. ok is false when the
// value is not quoted or has no escape.
func cookieUnquoted(v string) (out string, ok bool) {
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

// cookieValues returns the value of each cookie as the header carries it
// and, for a quoted value with escapes, also as cookieUnquoted reads it.
// Spaces and tabs around the name and around the value are not part of
// either, as a cookie parser reads `name = "value"`.
func cookieValues(values []string) []string {
	var out []string
	for _, v := range values {
		for _, pair := range strings.Split(v, ";") {
			name, value, _ := strings.Cut(pair, "=")
			name, value = strings.TrimSpace(name), strings.TrimSpace(value)
			if name == "" || len(out) >= 2*maxFields {
				continue
			}
			out = append(out, strings.Trim(value, `"`))
			if u, ok := cookieUnquoted(value); ok {
				out = append(out, u)
			}
		}
	}
	return out
}

// foldCommentMax is the longest inline comment, delimiters included, that the
// folder collapses. A longer one, or one that never closes, is kept as
// written. The bound is also the most the folder ever carries between two
// windows.
const foldCommentMax = 64

func foldSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'
}

// folder folds the normalized copy for matching: ASCII letters go to lower
// case, a run of whitespace becomes one space, and an inline SQL-style
// comment "/*...*/" of at most foldCommentMax bytes becomes one space, which
// joins the whitespace run around it. A "/" followed by more "/" or by "./"
// becomes one "/", as a file system reads a path: "/a//b" and "/a/./b" are
// "/a/b". A "^" is dropped, as the Windows command line drops it outside
// quotes. "+" is not handled here: it is already
// a space where the percent-decoding ahead of the folder treats the data as
// a form or a query.
//
// A comment that starts "/*!" is not collapsed. MySQL runs the text inside
// one, so it stays in the copy, folded like any other text.
//
// The folder is a stream: it keeps one flag and leaves an unfinished comment
// of fewer than foldCommentMax bytes unconsumed for the next window, so the
// result does not depend on where the windows are cut. It reads each byte a
// bounded number of times and never writes more bytes than it consumed.
//
// With keep set, a comment is not collapsed: it is folded like any other
// text. To a program that is not a database the comment is text, and a
// pattern has to be found in it as anywhere else. Up to the first "/*" the
// two foldings of a stream are the same bytes.
type folder struct {
	space bool // the last byte written was the space of a collapsed run
	slash bool // the last byte written was a "/"
	keep  bool // comments are kept
}

// commentOpen is what the two foldings differ on.
var commentOpen = []byte("/*")

// fold appends the folding of src to dst and returns the bytes consumed. When
// final is false, a comment that could still close within the bound is left
// unconsumed.
func (f *folder) fold(dst, src []byte, final bool) ([]byte, int) {
	// searched: no "*/" starts in src[i+2:searched] for any comment opener
	// i seen so far, so a later opener does not read those bytes again.
	searched := 0
	i := 0
	for i < len(src) {
		c := src[i]
		if foldSpace(c) {
			if !f.space {
				dst = append(dst, ' ')
				f.space = true
			}
			f.slash = false
			i++
			continue
		}
		if c == '^' {
			// The Windows command line drops a caret outside quotes, so
			// "who^ami" is the command "whoami".
			i++
			continue
		}
		if c == '.' && f.slash {
			// "/./" names the same file as "/".
			if i+1 >= len(src) && !final {
				return dst, i
			}
			if i+1 < len(src) && src[i+1] == '/' {
				i += 2
				continue
			}
		}
		if c == '/' && f.keep {
			if i+1 >= len(src) && !final {
				// Held back as the other folding holds it, so the
				// two write a "/" in the same window.
				return dst, i
			}
			if f.slash {
				// "//" names the same file as "/".
				i++
				continue
			}
		} else if c == '/' {
			if i+1 >= len(src) && !final {
				return dst, i
			}
			if i+1 < len(src) && src[i+1] == '*' {
				if i+2 >= len(src) && !final {
					return dst, i
				}
				if i+2 < len(src) && src[i+2] == '!' {
					dst = append(dst, c)
					f.space, f.slash = false, true
					i++
					continue
				}
				// The comment closes within the bound when a "*/"
				// ends at or before i+foldCommentMax.
				limit := min(i+foldCommentMax, len(src))
				from := max(i+2, searched)
				end := -1
				for j := from; j+1 < limit; j++ {
					if src[j] == '*' && src[j+1] == '/' {
						end = j + 2
						break
					}
				}
				if end >= 0 {
					if !f.space {
						dst = append(dst, ' ')
						f.space = true
					}
					f.slash = false
					i = end
					continue
				}
				if limit-1 > searched {
					searched = limit - 1
				}
				if len(src)-i < foldCommentMax && !final {
					return dst, i
				}
			} else if f.slash {
				// "//" names the same file as "/".
				i++
				continue
			}
		} else if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst = append(dst, c)
		f.space, f.slash = false, c == '/'
		i++
	}
	return dst, i
}

// foldBytes folds a complete value.
func foldBytes(dst, src []byte) []byte {
	var f folder
	dst, _ = f.fold(dst, src, true)
	return dst
}

// foldKept folds a complete value with its comments kept.
func foldKept(dst, src []byte) []byte {
	f := folder{keep: true}
	dst, _ = f.fold(dst, src, true)
	return dst
}

// keptPattern is foldPattern for the copy that keeps comments: a pattern
// that holds "/*" is found there in any case.
func keptPattern(match []byte) []byte {
	out := foldKept(make([]byte, 0, len(match)), match)
	for _, c := range out {
		if c != ' ' {
			return out
		}
	}
	return nil
}

// foldPattern folds the bytes of a pattern the way the copy is folded, for
// the normalized pass. A pattern with nothing left but the space of a
// collapsed run (an empty comment, a line break) is not compiled for that
// pass, because there it would match any whitespace; it still matches
// exactly, as sent and decoded.
func foldPattern(match []byte) []byte {
	out := foldBytes(make([]byte, 0, len(match)), match)
	for _, c := range out {
		if c != ' ' {
			return out
		}
	}
	return nil
}

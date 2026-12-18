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

// What the splitters say of a field beside its name, for the code that must
// not read some of them (misses.go). up holds one entry for each field: the
// index of the field that is the key of the JSON object or list the field
// is in, upRoot when it is in none, and upUnread for a field that is not to
// be read whatever its name: the content of an uploaded file, and a JSON
// value nested deeper than maxKeyDepth.
const (
	upRoot      = -1
	upUnread    = -2
	maxKeyDepth = 64
)

// multipartFields splits a multipart body into its parts. A part's file
// name, when it has one, is returned as a field named "filename".
func multipartFields(body []byte, boundary string) []Field {
	return multipartFieldsUp(body, boundary, nil)
}

// multipartFieldsUp is multipartFields. With up not nil it also says which
// fields are the content of a file, or the file name of a part whose name
// says it holds a secret.
func multipartFieldsUp(body []byte, boundary string, up *[]int32) []Field {
	if boundary == "" || len(boundary) > 200 {
		return nil
	}
	var out []Field
	multipartWalk(body, boundary, func(p multipartPart, content []byte) bool {
		if len(out) >= maxFields {
			return false
		}
		out = append(out, Field{Name: p.name, Value: content})
		if up != nil {
			if p.filename != "" {
				*up = append(*up, upUnread)
			} else {
				*up = append(*up, upRoot)
			}
		}
		if p.filename != "" {
			out = append(out, Field{Name: "filename", Value: []byte(p.filename)})
			if up != nil {
				if secretName([]byte(p.name)) {
					*up = append(*up, upUnread)
				} else {
					*up = append(*up, upRoot)
				}
			}
		}
		return true
	})
	return out
}

// multipartPart is one part of a multipart body: its name and file name,
// and where the part (all that stands between two delimiters) and its
// content stand in the body.
type multipartPart struct {
	name, filename string
	part, content  [2]int
}

// multipartParts returns the parts of a multipart body. whole is false when
// the body has more parts than are split, or no usable boundary.
func multipartParts(body []byte, boundary string) (parts []multipartPart, whole bool) {
	if boundary == "" || len(boundary) > 200 {
		return nil, false
	}
	fields := 0
	whole = multipartWalk(body, boundary, func(p multipartPart, _ []byte) bool {
		if fields >= maxFields {
			return false
		}
		if fields++; p.filename != "" {
			fields++
		}
		parts = append(parts, p)
		return true
	})
	return parts, whole && fields < maxFields
}

// multipartWalk calls fn for each part of a multipart body, with its
// content. fn returns false to stop; the walk reports whether it reached the
// end of the body.
func multipartWalk(body []byte, boundary string, fn func(p multipartPart, content []byte) bool) bool {
	delim := []byte("--" + boundary)
	start := bytes.Index(body, delim)
	for start >= 0 {
		rest := body[start+len(delim):]
		if bytes.HasPrefix(rest, []byte("--")) {
			break
		}
		next := bytes.Index(rest, delim)
		part := rest
		if next >= 0 {
			part = rest[:next]
		}
		at := start + len(delim)
		var p multipartPart
		p.part = [2]int{at, at + len(part)}
		trimmed := bytes.TrimLeft(part, " \t")
		trimmed = bytes.TrimPrefix(trimmed, []byte("\r"))
		trimmed = bytes.TrimPrefix(trimmed, []byte("\n"))
		at += len(part) - len(trimmed)
		part = trimmed
		head, content := part, []byte(nil)
		p.content = [2]int{at + len(part), at + len(part)}
		if i := bytes.Index(part, []byte("\r\n\r\n")); i >= 0 {
			head, content = part[:i], part[i+4:]
			p.content[0] = at + i + 4
		} else if i := bytes.Index(part, []byte("\n\n")); i >= 0 {
			head, content = part[:i], part[i+2:]
			p.content[0] = at + i + 2
		}
		content = bytes.TrimSuffix(content, []byte("\n"))
		content = bytes.TrimSuffix(content, []byte("\r"))
		p.content[1] = p.content[0] + len(content)
		name, filename := "", ""
		// The head is read line by line in place: no copy of it is made, so
		// a part with no blank line costs nothing beyond the held body.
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
		p.name, p.filename = name, filename
		if !fn(p, content) {
			return false
		}
		if next < 0 {
			break
		}
		start += len(delim) + next
	}
	return true
}

// jsonFields walks a JSON document without requiring it to be valid. Every
// string is unescaped. A string that is an object key names the scalar that
// follows it; any other string is returned under the key in force.
func jsonFields(data []byte) []Field { return jsonFieldsUp(data, nil) }

// jsonFieldsUp is jsonFields. With up not nil it also says, for each field,
// which field is the key of the object or list it is in, so that every key
// around a value can be asked for.
func jsonFieldsUp(data []byte, up *[]int32) []Field { return jsonWalk(data, up, nil) }

// jsonWalk is jsonFieldsUp. With spans not nil it also says where each
// field stands in data: the text of a string between its quotes, and a
// bare value as it is written.
func jsonWalk(data []byte, up *[]int32, spans *[][2]int) []Field {
	var out []Field
	span := func(from, to int) {
		if spans != nil {
			*spans = append(*spans, [2]int{from, to})
		}
	}
	key := ""
	// last is the index of the key read last, in is the key of the object
	// or list being read and stack the keys of those around it. deeper
	// counts the levels below maxKeyDepth, which are not followed.
	last, in, deeper := int32(upRoot), int32(upRoot), 0
	var stack []int32
	note := func() {
		if up == nil {
			return
		}
		if deeper > 0 {
			*up = append(*up, upUnread)
		} else {
			*up = append(*up, in)
		}
	}
	i := 0
	for i < len(data) && len(out) < maxFields {
		c := data[i]
		switch {
		case up != nil && (c == '{' || c == '['):
			if len(stack) >= maxKeyDepth {
				deeper++
			} else {
				stack = append(stack, in)
				in = last
			}
			i++
		case up != nil && (c == '}' || c == ']'):
			if deeper > 0 {
				deeper--
			} else if n := len(stack); n > 0 {
				last, in = in, stack[n-1]
				stack = stack[:n-1]
			}
			i++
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
			span(i+1, j)
			i = j + 1
			k := i
			for k < len(data) && (data[k] == ' ' || data[k] == '\t' || data[k] == '\r' || data[k] == '\n') {
				k++
			}
			if k < len(data) && data[k] == ':' {
				key = string(s)
				last = int32(len(out))
				out = append(out, Field{Name: key, Key: true})
				note()
				i = k + 1
			} else {
				out = append(out, Field{Name: key, Value: s})
				note()
			}
		case c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z'):
			j := i
			for j < len(data) && strings.IndexByte(",]} \t\r\n\"", data[j]) < 0 {
				j++
			}
			out = append(out, Field{Name: key, Value: data[i:j], Bare: true})
			span(i, j)
			note()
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
// its parameters: what a web server dispatches on.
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
// held whole. It reports false when the coding is not one it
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
	return bodyFieldsUp(body, contentType, nil)
}

// bodyFieldsUp is bodyFields. With up not nil it appends one entry for each
// field it returns (see upRoot); an entry that is an index counts from the
// first field of this call.
func bodyFieldsUp(body []byte, contentType string, up *[]int32) (fields []Field) {
	mt := mediaType(contentType)
	json := false
	switch {
	case strings.HasPrefix(mt, "multipart/"):
		return multipartFieldsUp(body, multipartBoundary(contentType), up)
	case jsonMedia(mt):
		json = true
	case mt == "application/x-www-form-urlencoded":
	default:
		t := bytes.TrimLeft(body, " \t\r\n")
		json = len(t) > 0 && (t[0] == '{' || t[0] == '[')
	}
	if json {
		return jsonFieldsUp(body, up)
	}
	fields = formFields(body)
	if up != nil {
		for range fields {
			*up = append(*up, upRoot)
		}
	}
	return fields
}

// fieldUnread reports whether the value of field i must not be read for a
// shape: its name, or the key of a JSON object or list around it, says it
// holds a secret, or it is the content of an uploaded file. up is what the
// splitter said of the fields, or nil when it said nothing.
func fieldUnread(fields []Field, up []int32, i int) bool {
	if secretName([]byte(fields[i].Name)) {
		return true
	}
	if i >= len(up) {
		return false
	}
	for p := up[i]; p != upRoot; p = up[p] {
		if p < 0 || int(p) >= i || secretName([]byte(fields[p].Name)) {
			return true
		}
		i = int(p)
	}
	return false
}

// How the front door reads a body in the character set its Content-Type
// names.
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

// fieldKeys are the names a web server may read a field name as: in lower case (ASP.NET reads names without regard to case), and as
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

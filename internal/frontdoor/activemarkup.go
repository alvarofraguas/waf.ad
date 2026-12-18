package frontdoor

import "bytes"

// Markup that does something, judged without a pattern. A page that takes
// rich text takes paragraphs, emphasis, lists, tables, links and images;
// none of those runs a script or brings in content the visitor did not
// write. The markup that does is a short grammar, and it is read here as an
// HTML parser reads a start tag, whatever the tag is called:
//
//	xss.active-markup   a script element; an attribute that is an event
//	                    handler ("on" and letters, with a value) on any
//	                    element, known or not; an attribute whose value
//	                    is a script URL (javascript:, vbscript:,
//	                    data:text/html), written with white space,
//	                    control bytes or character references or not;
//	                    an element that loads or posts elsewhere, with
//	                    the attribute that says where: iframe and frame
//	                    (src, srcdoc), object (data), embed (src),
//	                    applet (code, archive, object), form (action),
//	                    any element with formaction, base (href), link
//	                    (href), meta (http-equiv)
//
// The same elements with no such attribute do nothing and are not that
// shape: "List<Object>" in posted code is not an object element. The rule
// is refused by default in the query and in every kind of held body, and
// can be armed, excepted on a path or observed like a pattern: a page where
// an editor embeds a video or builds a form is excepted by its path.
const RuleActiveMarkup = "xss.active-markup"

// loaders are the elements that load or post elsewhere and the attributes
// that make them do it.
var loaders = map[string][]string{
	"iframe": {"src", "srcdoc"},
	"frame":  {"src"},
	"object": {"data"},
	"embed":  {"src"},
	"applet": {"code", "archive", "object"},
	"form":   {"action"},
	"base":   {"href"},
	"link":   {"href"},
	"meta":   {"http-equiv"},
}

// markupNameMax bounds a tag or attribute name; a longer one is no name
// this rule knows.
const markupNameMax = 32

func tagSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '/'
}

func asciiLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// lowerName is v in lower case when it is short enough to be a name.
func lowerName(v []byte) string {
	if len(v) > markupNameMax {
		return ""
	}
	return string(bytes.ToLower(v))
}

// readBudget is how many bytes of tags activeMarkup reads for each byte of
// the value. Ordinary markup is read once or twice over; a value built so
// that every tag runs to its end is not read past the budget.
const readBudget = 16

// activeMarkup reports a start tag in v that is the shape above. Every "<"
// followed by a letter is read as a tag, one inside the text or a quoted
// value of another tag as well: where the value lands in a page decides
// which of them the browser reads. A value whose tags overlap so much that
// reading them all would take more than readBudget times its length is
// reported too: it is no markup an editor writes.
func activeMarkup(v []byte) bool {
	read := 0
	for i := 0; i+1 < len(v); i++ {
		if v[i] != '<' || !asciiLetter(v[i+1]) {
			continue
		}
		if read > readBudget*len(v) {
			return true
		}
		start := i
		j := i + 1
		for j < len(v) && !tagSpace(v[j]) && v[j] != '>' {
			j++
		}
		tag := lowerName(v[i+1 : j])
		if tag == "script" {
			return true
		}
		loads := loaders[tag]
		for j < len(v) {
			for j < len(v) && tagSpace(v[j]) {
				j++
			}
			if j == len(v) || v[j] == '>' {
				break
			}
			// The name: to white space, "/", ">" or "=". A "=" that
			// begins it is part of it.
			k := j + 1
			for k < len(v) && !tagSpace(v[k]) && v[k] != '>' && v[k] != '=' {
				k++
			}
			name := lowerName(v[j:k])
			j = k
			for j < len(v) && tagSpace(v[j]) && v[j] != '/' {
				j++
			}
			if j == len(v) || v[j] != '=' {
				continue // no value
			}
			j++
			for j < len(v) && tagSpace(v[j]) && v[j] != '/' {
				j++
			}
			var value []byte
			if j < len(v) && (v[j] == '"' || v[j] == '\'') {
				end := bytes.IndexByte(v[j+1:], v[j])
				if end < 0 {
					value, j = v[j+1:], len(v)
				} else {
					value, j = v[j+1:j+1+end], j+2+end
				}
			} else {
				k := j
				for k < len(v) && !(tagSpace(v[k]) && v[k] != '/') && v[k] != '>' {
					k++
				}
				value, j = v[j:k], k
			}
			if handlerName(name) || name == "formaction" || scriptURL(value) {
				return true
			}
			for _, a := range loads {
				if name == a {
					return true
				}
			}
		}
		read += j - start
	}
	return false
}

// handlerName reports the name of an event handler attribute: "on" and one
// letter or more, and nothing else. The list of events grows with every
// browser release, so the name is not looked up in one.
func handlerName(name string) bool {
	if len(name) < 3 || name[0] != 'o' || name[1] != 'n' {
		return false
	}
	for i := 2; i < len(name); i++ {
		if name[i] < 'a' || name[i] > 'z' {
			return false
		}
	}
	return true
}

var scriptSchemes = [][]byte{[]byte("javascript:"), []byte("vbscript:"), []byte("data:text/html")}

// scriptURL reports a value that a browser runs or renders as a document
// when it follows it as a URL. A browser drops the white space and control
// bytes before a URL and every tab and line break inside it, reads
// character references in an attribute first, and takes the scheme in any
// case; so does this.
func scriptURL(value []byte) bool {
	var head [24]byte
	n := 0
	lead := true
	for i := 0; i < len(value) && n < len(head); {
		c := value[i]
		i++
		if c == '&' {
			r, size := charRef(value[i:])
			if size == 0 {
				return false // a "&" that is no reference: not a scheme
			}
			if r > 0x7F {
				return false
			}
			c, i = byte(r), i+size
		}
		switch {
		case c == '\t' || c == '\n' || c == '\r':
			continue
		case lead && c <= ' ':
			continue
		}
		lead = false
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		head[n] = c
		n++
	}
	for _, s := range scriptSchemes {
		if bytes.HasPrefix(head[:n], s) {
			return true
		}
	}
	return false
}

// charRefs are the named character references that can stand inside a
// scheme and its colon.
var charRefs = map[string]rune{"tab": '\t', "newline": '\n', "colon": ':'}

// charRef reads the character reference that follows a "&": decimal
// ("#106;"), hexadecimal ("#x6a;") or one of charRefs, with or without the
// closing ";" for a numeric one. It returns the character and the bytes
// read, or 0, 0.
func charRef(v []byte) (rune, int) {
	if len(v) == 0 {
		return 0, 0
	}
	if v[0] != '#' {
		end := bytes.IndexByte(v[:min(len(v), 9)], ';')
		if end < 0 {
			return 0, 0
		}
		if r, ok := charRefs[string(bytes.ToLower(v[:end]))]; ok {
			return r, end + 1
		}
		return 0, 0
	}
	i, base := 1, rune(10)
	if i < len(v) && (v[i] == 'x' || v[i] == 'X') {
		i, base = 2, 16
	}
	start := i
	var r rune
	for i < len(v) && i-start < 7 {
		d, ok := unhex(v[i])
		if !ok || rune(d) >= base {
			break
		}
		r = r*base + rune(d)
		i++
	}
	if i == start {
		return 0, 0
	}
	if i < len(v) && v[i] == ';' {
		i++
	}
	return r, i
}

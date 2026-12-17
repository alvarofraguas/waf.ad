package frontdoor

import (
	"strings"

	"web-edge-agent/internal/pack"
)

// The markup view. A pattern for a tag is a few literal bytes, "<img " or
// "<meta http-equiv", and HTML lets the same tag be written in more ways
// than a literal can list: the name may be followed by "/" where a space
// would stand, the attributes come in any order, and "=" may have white
// space on either side. The markup view is one more normalized copy, in
// which every such spelling is the one spelling the patterns are written
// in. It is read as an HTML parser reads a start tag:
//
//   - letters go to lower case and a run of white space is one space, in a
//     tag and outside it; an inline comment is kept, since to HTML it is
//     text;
//   - after "<" and a name, a "/" or a run of them is the space between
//     the name and an attribute, and so is a "/" after an attribute name or
//     after a quoted value;
//   - the white space around the "=" of an attribute is dropped;
//   - a tag with no attribute that is closed after a space or a "/",
//     "<b/>", is also written "<b>", and so is a tag where it ends when
//     one of its attributes has a value, "<b class=…>", and a pattern
//     names that tag with none. A name followed by words and no "=" is
//     left as it is: "x<<s | y>>t" and "<I WITH GRAVE>" are text people
//     write, and no tag;
//   - for a tag a pattern names together with an attribute, the tag name
//     is written again before every attribute after the first, so that
//     "<meta content=… http-equiv=…>" reads "<meta content=… <meta
//     http-equiv=…>" and the pattern finds its attribute wherever it
//     stands.
//
// The tag ends at the ">" that ends it for a parser: one inside a quoted
// value does not. The patterns of the cross-site scripting category, and
// any other pattern that holds a tag, are matched on this view besides the
// others; nothing is matched on it alone.

// tagNameMax is the longest tag name the view keeps to write again.
const tagNameMax = 16

// markupPrefix is the category whose patterns are matched on the markup
// view whether or not they hold a tag (an event handler attribute holds
// none).
const markupPrefix = "xss."

const (
	mText        = iota // outside a tag
	mOpen               // after "<"
	mName               // in the tag name
	mBefore             // before an attribute name
	mAttr               // in an attribute name
	mAfterAttr          // after an attribute name and white space
	mBeforeValue        // after "="
	mQuoted             // in a quoted value
	mAfterQuoted        // after the closing quote
	mUnquoted           // in an unquoted value
)

// tagReader writes the markup view of a stream. It keeps its state in a
// few bytes and reads every byte once, so the view does not depend on where
// the windows are cut.
type tagReader struct {
	state byte
	quote byte
	space bool // the last byte written was the space of a collapsed run
	name  [tagNameMax]byte
	n     int
	long  bool // the tag name is longer than tagNameMax
	attrs int  // attributes begun in this tag
	value bool // an attribute of this tag has a value
	// again holds the tag names written again before each later attribute.
	again map[string]bool
	// bare holds the tag names a pattern names with no attribute, "<b>":
	// such a tag is written that way again where it ends, when one of
	// its attributes has a value.
	bare map[string]bool
}

// end writes the ">" that ends a tag.
func (r *tagReader) end(dst []byte) []byte {
	r.state = mText
	dst = r.put(dst, '>')
	if r.value && !r.long && r.bare[string(r.name[:r.n])] {
		// After a space: the tag written again is not a new tag that
		// follows the end of a quoted value.
		dst = append(dst, ' ', '<')
		dst = append(dst, r.name[:r.n]...)
		dst = append(dst, '>')
	}
	return dst
}

func (r *tagReader) put(dst []byte, c byte) []byte {
	if foldSpace(c) {
		if r.space {
			return dst
		}
		r.space = true
		return append(dst, ' ')
	}
	if c >= 'A' && c <= 'Z' {
		c += 'a' - 'A'
	}
	r.space = false
	return append(dst, c)
}

// attribute begins an attribute name with the byte c.
func (r *tagReader) attribute(dst []byte, c byte) []byte {
	if r.attrs > 0 && !r.long && r.again[string(r.name[:r.n])] {
		dst = append(dst, '<')
		dst = append(dst, r.name[:r.n]...)
		dst = append(dst, ' ')
	}
	if r.attrs < 1<<30 {
		r.attrs++
	}
	r.state = mAttr
	return r.put(dst, c)
}

// read appends the markup view of src to dst. It always reads all of src;
// the signature is that of a transform.
func (r *tagReader) read(dst, src []byte, _ bool) ([]byte, int) {
	for _, c := range src {
		switch r.state {
		case mText:
			if c == '<' {
				r.state = mOpen
			}
			dst = r.put(dst, c)
		case mOpen:
			switch {
			case c|0x20 >= 'a' && c|0x20 <= 'z':
				r.state, r.n, r.long, r.attrs, r.value = mName, 0, false, 0, false
				r.name[0] = c | 0x20
				r.n = 1
			case c != '<':
				r.state = mText
			}
			dst = r.put(dst, c)
		case mName:
			switch {
			case foldSpace(c) || c == '/':
				r.state = mBefore
				dst = r.put(dst, ' ')
			case c == '>':
				dst = r.end(dst)
			default:
				if r.n < tagNameMax {
					l := c
					if l >= 'A' && l <= 'Z' {
						l += 'a' - 'A'
					}
					r.name[r.n] = l
					r.n++
				} else {
					r.long = true
				}
				dst = r.put(dst, c)
			}
		case mBefore:
			switch {
			case foldSpace(c) || c == '/':
			case c == '>':
				dst = r.end(dst)
				if r.attrs == 0 && !r.long {
					// "<b/>" and "<b >" are the tag "<b>": it is
					// written that way as well.
					dst = append(dst, '<')
					dst = append(dst, r.name[:r.n]...)
					dst = append(dst, '>')
				}
			default:
				dst = r.attribute(dst, c)
			}
		case mAttr:
			switch {
			case foldSpace(c):
				r.state = mAfterAttr
			case c == '/':
				r.state = mBefore
				dst = r.put(dst, ' ')
			case c == '=':
				r.state, r.value = mBeforeValue, true
				dst = r.put(dst, c)
			case c == '>':
				dst = r.end(dst)
			default:
				dst = r.put(dst, c)
			}
		case mAfterAttr:
			switch {
			case foldSpace(c):
			case c == '/':
				r.state = mBefore
				dst = r.put(dst, ' ')
			case c == '=':
				r.state, r.value = mBeforeValue, true
				dst = r.put(dst, c)
			case c == '>':
				dst = r.end(dst)
			default:
				dst = r.put(dst, ' ')
				dst = r.attribute(dst, c)
			}
		case mBeforeValue:
			switch {
			case foldSpace(c):
			case c == '"' || c == '\'':
				r.state, r.quote = mQuoted, c
				dst = r.put(dst, c)
			case c == '>':
				dst = r.end(dst)
			default:
				r.state = mUnquoted
				dst = r.put(dst, c)
			}
		case mQuoted:
			if c == r.quote {
				r.state = mAfterQuoted
			}
			dst = r.put(dst, c)
		case mAfterQuoted:
			switch {
			case foldSpace(c) || c == '/':
				r.state = mBefore
				dst = r.put(dst, ' ')
			case c == '>':
				dst = r.end(dst)
			default:
				dst = r.put(dst, ' ')
				dst = r.attribute(dst, c)
			}
		case mUnquoted:
			switch {
			case foldSpace(c):
				r.state = mBefore
				dst = r.put(dst, ' ')
			case c == '>':
				dst = r.end(dst)
			default:
				dst = r.put(dst, c)
			}
		}
	}
	return dst, len(src)
}

// markupBytes is the markup view of a complete value.
func markupBytes(dst, src []byte, again, bare map[string]bool) []byte {
	r := tagReader{again: again, bare: bare}
	dst, _ = r.read(dst, src, true)
	return dst
}

// tagNamed returns the name of the tag v names together with an attribute:
// "<", a name, one space and at least one byte more. It is "" for a pattern
// that names a tag alone.
func tagNamed(v []byte) string {
	for i := 0; i+1 < len(v); i++ {
		if v[i] != '<' || v[i+1] < 'a' || v[i+1] > 'z' {
			continue
		}
		j := i + 1
		for j < len(v) && v[j] != ' ' && v[j] != '>' && v[j] != '<' {
			j++
		}
		if j+1 < len(v) && v[j] == ' ' && j-i-1 <= tagNameMax {
			return string(v[i+1 : j])
		}
	}
	return ""
}

// tagBare returns the name of the tag v names with no attribute, "<b>", or
// "".
func tagBare(v []byte) string {
	for i := 0; i+2 < len(v); i++ {
		if v[i] != '<' || v[i+1] < 'a' || v[i+1] > 'z' {
			continue
		}
		j := i + 1
		for j < len(v) && v[j] != ' ' && v[j] != '>' && v[j] != '<' {
			j++
		}
		if j < len(v) && v[j] == '>' && j-i-1 <= tagNameMax {
			return string(v[i+1 : j])
		}
	}
	return ""
}

// markupPattern is pattern p written for the markup view, or nil when the
// pattern is not matched there: it is not of the markup category and holds
// no tag, or nothing but white space is left of it.
func markupPattern(p pack.Pattern) []byte {
	if !strings.HasPrefix(p.ID, markupPrefix) {
		tag := false
		for i := 0; i+1 < len(p.Match); i++ {
			if c := p.Match[i+1] | 0x20; p.Match[i] == '<' && c >= 'a' && c <= 'z' {
				tag = true
				break
			}
		}
		if !tag {
			return nil
		}
	}
	out := markupBytes(make([]byte, 0, len(p.Match)), p.Match, nil, nil)
	for _, c := range out {
		if c != ' ' {
			return out
		}
	}
	return nil
}

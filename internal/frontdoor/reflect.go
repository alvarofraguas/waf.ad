package frontdoor

import (
	"bytes"
	"html"
)

// Markup a request carried that the page wrote back as markup (SPEC.md
// section 9). A value of the query or of the body that holds an element
// with text in it is remembered for the length of the request. When the
// HTML that answers holds the same element byte for byte, the page wrote
// the value out without encoding it: a page that encodes what it writes
// answers with "&lt;", and the element is not there to find.

const (
	// reflectMin is the shortest element looked for: shorter ones are in
	// most pages already.
	reflectMin = 8
	// reflectMax is how much of one element is compared.
	reflectMax = 64
	// reflectTag is the longest opening tag read, and reflectClose the
	// longest closing tag taken with it.
	reflectTag   = 48
	reflectClose = 16
	// reflectCount bounds the elements remembered for one request.
	reflectCount = 8
)

// reflection is what one request carries that its response is searched for.
type reflection struct {
	needles [][]byte
	// body says, per needle, that it came from the body and not the query.
	body []bool
	tail []byte
}

func letter(b byte) bool { return b|0x20 >= 'a' && b|0x20 <= 'z' }

// elements appends the elements of value that have text in them: the
// opening tag, the text up to the next tag, and that tag when it closes
// one. "<b>x</b>" is one; "<br>" and "<div><p>" are none.
func elements(dst [][]byte, value []byte) [][]byte {
	for i := 0; i+2 < len(value) && len(dst) < reflectCount; i++ {
		if value[i] != '<' || !letter(value[i+1]) {
			continue
		}
		end := -1
		for j := i + 2; j < len(value) && j-i < reflectTag; j++ {
			if value[j] == '<' {
				break
			}
			if value[j] == '>' {
				end = j
				break
			}
		}
		if end < 0 {
			continue
		}
		stop := end + 1
		for stop < len(value) && value[stop] != '<' {
			stop++
		}
		if len(bytes.TrimSpace(value[end+1:stop])) == 0 {
			continue
		}
		if stop+1 < len(value) && value[stop+1] == '/' {
			for j := stop + 2; j < len(value) && j-stop < reflectClose && value[j] != '<'; j++ {
				if value[j] == '>' {
					stop = j + 1
					break
				}
			}
		}
		el := value[i:min(stop, i+reflectMax)]
		if len(el) < reflectMin {
			continue
		}
		dup := false
		for _, have := range dst {
			dup = dup || bytes.Equal(have, el)
		}
		if !dup {
			dst = append(dst, append([]byte(nil), el...))
		}
	}
	return dst
}

// remember adds the elements of the fields to r, which may be nil, and
// returns it. A value that writes its markup as character references is
// read both ways: a parser on the server may turn them back into markup.
func (r *reflection) remember(fields []Field, body bool) *reflection {
	for _, f := range fields {
		if r != nil && len(r.needles) >= reflectCount {
			break
		}
		lt, amp := bytes.IndexByte(f.Value, '<') >= 0, bytes.IndexByte(f.Value, '&') >= 0
		if !lt && !amp {
			continue
		}
		var found [][]byte
		if r != nil {
			found = r.needles
		}
		n := len(found)
		if lt {
			found = elements(found, f.Value)
		}
		if amp {
			if plain := html.UnescapeString(string(f.Value)); plain != string(f.Value) {
				found = elements(found, []byte(plain))
			}
		}
		if len(found) == n {
			continue
		}
		if r == nil {
			r = &reflection{}
		}
		r.needles = found
		for len(r.body) < len(found) {
			r.body = append(r.body, body)
		}
	}
	return r
}

// scan reads the next part of a response body and returns the index of
// the first remembered element found in it, or -1. An element that lies
// across two parts is found.
func (r *reflection) scan(window []byte) int {
	for i, n := range r.needles {
		if bytes.Contains(window, n) {
			return i
		}
	}
	if len(r.tail) > 0 {
		joint := append(r.tail, window[:min(len(window), reflectMax-1)]...)
		for i, n := range r.needles {
			if bytes.Contains(joint, n) {
				return i
			}
		}
	}
	keep := reflectMax - 1
	if len(window) >= keep {
		r.tail = append(r.tail[:0], window[len(window)-keep:]...)
	} else {
		joint := append(r.tail, window...)
		if len(joint) > keep {
			joint = joint[len(joint)-keep:]
		}
		r.tail = append(r.tail[:0], joint...)
	}
	return -1
}

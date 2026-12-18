package frontdoor

import (
	"bytes"
	"slices"
	"strings"
)

// Whether a match is counted (SPEC.md section 6.11).
//
// A rule acts wherever it matches. Whether its match is counted is another
// question, and the answer never changes what the rule does: a match is
// counted only when it is known that what is read holds it. That is asked
// by matching the place again with every value that is never read emptied:
// the query with the values of its secret fields emptied, the body the same
// way with the content of uploaded files, and a header value by value as it
// is read. A rule that still matches is counted. When the place cannot be
// read that way, nothing is known and nothing is counted: a body that is
// not whole, or is being passed on as it arrives, or is in a coding or a
// character set of its own, and a place with more fields than are split.
//
// A value that is never read is emptied where it stands, and its name
// stays: what is matched again is the request as it would be with those
// values empty, so no count says more of such a value than that.

// emptiedForm returns form data with the value of every field that is never
// read (secretName) emptied. ok is false when the data has more fields than
// are split (maxFields): what stands past them is not known.
func emptiedForm(data []byte) (out []byte, ok bool) {
	out = make([]byte, 0, len(data))
	n := 0
	for len(data) > 0 {
		if n >= maxFields {
			return nil, false
		}
		pair, sep := data, []byte(nil)
		if i := bytes.IndexAny(data, "&;"); i >= 0 {
			pair, sep, data = data[:i], data[i:i+1], data[i+1:]
		} else {
			data = nil
		}
		if len(pair) > 0 {
			n++
			if i := bytes.IndexByte(pair, '='); i >= 0 {
				if name, _ := percentDecode(nil, pair[:i], true, true); secretName(name) {
					pair = pair[:i+1]
				}
			}
		}
		out = append(append(out, pair...), sep...)
	}
	return out, true
}

// emptiedJSON returns a JSON document with every value that is never read
// emptied: a string or a number under a key that names a secret, and every
// key and value inside an object or a list under such a key.
func emptiedJSON(data []byte) (out []byte, ok bool) {
	var up []int32
	var spans [][2]int
	fields := jsonWalk(data, &up, &spans)
	if len(fields) >= maxFields {
		return nil, false
	}
	out = make([]byte, 0, len(data))
	at := 0
	for i, f := range fields {
		unread := fieldUnread(fields, up, i)
		if f.Key {
			// The key itself is a name. It is emptied when it stands
			// inside what a key around it keeps from being read.
			unread = aroundUnread(fields, up, i)
		}
		if !unread || spans[i][0] < at {
			continue
		}
		out = append(out, data[at:spans[i][0]]...)
		at = spans[i][1]
	}
	return append(out, data[at:]...), true
}

// aroundUnread reports whether field i stands inside an object or a list
// that is not to be read, whatever its own name.
func aroundUnread(fields []Field, up []int32, i int) bool {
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

// emptiedMultipart returns a multipart body with what is never read taken
// out: the content of every uploaded file, and the whole of a part whose
// name says it holds a secret.
func emptiedMultipart(body []byte, boundary string) (out []byte, ok bool) {
	parts, whole := multipartParts(body, boundary)
	if !whole {
		return nil, false
	}
	out = make([]byte, 0, len(body))
	at := 0
	for _, p := range parts {
		cut := [2]int{}
		switch {
		case secretName([]byte(p.name)):
			// The line break after the delimiter stays, so the parts
			// after this one are still parts.
			cut = p.part
			if bytes.HasPrefix(body[cut[0]:cut[1]], []byte("\r\n")) {
				cut[0] += 2
			} else if bytes.HasPrefix(body[cut[0]:cut[1]], []byte("\n")) {
				cut[0]++
			}
		case p.filename != "":
			cut = p.content
		default:
			continue
		}
		if cut[0] < at || cut[1] < cut[0] {
			continue
		}
		out = append(out, body[at:cut[0]]...)
		at = cut[1]
	}
	return append(out, body[at:]...), true
}

// emptiedBody returns a body with every value that is never read emptied,
// split as bodyFields splits it. ok is false when that is not known.
func emptiedBody(body []byte, contentType string) (out []byte, ok bool) {
	mt := mediaType(contentType)
	json := false
	switch {
	case strings.HasPrefix(mt, "multipart/"):
		return emptiedMultipart(body, multipartBoundary(contentType))
	case jsonMedia(mt):
		json = true
	case mt == "application/x-www-form-urlencoded":
	default:
		t := bytes.TrimLeft(body, " \t\r\n")
		json = len(t) > 0 && (t[0] == '{' || t[0] == '[')
	}
	if json {
		return emptiedJSON(body)
	}
	return emptiedForm(body)
}

// queryMatches reports whether rule matches a query, as the front door
// matches the query of a request: the patterns and the shapes of a value.
func (rt *inForce) queryMatches(rule, rawQuery string) bool {
	head := rt.matcher.Head()
	head.Query(rawQuery)
	if hasRule(head.Hits(), rule) {
		return true
	}
	shapes := valueShapes(nil, decodeTwice([]byte(rawQuery), true))
	for _, f := range formFields([]byte(rawQuery)) {
		shapes = fieldShapes(shapes, f.Value)
	}
	return slices.Contains(shapes, rule)
}

// bodyMatches reports whether rule matches a whole body in no coding of
// its own, as the front door matches a body it holds: the patterns in the
// body, in its values and in the fields the pack names as base64, and the
// shapes of a value.
func (rt *inForce) bodyMatches(cfg *Config, rule string, body []byte, contentType string) bool {
	scan := rt.matcher.NewBodyScan()
	scan.Defer()
	scan.Write(body)
	scan.Finish()
	fields := bodyFields(body, contentType)
	scan.Ends(body, fields)
	shapes := valueShapes(nil, body)
	named := mediaType(contentType) != "application/x-www-form-urlencoded"
	plain := true
	for _, f := range fields {
		if named {
			scan.Value(f.Value)
		}
		shapes = fieldShapes(shapes, f.Value)
		if cfg.Base64Fields.has(f.Name) {
			if d, ok := decodeBase64(f.Value); ok {
				scan.View(d)
				plain = false
			}
		}
	}
	if !plain || !scan.Excuse(body, fields) {
		scan.Release()
	}
	return hasRule(scan.Hits(), rule) || slices.Contains(shapes, rule)
}

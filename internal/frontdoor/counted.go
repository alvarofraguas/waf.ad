package frontdoor

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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
// is read. The place is matched a second time with each of those values
// replaced by a filler no rule can match, and a rule is counted when it
// matches both times: its match then stands in what is read whatever the
// values that are not read hold, so a count says nothing of such a value,
// not even that it was empty. A match that needs an emptied value to be
// empty, or runs across one, is not counted. A value that is read and holds
// the match by itself is counted for that alone. When the place cannot be
// read that way, nothing is known and nothing is counted: a body that is
// being passed on as it arrives, or is in a coding or a character set of
// its own, or does not parse as its type, and a place with more fields than
// are split.
//
// The work is done once for a place of a request (placeRead), whatever the
// number of rules that ask, and at most maxPlaced matches of a request are
// placed: the ones past them are not counted.

// maxPlaced is the most matches, each a rule at a place, that are placed
// for one request of the rules that let it go on. The rule that refuses a
// request is placed beside them (maxPlacedRefusing): its refusal is counted
// whatever the number of patterns that matched and did nothing.
const (
	maxPlaced         = 64
	maxPlacedRefusing = 8
)

// filler stands for a value that is never read when a place is matched the
// second time. It is drawn when the process starts and is told to nobody.
var filler = func() []byte {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return []byte(hex.EncodeToString(b[:]))
}()

// bodyState says how much of the body of a request is here to be read.
type bodyState uint8

const (
	// bodyUnread: nothing is known of what the body holds. It is passed
	// on as it arrives, or is in a coding or a character set of its own.
	bodyUnread bodyState = iota
	// bodyPart: the body is held as it was sent, and more of it may follow.
	bodyPart
	// bodyWhole: the body is held as it was sent, and its end has arrived.
	bodyWhole
)

// laterCount is a count that waits for the end of the body: run does it
// if the match of rule at place is counted then.
type laterCount struct {
	rule, place string
	run         func()
}

// whenCounted runs count if the match of rule at place is counted. A match
// in a body that is still arriving may not be known to be yet: when wait is
// true, which is for a rule that lets the request go on, it is asked again
// when the body has ended (settle).
func (tx *txn) whenCounted(rule, place string, wait bool, count func()) {
	if tx.flags&FlagAuthPath != 0 {
		return
	}
	room := maxPlaced + maxPlacedRefusing
	if wait {
		room = maxPlaced
	}
	m := tx.matchAtMost(rule, place, room)
	if m.counted {
		count()
	} else if m.open && wait {
		tx.later = append(tx.later, laterCount{rule, place, count})
	}
}

// settle counts what waited for the end of the body.
func (tx *txn) settle() {
	later := tx.later
	tx.later = nil
	for _, l := range later {
		if tx.hitCounted(l.rule, l.place) {
			l.run()
		}
	}
}

// placeRead is what the query or the body of a request holds where it is
// read, worked out once for every rule that asks.
type placeRead struct {
	where string // "query" or "body"
	// size, whole and noExcuse say which body this was read from.
	size     int
	whole    bool
	noExcuse bool
	// fields are the fields of the place, and up what the splitter said of
	// them. looked counts the read values that were matched, and held is
	// each rule with the first of them that holds its match by itself.
	fields []Field
	up     []int32
	next   int
	looked int
	held   []heldValue
	// matched is true once rules was filled: the rules that match the
	// place both with the values that are never read emptied and with
	// them filled. again matches the place.
	again   func() []string
	matched bool
	rules   []string
}

type heldValue struct {
	rule  string
	value []byte
}

// holds returns the first value of the place that is read and holds the
// match of rule by itself.
func (pr *placeRead) holds(rt *inForce, rule string) ([]byte, bool) {
	for {
		for _, h := range pr.held {
			if h.rule == rule {
				return h.value, true
			}
		}
		for {
			if pr.next >= len(pr.fields) || pr.looked >= maxMissFields {
				return nil, false
			}
			i := pr.next
			pr.next++
			f := pr.fields[i]
			if f.Key || len(f.Value) == 0 || len(f.Value) > maxMissValue || fieldUnread(pr.fields, pr.up, i) {
				continue
			}
			pr.looked++
			found := false
			for _, id := range rt.valueRules(pr.where, f.Value, !pr.noExcuse) {
				if !slices.ContainsFunc(pr.held, func(h heldValue) bool { return h.rule == id }) {
					pr.held = append(pr.held, heldValue{id, f.Value})
					found = found || id == rule
				}
			}
			if found {
				break
			}
		}
	}
}

// matches reports whether rule matches the place whatever the values that
// are never read hold.
func (pr *placeRead) matches(rule string) bool {
	if !pr.matched {
		pr.matched = true
		if pr.again != nil {
			pr.rules = pr.again()
		}
	}
	return slices.Contains(pr.rules, rule)
}

// both returns the rules that match a place both ways: emptied gives the
// place with every value that is never read replaced by fill, and rules the
// rules that match a text.
func both(emptied func(fill []byte) ([]byte, bool), rules func(text []byte) []string) []string {
	empty, ok := emptied(nil)
	if !ok {
		return nil
	}
	out := rules(empty)
	if len(out) == 0 {
		return nil
	}
	filled, ok := emptied(filler)
	if !ok {
		return nil
	}
	if bytes.Equal(empty, filled) {
		// Every value of the place is read.
		return out
	}
	with := rules(filled)
	return slices.DeleteFunc(out, func(id string) bool { return !slices.Contains(with, id) })
}

// readQueryOnce is what the query of the request holds where it is read.
func (tx *txn) readQueryOnce() *placeRead {
	if tx.queryRead == nil {
		raw := []byte(tx.req.RawQuery)
		tx.queryRead = &placeRead{where: "query", fields: tx.query, again: func() []string {
			return both(func(fill []byte) ([]byte, bool) { return emptiedForm(raw, fill) },
				func(text []byte) []string { return tx.rt.queryRules(string(text)) })
		}}
	}
	return tx.queryRead
}

// readBodyOnce is what a body holds where it is read. whole is false for
// the part of a form that has arrived before its end: only its values are
// known then, and nothing of the body as one text.
func (tx *txn) readBodyOnce(body []byte, contentType string, whole bool) *placeRead {
	if pr := tx.bodyRead; pr != nil && pr.size == len(body) && pr.whole == whole && pr.noExcuse == tx.bodyUnexcused {
		return pr
	}
	pr := &placeRead{where: "body", size: len(body), whole: whole, noExcuse: tx.bodyUnexcused}
	if whole {
		if _, ok := emptiedBody(body, contentType, nil); ok {
			pr.fields = bodyFieldsUp(body, contentType, &pr.up)
			excuse := !pr.noExcuse
			pr.again = func() []string {
				return both(func(fill []byte) ([]byte, bool) { return emptiedBody(body, contentType, fill) },
					func(text []byte) []string { return tx.rt.bodyRules(tx.cfg, text, contentType, excuse) })
			}
		}
	} else if end := bytes.LastIndexAny(body, "&;"); end >= 0 && formBody(body, contentType) && bytes.Count(body[:end], []byte("&"))+bytes.Count(body[:end], []byte(";")) < maxFields-1 {
		// The values before the last separator are complete, and are
		// values of the form whatever follows them.
		pr.fields = formFields(body[:end])
	}
	tx.bodyRead = pr
	return pr
}

// emptiedForm returns form data with the value of every field that is never
// read (secretName) replaced by fill. ok is false when the data has more
// fields than are split (maxFields): what stands past them is not known.
func emptiedForm(data, fill []byte) (out []byte, ok bool) {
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
					out = append(append(append(out, pair[:i+1]...), fill...), sep...)
					continue
				}
			}
		}
		out = append(append(out, pair...), sep...)
	}
	return out, true
}

// emptiedJSON returns a JSON document with every value that is never read
// replaced by fill: a string or a number under a key that names a secret,
// and every key and value inside an object or a list under such a key. ok
// is false for what is no JSON document: where its values begin and end is
// not known.
func emptiedJSON(data, fill []byte) (out []byte, ok bool) {
	if !json.Valid(data) {
		return nil, false
	}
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
		out = append(append(out, data[at:spans[i][0]]...), fill...)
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

// emptiedMultipart returns a multipart body with what is never read
// replaced by fill: the content of every uploaded file, and the whole of a
// part whose name says it holds a secret.
func emptiedMultipart(body []byte, boundary string, fill []byte) (out []byte, ok bool) {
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
		out = append(append(out, body[at:cut[0]]...), fill...)
		at = cut[1]
	}
	return append(out, body[at:]...), true
}

// bodyKind reports whether a body is split as JSON or as a multipart body;
// any other body is split as a form.
func bodyKind(body []byte, contentType string) (jsonDoc, multipart bool) {
	mt := mediaType(contentType)
	switch {
	case strings.HasPrefix(mt, "multipart/"):
		return false, true
	case jsonMedia(mt):
		return true, false
	case mt == "application/x-www-form-urlencoded":
		return false, false
	}
	t := bytes.TrimLeft(body, " \t\r\n")
	return len(t) > 0 && (t[0] == '{' || t[0] == '['), false
}

// formBody reports whether a body is split as a form.
func formBody(body []byte, contentType string) bool {
	jsonDoc, multipart := bodyKind(body, contentType)
	return !jsonDoc && !multipart
}

// emptiedBody returns a body with every value that is never read replaced
// by fill, split as bodyFields splits it. ok is false when that is not
// known.
func emptiedBody(body []byte, contentType string, fill []byte) (out []byte, ok bool) {
	switch jsonDoc, multipart := bodyKind(body, contentType); {
	case multipart:
		return emptiedMultipart(body, multipartBoundary(contentType), fill)
	case jsonDoc:
		return emptiedJSON(body, fill)
	}
	return emptiedForm(body, fill)
}

// hitRules adds the rules of hits to ids.
func hitRules(ids []string, hits []Hit) []string {
	for _, h := range hits {
		if !slices.Contains(ids, h.ID) {
			ids = append(ids, h.ID)
		}
	}
	return ids
}

// queryRules returns the rules that match a query, as the front door
// matches the query of a request: the patterns and the shapes of a value.
func (rt *inForce) queryRules(rawQuery string) []string {
	head := rt.matcher.Head()
	head.Query(rawQuery)
	shapes := valueShapes(nil, decodeTwice([]byte(rawQuery), true))
	for _, f := range formFields([]byte(rawQuery)) {
		shapes = fieldShapes(shapes, f.Value)
	}
	return hitRules(shapes, head.Hits())
}

// queryMatches reports whether rule matches a query.
func (rt *inForce) queryMatches(rule, rawQuery string) bool {
	return slices.Contains(rt.queryRules(rawQuery), rule)
}

// bodyMatches reports whether rule matches a body.
func (rt *inForce) bodyMatches(cfg *Config, rule string, body []byte, contentType string) bool {
	return slices.Contains(rt.bodyRules(cfg, body, contentType, true), rule)
}

// bodyRules returns the rules that match a whole body in no coding of its
// own, as the front door matches a body it holds: the patterns in the
// body, in its values and in the fields the pack names as base64, and the
// shapes of a value.
func (rt *inForce) bodyRules(cfg *Config, body []byte, contentType string, excuse bool) []string {
	scan := rt.matcher.NewBodyScan()
	if excuse {
		scan.Defer()
	}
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
	if excuse && (!plain || !scan.Excuse(body, fields)) {
		scan.Release()
	}
	return hitRules(shapes, scan.Hits())
}

package batch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"

	"web-edge-agent/telemetry/shape"
)

// object is the members of one JSON object, read strictly: a name is taken
// as it is written, in its own case, and a name that comes twice is refused.
type object map[string]json.RawMessage

// readObject reads the object the decoder is at.
func readObject(dec *json.Decoder) (object, error) {
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, invalid("not a JSON object")
	}
	obj := object{}
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok {
			return nil, invalid("not a JSON object")
		}
		if _, twice := obj[name]; twice {
			return nil, invalid("field %q is there twice", name)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, invalid("field %q is not JSON", name)
		}
		obj[name] = raw
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, invalid("not a JSON object")
	}
	return obj, nil
}

// only refuses an object that has a field other than names, or lacks one of
// them.
func (o object) only(what string, names ...string) error {
	for _, name := range names {
		if _, ok := o[name]; !ok {
			return invalid("%s: no field %q", what, name)
		}
	}
	if len(o) != len(names) {
		for name := range o {
			if !oneOf(name, names...) {
				return invalid("%s: unknown field %q", what, name)
			}
		}
	}
	return nil
}

// str is the member name when it is a JSON string, and "" with ok false when
// it is anything else.
func (o object) str(name string) (v string, ok bool) {
	raw := o[name]
	if len(raw) < 2 || raw[0] != '"' {
		return "", false
	}
	return v, json.Unmarshal(raw, &v) == nil
}

// num is the member name when it is a whole number of at most ten digits
// written with digits only: no sign, no fraction, no exponent, no zero in
// front.
func (o object) num(name string) (int, bool) {
	raw := o[name]
	if len(raw) == 0 || len(raw) > 10 || len(raw) > 1 && raw[0] == '0' {
		return 0, false
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(string(raw))
	return n, err == nil
}

// strs reads the named members as strings into the places given.
func (o object) strs(what string, fields map[string]*string) error {
	for name, to := range fields {
		v, ok := o.str(name)
		if !ok {
			return invalid("%s: field %q is not a string", what, name)
		}
		*to = v
	}
	return nil
}

// readRecords reads one record as it is written, which for the day's
// records of the rules is one for each rule of its list.
func readRecords(dec *json.Decoder) ([]Record, error) {
	obj, err := readObject(dec)
	if err != nil {
		return nil, err
	}
	if k, _ := obj.str("k"); k != KindHits {
		r, err := readRecord(obj)
		return []Record{r}, err
	}
	r := Record{Kind: KindHits}
	if err = obj.only(r.Kind, "k", "state", "seen", "wrong", "rules"); err == nil {
		err = obj.strs(r.Kind, map[string]*string{"state": &r.State, "seen": &r.Seen, "wrong": &r.Wrong})
	}
	if err != nil {
		return nil, err
	}
	// The list is read strictly: strings and nothing else, at least one,
	// and each after the one before it in the order of the ids, so none
	// twice.
	list := json.NewDecoder(bytes.NewReader(obj["rules"]))
	if tok, err := list.Token(); err != nil || tok != json.Delim('[') {
		return nil, invalid("hits: field \"rules\" is not a list")
	}
	var out []Record
	for list.More() {
		tok, err := list.Token()
		rule, ok := tok.(string)
		if err != nil || !ok {
			return nil, invalid("hits: a rule is not a string")
		}
		if n := len(out); n > 0 && rule <= out[n-1].Rule {
			return nil, invalid("hits: rule %q is there twice or out of its order", rule)
		}
		one := r
		one.Rule = rule
		out = append(out, one)
	}
	if tok, err := list.Token(); err != nil || tok != json.Delim(']') {
		return nil, invalid("hits: field \"rules\" is not a list")
	}
	if _, err := list.Token(); err != io.EOF || len(out) == 0 {
		return nil, invalid("hits: field \"rules\" is not a list of rules")
	}
	return out, nil
}

func readRecord(obj object) (Record, error) {
	var err error
	r := Record{}
	r.Kind, _ = obj.str("k")
	count := false
	switch r.Kind {
	case KindMiss:
		count = true
		names := []string{"k", "tier", "family", "where", "shape", "n"}
		fields := map[string]*string{"tier": &r.Tier, "family": &r.Family, "where": &r.Where, "shape": &r.Shape}
		// A miss in a body names the type of the body, and one in a header
		// the kind of header; no other miss has either field.
		switch where, _ := obj.str("where"); where {
		case WhereBody:
			names, fields["body"] = append(names, "body"), &r.Body
		case WhereHeader:
			names, fields["header"] = append(names, "header"), &r.Header
		}
		if err = obj.only(r.Kind, names...); err == nil {
			err = obj.strs(r.Kind, fields)
		}
	case KindWrong:
		if err = obj.only(r.Kind, "k", "tier", "rule", "where", "shape"); err == nil {
			err = obj.strs(r.Kind, map[string]*string{"tier": &r.Tier, "rule": &r.Rule, "where": &r.Where, "shape": &r.Shape})
		}
	default:
		return Record{}, invalid("record kind %q", r.Kind)
	}
	if err != nil {
		return Record{}, err
	}
	if count {
		n, ok := obj.num("n")
		if !ok {
			return Record{}, invalid("%s: field \"n\" is not a count", r.Kind)
		}
		r.N = n
	}
	return r, nil
}

// Parse reads one padded or unpadded plain text, which is a batch or a
// usage record, and returns the one it is. It refuses, with an error:
//
//   - more than Large bytes, or anything after the object but spaces;
//   - a version other than Version;
//   - a field the format does not name, a field missing, a field twice, a
//     field name in another case, a value of another JSON type;
//   - a value outside the set or the size its field has (see Record.Check
//     and Usage.Check): so also a family that is not one of the published
//     rule part or "other", and a rule that is not a published id or "own";
//   - a shape that is not valid with vocab, or with a nil vocab one that is
//     not in the alphabet of a shape;
//   - the day's records of the rules in any form but the one a batch is
//     written in: two records of one state and pair of ranges, a rule in
//     two records, or a list that is not in the order of its ids.
//
// It never panics, whatever the bytes.
func Parse(plain []byte, vocab *shape.Vocabulary) (*Batch, *Usage, error) {
	return ParseNames(plain, vocab, nil)
}

// ParseNames is Parse with the set of published ids a batch is checked
// with: the one of the release with the ids of the rules update the reader
// knows the message to name. The batch returned holds it.
func ParseNames(plain []byte, vocab *shape.Vocabulary, names *Published) (*Batch, *Usage, error) {
	if len(plain) > Large {
		return nil, nil, ErrTooLarge
	}
	if len(plain) == 0 || plain[0] != '{' {
		return nil, nil, invalid("not a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(plain))
	obj, err := readObject(dec)
	if err != nil {
		return nil, nil, err
	}
	for _, c := range plain[dec.InputOffset():] {
		if c != ' ' {
			return nil, nil, invalid("something follows the message that is not padding")
		}
	}
	if v, ok := obj.num("v"); !ok || v != Version {
		return nil, nil, invalid("not version %d", Version)
	}
	if _, usage := obj["k"]; usage {
		u := &Usage{}
		if k, _ := obj.str("k"); k != KindUsage {
			return nil, nil, invalid("message kind %q", k)
		}
		if err := obj.only(KindUsage, "v", "k", "os", "product", "rules", "server", "age"); err != nil {
			return nil, nil, err
		}
		if err := obj.strs(KindUsage, map[string]*string{"os": &u.OS, "product": &u.Product, "rules": &u.Rules, "server": &u.Server, "age": &u.Age}); err != nil {
			return nil, nil, err
		}
		if err := u.Check(); err != nil {
			return nil, nil, err
		}
		return nil, u, nil
	}
	b := &Batch{Names: names}
	if err := obj.only("batch", "v", "product", "pack", "records"); err != nil {
		return nil, nil, err
	}
	if err := obj.strs("batch", map[string]*string{"product": &b.Product, "pack": &b.Pack}); err != nil {
		return nil, nil, err
	}
	list := json.NewDecoder(bytes.NewReader(obj["records"]))
	if tok, err := list.Token(); err != nil || tok != json.Delim('[') {
		return nil, nil, invalid("batch: field \"records\" is not a list")
	}
	// The rules of one state and pair of ranges are one record of the
	// message, and no other.
	groups := map[[3]string]bool{}
	for list.More() {
		rs, err := readRecords(list)
		if err != nil {
			return nil, nil, fmt.Errorf("record %d: %w", len(b.Records), err)
		}
		if r := rs[0]; r.Kind == KindHits {
			key := [3]string{r.State, r.Seen, r.Wrong}
			if groups[key] {
				return nil, nil, fmt.Errorf("record %d: %w", len(b.Records), invalid("hits: a second record of state %q and ranges %q and %q", r.State, r.Seen, r.Wrong))
			}
			groups[key] = true
		}
		b.Records = append(b.Records, rs...)
	}
	if tok, err := list.Token(); err != nil || tok != json.Delim(']') {
		return nil, nil, invalid("batch: field \"records\" is not a list")
	}
	if _, err := list.Token(); err != io.EOF {
		return nil, nil, invalid("batch: field \"records\" is not a list")
	}
	if err := b.Check(vocab); err != nil {
		return nil, nil, err
	}
	return b, nil, nil
}

// Decode reads the plain text of a batch (see Parse). A usage record is an
// error.
func Decode(plain []byte, vocab *shape.Vocabulary) (*Batch, error) {
	b, _, err := Parse(plain, vocab)
	if err == nil && b == nil {
		err = invalid("a usage record, not a batch")
	}
	return b, err
}

// DecodeUsage reads the plain text of a usage record (see Parse). A batch is
// an error.
func DecodeUsage(plain []byte) (*Usage, error) {
	_, u, err := Parse(plain, nil)
	if err == nil && u == nil {
		err = invalid("a batch, not a usage record")
	}
	return u, err
}

// Package batch is the plain text of what a host sends when its telemetry
// setting is 2 (SPEC.md section 6.11): a batch of records, and the daily
// usage record. It writes them and reads them, and both ways it refuses
// anything the format does not name: a reader takes no field, no value and
// no byte it does not know.
//
// A batch is one JSON object:
//
//	{"v":2,"product":"1.0.0","pack":"u12","records":[
//	 {"k":"miss","tier":"near","family":"sqli","where":"query","shape":"W' OR W='W","n":3},
//	 {"k":"miss","tier":"near","family":"nosql","where":"body","body":"json","shape":"[$ne]=W","n":1},
//	 {"k":"miss","tier":"near","family":"scanner","where":"header","header":"user-agent","shape":"sqlmap/9.9","n":2},
//	 {"k":"wrong","tier":"marked","rule":"sqli.union-select-query","where":"query","shape":"9 UNION SELECT W"},
//	 {"k":"wrong","tier":"likely","rule":"own","where":"body","shape":"W' OR W='W"},
//	 {"k":"hits","state":"refuse","seen":"10-99","wrong":"1-9","rules":["sqli.union-select-query","xss.script-tag-query"]},
//	 {"k":"hits","state":"observe","seen":"10-99","wrong":"0","rules":["auto.sqli-fixture-query"]}]}
//
// A "hits" record is the day's record of each rule it lists: the rules that
// have one state and the same two ranges are written together, once for a
// message, and a reader takes them as one record a rule.
//
// and a usage record is another:
//
//	{"v":2,"k":"usage","os":"linux","product":"1.0.0","rules":"update","server":"nginx","age":"30"}
//
// "product" is the version of the program, and so names the vocabulary the
// shapes were made with (shape.Product). "pack", in a batch, is the letter
// "u" and the sequence number of the project's published rules update in
// force on the host, "u0" with none: it says which patterns the records
// were made under. A usage record has no "pack": its "rules" says only
// whether an update is in force ("update") or the rules of the release are
// ("release"), so with one product version there are at most 96 usage
// records a host can send, and many hosts send each. Nothing in a message comes from the operator's own
// pack: a family is one of the published rule part or "other", and a rule
// is the id of a published pattern or "own" (published.go).
//
// Either is padded with spaces to 1, 4 or 16 KiB before it is sealed, so the
// size of a sealed message says almost nothing about what is in it. Nothing
// larger than 16 KiB is written or read.
//
// The package imports nothing of this module but telemetry/shape and
// rulematch.
package batch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"web-edge-agent/telemetry/shape"
)

// Version is the format version, the "v" of a message.
// Version 1 was never sent by a released host: version 2 added the place
// of a miss in the path and in a header, the type of a body and the kind of
// a header, the tier of a wrong refusal, and the day's record of every
// published rule, with the rules of one state and one pair of ranges
// written as one list.
const Version = 2

// The sizes a plain text is padded to, in bytes.
const (
	Small  = 1 << 10
	Medium = 4 << 10
	Large  = 16 << 10
)

// RuleBatches is how many of a day's messages hold the day's records of
// the rules: one record for each pattern of the published rule part, for
// each shape rule and for "own" that matched, and one for each pattern an
// automated rules update has added. The sender seals no more of them in a
// day, so the other messages of the day are left to the misses; a record
// that is not in them waits for the next day.
//
// RuleRecords is how many such records are sure to fit in them: with ids of
// the longest length a record may have, under the longest product version
// and update number a message may name, and with every message naming every
// state and pair of ranges there is. Records with shorter ids, or spread
// over fewer states and ranges, are more: a test fails when the rules of
// the release take more than four fifths of the room.
const (
	RuleBatches = 6
	RuleRecords = 1068
)

// MaxCount is the largest count a record holds. A front door and the
// agent's store stop counting there, so no count is above it.
const MaxCount = 1_000_000_000

// The kinds of record.
const (
	KindMiss  = "miss"
	KindWrong = "wrong"
	KindHits  = "hits"
	KindUsage = "usage"
)

// The states a hits record names: what the host does on the hits of the
// pattern. A pattern in observe counts its matches and refuses nothing; one
// that is waiting is in observe and stays there for what it matched; one in
// refuse refuses; a held one refuses nothing on that host.
const (
	StateObserve = "observe"
	StateWaiting = "waiting"
	StateRefuse  = "refuse"
	StateHeld    = "held"
)

// The ranges a hits record names: in which of them the number of requests
// the pattern matched in the day lies. A record says a range and never the
// number.
const (
	SeenNone     = "0"
	SeenFew      = "1-9"
	SeenTens     = "10-99"
	SeenHundreds = "100+"
)

// Seen is the range a count of the day lies in.
func Seen(n uint64) string {
	switch {
	case n == 0:
		return SeenNone
	case n < 10:
		return SeenFew
	case n < 100:
		return SeenTens
	}
	return SeenHundreds
}

// SeenFloor is the least count of a range, and -1 for what is not one.
func SeenFloor(seen string) int {
	switch seen {
	case SeenNone:
		return 0
	case SeenFew:
		return 1
	case SeenTens:
		return 10
	case SeenHundreds:
		return 100
	}
	return -1
}

// The tiers of a wrong refusal: one the operator marked, and one the host
// counted as likely wrong from what the visitor did (SPEC.md section 6.11).
const (
	TierMarked = "marked"
	TierLikely = "likely"
)

// The places of a miss and of a wrong refusal.
const (
	WhereQuery  = "query"
	WhereBody   = "body"
	WherePath   = "path"
	WhereHeader = "header"
)

// BodyTypes are the types of a body a miss in a body names, and HeaderKinds
// the kinds of header a miss in a header names. Nothing else of a content
// type or of the name of a header is in a message.
var (
	BodyTypes   = []string{"form", "json", "xml", "multipart", "text", "other"}
	HeaderKinds = []string{"cookie", "user-agent", "referer", "other"}
)

// BodyType is the type a miss names for the media type of a body, as it is
// written in a Content-Type without its parameters, in lower case.
func BodyType(media string) string {
	switch {
	case media == "application/x-www-form-urlencoded":
		return "form"
	case media == "application/json", strings.HasSuffix(media, "+json"):
		return "json"
	case media == "application/xml", media == "text/xml", strings.HasSuffix(media, "+xml"):
		return "xml"
	case strings.HasPrefix(media, "multipart/"):
		return "multipart"
	case media == "text/plain":
		return "text"
	}
	return "other"
}

// HeaderKind is the kind a miss names for a header, by its name: one of
// three headers a visitor's program sets, or "other" for every other
// header. A header name is the same name in any case of its ASCII letters,
// so "User-Agent" is "user-agent". The name itself is in no message.
func HeaderKind(name string) string {
	for _, kind := range [...]string{"cookie", "user-agent", "referer"} {
		if strings.EqualFold(name, kind) && len(name) == len(kind) {
			return kind
		}
	}
	return "other"
}

// ErrTooLarge is the error for a plain text of more than Large bytes.
var ErrTooLarge = errors.New("telemetry batch: larger than 16 KiB")

// Record is one record of a batch. Kind says which of the other fields it
// has; a field its kind does not have is empty.
//
//	miss   Tier, Family, Where, Shape, N; Body when Where is "body", Header when it is "header"
//	wrong  Tier, Rule, Where, Shape
//	hits   Rule, State, Seen, Wrong
type Record struct {
	Kind string
	// Tier is how sure a miss is, "near" or "proven", and who says a
	// refusal was wrong: TierMarked or TierLikely.
	Tier string
	// Family is the first part of the id of the rule that had refused the
	// source: "sqli", "xss" and so on.
	Family string
	// Rule is a pattern id.
	Rule string
	// Where is the part of the request: "query", "body", "path" or
	// "header".
	Where string
	// Body is the type of the body of a miss in a body (BodyTypes), and
	// Header the kind of header of a miss in a header (HeaderKinds).
	Body   string
	Header string
	// State is what the host does on the hits of a rule: "refuse" or
	// "observe", and for a pattern an automated rules update brought, at
	// the time its day is counted, also "waiting" or "held" (SPEC.md
	// section 11.6).
	State string
	// Shape is the shape of a value (telemetry/shape). Never the value.
	Shape string
	// N is a count: of times the shape of a miss was seen.
	N int
	// Seen is the range the day's count of a rule lies in: SeenNone,
	// SeenFew, SeenTens or SeenHundreds.
	Seen string
	// Wrong is the range, of the same four, of how many wrong records of
	// either tier the host made for the rule in that day.
	Wrong string
}

// Miss is the record of a shape that passed the front door N times, in the
// query or in the path.
func Miss(tier, family, where, shape string, n int) Record {
	return Record{Kind: KindMiss, Tier: tier, Family: family, Where: where, Shape: shape, N: n}
}

// MissIn is Miss with what a place has beside its name: for a miss in a
// body the type of the body, for one in a header the kind of header, and
// for any other place nothing.
func MissIn(tier, family, where, sub, shape string, n int) Record {
	r := Miss(tier, family, where, shape, n)
	switch where {
	case WhereBody:
		r.Body = sub
	case WhereHeader:
		r.Header = sub
	}
	return r
}

// Sub is what a miss has beside the name of its place (see MissIn).
func (r Record) Sub() string { return r.Body + r.Header }

// Wrong is the record of a refusal the operator marked as wrong.
func Wrong(rule, where, shape string) Record {
	return Record{Kind: KindWrong, Tier: TierMarked, Rule: rule, Where: where, Shape: shape}
}

// Likely is the record of a refusal the host counted as likely wrong.
func Likely(rule, where, shape string) Record {
	return Record{Kind: KindWrong, Tier: TierLikely, Rule: rule, Where: where, Shape: shape}
}

// Hits is the day's record of one rule: the range its count lies in (Seen),
// what the host does on its hits, and the range of the wrong records made
// for it in the day. A pattern an automated rules update brought has a
// record also when it matched nothing; any other rule has one only when it
// matched.
func Hits(rule, state string, n, wrong uint64) Record {
	return Record{Kind: KindHits, Rule: rule, State: state, Seen: Seen(n), Wrong: Seen(wrong)}
}

// Batch is one message of records. Product is the version of the product
// and Pack the published rules update in force (see PackName); neither names
// the host or says anything of the operator's own pack.
type Batch struct {
	Product string
	Pack    string
	Records []Record
	// Names is the set of published ids the records are checked with. It
	// is not part of the message. Nil is the set of the release.
	Names *Published
}

// Usage is the daily usage record. Every field is one of a few values.
type Usage struct {
	// OS is "linux" or "windows".
	OS string
	// Product is as in a Batch.
	Product string
	// Rules says whether a published rules update is in force, and not
	// which: RulesRelease for the rules of the release, RulesUpdate for an
	// update. A host is not told apart by the update it happens to be on.
	Rules string
	// Server is the kind of web server behind the front door: "nginx",
	// "apache", "caddy", "iis", "tomcat" or "other".
	Server string
	// Age is how long ago the product was installed, as the upper bound of
	// a bucket in days: "7", "30", "90" or "more".
	Age string
}

// The values of Usage.Rules.
const (
	RulesRelease = "release"
	RulesUpdate  = "update"
)

// UsageRules is the "rules" of a usage record for the sequence number of
// the published rules update in force, 0 when none is.
func UsageRules(rulesUpdate uint64) string {
	if rulesUpdate == 0 {
		return RulesRelease
	}
	return RulesUpdate
}

func oneOf(v string, values ...string) bool {
	for _, x := range values {
		if v == x {
			return true
		}
	}
	return false
}

// text reports whether v is 1 to limit bytes, the first a lower-case letter
// or a digit (or, with upper, any letter or digit) and the rest those and
// the bytes of extra.
func text(v string, limit int, upper bool, extra string) bool {
	if len(v) == 0 || len(v) > limit {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case upper && c >= 'A' && c <= 'Z':
		case i > 0 && strings.IndexByte(extra, c) >= 0:
		default:
			return false
		}
	}
	return true
}

// PackName is the "pack" of a message: the letter "u" and the sequence
// number of the published rules update in force, "u0" when none is.
func PackName(rulesUpdate uint64) string {
	return "u" + strconv.FormatUint(rulesUpdate, 10)
}

// packOK reports "u" and a decimal number with no zero in front.
func packOK(v string) bool {
	if len(v) < 2 || len(v) > 21 || v[0] != 'u' || len(v) > 2 && v[1] == '0' {
		return false
	}
	for i := 1; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// product is a version stamp, rule a pattern id and family the part of one
// before its first dot.
func productOK(v string) bool { return text(v, 64, true, "._+-") }
func ruleOK(v string) bool    { return text(v, 64, false, "._-") }
func familyOK(v string) bool  { return v == Other || PublishedFamily(v) }

func invalid(format string, args ...any) error {
	return fmt.Errorf("telemetry batch: "+format, args...)
}

func shapeOK(s string, vocab *shape.Vocabulary) bool {
	if vocab == nil {
		return shape.InAlphabet([]byte(s))
	}
	return shape.Valid([]byte(s), vocab)
}

// denseOK reports whether a shape is dense, as the shape of a miss is: only
// such a value is recorded. With no vocabulary it cannot be told.
func denseOK(s string, vocab *shape.Vocabulary) bool {
	if vocab == nil {
		return true
	}
	_, dense := shape.Check([]byte(s), vocab)
	return dense
}

// wordedOK reports whether a shape holds a kept word that makes it dense:
// what a miss in the path or in a header must hold. With no vocabulary it
// cannot be told.
func wordedOK(s string, vocab *shape.Vocabulary) bool {
	return vocab == nil || shape.Worded([]byte(s), vocab)
}

// Check reports what is wrong with the record, or nil. With a vocabulary the
// shape must be valid with it (shape.Valid), and that of a miss dense; with
// none it must still be in the alphabet of a shape (shape.InAlphabet). A family is one of the
// published rule part or Other, the rule of a refusal marked as wrong is a
// published id (Release) or Own, and the rule of a count is the id of an
// automated pattern, a published id (a pattern or a shape rule of the
// project) or Own for the operator's own rules together.
func (r Record) Check(vocab *shape.Vocabulary) error { return r.CheckNames(vocab, nil) }

// CheckNames is Check with the set of published ids given: the one of the
// release with the ids of the rules update the message names (Published).
func (r Record) CheckNames(vocab *shape.Vocabulary, names *Published) error {
	var unused bool
	switch r.Kind {
	case KindMiss:
		unused = r.Rule != "" || r.State != "" || r.Seen != "" || r.Wrong != ""
		switch {
		case !oneOf(r.Tier, "near", "proven"):
			return invalid("miss: tier %q", r.Tier)
		case !familyOK(r.Family):
			return invalid("miss: family %q", r.Family)
		case !oneOf(r.Where, WhereQuery, WhereBody, WherePath, WhereHeader):
			return invalid("miss: where %q", r.Where)
		case r.Where == WhereBody && !oneOf(r.Body, BodyTypes...), r.Where != WhereBody && r.Body != "":
			return invalid("miss: body %q", r.Body)
		case r.Where == WhereHeader && !oneOf(r.Header, HeaderKinds...), r.Where != WhereHeader && r.Header != "":
			return invalid("miss: header %q", r.Header)
		case !shapeOK(r.Shape, vocab):
			return invalid("miss: the shape is not valid")
		case !denseOK(r.Shape, vocab):
			return invalid("miss: the shape is not dense")
		case (r.Where == WherePath || r.Where == WhereHeader) && !wordedOK(r.Shape, vocab):
			return invalid("miss: the shape of a %s holds no kept word", r.Where)
		case r.N < 1 || r.N > MaxCount:
			return invalid("miss: count %d", r.N)
		}
	case KindWrong:
		unused = r.Family != "" || r.State != "" || r.N != 0 || r.Seen != "" || r.Wrong != "" || r.Body != "" || r.Header != ""
		switch {
		case !oneOf(r.Tier, TierMarked, TierLikely):
			return invalid("wrong: tier %q", r.Tier)
		case r.Rule != Own && !names.Has(r.Rule):
			return invalid("wrong: rule %q is not a published pattern", r.Rule)
		case !oneOf(r.Where, WhereQuery, WhereBody, WherePath, WhereHeader):
			return invalid("wrong: where %q", r.Where)
		case r.Tier == TierLikely && !oneOf(r.Where, WhereQuery, WhereBody):
			return invalid("wrong: a refusal is not counted as likely wrong in the %s", r.Where)
		case !shapeOK(r.Shape, vocab):
			return invalid("wrong: the shape is not valid")
		}
	case KindHits:
		unused = r.Tier != "" || r.Family != "" || r.Where != "" || r.Shape != "" || r.N != 0 || r.Body != "" || r.Header != ""
		auto := AutoID(r.Rule)
		switch {
		// A well-formed id of an automated pattern is no id of a pack: the
		// count of a day is told also after the update that brought the
		// pattern went.
		case !auto && r.Rule != Own && !names.Has(r.Rule):
			return invalid("hits: rule %q is not a published rule", r.Rule)
		case auto && !oneOf(r.State, StateObserve, StateWaiting, StateRefuse, StateHeld), !auto && !oneOf(r.State, StateObserve, StateRefuse):
			return invalid("hits: state %q", r.State)
		case SeenFloor(r.Seen) < 0, !auto && r.Seen == SeenNone:
			// A rule that matched nothing has no record: its absence says so.
			return invalid("hits: range %q", r.Seen)
		case SeenFloor(r.Wrong) < 0:
			return invalid("hits: range of wrong refusals %q", r.Wrong)
		}
	default:
		return invalid("record kind %q", r.Kind)
	}
	if unused {
		return invalid("%s: a field this kind of record does not have is set", r.Kind)
	}
	return nil
}

// Check reports what is wrong with the batch, or nil (see Record.Check).
func (b *Batch) Check(vocab *shape.Vocabulary) error {
	if !productOK(b.Product) {
		return invalid("product %q", b.Product)
	}
	if !packOK(b.Pack) {
		return invalid("pack %q", b.Pack)
	}
	// A message holds the day's record of a rule once: the records of two
	// days are two messages.
	var hits map[string]bool
	for i, r := range b.Records {
		if err := r.CheckNames(vocab, b.Names); err != nil {
			return fmt.Errorf("record %d: %w", i, err)
		}
		if r.Kind != KindHits {
			continue
		}
		if hits[r.Rule] {
			return fmt.Errorf("record %d: %w", i, invalid("hits: rule %q has two records", r.Rule))
		}
		if hits == nil {
			hits = map[string]bool{}
		}
		hits[r.Rule] = true
	}
	return nil
}

// Check reports what is wrong with the usage record, or nil.
func (u *Usage) Check() error {
	switch {
	case !oneOf(u.OS, "linux", "windows"):
		return invalid("usage: os %q", u.OS)
	case !productOK(u.Product):
		return invalid("usage: product %q", u.Product)
	case !oneOf(u.Rules, RulesRelease, RulesUpdate):
		return invalid("usage: rules %q", u.Rules)
	case !oneOf(u.Server, "nginx", "apache", "caddy", "iis", "tomcat", "other"):
		return invalid("usage: server %q", u.Server)
	case !oneOf(u.Age, "7", "30", "90", "more"):
		return invalid("usage: age %q", u.Age)
	}
	return nil
}

// PaddedSize is the size a plain text of n bytes is padded to: the smallest
// of Small, Medium and Large that holds it. ok is false when none does.
func PaddedSize(n int) (size int, ok bool) {
	for _, size := range [...]int{Small, Medium, Large} {
		if n <= size {
			return size, true
		}
	}
	return 0, false
}

// Pad returns plain followed by spaces up to its padded size, or ErrTooLarge.
func Pad(plain []byte) ([]byte, error) {
	size, ok := PaddedSize(len(plain))
	if !ok {
		return nil, ErrTooLarge
	}
	out := make([]byte, size)
	n := copy(out, plain)
	for i := n; i < size; i++ {
		out[i] = ' '
	}
	return out, nil
}

// marshal writes v as JSON with "<", ">" and "&" as they are: a shape is
// full of them and the text is never put in a page.
func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		// Only strings and integers are ever given.
		panic(err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

func (r Record) marshal() json.RawMessage {
	switch r.Kind {
	case KindMiss:
		switch r.Where {
		case WhereBody:
			return marshal(struct {
				K      string `json:"k"`
				Tier   string `json:"tier"`
				Family string `json:"family"`
				Where  string `json:"where"`
				Body   string `json:"body"`
				Shape  string `json:"shape"`
				N      int    `json:"n"`
			}{r.Kind, r.Tier, r.Family, r.Where, r.Body, r.Shape, r.N})
		case WhereHeader:
			return marshal(struct {
				K      string `json:"k"`
				Tier   string `json:"tier"`
				Family string `json:"family"`
				Where  string `json:"where"`
				Header string `json:"header"`
				Shape  string `json:"shape"`
				N      int    `json:"n"`
			}{r.Kind, r.Tier, r.Family, r.Where, r.Header, r.Shape, r.N})
		}
		return marshal(struct {
			K      string `json:"k"`
			Tier   string `json:"tier"`
			Family string `json:"family"`
			Where  string `json:"where"`
			Shape  string `json:"shape"`
			N      int    `json:"n"`
		}{r.Kind, r.Tier, r.Family, r.Where, r.Shape, r.N})
	case KindWrong:
		return marshal(struct {
			K     string `json:"k"`
			Tier  string `json:"tier"`
			Rule  string `json:"rule"`
			Where string `json:"where"`
			Shape string `json:"shape"`
		}{r.Kind, r.Tier, r.Rule, r.Where, r.Shape})
	default:
		return marshalHits(r, []string{r.Rule})
	}
}

// marshalHits writes the day's records of the rules that have the state
// and the ranges of r.
func marshalHits(r Record, rules []string) json.RawMessage {
	return marshal(struct {
		K     string   `json:"k"`
		State string   `json:"state"`
		Seen  string   `json:"seen"`
		Wrong string   `json:"wrong"`
		Rules []string `json:"rules"`
	}{r.Kind, r.State, r.Seen, r.Wrong, rules})
}

// Size is the number of bytes the record takes in the plain text of a
// batch when it is written by itself, without the comma that parts it from
// the next. The day's record of a rule takes fewer beside another of the
// same state and ranges (see Fit).
func (r Record) Size() int { return len(r.marshal()) }

// Fit counts the bytes a list of records takes in a batch as Encode writes
// it: each record its Size and one byte, and the day's record of a rule
// only its id when the batch already has one of the same state and ranges.
type Fit struct {
	left   int
	groups map[[3]string]bool
}

// FitIn is a Fit with room bytes of records (see Room).
func FitIn(room int) *Fit { return &Fit{left: room, groups: map[[3]string]bool{}} }

// Left is how many bytes are left.
func (f *Fit) Left() int { return f.left }

// Add counts r and reports whether it fits. A record that does not fit is
// not counted.
func (f *Fit) Add(r Record) bool {
	size := r.Size() + 1
	key := [3]string{r.State, r.Seen, r.Wrong}
	if r.Kind == KindHits && f.groups[key] {
		// The id, its quotes and the comma before it.
		size = len(marshal(r.Rule)) + 1
	}
	if size > f.left {
		return false
	}
	f.left -= size
	if r.Kind == KindHits {
		f.groups[key] = true
	}
	return true
}

// written is the records as a batch writes them: each as it is, and the
// day's records of the rules that share a state and both ranges as one,
// where the first of them stands, with the ids in their order. It is the
// one form a reader takes (Parse).
func written(list []Record) []json.RawMessage {
	out := make([]json.RawMessage, 0, len(list))
	type group struct {
		at    int
		first Record
		rules []string
	}
	var groups []*group
	at := map[[3]string]*group{}
	for _, r := range list {
		if r.Kind != KindHits {
			out = append(out, r.marshal())
			continue
		}
		key := [3]string{r.State, r.Seen, r.Wrong}
		g := at[key]
		if g == nil {
			g = &group{at: len(out), first: r}
			at[key] = g
			groups = append(groups, g)
			out = append(out, nil)
		}
		g.rules = append(g.rules, r.Rule)
	}
	for _, g := range groups {
		sort.Strings(g.rules)
		out[g.at] = marshalHits(g.first, g.rules)
	}
	return out
}

// Room is how many bytes of records a batch with this product and pack
// holds. A list of records fits when the sum of each Size and one byte more
// is at most Room.
func Room(product, pack string) int {
	empty := marshal(struct {
		V       int               `json:"v"`
		Product string            `json:"product"`
		Pack    string            `json:"pack"`
		Records []json.RawMessage `json:"records"`
	}{Version, product, pack, []json.RawMessage{}})
	return Large - len(empty)
}

// Encode checks the batch (see Check) and returns its plain text, padded.
// A batch that does not fit in Large bytes gives ErrTooLarge: the sender
// puts fewer records in it.
func (b *Batch) Encode(vocab *shape.Vocabulary) ([]byte, error) {
	if err := b.Check(vocab); err != nil {
		return nil, err
	}
	records := written(b.Records)
	return Pad(marshal(struct {
		V       int               `json:"v"`
		Product string            `json:"product"`
		Pack    string            `json:"pack"`
		Records []json.RawMessage `json:"records"`
	}{Version, b.Product, b.Pack, records}))
}

// Encode checks the usage record and returns its plain text, padded.
func (u *Usage) Encode() ([]byte, error) {
	if err := u.Check(); err != nil {
		return nil, err
	}
	return Pad(marshal(struct {
		V       int    `json:"v"`
		K       string `json:"k"`
		OS      string `json:"os"`
		Product string `json:"product"`
		Rules   string `json:"rules"`
		Server  string `json:"server"`
		Age     string `json:"age"`
	}{Version, KindUsage, u.OS, u.Product, u.Rules, u.Server, u.Age}))
}

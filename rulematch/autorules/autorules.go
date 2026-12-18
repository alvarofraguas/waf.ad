// Package autorules holds what a maker and a checker of an automated rules
// update share with a host that takes one (SPEC.md section 11.6): the names
// of the file format, the limits of an update, the rule of an id, the
// checks of one pattern and of the step from one update to the next, and
// the sum that names a pattern by its content. A host, the signer and
// anybody who prepares or reads an update outside this module use the one
// definition here.
//
// It reads no file and holds no key: an update is signed by whoever holds
// the automation key, with a tool of their own, over the bytes Message
// gives.
package autorules

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"web-edge-agent/rulematch"
)

const (
	// Format names the file format.
	Format = "wea-rules-auto/1"
	// Kind is the signature domain of an automated rules update.
	Kind = "rules-auto"
	// Prefix starts the id of every automated pattern, and of no other
	// pattern or rule.
	Prefix = rulematch.AutoPrefix
	// MaxSize is the most bytes a file may have.
	MaxSize = 320 << 10
	// MaxNew is the most patterns one update may add over the update
	// before it, for each day between the two.
	MaxNew = 50
	// MaxAhead is how far above the sequence in force the sequence of an
	// update may be, and MaxFirst the highest sequence of the first update
	// a host sees from a key.
	MaxAhead = 1000
	MaxFirst = 1000000
	// MinFolded is the least an automated pattern looks for: its bytes as
	// the matcher folds them (rulematch.FoldPattern). MaxMatch is the most
	// bytes a pattern is written with.
	MinFolded = 8
	MaxMatch  = 1024
	// MaxPatterns is the most patterns an update may carry, and
	// MaxWithdrawn the most ids it may withdraw. The file is the bound a
	// publisher meets first: MaxSize holds 4000 of the shortest patterns
	// there can be, and about 2500 of an ordinary size.
	MaxPatterns  = 4000
	MaxWithdrawn = 5000
	// Ahead is how far after the reader's clock an update may be dated.
	Ahead = 24 * time.Hour
)

// ErrInvalid is the error for a pattern or an update that breaks a rule of
// this package, and ErrOld the one for an update that is not newer than
// what the reader has.
var (
	ErrInvalid = errors.New("automated rules update not valid")
	ErrOld     = errors.New("automated rules update is not newer")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Message is the byte string the signature of an automated rules update
// covers: the format, the signature domain and the body of the file.
func Message(body []byte) []byte {
	m := make([]byte, 0, len(Format)+len(Kind)+2+len(body))
	m = append(m, Format...)
	m = append(m, ' ')
	m = append(m, Kind...)
	m = append(m, '\n')
	return append(m, body...)
}

// IDOK reports whether id is written as the id of a pattern or a rule: 1 to
// 64 of a-z, 0-9, ".", "_" and "-", the first a letter or a digit.
func IDOK(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// Automated reports whether id is the id of an automated pattern: it
// starts with Prefix. No pattern of a pack or of a release and no rule of
// the front door has such an id, so the two never share one.
func Automated(id string) bool { return strings.HasPrefix(id, Prefix) }

// HeaderOK reports whether name is a header name a pattern may give:
// rulematch.AnyHeader, or 1 to 64 letters, digits and "-".
func HeaderOK(name string) bool {
	if name == rulematch.AnyHeader {
		return true
	}
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// WhereOK reports whether where is a place a pattern may name.
func WhereOK(where string) bool {
	switch where {
	case "method", "host", "path", "query", "query-end", "body", "header":
		return true
	}
	return false
}

// CheckPlace checks where a pattern looks and what for, as every pattern is
// checked, automated or not: a known place, a header name for a header
// pattern and only there, and 1 to MaxMatch bytes.
func CheckPlace(p rulematch.Pattern) error {
	if !WhereOK(p.Where) {
		return invalid("pattern %s: unknown location %q", p.ID, p.Where)
	}
	if (p.Where == "header") != (p.Header != "") || p.Header != "" && !HeaderOK(p.Header) {
		return invalid("pattern %s: header name is required for a header pattern and only there", p.ID)
	}
	if len(p.Match) == 0 || len(p.Match) > MaxMatch {
		return invalid("pattern %s: match must be 1 to %d bytes", p.ID, MaxMatch)
	}
	return nil
}

// CheckPattern checks one pattern of an automated update: its id starts
// with Prefix, its place is one a pattern may have (CheckPlace), and it
// looks for at least MinFolded bytes as the matcher folds them.
func CheckPattern(p rulematch.Pattern) error {
	if !IDOK(p.ID) {
		return invalid("pattern %s: invalid id", p.ID)
	}
	if !Automated(p.ID) {
		return invalid("pattern %s: the id of an automated pattern starts with %q", p.ID, Prefix)
	}
	if err := CheckPlace(p); err != nil {
		return err
	}
	if n := len(rulematch.FoldPattern(p.Match)); n < MinFolded {
		return invalid("pattern %s: an automated pattern looks for at least %d bytes as the matcher folds them, this one for %d", p.ID, MinFolded, n)
	}
	return nil
}

// Check checks the body of an update by itself: a sequence, a date,
// patterns within the bounds, each valid (CheckPattern) and each id once,
// and withdrawn ids that are automated ones and are not also carried.
func Check(sequence uint64, issued time.Time, patterns []rulematch.Pattern, withdrawn []string) error {
	if sequence == 0 {
		return invalid("automated rules update: sequence must be at least 1")
	}
	if issued.IsZero() {
		return invalid("automated rules update: issued is missing")
	}
	if len(patterns) == 0 && len(withdrawn) == 0 {
		return invalid("automated rules update: no patterns and nothing withdrawn")
	}
	if len(patterns) > MaxPatterns {
		return invalid("automated rules update: %d patterns, the most it may carry is %d", len(patterns), MaxPatterns)
	}
	if len(withdrawn) > MaxWithdrawn {
		return invalid("automated rules update: %d withdrawn ids, the most it may name is %d", len(withdrawn), MaxWithdrawn)
	}
	carried := make(map[string]bool, len(patterns))
	for _, p := range patterns {
		if !IDOK(p.ID) || carried[p.ID] {
			return invalid("pattern id %q is malformed or repeated", p.ID)
		}
		carried[p.ID] = true
		if err := CheckPattern(p); err != nil {
			return err
		}
	}
	gone := make(map[string]bool, len(withdrawn))
	for _, id := range withdrawn {
		if !IDOK(id) || gone[id] {
			return invalid("withdrawn id %q is malformed or repeated", id)
		}
		gone[id] = true
		if !Automated(id) {
			return invalid("withdrawn id %s: the id of an automated pattern starts with %q", id, Prefix)
		}
		if carried[id] {
			return invalid("pattern %s is both carried and withdrawn", id)
		}
	}
	return nil
}

// Content returns what a pattern looks for as the matcher reads it: the
// header name it is filed under (rulematch.HeaderKey; empty for another
// place) and its bytes folded (rulematch.FoldPattern, the matcher's own).
// A pattern that folds to nothing is read as written.
func Content(p rulematch.Pattern) (header string, folded []byte) {
	if p.Where == "header" {
		header = rulematch.HeaderKey(p.Header)
	}
	if folded = rulematch.FoldPattern(p.Match); folded == nil {
		folded = p.Match
	}
	return header, folded
}

// Sum names what a pattern looks for and where, by its content: two
// patterns that differ only in how the header name or the bytes are spelled
// have the same sum. It is 32 hex digits, and the id is no part of it.
func Sum(p rulematch.Pattern) string {
	header, folded := Content(p)
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s\n%d:%s\n", len(p.Where), p.Where, len(header), header)
	h.Write(folded)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func same(a, b rulematch.Pattern) bool {
	return a.ID == b.ID && a.Where == b.Where && a.Header == b.Header && string(a.Match) == string(b.Match)
}

// Diff counts what the patterns of an update change over those of the one
// before it: the patterns it adds and those it takes away. A pattern prev
// carried that next does not carry is taken away, named as withdrawn or
// not. An id next carries with another place or other bytes is both: the
// pattern prev had is taken away and a new one is added.
func Diff(prev, next []rulematch.Pattern) (added, withdrawn int) {
	had := make(map[string]rulematch.Pattern, len(prev))
	for _, p := range prev {
		had[p.ID] = p
	}
	kept := 0
	for _, p := range next {
		if old, ok := had[p.ID]; ok && same(old, p) {
			kept++
			continue
		}
		added++
	}
	return added, len(prev) - kept
}

// Days counts the days of the calendar (UTC) from a to b: 0 on the same
// date, 1 from any hour of one date to any hour of the next.
func Days(a, b time.Time) int {
	const day = 24 * time.Hour
	return int(b.UTC().Truncate(day).Sub(a.UTC().Truncate(day)) / day)
}

// Update is what the step from one update to the next is checked on: the
// sequence, the date and the patterns of an update.
type Update struct {
	Sequence uint64
	Issued   time.Time
	Patterns []rulematch.Pattern
}

// Step checks next against prev, the automated update in force, as of now.
// took is when the reader took prev, by its own clock; the zero time when
// that is not known. seen is the highest sequence the reader took from the
// key that signed next, or 0. prev is nil for a reader that has none: next
// then stands by itself.
//
//   - next is dated no earlier than prev and no more than Ahead after now;
//   - its sequence is higher than prev's and not lower than seen, by
//     MaxAhead at most above the higher of the two; the first one a reader
//     sees from a key is MaxFirst at most;
//   - next adds at most MaxNew patterns for each day between the two
//     dates, and for each day since the reader took prev, whichever is
//     fewer. Both are counted in days of the calendar (Days). On the day
//     of prev, by its date or by the reader's clock, next adds none: it
//     may take away.
//
// What prev carried and next does not is taken away, whether next names it
// as withdrawn or not. An id next carries with other bytes is a pattern
// taken away and a pattern added. An update that is not newer is ErrOld,
// and one that breaks another rule is ErrInvalid.
func Step(prev *Update, next Update, now, took time.Time, seen uint64) error {
	if next.Issued.After(now.Add(Ahead)) {
		return invalid("automated rules update %d is dated %s, after this host's clock", next.Sequence, next.Issued.UTC().Format("2006-01-02"))
	}
	base := seen
	if prev != nil {
		if next.Sequence <= prev.Sequence {
			return fmt.Errorf("%w: it is update %d and update %d is in force", ErrOld, next.Sequence, prev.Sequence)
		}
		base = max(base, prev.Sequence)
	}
	switch {
	case next.Sequence < seen:
		return fmt.Errorf("%w: it is update %d and this host took update %d from that key before", ErrOld, next.Sequence, seen)
	case base == 0 && next.Sequence > MaxFirst:
		return invalid("automated rules update %d: the first one a host takes from a key is %d at most", next.Sequence, MaxFirst)
	case base != 0 && next.Sequence-base > MaxAhead:
		return invalid("automated rules update %d is more than %d above update %d, the last one this host took", next.Sequence, MaxAhead, base)
	}
	if prev == nil {
		return nil
	}
	if next.Issued.Before(prev.Issued) {
		return invalid("automated rules update %d is dated before update %d, which is in force", next.Sequence, prev.Sequence)
	}
	added, _ := Diff(prev.Patterns, next.Patterns)
	days := Days(prev.Issued, next.Issued)
	if !took.IsZero() {
		days = min(days, Days(took, now))
	}
	days = max(days, 0)
	if allowed := days * MaxNew; added > allowed {
		return invalid("automated rules update %d adds %d patterns over update %d, the most it may add after %d days is %d", next.Sequence, added, prev.Sequence, days, allowed)
	}
	return nil
}

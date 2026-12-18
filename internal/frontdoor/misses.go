package frontdoor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/telemetry/batch"
	"web-edge-agent/telemetry/shape"
)

// What the front door keeps of a request the rules let through (SPEC.md
// section 6.11). It keeps the shape of a value and never the value, and it
// keeps a shape in two cases only:
//
//   - near: a source was refused by a pattern rule on a path, and within
//     missRefusalFor the same source has a request forwarded to that path
//     with a value whose shape is dense;
//   - proven: the agent says an operating-system event of a site unit came
//     through a path (MissPath); the dense shapes that a source which sent
//     that page a command pattern in the hour before had forwarded to it
//     in the passedFor before are kept.
//
// With the level at 0 nothing of this file runs: no table is filled and no
// shape is computed. A path that takes credentials is never looked at.
//
// The source and the path are keys of tables in memory that expire. What is
// written, for the agent to read, is the day's records: tier, rule family,
// place, shape and a count.

const (
	// FileTelemetry is where the agent writes the level of the setting
	// "telemetry" in force. The front door reads it when it loads a pack.
	FileTelemetry = "telemetry.json"
	// FileMisses is where the front door writes the day's records and the
	// shapes of the values it refused. The agent reads it.
	FileMisses = "misses.json"

	// TelemetryOff, TelemetryKeep and TelemetrySend are the levels. The
	// front door does the same at 1 and at 2: sending is not its work.
	TelemetryOff  = 0
	TelemetryKeep = 1
	TelemetrySend = 2

	// TierNear and TierProven are the two tiers of a record.
	TierNear   = "near"
	TierProven = "proven"

	missSchema = 2
	// MaxMissCount is the most a record counts: what a record of a batch
	// holds at most. A count stops there.
	MaxMissCount = batch.MaxCount
	// MaxMissFile bounds FileMisses. It is what the file holds when every
	// table is full of the longest entries: a shape of shape.Max bytes, each
	// written as two (a quote, a backslash or a line break), and around it
	// the longest tier, family, place and count; for a refused shape the id
	// and a rule id of maxRecRule bytes, each written as six at worst.
	missRecordMax  = 2*shapeMax + 160
	missRefusedMax = 2*shapeMax + 6*maxRecRule + 64
	ruleCountMax   = 6*maxRecRule + 64
	MaxMissFile    = 512 + 2*MissPerDay*missRecordMax + maxRefusedShapes*missRefusedMax +
		2*MaxRuleCounts*ruleCountMax + 2*LikelyPerDay*missRefusedMax
	// MaxRuleCounts is the most rules one front door counts in a day.
	MaxRuleCounts = 2048
	// maxTelemetryFile bounds FileTelemetry.
	maxTelemetryFile = 256

	// missRefusalFor is how long after a refusal a forwarded request of
	// the same source to the same path is looked at.
	missRefusalFor = 10 * time.Minute
	// MissPerSourcePath is the most different shapes kept for one source
	// and path in missWindow, and MissPerDay the most different records
	// one front door keeps in a day.
	MissPerSourcePath = 8
	MissPerDay        = 200
	missWindow        = time.Hour
	// MissPerSourceDay is the most new records one source gives in a day,
	// whatever paths it uses, and missProvenReserve the part of MissPerDay
	// that near records leave to the proven tier.
	MissPerSourceDay  = 32
	missProvenReserve = 50
	// MissNearPerDay is the most near records of a day.
	MissNearPerDay = MissPerDay - missProvenReserve
	// maxMissSources bounds the table of sources that were refused, and
	// the table of the sources that gave a record today.
	maxMissSources = 4096
	// sentPageFor is how long a page counts as sent a command pattern by a
	// source, maxSentPages how many pages and sources are remembered so,
	// passedFor how long a dense shape that source had forwarded to the
	// page is remembered for the proven tier, and maxPassedShapes how many.
	sentPageFor     = time.Hour
	maxSentPages    = 1024
	passedFor       = 5 * time.Minute
	maxPassedShapes = 16
	// commandFamily is the family of the command patterns.
	commandFamily = "cmdi"
	// maxSweep bounds the entries of one table a sweep looks at.
	maxSweep = 512
	// maxRefusedShapes bounds the shapes of refused values kept for
	// "agent report".
	maxRefusedShapes = 256
	// maxMissFields and maxMissValue bound what one request costs: the
	// fields looked at, and the bytes of one value.
	maxMissFields = 64
	maxMissValue  = 4096
	// maxMissPath bounds a path used as a key.
	maxMissPath = maxRecPath
	// refusedTag is what the detail of a hit says when the shape of the
	// refused value was kept: the place, this, and the id of the shape.
	refusedTag = " shape="
)

// MissRecord is one record of the day: a shape that passed, how sure it is
// that it should not have, the family of the rule that had refused the
// source, the place and how often. In is, for a place in a body, the type
// of the body (batch.BodyTypes), and for one in a header the kind of header
// (batch.HeaderKinds); the query and the path have none.
type MissRecord struct {
	Tier   string `json:"tier"`
	Family string `json:"family"`
	Where  string `json:"where"`
	In     string `json:"in,omitempty"`
	Shape  string `json:"shape"`
	N      int    `json:"n"`
}

// RuleCount is the day's count of one rule: the requests it matched where
// this section reads, and how many of them it refused. A rule that matched
// nothing has none.
type RuleCount struct {
	Rule    string `json:"rule"`
	N       uint64 `json:"n"`
	Refused uint64 `json:"refused,omitempty"`
}

// LikelyWrong is one refusal the front door counted as likely wrong: the
// rule, the place and the shape of the refused value, as a RefusedShape
// holds them, and nothing of the visitor.
type LikelyWrong struct {
	Rule  string `json:"rule"`
	Where string `json:"where"`
	Shape string `json:"shape"`
	// session and source are whose refusal it was, kept in memory so that
	// it can be taken back, and never written; counted is true for one
	// counted since the front door started.
	session [32]byte
	source  netip.Addr
	counted bool
}

// RefusedShape is the shape of a value a pattern rule refused. ID is what
// the hit record of the refusal names it by.
type RefusedShape struct {
	ID    string `json:"id"`
	Rule  string `json:"rule"`
	Where string `json:"where"`
	Shape string `json:"shape"`
}

// MissFile is FileMisses. Day is a UTC date; a time finer than the day is
// not kept.
type MissFile struct {
	Schema  int          `json:"schema"`
	Day     string       `json:"day"`
	Records []MissRecord `json:"records,omitempty"`
	// Before is the day before Day and BeforeRecords its records, as they
	// stood when it ended. They are written for a day more, so a reader
	// that did not read the last minutes of a day finds them.
	Before        string         `json:"before,omitempty"`
	BeforeRecords []MissRecord   `json:"before_records,omitempty"`
	Refused       []RefusedShape `json:"refused,omitempty"`
	// Rules and BeforeRules are the counts of the rules of Day and of
	// Before, and Likely and BeforeLikely the refusals counted as likely
	// wrong on each.
	Rules        []RuleCount   `json:"rules,omitempty"`
	BeforeRules  []RuleCount   `json:"before_rules,omitempty"`
	Likely       []LikelyWrong `json:"likely,omitempty"`
	BeforeLikely []LikelyWrong `json:"before_likely,omitempty"`
}

// MissFamily is the family a record names for a rule: the family of its id
// as every reader of an id reads it (cases.Family: the part before the
// first dot, and for a pattern of an automated rules update the family its
// id names after the prefix) when that is one of the families of the rule
// part published with this version, and "other" for any other. So a
// refusal by a pattern of the operator's own pack, under a family of its
// own, is recorded with no word of that pack. ok is false for no rule.
func MissFamily(rule string) (family string, ok bool) {
	if rule == "" {
		return "", false
	}
	return batch.FamilyOf(rule), true
}

// familyOK reports whether family is one MissFamily gives.
func familyOK(family string) bool {
	return family == batch.Other || batch.PublishedFamily(family)
}

// RefusedID is the id of the shape of a refused value.
func RefusedID(rule, where, sh string) string {
	sum := sha256.Sum256([]byte(rule + "\x00" + where + "\x00" + sh))
	return hex.EncodeToString(sum[:6])
}

// RefusedRef reads the detail of a hit record: the place, and the id of the
// kept shape of the refused value when there is one.
func RefusedRef(detail string) (where, id string) {
	where, id, _ = strings.Cut(detail, refusedTag)
	if len(id) != 12 {
		return where, ""
	}
	for i := 0; i < len(id); i++ {
		if _, ok := unhex(id[i]); !ok {
			return where, ""
		}
	}
	return where, id
}

func missDay(now time.Time) string { return now.UTC().Format("2006-01-02") }

type missKey struct {
	src  netip.Addr
	path string
}

// anyPath is the path of the entry that stands for every path of a source:
// after a refusal whose match stood in the path, the path of what the
// source is forwarded next is looked at wherever it goes, since the path is
// what such a source changes. No path of a request is empty.
const anyPath = ""

// missRefusal is one source that a pattern rule refused on one path.
type missRefusal struct {
	family string
	until  time.Time
	// shapes are the different shapes kept for this source and path since
	// window began.
	window time.Time
	shapes map[string]bool
}

// gone reports whether the entry can be dropped: the refusal is past and no
// count of the hour hangs on it.
func (r *missRefusal) gone(now time.Time) bool {
	return !now.Before(r.until) && (len(r.shapes) == 0 || !now.Before(r.window.Add(missWindow)))
}

type passedShape struct {
	where, sub, shape string
	n                 int
	at                time.Time
}

// sentPage is one page that one source sent a command pattern: until when
// that counts, the dense shapes the same source had forwarded to the page
// since, newest last, and how many of them were recorded as proven since
// window began.
type sentPage struct {
	until  time.Time
	shapes []passedShape
	window time.Time
	proven int
}

func (p *sentPage) gone(now time.Time) bool {
	return !now.Before(p.until) && (p.proven == 0 || !now.Before(p.window.Add(missWindow)))
}

type missTableKey struct{ tier, family, where, sub, shape string }

// missDayTable is the records of one day, in the order they were first
// kept.
type missDayTable struct {
	day   string
	count map[missTableKey]int
	order []missTableKey
	near  int
	// rules counts the rules of the day, and likely holds the refusals
	// counted as likely wrong, with how many each rule has.
	rules map[string]*RuleCount
	// own is the ids in rules that the project did not publish, in the
	// order they came: the ones that make room for a published rule.
	own        []string
	likely     []LikelyWrong
	likelyRule map[string]int
}

func newDayTable(day string) *missDayTable {
	return &missDayTable{day: day, count: map[missTableKey]int{}, rules: map[string]*RuleCount{}, likelyRule: map[string]int{}}
}

// rule returns the count of the day of a rule, making it, or nil when the
// day has no room for it. A day counts MaxRuleCounts rules, and the rules
// the project published have their place first: they are a known set, far
// under that number. A rule of the operator's own pack has a place of its
// own while there is one to spare; past that it is counted with the others
// like it under batch.Own, which is how the agent counts every one of them
// anyway, and one that has a place gives it to a published rule that would
// have none.
func (t *missDayTable) rule(id string, published bool) *RuleCount {
	if c := t.rules[id]; c != nil {
		return c
	}
	if !published {
		if id == batch.Own || len(t.rules) >= MaxRuleCounts-1 {
			return t.together()
		}
		t.own = append(t.own, id)
	} else {
		for len(t.rules) >= MaxRuleCounts {
			if !t.fold() {
				return nil
			}
		}
	}
	c := &RuleCount{Rule: id}
	t.rules[id] = c
	return c
}

// together returns the count of the own rules that have no place of their
// own, making it; nil when published rules took every place.
func (t *missDayTable) together() *RuleCount {
	for t.rules[batch.Own] == nil {
		if len(t.rules) < MaxRuleCounts {
			t.rules[batch.Own] = &RuleCount{Rule: batch.Own}
		} else if !t.fold() {
			return nil
		}
	}
	return t.rules[batch.Own]
}

// fold counts the own rule that came last with the others under batch.Own
// and frees its place. It reports whether there was one.
func (t *missDayTable) fold() bool {
	if len(t.own) == 0 {
		return false
	}
	id := t.own[len(t.own)-1]
	t.own = t.own[:len(t.own)-1]
	had := t.rules[id]
	delete(t.rules, id)
	if had == nil {
		return true
	}
	c := t.rules[batch.Own]
	if c == nil {
		c = &RuleCount{Rule: batch.Own}
		t.rules[batch.Own] = c
	}
	c.N = min(c.N+had.N, MaxMissCount)
	c.Refused = min(c.Refused+had.Refused, MaxMissCount)
	return true
}

// ruleCounts returns the counts of the day, by rule id.
func (t *missDayTable) ruleCounts() []RuleCount {
	if t == nil || len(t.rules) == 0 {
		return nil
	}
	out := make([]RuleCount, 0, len(t.rules))
	for _, c := range t.rules {
		out = append(out, *c)
	}
	slices.SortFunc(out, func(a, b RuleCount) int { return strings.Compare(a.Rule, b.Rule) })
	return out
}

func (t *missDayTable) likelyWrong() []LikelyWrong {
	if t == nil {
		return nil
	}
	return slices.Clone(t.likely)
}

func (t *missDayTable) records() []MissRecord {
	if t == nil {
		return nil
	}
	out := make([]MissRecord, 0, len(t.order))
	for _, k := range t.order {
		out = append(out, MissRecord{k.tier, k.family, k.where, k.sub, k.shape, t.count[k]})
	}
	return out
}

// put places a record read from a file. It reports false for one the day
// has no room for.
func (t *missDayTable) put(r MissRecord) bool {
	k := missTableKey{r.Tier, r.Family, r.Where, r.In, r.Shape}
	if _, ok := t.count[k]; ok || len(t.order) >= MissPerDay {
		return false
	}
	t.order, t.count[k] = append(t.order, k), min(r.N, MaxMissCount)
	if k.tier == TierNear {
		t.near++
	}
	return true
}

// makeRoom takes one near record out for a new record. For a new near
// record it is the oldest of those seen once, so a shape seen twice is not
// lost to a run of new ones; for a proven record it is the least counted.
// It reports false when there is none to take. The day holds MissPerDay
// records at most, so this reads no more than that.
func (t *missDayTable) makeRoom(near bool) bool {
	at, least := -1, 0
	for i, k := range t.order {
		if k.tier != TierNear {
			continue
		}
		if n := t.count[k]; at < 0 || n < least {
			at, least = i, n
		}
	}
	if at < 0 || near && least > 1 {
		return false
	}
	delete(t.count, t.order[at])
	t.order = slices.Delete(t.order, at, at+1)
	t.near--
	return true
}

// misses is the tables of this file.
type misses struct {
	mu sync.Mutex
	// off is true while the level is 0: nothing is added, whatever a
	// request that began before the level changed still holds.
	off bool
	// refusals are the sources a pattern rule refused on a path, and sent
	// the pages a source sent a command pattern, both by source and path.
	refusals *recent[missKey, *missRefusal]
	sent     *recent[missKey, *sentPage]
	// sources counts the new records each source gave today.
	sources *recent[netip.Addr, *int]
	// today and before are the records of the day and of the day before.
	// The day before is written until the next day ends, so the agent has
	// a day to read what was counted last.
	today, before *missDayTable
	refused       []RefusedShape
	dirty         bool
	// remove says the file is to be removed: the level went to 0.
	remove bool
	// live is the number of entries in refusals and in sent, read without
	// the lock: a request looks at neither table while it is 0.
	live atomic.Int64
	// visitors is what is known of the sessions and of the sources of the
	// day, for the refusals counted as likely wrong (likely.go).
	visitors *visitors
	// computed counts the shapes computed, dropped the records a cap left
	// out and replaced the near records that made room for another.
	computed, dropped, replaced atomic.Uint64
}

func newMisses() *misses {
	return &misses{
		refusals: newRecent[missKey, *missRefusal](maxMissSources),
		sent:     newRecent[missKey, *sentPage](maxSentPages),
		sources:  newRecent[netip.Addr, *int](maxMissSources),
		today:    newDayTable(""),
		visitors: newVisitors(),
	}
}

func missPath(path string) string {
	if len(path) > maxMissPath {
		path = path[:maxMissPath]
	}
	return path
}

// setLive tells the requests whether there is a table to look at. The lock
// is held.
func (m *misses) setLive() { m.live.Store(int64(m.refusals.len() + m.sent.len())) }

// roll starts the table of a new day and keeps the one that ended. The
// lock is held.
func (m *misses) roll(now time.Time) {
	day := missDay(now)
	if day == m.today.day {
		return
	}
	// The day that ended is kept when it was yesterday; an older one is
	// past reading.
	had := m.before != nil
	if m.before = nil; m.today.day == missDay(now.AddDate(0, 0, -1)) && len(m.today.order) > 0 {
		m.before = m.today
	}
	m.dirty = m.dirty || had || len(m.today.order) > 0 || len(m.today.rules) > 0 || len(m.today.likely) > 0
	if m.before == nil && m.today.day == missDay(now.AddDate(0, 0, -1)) && (len(m.today.rules) > 0 || len(m.today.likely) > 0) {
		m.before = m.today
	}
	m.today = newDayTable(day)
	m.sources = newRecent[netip.Addr, *int](maxMissSources)
}

// countRule counts one request that rule matched where this section reads,
// and whether the rule refused it. published says the project published the
// rule (Config.publishedRule). A day counts MaxRuleCounts rules
// (missDayTable.rule): every published rule among them, and the rules of
// the operator's own pack that have no place counted together.
func (m *misses) countRule(rule string, published, refused bool, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.off {
		return
	}
	m.roll(now)
	c := m.today.rule(rule, published)
	if c == nil {
		m.dropped.Add(1)
		return
	}
	if c.N < MaxMissCount {
		c.N++
	}
	if refused && c.Refused < MaxMissCount {
		c.Refused++
	}
	m.dirty = true
}

// add counts one record of the day. It reports false when the day holds its
// most and the record is not one of them. missProvenReserve of the day's
// records are for the proven tier: near records fill the rest, and when
// there is no room a near record makes it (makeRoom). The lock is held.
func (m *misses) add(k missTableKey, n int, now time.Time) bool {
	m.roll(now)
	t := m.today
	if have, ok := t.count[k]; ok {
		t.count[k] = min(have+n, MaxMissCount)
		m.dirty = true
		return true
	}
	near := k.tier == TierNear
	if len(t.order) >= MissPerDay || near && t.near >= MissPerDay-missProvenReserve {
		if !t.makeRoom(near) {
			m.dropped.Add(1)
			return false
		}
		m.replaced.Add(1)
	}
	t.order, t.count[k] = append(t.order, k), min(n, MaxMissCount)
	if near {
		t.near++
	}
	m.dirty = true
	return true
}

// noteRefusal remembers that a pattern rule of family refused src on path.
// With inPath, the match stood in the path: the source is then also
// remembered for every path (anyPath). When the table is full the refusal
// longest ago makes room.
func (m *misses) noteRefusal(src netip.Addr, path, family string, inPath bool, now time.Time) {
	if !src.IsValid() {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.off {
		return
	}
	keys := []missKey{{src, missPath(path)}}
	if inPath {
		keys = append(keys, missKey{src, anyPath})
	}
	for _, k := range keys {
		if r, ok := m.refusals.get(k); ok {
			r.family, r.until = family, now.Add(missRefusalFor)
			m.refusals.touch(k)
			continue
		}
		m.refusals.put(k, &missRefusal{family: family, until: now.Add(missRefusalFor)})
	}
	m.setLive()
}

// CommandRule reports whether a rule is a command pattern: the ones the
// agent ties an operating-system event of a site unit to a page by. They
// are the command patterns of the pack and of a release: the agent ties no
// page by a pattern of an automated rules update, so none is remembered
// for one here.
func CommandRule(rule string) bool {
	family, ok := MissFamily(rule)
	return ok && family == commandFamily && !strings.HasPrefix(rule, cases.AutoRulePrefix)
}

// noteSent remembers that src sent a command pattern to path: for
// sentPageFor the dense shapes that source has forwarded to that page are
// remembered, for the proven tier. No other page and no other source has
// such a memory.
func (m *misses) noteSent(src netip.Addr, path string, now time.Time) {
	if !src.IsValid() {
		return
	}
	k := missKey{src, strings.ToLower(missPath(path))}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.off {
		return
	}
	if p, ok := m.sent.get(k); ok {
		p.until = now.Add(sentPageFor)
		m.sent.touch(k)
		return
	}
	m.sent.put(k, &sentPage{until: now.Add(sentPageFor)})
	m.setLive()
}

// shaped is one dense shape of a request: its place, what the place has
// beside its name (the type of a body, the kind of a header) and the shape.
type shaped struct{ where, sub, shape string }

// plainValue reports a value that cannot have a dense shape, so none is
// made of it: it holds nothing but letters, digits, bytes outside ASCII,
// spaces and the marks of a name, a number or a date (. , - _ @ + ? !), no
// mark twice in a row, and fewer than two runs of ASCII letters. A word, a
// number, an identifier and a date are such values; a kept word needs
// another mark or a second word, and so do three marks that are not
// ordinary.
func plainValue(v []byte) bool {
	runs, inRun := 0, false
	var last byte
	for _, c := range v {
		switch {
		case c|0x20 >= 'a' && c|0x20 <= 'z':
			if !inRun {
				if runs++; runs > 1 {
					return false
				}
				inRun = true
			}
			last = c
			continue
		case c >= '0' && c <= '9', c >= 0x80, c == ' ':
		case c == '.', c == ',', c == '-', c == '_', c == '@', c == '+', c == '?', c == '!':
			if c == last {
				return false
			}
		default:
			return false
		}
		inRun, last = false, c
	}
	return true
}

// shapes returns the dense shapes of the values of fields, each once. A
// field that holds a secret by its name or by a key around it, and the
// content of an uploaded file, are not looked at (fieldUnread). At most
// maxMissFields values are looked at; a field with no value, as the key of
// a JSON object is one, is not counted. The value of a field whose name
// ends in an operator of a document query is read with that operator in
// front (shape.Operator): the operator is the syntax, and it stands in the
// name.
func (m *misses) shapes(out []shaped, where, sub string, fields []Field, up []int32, vocab vocabulary) []shaped {
	var buf [shapeMax]byte
	var keyed []byte
	looked := 0
	for i, f := range fields {
		op, isOp := shape.Operator([]byte(f.Name))
		if len(f.Value) == 0 && !isOp {
			continue
		}
		if looked++; looked > maxMissFields {
			break
		}
		value := f.Value[:min(len(f.Value), maxMissValue)]
		if !isOp && plainValue(value) || fieldUnread(fields, up, i) {
			continue
		}
		if isOp {
			keyed = append(append(keyed[:0], op...), value...)
			value = keyed
		}
		m.computed.Add(1)
		sh, dense, _ := shapeOf(buf[:0], value, vocab)
		if !dense || len(sh) == 0 {
			continue
		}
		s := shaped{where, sub, string(sh)}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// worded appends the shape of value at where when a kept word makes it
// dense (shape.OfWorded): what is kept of a path and of the value of a
// header, which are full of marks in normal use.
func (m *misses) worded(out []shaped, where, sub string, value []byte, vocab vocabulary) []shaped {
	if len(value) == 0 || plainValue(value[:min(len(value), maxMissValue)]) {
		return out
	}
	var buf [shapeMax]byte
	m.computed.Add(1)
	sh, _, worded, _ := shape.OfWorded(buf[:0], value[:min(len(value), maxMissValue)], vocab)
	if !worded || len(sh) == 0 {
		return out
	}
	if s := (shaped{where, sub, string(sh)}); !slices.Contains(out, s) {
		out = append(out, s)
	}
	return out
}

// readHeader calls f for each value of the header that is read. A header
// that is never read (neverShaped) has none. The value of any other header
// is one value. A Cookie header is read cookie by cookie: the session
// cookies the pack names, and a cookie whose name says it holds a secret,
// are never read; the value of any other cookie is one value, and
// the name of the cookie is no part of it. kind is the kind of header a
// record names and value what is read. f returns false to stop.
func (cfg *Config) readHeader(h Header, f func(kind, value string) bool) {
	key := headerKey(h.Name)
	if key != "cookie" && neverShaped(h.Name) || len(h.Value) > maxHeaderWindow {
		return
	}
	kind := batch.HeaderKind(key)
	if key != "cookie" {
		f(kind, h.Value)
		return
	}
	for _, c := range cookies([]string{h.Value}) {
		if len(c.Value) == 0 || slices.Contains(cfg.SessionCookies, c.Name) || secretName([]byte(c.Name)) {
			continue
		}
		if !f(kind, string(c.Value)) {
			return
		}
	}
}

// wanted reports whether a request of src that was forwarded to path can
// give a record: src was refused on that path a moment ago (near), was
// refused for what stood in a path a moment ago (anywhere), or sent the
// page a command pattern in the last hour (sent). Nothing is computed for
// any other request.
func (m *misses) wanted(src netip.Addr, path string, now time.Time) (near, anywhere, sent bool) {
	if m.live.Load() == 0 || !src.IsValid() {
		return false, false, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.off {
		return false, false, false
	}
	if r, ok := m.refusals.get(missKey{src, path}); ok && now.Before(r.until) {
		near = true
	}
	if r, ok := m.refusals.get(missKey{src, anyPath}); ok && now.Before(r.until) {
		anywhere = true
	}
	if p, ok := m.sent.get(missKey{src, strings.ToLower(path)}); ok && now.Before(p.until) {
		sent = true
	}
	return near, anywhere, sent
}

// passed is what a forwarded request is read from: the path as it was
// sent, the fields of the query and of the body with the type of the body,
// and the headers.
type passed struct {
	rawPath  string
	query    []Field
	body     []Field
	up       []int32
	bodyType string
	headers  []Header
}

// forwarded looks at a request that was sent on to the web server. Its
// dense shapes are recorded when its source was refused on that path a
// moment ago, and remembered when its source sent that page a command
// pattern in the last hour: the values of the query and of the body, and,
// when a kept word makes its shape dense, the path and the value of each
// header that is read. After a refusal for what stood in a path, the path
// of what the source is forwarded is recorded wherever it goes. A request
// of any other source or to any other path costs one look at a counter, or
// at three tables.
func (m *misses) forwarded(vocab vocabulary, cfg *Config, src netip.Addr, path string, req passed, now time.Time) {
	path = missPath(path)
	near, anywhere, sent := m.wanted(src, path, now)
	if !near && !anywhere && !sent {
		return
	}
	found := m.worded(nil, batch.WherePath, "", []byte(req.rawPath), vocab)
	if near || sent {
		found = m.shapes(found, batch.WhereQuery, "", req.query, nil, vocab)
		found = m.shapes(found, batch.WhereBody, req.bodyType, req.body, req.up, vocab)
		looked := 0
		for _, h := range req.headers {
			cfg.readHeader(h, func(kind, value string) bool {
				if looked++; looked > maxMissFields {
					return false
				}
				found = m.worded(found, batch.WhereHeader, kind, []byte(value), vocab)
				return true
			})
		}
	}
	if len(found) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.off {
		return
	}
	if p, ok := m.sent.get(missKey{src, strings.ToLower(path)}); ok && now.Before(p.until) {
		p.remember(found, now)
	}
	m.roll(now)
	if r, ok := m.refusals.get(missKey{src, path}); ok && now.Before(r.until) {
		m.record(r, src, found, false, now)
	} else if r, ok := m.refusals.get(missKey{src, anyPath}); ok && now.Before(r.until) {
		// Only the path: the refusal says nothing of this page's values.
		m.record(r, src, found, true, now)
	}
}

// record counts the shapes found as near records after the refusal r, the
// path alone with pathOnly. The lock is held.
func (m *misses) record(r *missRefusal, src netip.Addr, found []shaped, pathOnly bool, now time.Time) {
	if r.shapes == nil || !now.Before(r.window.Add(missWindow)) {
		r.window, r.shapes = now, map[string]bool{}
	}
	for _, s := range found {
		if pathOnly && s.where != batch.WherePath {
			continue
		}
		k := missTableKey{TierNear, r.family, s.where, s.sub, s.shape}
		id := s.where + "\x00" + s.sub + "\x00" + s.shape
		if r.shapes[id] {
			m.add(k, 1, now)
			continue
		}
		if len(r.shapes) >= MissPerSourcePath {
			m.dropped.Add(1)
			continue
		}
		if _, have := m.today.count[k]; !have {
			// A record the day does not hold yet counts against its
			// source: one source gives MissPerSourceDay new records a day.
			sk := sourceKey(src)
			n, ok := m.sources.get(sk)
			if !ok {
				n = new(int)
				m.sources.put(sk, n)
			}
			if *n >= MissPerSourceDay {
				m.dropped.Add(1)
				continue
			}
			if !m.add(k, 1, now) {
				continue
			}
			*n++
		} else {
			m.add(k, 1, now)
		}
		r.shapes[id] = true
	}
}

// remember keeps the dense shapes of a forwarded request for the page.
func (p *sentPage) remember(found []shaped, now time.Time) {
	p.shapes = slices.DeleteFunc(p.shapes, func(s passedShape) bool { return now.Sub(s.at) >= passedFor })
next:
	for _, s := range found {
		for i := range p.shapes {
			if p.shapes[i].where == s.where && p.shapes[i].sub == s.sub && p.shapes[i].shape == s.shape {
				p.shapes[i].n++
				p.shapes[i].at = now
				continue next
			}
		}
		if len(p.shapes) >= maxPassedShapes {
			p.shapes = slices.Delete(p.shapes, 0, 1)
		}
		p.shapes = append(p.shapes, passedShape{s.where, s.sub, s.shape, 1, now})
	}
}

// prove records, as proven misses of family, the shapes that the source
// which sent a command pattern to a page the template names had forwarded
// to that page in the passedFor before now, and returns how many. A shape
// is recorded once: it leaves the memory. The pages are matched against
// the template outside the lock.
func (m *misses) prove(family string, fix EdgeFix, now time.Time) int {
	set := newEdgeSet([]EdgeFix{fix})
	m.mu.Lock()
	keys := make([]missKey, 0, m.sent.len())
	m.sent.each(func(k missKey, _ *sentPage) { keys = append(keys, k) })
	m.mu.Unlock()
	keys = slices.DeleteFunc(keys, func(k missKey) bool { return !set.denied(candidatePaths(k.path)) })
	n := 0
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.off {
		return 0
	}
	for _, key := range keys {
		p, ok := m.sent.get(key)
		if !ok {
			continue
		}
		if p.proven > 0 && !now.Before(p.window.Add(missWindow)) {
			p.proven = 0
		}
		// Newest first: they are the nearest to the event.
		for i := len(p.shapes) - 1; i >= 0; i-- {
			s := p.shapes[i]
			if now.Sub(s.at) >= passedFor {
				continue
			}
			if p.proven >= MissPerSourcePath {
				m.dropped.Add(1)
				continue
			}
			if m.add(missTableKey{TierProven, family, s.where, s.sub, s.shape}, s.n, now) {
				if p.proven == 0 {
					p.window = now
				}
				p.proven++
				n++
			}
		}
		p.shapes = nil
	}
	return n
}

// keepRefused keeps the shape of a refused value and returns its id, or ""
// when nothing is kept any more.
func (m *misses) keepRefused(rule, where, sh string) string {
	id := RefusedID(rule, where, sh)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.off {
		return ""
	}
	for _, r := range m.refused {
		if r.ID == id {
			return id
		}
	}
	if len(m.refused) >= maxRefusedShapes {
		m.refused = append(m.refused[:0], m.refused[1:]...)
	}
	m.refused = append(m.refused, RefusedShape{ID: id, Rule: rule, Where: where, Shape: sh})
	m.dirty = true
	return id
}

// sweep drops what expired, the oldest first and at most maxSweep entries
// of a table in one call. It runs with the clock, not with a request.
func (m *misses) sweep(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll(now)
	for i := 0; i < maxSweep; i++ {
		k, r, ok := m.refusals.oldest()
		if !ok || now.Before(r.until) {
			break
		}
		if r.gone(now) {
			m.refusals.remove(k)
		} else {
			// A count of the hour hangs on it: it is looked at again later.
			m.refusals.touch(k)
		}
	}
	for i := 0; i < maxSweep; i++ {
		k, p, ok := m.sent.oldest()
		if !ok || now.Before(p.until) {
			break
		}
		if p.gone(now) {
			m.sent.remove(k)
		} else {
			m.sent.touch(k)
		}
	}
	m.setLive()
}

// clear empties every table and stops the adding: the level is 0. The file
// is removed at the next tick.
func (m *misses) clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.off {
		return
	}
	m.off, m.remove = true, true
	m.refusals = newRecent[missKey, *missRefusal](maxMissSources)
	m.sent = newRecent[missKey, *sentPage](maxSentPages)
	m.sources = newRecent[netip.Addr, *int](maxMissSources)
	m.today, m.before, m.refused = newDayTable(""), nil, nil
	m.visitors.forget()
	m.dirty = false
	m.live.Store(0)
}

// enable lets the tables fill: the level is above 0.
func (m *misses) enable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.off, m.remove = false, false
	m.visitors.enable()
}

// file returns what FileMisses holds now, and whether it changed since the
// last call. remove is true when there is to be no file: the level went to
// 0 since the last call.
func (m *misses) file(now time.Time) (f *MissFile, changed, remove bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.off {
		remove, m.remove = m.remove, false
		return nil, false, remove
	}
	m.roll(now)
	changed = m.dirty
	m.dirty = false
	f = &MissFile{Schema: missSchema, Day: m.today.day, Records: m.today.records(), Refused: slices.Clone(m.refused),
		Rules: m.today.ruleCounts(), Likely: m.today.likelyWrong()}
	if m.before != nil {
		f.Before, f.BeforeRecords = m.before.day, m.before.records()
		f.BeforeRules, f.BeforeLikely = m.before.ruleCounts(), m.before.likelyWrong()
	}
	return f, changed, false
}

// restore takes the file of an earlier run: the records of today, so that
// the day's cap holds across a restart, those of the day before, which the
// agent may not have read to the end, and the refused shapes. published
// says which rules the project published, as for countRule.
func (m *misses) restore(f *MissFile, published func(string) bool, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll(now)
	yesterday := missDay(now.AddDate(0, 0, -1))
	fill := func(day string, recs []MissRecord, rules []RuleCount, likely []LikelyWrong) {
		var t *missDayTable
		switch day {
		case m.today.day:
			t = m.today
		case yesterday:
			if m.before == nil {
				m.before = newDayTable(day)
			}
			t = m.before
		default:
			return
		}
		for _, r := range recs {
			t.put(r)
		}
		for _, c := range rules {
			if _, ok := t.rules[c.Rule]; ok && c.Rule != batch.Own {
				continue
			}
			if have := t.rule(c.Rule, published != nil && published(c.Rule)); have != nil {
				have.N = min(have.N+c.N, MaxMissCount)
				have.Refused = min(have.Refused+c.Refused, MaxMissCount)
			}
		}
		for _, l := range likely {
			if len(t.likely) < LikelyPerDay {
				t.likely = append(t.likely, l)
				t.likelyRule[l.Rule]++
			}
		}
	}
	fill(f.Day, f.Records, f.Rules, f.Likely)
	fill(f.Before, f.BeforeRecords, f.BeforeRules, f.BeforeLikely)
	for _, r := range f.Refused {
		if len(m.refused) < maxRefusedShapes {
			m.refused = append(m.refused, r)
		}
	}
}

// trim takes the oldest entries out of a file that would pass MaxMissFile:
// the refused shapes first, then the day before, then the day. It reports
// false when there is nothing left to take.
func (f *MissFile) trim() bool {
	switch {
	case len(f.Refused) > 0:
		f.Refused = f.Refused[(len(f.Refused)+1)/2:]
	case len(f.BeforeRecords) > 0:
		f.BeforeRecords = f.BeforeRecords[(len(f.BeforeRecords)+1)/2:]
	case len(f.BeforeRules) > 0:
		f.BeforeRules = f.BeforeRules[(len(f.BeforeRules)+1)/2:]
	case len(f.Rules) > 0:
		f.Rules = f.Rules[(len(f.Rules)+1)/2:]
	case len(f.Records) > 0:
		f.Records = f.Records[(len(f.Records)+1)/2:]
	default:
		return false
	}
	return true
}

// encode writes the file as JSON. "<", ">" and "&" are written as they are:
// a shape is mostly such bytes, and the bound of the file counts on it.
func (f *MissFile) encode() ([]byte, error) {
	for {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(f); err != nil {
			return nil, err
		}
		if b.Len() <= MaxMissFile || !f.trim() {
			return b.Bytes(), nil
		}
	}
}

// check reports what is wrong with a miss file as a whole. A shape must be
// in the alphabet of a shape here; the agent then checks each record by
// itself with the vocabulary of the product (shape.Product) and drops and
// counts the one that fails, so one record does not cost the file.
func (f *MissFile) check() error {
	if f.Schema == 1 {
		// A file of the schema before: its records of a body do not say
		// the type of the body, which a record now has to, so they are
		// left out; every other entry reads as it is written now.
		for _, recs := range []*[]MissRecord{&f.Records, &f.BeforeRecords} {
			*recs = slices.DeleteFunc(*recs, func(r MissRecord) bool { return r.Where == batch.WhereBody && r.In == "" })
		}
		f.Schema = missSchema
	}
	if f.Schema != missSchema {
		return fmt.Errorf("schema %d", f.Schema)
	}
	if _, err := time.Parse("2006-01-02", f.Day); err != nil {
		return errors.New("the day is not a date")
	}
	if len(f.Records) > MissPerDay || len(f.BeforeRecords) > MissPerDay || len(f.Refused) > maxRefusedShapes ||
		len(f.Rules) > MaxRuleCounts || len(f.BeforeRules) > MaxRuleCounts || len(f.Likely) > LikelyPerDay || len(f.BeforeLikely) > LikelyPerDay {
		return errors.New("more entries than a front door keeps")
	}
	if f.Before != "" || len(f.BeforeRecords) > 0 || len(f.BeforeRules) > 0 || len(f.BeforeLikely) > 0 {
		if day, err := time.Parse("2006-01-02", f.Before); err != nil || day.AddDate(0, 0, 1).Format("2006-01-02") != f.Day {
			return errors.New("the day before is not the day before")
		}
	}
	for _, recs := range [][]MissRecord{f.Records, f.BeforeRecords} {
		for i := range recs {
			r := &recs[i]
			if r.Tier != TierNear && r.Tier != TierProven || !familyOK(r.Family) || !placeOK(r.Where, r.In) ||
				!shape.InAlphabet([]byte(r.Shape)) || r.N < 1 {
				return errors.New("a record is not one a front door writes")
			}
			// A count above the limit is the limit: the record is kept.
			r.N = min(r.N, MaxMissCount)
		}
	}
	for _, r := range f.Refused {
		if r.ID != RefusedID(r.Rule, r.Where, r.Shape) || r.Rule == "" || len(r.Rule) > maxRecRule ||
			!slices.Contains([]string{"query", "body", "path", "header"}, r.Where) || !shape.InAlphabet([]byte(r.Shape)) {
			return errors.New("a refused shape is not one a front door writes")
		}
	}
	for _, rules := range [][]RuleCount{f.Rules, f.BeforeRules} {
		seen := map[string]bool{}
		for i := range rules {
			c := &rules[i]
			if c.Rule == "" || len(c.Rule) > maxRecRule || seen[c.Rule] || c.N < 1 || c.Refused > c.N {
				return errors.New("a count of a rule is not one a front door writes")
			}
			seen[c.Rule] = true
			c.N, c.Refused = min(c.N, MaxMissCount), min(c.Refused, MaxMissCount)
		}
	}
	for _, likely := range [][]LikelyWrong{f.Likely, f.BeforeLikely} {
		for _, l := range likely {
			if l.Rule == "" || len(l.Rule) > maxRecRule || l.Where != batch.WhereQuery && l.Where != batch.WhereBody || !shape.InAlphabet([]byte(l.Shape)) {
				return errors.New("a refusal counted as likely wrong is not one a front door writes")
			}
		}
	}
	return nil
}

// placeOK reports a place a record names, with what that place has beside
// its name: the type of a body, the kind of a header, and nothing for the
// query and the path.
func placeOK(where, in string) bool {
	switch where {
	case batch.WhereQuery, batch.WherePath:
		return in == ""
	case batch.WhereBody:
		return slices.Contains(batch.BodyTypes, in)
	case batch.WhereHeader:
		return slices.Contains(batch.HeaderKinds, in)
	}
	return false
}

// ReadMisses reads FileMisses of a front door's state directory. ok is
// false when there is none. The file is written by the front door's
// account, so nothing of it is taken that a front door would not write.
func ReadMisses(dir string) (f *MissFile, ok bool, err error) {
	data, ok, err := readStateFile(filepath.Join(dir, FileMisses), MaxMissFile)
	if err != nil || !ok {
		return nil, false, err
	}
	f = &MissFile{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(f); err != nil {
		return nil, false, fmt.Errorf("%s is not a miss file", FileMisses)
	}
	if err := f.check(); err != nil {
		return nil, false, fmt.Errorf("%s: %v", FileMisses, err)
	}
	return f, true, nil
}

// readStateFile reads a small regular file of a state directory, without
// following a link and without waiting.
func readStateFile(path string, limit int64) (data []byte, ok bool, err error) {
	f, err := OpenState(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file", path)
	}
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, false, fmt.Errorf("%s is too large", path)
	}
	return data, true, nil
}

// writeStateFile replaces a file of the state directory atomically.
func writeStateFile(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return renameRetry(tmp.Name(), filepath.Join(dir, name))
}

// telemetryFile is FileTelemetry.
type telemetryFile struct {
	Level int `json:"level"`
}

// TelemetryFile is the bytes of FileTelemetry for a level.
func TelemetryFile(level int) []byte {
	data, _ := json.Marshal(telemetryFile{Level: level})
	return append(data, '\n')
}

// ReadTelemetry reads the level the agent left in the state directory. No
// file, and a file that is not one the agent writes, is level 0: nothing is
// kept unless the agent said so.
func ReadTelemetry(dir string) int {
	if dir == "" {
		return TelemetryOff
	}
	data, ok, err := readStateFile(filepath.Join(dir, FileTelemetry), maxTelemetryFile)
	if err != nil || !ok {
		return TelemetryOff
	}
	var t telemetryFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&t) != nil || t.Level < TelemetryOff || t.Level > TelemetrySend {
		return TelemetryOff
	}
	return t.Level
}

// MissPath records the shapes forwarded, in the minutes before, to the
// paths the deny-path template of fix names as proven misses of family: the
// agent tied an operating-system event of a site unit to that path. It
// returns how many were recorded; with the level at 0 there is nothing to
// record.
func (s *Server) MissPath(family string, fix EdgeFix) (int, error) {
	if !familyOK(family) || fix.Kind != FixDenyPath {
		return 0, errors.New("frontdoor: not a family and a path")
	}
	rt := s.rt.Load()
	if rt.cfg.Telemetry == TelemetryOff {
		return 0, nil
	}
	// A path that takes credentials is never noted as sent a pattern, so
	// it gives no record.
	return s.misses.prove(family, fix, s.opt.Now()), nil
}

// saveMisses writes FileMisses when what it holds changed.
func (s *Server) saveMisses(now time.Time) error {
	if s.opt.StateDir == "" {
		return nil
	}
	f, changed, remove := s.misses.file(now)
	if remove {
		// Nothing is kept at level 0, also not what was written before.
		if err := os.Remove(filepath.Join(s.opt.StateDir, FileMisses)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.misses.mu.Lock()
			s.misses.remove = s.misses.off
			s.misses.mu.Unlock()
			return err
		}
		return nil
	}
	if !changed {
		return nil
	}
	data, err := f.encode()
	if err == nil {
		err = writeStateFile(s.opt.StateDir, FileMisses, data)
	}
	if err != nil {
		// Written again at the next tick.
		s.misses.mu.Lock()
		s.misses.dirty = true
		s.misses.mu.Unlock()
	}
	return err
}

// formValue writes value as the value of a form: every byte but letters and
// digits as %XX.
func formValue(dst, value []byte) []byte {
	const digits = "0123456789ABCDEF"
	for _, c := range value {
		if c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9' {
			dst = append(dst, c)
			continue
		}
		dst = append(dst, '%', digits[c>>4], digits[c&15])
	}
	return dst
}

func hasRule(hits []Hit, rule string) bool {
	return slices.ContainsFunc(hits, func(h Hit) bool { return h.ID == rule })
}

// valueRefused reports whether rule refuses value when it is the value of
// one field at where ("query" or "body"), matched as the front door matches
// a request.
func (rt *inForce) valueRefused(rule, where string, value []byte) bool {
	if slices.Contains(fieldShapes(nil, value), rule) {
		return true
	}
	form := formValue([]byte("v="), value)
	if where == "query" {
		head := rt.matcher.Head()
		head.Query(string(form))
		return hasRule(head.Hits(), rule)
	}
	scan := rt.matcher.NewBodyScan()
	scan.Write(form)
	scan.Finish()
	scan.Ends(form, []Field{{Name: "v", Value: value}})
	scan.Value(value)
	return hasRule(scan.Hits(), rule)
}

// neverShaped reports a header whose value is never read for a shape: the
// ones that carry what signs a visitor in, by name, and any header whose
// name says it holds a secret. A Cookie header is never read whole: it is
// read cookie by cookie, and not every cookie of it (Config.readHeader).
func neverShaped(name string) bool {
	switch key := headerKey(name); key {
	case "cookie", "set-cookie", "authorization", "proxy-authorization":
		return true
	default:
		return secretName([]byte(key))
	}
}

const (
	// missAround is how many bytes are kept on each side of what a rule
	// matched in a path or a header value, and maxMissMatch the most bytes
	// of the match itself.
	missAround   = 16
	maxMissMatch = 96
)

// matchWindow returns the part of value that a shape is made of when a rule
// matched in a path or in a header value: what the rule matched, with
// missAround bytes on each side. Every byte outside it is replaced by one
// word, so the shape tells nothing of the rest of the value. match reports
// whether the rule matches a piece of the value; the place of the match is
// found by halving, first its end and then its start. ok is false when the
// rule does not match one piece by itself: no shape is made then.
func matchWindow(value string, match func(string) bool) (window []byte, ok bool) {
	if len(value) > maxHeaderWindow || !match(value) {
		return nil, false
	}
	lo, hi := 0, len(value)
	for lo < hi {
		if mid := (lo + hi) / 2; match(value[:mid]) {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	end := lo
	lo, hi = 0, end
	for lo < hi {
		if mid := (lo + hi + 1) / 2; match(value[mid:end]) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	start := lo
	if !match(value[start:end]) {
		return nil, false
	}
	end = min(end, start+maxMissMatch)
	start, end = max(0, start-missAround), min(len(value), end+missAround)
	window = make([]byte, 0, end-start+2)
	if start > 0 {
		window = append(window, shape.Word)
	}
	window = append(window, value[start:end]...)
	if end < len(value) {
		window = append(window, shape.Word)
	}
	return window, true
}

// hitCounted reports whether a match of an automated pattern at place adds
// to the pattern's count of the day, the number that leaves the host in a
// "hits" record. It does not when the match is somewhere this section never
// reads: on a path that takes credentials, in a header that is never read
// (neverShaped), or in a field that is not to be read (fieldUnread). A match
// in a header counts when a header that is read holds it by itself; one in
// the query or the body counts when a value that is read holds it by
// itself, or when the place has no field that is not to be read. A body
// that was not held whole and split into fields gives no count. What the
// pattern does as a rule is the same either way.
func (tx *txn) hitCounted(rule, place string) bool {
	if tx.flags&FlagAuthPath != 0 {
		return false
	}
	return tx.matchAt(rule, place).counted
}

// placedMatch is what is known of where the match of a rule at a place of
// the request stands: whether it is counted (hitCounted), and the value of
// a field that is read and holds the match by itself, with its place, when
// there is one.
type placedMatch struct {
	rule, place string
	counted     bool
	where       string
	value       []byte
}

// matchAt reads where the match of rule at place stands, once for the
// request: the count of the day, the shape of a refused value and the start
// of a near record all ask, and the values are matched one time. A match in
// the body is asked for once the body was read.
func (tx *txn) matchAt(rule, place string) placedMatch {
	for i := range tx.placed {
		if tx.placed[i].rule == rule && tx.placed[i].place == place {
			return tx.placed[i]
		}
	}
	m := placedMatch{rule: rule, place: place}
	switch place {
	case "path", "method", "host":
		m.counted = true
	case "header":
		for _, h := range tx.req.Headers {
			tx.cfg.readHeader(h, func(_, matched string) bool {
				head := tx.rt.matcher.Head()
				head.Header(h.Name, matched)
				m.counted = hasRule(head.Hits(), rule)
				return !m.counted
			})
			if m.counted {
				break
			}
		}
	default:
		// The first value that is read and holds the match by itself, and
		// whether the place has a field that is not to be read.
		in := func(where string, fields []Field, up []int32) (unread bool) {
			looked := 0
			for i, f := range fields {
				if fieldUnread(fields, up, i) {
					unread = true
					continue
				}
				if m.where != "" || len(f.Value) == 0 || len(f.Value) > maxMissValue || looked >= maxMissFields {
					continue
				}
				looked++
				if tx.rt.valueRefused(rule, where, f.Value) {
					m.where, m.value = where, f.Value
				}
			}
			return unread
		}
		unread := false
		if place != "body" {
			unread = in("query", tx.query, nil)
		}
		switch {
		case place == "query":
			m.counted = m.where != "" || !unread
		case tx.body == nil || tx.flags&FlagStreamed != 0:
			// Not split into fields, or streamed: what holds the match is
			// not known.
			m.counted = m.where != ""
		default:
			fields, up := tx.body()
			if in("body", fields, up) {
				unread = true
			}
			m.counted = m.where != "" || !unread
		}
	}
	tx.placed = append(tx.placed, m)
	return m
}

// hitWithheld reports whether a match of an automated pattern at place is
// one the pattern does not act on: a match on a path that takes credentials,
// and one that a value which is never read holds by itself while no value
// that is read does. Such a value is a header that is never read
// (neverShaped), a cookie that is never read, and a field that is not to be
// read (fieldUnread). Everywhere else the pattern acts: in a value too long
// or too late to be counted, in a body that was not split into fields, and
// in a match no one value holds by itself. Whether the match is counted is
// another question (hitCounted).
func (tx *txn) hitWithheld(rule, place string) bool {
	if tx.flags&FlagAuthPath != 0 {
		return true
	}
	switch place {
	case "path", "method", "host":
		return false
	case "header":
		holds := func(name, value string) bool {
			head := tx.rt.matcher.Head()
			head.Header(name, value)
			return hasRule(head.Hits(), rule)
		}
		unread := false
		for _, h := range tx.req.Headers {
			if len(h.Value) > maxHeaderWindow {
				continue
			}
			key := headerKey(h.Name)
			if key != "cookie" {
				if !holds(h.Name, h.Value) {
					continue
				}
				if !neverShaped(h.Name) {
					return false
				}
				unread = true
				continue
			}
			for _, c := range cookies([]string{h.Value}) {
				if len(c.Value) == 0 || !holds(h.Name, string(c.Value)) {
					continue
				}
				if !slices.Contains(tx.cfg.SessionCookies, c.Name) && !secretName([]byte(c.Name)) {
					return false
				}
				unread = true
			}
		}
		return unread
	}
	// A field that is never read holds the match by itself, and no field
	// that is read does, whatever its length and wherever it stands.
	in := func(where string, fields []Field, up []int32) (read, unread bool) {
		for i, f := range fields {
			if len(f.Value) == 0 || !fieldUnread(fields, up, i) {
				continue
			}
			if tx.rt.valueRefused(rule, where, f.Value) {
				unread = true
				break
			}
		}
		if !unread {
			return false, false
		}
		for i, f := range fields {
			if len(f.Value) == 0 || fieldUnread(fields, up, i) {
				continue
			}
			if tx.rt.valueRefused(rule, where, f.Value) {
				return true, true
			}
		}
		return false, true
	}
	read, unread := false, false
	if place != "body" {
		read, unread = in("query", tx.query, nil)
	}
	if place != "query" && !read && tx.body != nil && tx.flags&FlagStreamed == 0 {
		fields, up := tx.body()
		r, u := in("body", fields, up)
		read, unread = read || r, unread || u
	}
	return unread && !read
}

// refusalRead reports whether the refusal by another rule at place is one
// the tracker of what telemetry tells is given as a second opinion: not on
// a path that takes credentials, for a pattern only where its match would
// be counted (hitCounted), and for the dots of a path found in the query
// only where a field that is read holds them.
func (tx *txn) refusalRead(rule string, from cases.Source, place string) bool {
	if tx.flags&FlagAuthPath != 0 {
		return false
	}
	if from != cases.SourcePackPattern {
		// The one shape of the path that is looked for in the query is
		// read there outside the fields that are not to be read.
		return rule != RulePathDots || place != "query" || queryDots(readQuery(tx.req.RawQuery))
	}
	return tx.hitCounted(rule, place)
}

// readQuery is query without the fields whose name says they hold a secret
// (secretName), as it was written.
func readQuery(query string) string {
	var b strings.Builder
	for query != "" {
		pair := query
		if i := strings.IndexAny(query, "&;"); i >= 0 {
			pair, query = query[:i], query[i+1:]
		} else {
			query = ""
		}
		name, _, _ := strings.Cut(pair, "=")
		if dec, _ := percentDecode(nil, []byte(name), true, true); secretName(dec) {
			continue
		}
		b.WriteString(pair)
		b.WriteByte('&')
	}
	return b.String()
}

// maxHeaderWindow is the longest path or header value a match is looked for
// in.
const maxHeaderWindow = 16 << 10

// refusedValue finds the value a pattern rule refused and returns its place
// and its shape: for a field, the shape of the value that the rule matches
// by itself; for the path and for a header, the shape of what the rule
// matched and the few bytes around it (matchWindow). It returns no shape
// when no one value does, for a header that is never read (neverShaped),
// for a field that is not to be read (fieldUnread), and for a rule that
// matched something else than the value.
func (tx *txn) refusedValue(rule, place string) (where string, sh []byte) {
	vocab := tx.rt.vocab
	of := func(where string, value []byte) (string, []byte) {
		tx.s.misses.computed.Add(1)
		out, _, _ := shapeOf(nil, value[:min(len(value), maxMissValue)], vocab)
		return where, out
	}
	switch place {
	case "path":
		window, ok := matchWindow(tx.req.Path, func(piece string) bool {
			head := tx.rt.matcher.Head()
			head.Path(piece)
			return hasRule(head.Hits(), rule)
		})
		if !ok {
			return "", nil
		}
		return of("path", window)
	case "header":
		for _, h := range tx.req.Headers {
			var window []byte
			tx.cfg.readHeader(h, func(_, matched string) bool {
				var ok bool
				window, ok = matchWindow(matched, func(piece string) bool {
					head := tx.rt.matcher.Head()
					head.Header(h.Name, piece)
					return hasRule(head.Hits(), rule)
				})
				return !ok
			})
			if window != nil {
				return of("header", window)
			}
		}
		return "", nil
	case "method", "host":
		return "", nil
	}
	// A field: the value that is read and holds the match by itself
	// (matchAt), which the count of the day asked for too.
	if m := tx.matchAt(rule, place); m.where != "" {
		return of(m.where, m.value)
	}
	return "", nil
}

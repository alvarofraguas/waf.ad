package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"web-edge-agent/internal/build"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/eventlog"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
	"web-edge-agent/telemetry/batch"
	"web-edge-agent/telemetry/shape"
)

// The agent's part of SPEC.md section 6.11. The front doors keep the shape
// of a request that passed after a refusal; the agent tells them the level
// of "telemetry" in force, takes their records of the day into one store
// for the host, writes each to the operator's event file, and keeps what a
// later batch would hold. Nothing here is sent anywhere: the agent makes no
// outbound call, and the sender is the notifier's work.
//
// A record holds a tier, a rule family or a pattern id, a place, a shape
// and a count. It holds no source, no path, no host, no field name and no
// time finer than the day.
//
// A shape is made and checked with the vocabulary of this version of the
// product (shape.Product), whatever pack is in force: a shape with a word
// that list does not hold is not taken, not kept and not printed.

const (
	// FileMisses is the store of the last days' records, in the agent's
	// directory.
	FileMisses = "misses.json"
	// FileWrongOffered is where "agent report -wrong" leaves the record of
	// a refusal the operator marked as wrong, for the running agent.
	FileWrongOffered = "wrong.offered"

	// MissDays is how many days of records are kept.
	MissDays = 7
	// MissPerDay is the most different records the host keeps in a day.
	MissPerDay = frontdoor.MissPerDay
	// maxRefusedKept bounds the shapes of refused values kept for "agent
	// report", and maxWrongOffered the file of marked refusals.
	maxRefusedKept  = 2048
	maxWrongOffered = 64 << 10
	maxMissStore    = 8 << 20
	// provenEvery is the least time between two requests to the front
	// doors of one unit for the shapes of what passed.
	provenEvery = 10 * time.Second

	datasetMiss = "wafad.miss"
	// IssueURL is where a wrong refusal is reported, and IssueTemplate the
	// form of the public repository it opens.
	IssueURL      = "https://github.com/alvarofraguas/waf.ad/issues/new"
	IssueTemplate = "wrong-refusal.yml"
)

// missEntry is one record of a day. A miss is counted by each front door
// for itself: From holds the count each last reported, by a key that stands
// for the front door, and N is their sum. Taken is the part of N a sender
// already took, and Logged the count the event file last said.
type missEntry struct {
	Kind   string `json:"k"`
	Tier   string `json:"tier,omitempty"`
	Family string `json:"family,omitempty"`
	Rule   string `json:"rule,omitempty"`
	Where  string `json:"where"`
	// In is the type of the body of a miss in a body and the kind of
	// header of a miss in a header (batch.MissIn).
	In     string         `json:"in,omitempty"`
	Shape  string         `json:"shape"`
	N      int            `json:"n,omitempty"`
	From   map[string]int `json:"from,omitempty"`
	Taken  int            `json:"taken,omitempty"`
	Sent   bool           `json:"sent,omitempty"`
	Logged int            `json:"logged,omitempty"`

	// checked is 1 once the entry was found to be a record this version
	// makes and 2 once it was found not to be, so the check is made once.
	checked int8
}

// ok reports whether the entry is a record this version makes: its fields
// in their sets and its shape valid with the vocabulary of the product.
func (e *missEntry) ok(names *batch.Published) bool {
	if e.checked == 0 {
		e.checked = 1
		if e.record(1).CheckNames(shape.Product(), names) != nil {
			e.checked = 2
		}
	}
	return e.checked == 1
}

func (e *missEntry) key() string {
	return e.Kind + "\x00" + e.Tier + "\x00" + e.Family + "\x00" + e.Rule + "\x00" + e.Where + "\x00" + e.In + "\x00" + e.Shape
}

// likely reports the record of a refusal a front door counted as likely
// wrong. A refusal the operator marked has no tier in the store.
func (e *missEntry) likely() bool { return e.Kind == batch.KindWrong && e.Tier == batch.TierLikely }

// record is the entry as a batch holds it, with n as its count.
func (e *missEntry) record(n int) batch.Record {
	if e.likely() {
		return batch.Likely(e.Rule, e.Where, e.Shape)
	}
	if e.Kind == batch.KindWrong {
		return batch.Wrong(e.Rule, e.Where, e.Shape)
	}
	return batch.MissIn(e.Tier, e.Family, e.Where, e.In, e.Shape, n)
}

// hitEntry is the count of one day for one rule the project published, or
// for the operator's own rules together (batch.Own), with what the host did
// on its hits (batch.Hits). It holds a rule id, a state, the range the
// count lies in (batch.Seen) and the range of the wrong records of the day
// for that rule: no number is kept. Taken says a take has had it.
type hitEntry struct {
	Rule  string `json:"rule"`
	State string `json:"state"`
	Seen  string `json:"seen"`
	Wrong string `json:"wrong,omitempty"`
	Taken bool   `json:"taken,omitempty"`
}

func (h *hitEntry) record() batch.Record {
	wrong := h.Wrong
	if wrong == "" {
		// An entry kept before a record said it: no wrong record.
		wrong = batch.SeenNone
	}
	return batch.Record{Kind: batch.KindHits, Rule: h.Rule, State: h.State, Seen: h.Seen, Wrong: wrong}
}

// ruleEntry is the count of one day for one rule, over all front doors: the
// requests it matched where a shape is read, and how many of them it
// refused. Rule is the id when the project published the rule, and
// batch.Own for every rule of the operator's own pack together. From holds
// what each front door last reported.
type ruleEntry struct {
	Rule    string               `json:"rule"`
	N       uint64               `json:"n"`
	Refused uint64               `json:"refused,omitempty"`
	From    map[string][2]uint64 `json:"from,omitempty"`
}

// refusedKept is the shape of a value a pattern rule refused, kept for
// "agent report".
type refusedKept struct {
	Rule  string `json:"rule"`
	Where string `json:"where"`
	Shape string `json:"shape"`
	Day   string `json:"day"`
}

// The classes of a take. Misses and the counts of patterns on probation go
// in one message; refusals the operator marked as wrong go in another, of
// their own, so that a report the operator also files in public cannot be
// tied to the host's other records.
const (
	TakeMiss  = "miss"
	TakeWrong = "wrong"
)

// takenRecord is one record of a take, as a batch holds it.
type takenRecord struct {
	Kind   string `json:"k"`
	Tier   string `json:"tier,omitempty"`
	Family string `json:"family,omitempty"`
	Rule   string `json:"rule,omitempty"`
	Where  string `json:"where,omitempty"`
	In     string `json:"in,omitempty"`
	State  string `json:"state,omitempty"`
	Shape  string `json:"shape,omitempty"`
	N      int    `json:"n,omitempty"`
	Seen   string `json:"seen,omitempty"`
	Wrong  string `json:"wrong,omitempty"`
}

func taken(r batch.Record) takenRecord {
	return takenRecord{Kind: r.Kind, Tier: r.Tier, Family: r.Family, Rule: r.Rule, Where: r.Where, In: r.Sub(), State: r.State, Shape: r.Shape, N: r.N, Seen: r.Seen, Wrong: r.Wrong}
}

// record is the record as a batch holds it. A take kept before a record
// said who called a refusal wrong, or how many wrong records a rule had,
// reads as what it was then: marked by the operator, and none.
func (r takenRecord) record() batch.Record {
	out := batch.Record{Kind: r.Kind, Tier: r.Tier, Family: r.Family, Rule: r.Rule, Where: r.Where, State: r.State, Shape: r.Shape, N: r.N, Seen: r.Seen, Wrong: r.Wrong}
	switch {
	case r.Kind == batch.KindMiss && r.Where == batch.WhereBody:
		out.Body = r.In
	case r.Kind == batch.KindMiss && r.Where == batch.WhereHeader:
		out.Header = r.In
	case r.Kind == batch.KindWrong && r.Tier == "":
		out.Tier = batch.TierMarked
	case r.Kind == batch.KindHits && r.Wrong == "":
		out.Wrong = batch.SeenNone
	}
	return out
}

// pendingTake is records taken for a message that is not yet known to be
// in the spool. It is kept with the store, so a take is never in memory
// only: an agent that stops after a take offers the same take again.
type pendingTake struct {
	ID      uint64        `json:"id"`
	Class   string        `json:"class"`
	Day     string        `json:"day"`
	Records []takenRecord `json:"records"`
}

func (t *pendingTake) records() []batch.Record {
	out := make([]batch.Record, len(t.Records))
	for i, r := range t.Records {
		out[i] = r.record()
	}
	return out
}

// missStore is FileMisses.
type missStore struct {
	Schema int `json:"schema"`
	// Days holds the records by UTC date.
	Days map[string][]*missEntry `json:"days,omitempty"`
	// Hits holds, by UTC date, the counts of that day for the patterns an
	// automated rules update brought: one entry a pattern, written once,
	// after the day ended (noteHits). HitsDay is the last day that was
	// counted, or the day the store began to count.
	Hits    map[string][]*hitEntry `json:"hits,omitempty"`
	HitsDay string                 `json:"hits_day,omitempty"`
	// Rules holds, by UTC date, the counts the front doors gave for the
	// rules that matched in that day, until the day is counted (noteHits):
	// a day's entries become its Hits and are dropped.
	Rules map[string][]*ruleEntry `json:"rules,omitempty"`
	// Refused holds the shapes of refused values by the id a hit names.
	Refused map[string]refusedKept `json:"refused,omitempty"`
	// Takes are the takes not confirmed yet, at most one of a class.
	Takes []*pendingTake `json:"takes,omitempty"`
	// lapsed counts the records of rules that prune let go unsent and
	// that were not said yet, and lapsedDays the days they were of.
	lapsed, lapsedDays int
	// Dropped counts the records that were not taken or not kept because
	// they are not ones this version makes: a shape that is not valid with
	// the vocabulary of the product, or a field outside its set.
	Dropped uint64 `json:"dropped,omitempty"`
	// Replaced counts the near records that made room for another.
	Replaced uint64 `json:"replaced,omitempty"`

	// counted holds the records of the front doors' files that were
	// already counted as dropped, so a file read again counts none twice.
	counted map[string]bool
	// names is the pattern ids a record may name: those the project
	// published (publishedIn). Nil is the ids of the release alone.
	names *batch.Published
	// from is the last day whose misses and counts never leave the host:
	// the day the 24 hours before the first send began on (sending.go). No
	// take holds a miss or a count of that day or of one before it. Empty
	// is no such day.
	from string
}

// check reports what keeps rec from being a record this version makes: a
// field outside its set, a shape that is not valid with the vocabulary of
// the product, or a name the project did not publish.
func (st *missStore) check(rec batch.Record) error {
	return rec.CheckNames(shape.Product(), st.names)
}

// publishedIn returns the pattern ids a record made in dir may name: the
// ids of the rule part of this version, those of the rules update in force
// and those of the automated update in force, each verified with its key.
// A pattern of the operator's own pack is in none of them.
func publishedIn(dir string) *batch.Published {
	names := batch.Release()
	if u, err := RulesInForce(dir); err == nil && u != nil {
		ids := make([]string, len(u.Patterns))
		for i, pt := range u.Patterns {
			ids[i] = pt.ID
		}
		names = names.With(ids)
	}
	var auto []string
	if u, err := AutoRulesInForce(dir); err == nil && u != nil {
		for _, pt := range u.Patterns {
			auto = append(auto, pt.ID)
		}
	}
	return names.WithAuto(auto)
}

// drop counts one record that is not kept. With a key, the same record is
// counted once however often its file is read.
func (st *missStore) drop(key string) {
	if key != "" {
		if st.counted[key] {
			return
		}
		if st.counted == nil || len(st.counted) >= 4*MissPerDay {
			st.counted = map[string]bool{}
		}
		st.counted[key] = true
	}
	st.Dropped++
}

func missDate(t time.Time) string { return t.UTC().Format("2006-01-02") }

// loadMisses reads the store of dir. A missing file is an empty store; a
// file that cannot be read is an error and an empty store.
func loadMisses(dir string) (*missStore, error) {
	st := &missStore{Schema: 1}
	data, err := os.ReadFile(filepath.Join(dir, FileMisses))
	if err == nil && len(data) > maxMissStore {
		err = errors.New(FileMisses + " is too large")
	}
	if err == nil {
		err = json.Unmarshal(data, st)
	}
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err != nil || st.Schema != 1 {
		st = &missStore{Schema: 1}
	}
	if st.Days == nil {
		st.Days = map[string][]*missEntry{}
	}
	if st.Refused == nil {
		st.Refused = map[string]refusedKept{}
	}
	st.names = publishedIn(dir)
	return st, err
}

func (st *missStore) save(dir string) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, FileMisses), append(data, '\n'), 0o600)
}

// saidLapsed says in the log how many records of rules prune let go unsent
// since it was last said: the ones that waited MissDays days for room in a
// batch. Nothing of a day goes without a word.
func (a *Agent) saidLapsed(st *missStore) {
	if st.lapsed == 0 {
		return
	}
	days := "days"
	if st.lapsedDays == 1 {
		days = "day"
	}
	a.logf("telemetry: the records of %d rules of %d %s waited %d days for room in a batch and were let go: they are not sent", st.lapsed, st.lapsedDays, days, MissDays)
	st.lapsed, st.lapsedDays = 0, 0
}

// prune drops the days older than MissDays and the refused shapes of those
// days. It reports whether anything went.
func (st *missStore) prune(now time.Time) bool {
	oldest := missDate(now.AddDate(0, 0, -(MissDays - 1)))
	changed := false
	for day := range st.Days {
		if day < oldest {
			delete(st.Days, day)
			changed = true
		}
	}
	for day, hits := range st.Hits {
		if day < oldest {
			// What no take has had goes unsent: the caller says how many
			// (saidLapsed).
			n := 0
			for _, h := range hits {
				if !h.Taken {
					n++
				}
			}
			if n > 0 {
				st.lapsed, st.lapsedDays = st.lapsed+n, st.lapsedDays+1
			}
			delete(st.Hits, day)
			changed = true
		}
	}
	for day := range st.Rules {
		if day < oldest {
			delete(st.Rules, day)
			changed = true
		}
	}
	for id, r := range st.Refused {
		if r.Day < oldest {
			delete(st.Refused, id)
			changed = true
		}
	}
	// A take nothing confirmed in all that time is dropped with its days.
	kept := st.Takes[:0]
	for _, t := range st.Takes {
		if t.Day < oldest {
			changed = true
			continue
		}
		kept = append(kept, t)
	}
	st.Takes = kept
	return changed
}

// find returns the entry of a day with the key of e, or adds e. A day holds
// MissPerDay entries, of which near records take frontdoor.MissNearPerDay
// at most: the rest is for proven records and for refusals marked as wrong.
// When there is no room a near record makes it: for a near record the
// oldest of those counted once that no take has had, for any other record
// the least counted. It returns nil when no entry can go.
func (st *missStore) find(day string, e *missEntry) *missEntry {
	key := e.key()
	near := 0
	for _, have := range st.Days[day] {
		if have.key() == key {
			return have
		}
		if have.near() {
			near++
		}
	}
	if len(st.Days[day]) >= MissPerDay || e.near() && near >= frontdoor.MissNearPerDay {
		at, least := -1, 0
		for i, have := range st.Days[day] {
			if have.near() && (at < 0 || have.N < least) {
				at, least = i, have.N
			}
		}
		if at < 0 || e.near() && (least > 1 || st.Days[day][at].Taken > 0) {
			return nil
		}
		st.Days[day] = append(st.Days[day][:at], st.Days[day][at+1:]...)
		st.Replaced++
	}
	st.Days[day] = append(st.Days[day], e)
	return e
}

// near reports a record of the near tier.
func (e *missEntry) near() bool { return e.Kind == batch.KindMiss && e.Tier == frontdoor.TierNear }

// merge takes what one front door wrote: its records of its day and of the
// day before, and the shapes of the values it refused. A front door's count
// of a record only grows, so the part of it that is new is added; reading
// the same file twice changes nothing. A count lower than the one kept
// means the front door began to count that record again (it was told to
// stop and to start, or it let the record go for another), so all of it is
// new. It reports whether the store changed.
func (st *missStore) merge(origin string, f *frontdoor.MissFile, now time.Time) bool {
	changed := false
	days := []struct {
		day    string
		recs   []frontdoor.MissRecord
		rules  []frontdoor.RuleCount
		likely []frontdoor.LikelyWrong
	}{{f.Before, f.BeforeRecords, f.BeforeRules, f.BeforeLikely}, {f.Day, f.Records, f.Rules, f.Likely}}
	for _, d := range days {
		// A file of a day the store no longer keeps, or of a day to come,
		// is not taken.
		if d.day == "" || d.day < missDate(now.AddDate(0, 0, -(MissDays-1))) || d.day > missDate(now.Add(24*time.Hour)) {
			continue
		}
		if st.mergeRules(origin, d.day, d.rules) {
			changed = true
		}
		if st.mergeLikely(origin, d.day, d.likely) {
			changed = true
		}
		for _, r := range d.recs {
			// A count above what a record holds is that limit, and the
			// record is kept.
			r.N = min(r.N, batch.MaxCount)
			rec := batch.MissIn(r.Tier, r.Family, r.Where, r.In, r.Shape, r.N)
			if st.check(rec) != nil {
				// Not a record this version makes: dropped and counted.
				before := st.Dropped
				if st.drop(origin + "\x00" + d.day + "\x00" + r.Tier + "\x00" + r.Family + "\x00" + r.Where + "\x00" + r.In + "\x00" + r.Shape); st.Dropped != before {
					changed = true
				}
				continue
			}
			replaced := st.Replaced
			e := st.find(d.day, &missEntry{Kind: batch.KindMiss, Tier: r.Tier, Family: r.Family, Where: r.Where, In: r.In, Shape: r.Shape})
			changed = changed || st.Replaced != replaced
			if e == nil || e.From[origin] == r.N {
				continue
			}
			if e.From == nil {
				e.From = map[string]int{}
			}
			if had := e.From[origin]; r.N > had {
				e.N += r.N - had
			} else {
				e.N += r.N
			}
			e.N = min(e.N, batch.MaxCount)
			e.From[origin] = r.N
			changed = true
		}
	}
	for _, r := range f.Refused {
		if _, ok := st.Refused[r.ID]; ok || len(st.Refused) >= maxRefusedKept {
			continue
		}
		if st.check(batch.Wrong(st.names.Rule(r.Rule), r.Where, r.Shape)) != nil {
			before := st.Dropped
			if st.drop(origin + "\x00refused\x00" + r.ID); st.Dropped != before {
				changed = true
			}
			continue
		}
		st.Refused[r.ID] = refusedKept{Rule: r.Rule, Where: r.Where, Shape: r.Shape, Day: missDate(now)}
		changed = true
	}
	return changed
}

// mergeRules takes the counts one front door gives for the rules of a day
// that is not counted yet. A rule the project did not publish is counted
// under batch.Own with every other such rule, so nothing of the operator's
// own pack is kept by a name. A count of a front door only grows; a lower
// one means it began again, and all of it is new.
func (st *missStore) mergeRules(origin, day string, rules []frontdoor.RuleCount) (changed bool) {
	if len(rules) == 0 || day <= st.HitsDay && st.HitsDay != "" {
		return false
	}
	sum := map[string][2]uint64{}
	for _, c := range rules {
		rule := st.names.Rule(c.Rule)
		if batch.AutoID(c.Rule) {
			// A pattern of an automated update is counted from the
			// record of its probation and from nothing else.
			continue
		}
		v := sum[rule]
		sum[rule] = [2]uint64{v[0] + c.N, v[1] + c.Refused}
	}
	for rule, now := range sum {
		var e *ruleEntry
		for _, have := range st.Rules[day] {
			if have.Rule == rule {
				e = have
			}
		}
		if e == nil {
			if len(st.Rules[day]) >= frontdoor.MaxRuleCounts {
				continue
			}
			e = &ruleEntry{Rule: rule, From: map[string][2]uint64{}}
			if st.Rules == nil {
				st.Rules = map[string][]*ruleEntry{}
			}
			st.Rules[day] = append(st.Rules[day], e)
		}
		had := e.From[origin]
		if had == now {
			continue
		}
		if now[0] < had[0] || now[1] < had[1] {
			had = [2]uint64{}
		}
		e.N = min(e.N+now[0]-had[0], batch.MaxCount)
		e.Refused = min(e.Refused+now[1]-had[1], batch.MaxCount)
		e.From[origin] = now
		changed = true
	}
	return changed
}

// mergeLikely takes the refusals one front door counted as likely wrong in
// a day: one entry for each rule, place and shape, with how many the front
// door has. A day keeps frontdoor.LikelyPerRule of them for a rule and
// frontdoor.LikelyPerDay in all, over every front door of the host. One the
// front door took back and no take has had is dropped.
func (st *missStore) mergeLikely(origin, day string, likely []frontdoor.LikelyWrong) (changed bool) {
	count := map[string]int{}
	entries := map[string]*missEntry{}
	for _, l := range likely {
		e := &missEntry{Kind: batch.KindWrong, Tier: batch.TierLikely, Rule: st.names.Rule(l.Rule), Where: l.Where, Shape: l.Shape}
		count[e.key()]++
		entries[e.key()] = e
	}
	kept := st.Days[day][:0]
	all, perRule := 0, map[string]int{}
	for _, e := range st.Days[day] {
		if e.likely() {
			if n := count[e.key()]; e.From[origin] != n {
				if e.From == nil {
					e.From = map[string]int{}
				}
				if n == 0 {
					delete(e.From, origin)
				} else {
					e.From[origin] = n
				}
				changed = true
			}
			delete(entries, e.key())
			if len(e.From) == 0 && !e.Sent {
				continue
			}
			all++
			perRule[e.Rule]++
		}
		kept = append(kept, e)
	}
	st.Days[day] = kept
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		e := entries[key]
		if all >= frontdoor.LikelyPerDay || perRule[e.Rule] >= frontdoor.LikelyPerRule {
			continue
		}
		if st.check(e.record(0)) != nil {
			before := st.Dropped
			if st.drop(origin + "\x00" + day + "\x00likely\x00" + key); st.Dropped != before {
				changed = true
			}
			continue
		}
		e.From = map[string]int{origin: count[key]}
		if st.find(day, e) == e {
			all++
			perRule[e.Rule]++
			changed = true
		}
	}
	return changed
}

// wrongOf is how many wrong records, of either tier, a day holds for a
// rule.
func (st *missStore) wrongOf(day, rule string) (n uint64) {
	for _, e := range st.Days[day] {
		if e.Kind == batch.KindWrong && e.Rule == rule {
			n++
		}
	}
	return n
}

// What addWrong did with a record.
const (
	wrongAdded   = iota // kept now
	wrongHad            // kept before, today
	wrongFull           // the day has no room: it must be offered again
	wrongDropped        // not a record this version makes: dropped and counted
)

// addWrong keeps the record of a refusal the operator marked as wrong, once
// for the day. A record that is not one this version makes is not kept:
// it is dropped and counted. A day that is full of other records makes
// room (find); one full of such records does not, and the caller keeps the
// record for a later pass.
func (st *missStore) addWrong(rec batch.Record, now time.Time) int {
	if rec.Kind != batch.KindWrong || st.check(rec) != nil {
		st.drop("")
		return wrongDropped
	}
	e := &missEntry{Kind: batch.KindWrong, Rule: rec.Rule, Where: rec.Where, Shape: rec.Shape}
	switch st.find(missDate(now), e) {
	case e:
		return wrongAdded
	case nil:
		return wrongFull
	}
	return wrongHad
}

// records returns the records of one day as a batch holds them, the most
// counted first: the misses and marked refusals of the day, and the day's
// counts of the automated patterns.
func (st *missStore) records(day string) []batch.Record {
	var out []batch.Record
	for _, e := range st.Days[day] {
		// A record kept by an earlier version, whose shape this one would
		// not make, is in no batch.
		if e.ok(st.names) {
			out = append(out, e.record(e.N))
		}
	}
	for _, h := range st.Hits[day] {
		if rec := h.record(); st.check(rec) == nil {
			out = append(out, rec)
		}
	}
	sortRecords(out)
	return out
}

func sortRecords(recs []batch.Record) {
	sort.SliceStable(recs, func(i, j int) bool { return recordBefore(recs[i], recs[j]) })
}

// counted is what a record is ordered by: the count of a miss, and for the
// day's count of a pattern the least number of its range.
func counted(r batch.Record) int {
	if r.Kind == batch.KindHits {
		return batch.SeenFloor(r.Seen)
	}
	return r.N
}

// recordBefore orders records for a batch: the most counted first.
func recordBefore(a, b batch.Record) bool {
	if x, y := counted(a), counted(b); x != y {
		return x > y
	}
	return a.Kind+a.Tier+a.Family+a.Rule+a.Where+a.Shape < b.Kind+b.Tier+b.Family+b.Rule+b.Where+b.Shape
}

// pendingTake returns the take of a class that is not confirmed yet.
func (st *missStore) pendingTake(class string) *pendingTake {
	for _, t := range st.Takes {
		if t.Class == class {
			return t
		}
	}
	return nil
}

// candidate is one record a take could hold, with the entries it stands
// for: the same shape on two days is one record of a message.
type candidate struct {
	rec     batch.Record
	entries []*missEntry
	// hit is the entry of a hits record: one pattern on one day.
	hit *hitEntry
}

// waiting returns the records of a class no take has had yet, the most
// counted first, and marks nothing. An entry that is not a record this
// version makes (kept by an earlier one) is dropped from the store and
// counted; changed says that happened. With rules false the day's records
// of the rules are left out: they wait.
func (st *missStore) waiting(class string, rules bool) (out []candidate, changed bool) {
	at := map[string]int{}
	for day, entries := range st.Days {
		// A refusal marked as wrong is the operator's own word to send
		// it, on any day; a miss of a day the operator had not been told
		// on stays here.
		stays := day <= st.from
		kept := entries[:0]
		for _, e := range entries {
			if !e.ok(st.names) {
				st.drop("")
				changed = true
				continue
			}
			kept = append(kept, e)
			var rec batch.Record
			switch {
			case class == TakeWrong && e.Kind == batch.KindWrong && !e.likely() && !e.Sent:
				rec = e.record(0)
			case class == TakeMiss && e.likely() && !e.Sent && !stays:
				// A refusal the host counted as likely wrong is no word
				// of the operator: it goes with the misses, and like them
				// only for a day the operator had been told on.
				rec = e.record(0)
			case class == TakeMiss && e.Kind == batch.KindMiss && e.N > e.Taken && !stays:
				rec = e.record(e.N - e.Taken)
			default:
				continue
			}
			key := e.key()
			if i, ok := at[key]; ok {
				out[i].rec.N = min(out[i].rec.N+rec.N, batch.MaxCount)
				out[i].entries = append(out[i].entries, e)
				continue
			}
			at[key] = len(out)
			out = append(out, candidate{rec: rec, entries: []*missEntry{e}})
		}
		st.Days[day] = kept
	}
	if class == TakeMiss {
		// The day's counts of the automated patterns go in the same
		// message and wait in the same order, the most counted first. A
		// pattern has one record a day: two days are two records.
		days := make([]string, 0, len(st.Hits))
		for day := range st.Hits {
			days = append(days, day)
		}
		sort.Strings(days)
		for _, day := range days {
			kept := st.Hits[day][:0]
			for _, h := range st.Hits[day] {
				rec := h.record()
				if st.check(rec) != nil {
					st.drop("")
					changed = true
					continue
				}
				kept = append(kept, h)
				if rules && !h.Taken && day > st.from {
					out = append(out, candidate{rec: rec, hit: h})
				}
			}
			st.Hits[day] = kept
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return recordBefore(out[i].rec, out[j].rec) })
	return out, changed
}

// take returns the take of a class: the one that is not confirmed yet, the
// same as it was handed out before, or a new one of the records no take has
// had, the most counted first, as many as fit in budget bytes as a batch
// writes them (batch.Fit). What does not fit stays untaken, for
// a later take. A TakeMiss take holds misses and the day's records of the
// rules alike, in that one order, and with rules false only misses. A take
// holds the day's record of a rule once: the record of another day for a
// rule it already has is passed over and is in a later take, so the records
// of two days are never in one message. A new take marks its records taken
// and is kept with the store under id; it returns nil when there is nothing
// to take.
func (st *missStore) take(class string, budget int, id uint64, now time.Time, rules bool) (t *pendingTake, changed bool) {
	if t := st.pendingTake(class); t != nil {
		return t, false
	}
	found, changed := st.waiting(class, rules)
	has := map[string]bool{}
	t = &pendingTake{ID: id, Class: class, Day: missDate(now)}
	// The records are counted as a batch writes them: the day's record of
	// a rule beside another of its state and ranges takes only its id.
	fit := batch.FitIn(budget)
	add := func(r batch.Record) bool {
		if fit.Add(r) {
			t.Records = append(t.Records, taken(r))
			return true
		}
		return false
	}
	for _, c := range found {
		if c.hit != nil && has[c.rec.Rule] {
			continue
		}
		// The order is kept: the first that does not fit ends the take.
		if !add(c.rec) {
			break
		}
		if c.hit != nil {
			c.hit.Taken, has[c.rec.Rule] = true, true
		}
		for _, e := range c.entries {
			if e.Kind == batch.KindWrong {
				e.Sent = true
			} else {
				e.Taken = e.N
			}
		}
	}
	if len(t.Records) == 0 {
		return nil, changed
	}
	st.Takes = append(st.Takes, t)
	return t, true
}

// confirm ends the take with that id: its records are in a message that is
// safely kept, and are not offered again.
func (st *missStore) confirm(id uint64) bool {
	for i, t := range st.Takes {
		if t.ID == id {
			st.Takes = append(st.Takes[:i], st.Takes[i+1:]...)
			return true
		}
	}
	return false
}

// telemetry is the level of the setting in force: the host's value over the
// pack's, 2 when neither names one, 0 with no pack.
func (a *Agent) telemetry() int {
	return a.telemetryWith(a.store.Current())
}

// telemetryWith is telemetry for a pack the caller already read.
func (a *Agent) telemetryWith(p *pack.Pack) int {
	if p == nil {
		return frontdoor.TelemetryOff
	}
	return min(max(a.setting(p, ThresholdTelemetry, telemetryDefault), frontdoor.TelemetryOff), frontdoor.TelemetrySend)
}

// originKey stands for one front door in the store. It is not its path.
func originKey(stateDir string) string {
	return strings.TrimPrefix(hashKey("", stateDir), ":")[:12]
}

// doorDirs returns the state directories of the front doors, each once,
// with a site of each.
func (a *Agent) doorDirs() (dirs []string, sites map[string]Site) {
	sites = map[string]Site{}
	for _, site := range a.cfg.Sites {
		if site.HitQueue == "" {
			continue
		}
		dir := filepath.Dir(site.HitQueue)
		if _, ok := sites[dir]; !ok {
			sites[dir] = site
			dirs = append(dirs, dir)
		}
	}
	return dirs, sites
}

// pollMisses is the agent's pass over section 6.11: the front doors are
// told the level in force, and with a level above 0 their records are
// taken.
func (a *Agent) pollMisses(ctx context.Context, now time.Time, slow bool) {
	level := a.telemetry()
	a.placeTelemetry(ctx, level, slow)
	if level == frontdoor.TelemetryOff {
		// Nothing is recorded and nothing stays of what was: see forget.
		a.forgetMisses()
		return
	}
	st := a.missStore()
	changed := st.prune(now)
	a.saidLapsed(st)
	dirs, _ := a.doorDirs()
	for _, dir := range dirs {
		// The file is read only when it is another than last time.
		info, err := os.Lstat(filepath.Join(dir, frontdoor.FileMisses))
		if err != nil {
			continue
		}
		stamp := fmt.Sprintf("%d/%d", info.Size(), info.ModTime().UnixNano())
		if a.missSeen[dir] == stamp {
			continue
		}
		f, ok, err := frontdoor.ReadMisses(dir)
		if err != nil {
			a.logOnce("misses:read:"+dir, "telemetry: %v", err)
		} else {
			a.unsay("misses:read:" + dir)
		}
		if a.missSeen == nil {
			a.missSeen = map[string]string{}
		}
		a.missSeen[dir] = stamp
		if ok && st.merge(originKey(dir), f, now) {
			changed = true
		}
	}
	if a.takeWrongOffered(st, now) {
		changed = true
	}
	if a.noteHits(st, now) {
		changed = true
	}
	if a.logMisses(st, now) {
		changed = true
	}
	if changed {
		a.saveMisses()
	}
}

// forgetMisses removes what section 6.11 keeps on the host, with the level
// at 0: the agent's store of records and of refused shapes with the takes
// in it, the refusals marked as wrong that wait, and each front door's file
// of records, also when the front door does not run to remove it itself.
// It runs at every pass at level 0, so an agent that starts at 0 does it
// too. The cases of refusals lose the name of the shape that was kept for
// them. What stays is telemetry.json, which says 0, sending.json with two
// days in it (pollSending), and what is not this section's to take back:
// the lines the operator's own event file and the front doors' hit queues
// already hold.
func (a *Agent) forgetMisses() {
	a.misses, a.missSeen = nil, nil
	// A case of a refusal names the kept shape of the refused value by 12
	// hex digits of a digest. The shapes are removed below, and the names
	// with them.
	for _, x := range a.extras {
		if x != nil && x.Refused != "" {
			x.Refused, a.dirty = "", true
		}
	}
	names := []string{filepath.Join(a.dir, FileMisses), filepath.Join(a.dir, FileWrongOffered), filepath.Join(a.dir, fileWrongTaking)}
	dirs, _ := a.doorDirs()
	for _, dir := range dirs {
		names = append(names, filepath.Join(dir, frontdoor.FileMisses))
	}
	for _, dir := range dirs {
		// What a front door keeps for telemetry in its probation record
		// goes too, so it goes where the front door does not run. What
		// the rules need of the record stays.
		if _, err := frontdoor.ForgetTold(dir); err != nil {
			a.logOnce("forget:told:"+dir, "telemetry: what %s of %s kept for telemetry was not removed: %v", frontdoor.FileProbation, dir, err)
		} else {
			a.unsay("forget:told:" + dir)
		}
	}
	for _, name := range names {
		// Remove takes the name away and follows no link. What cannot be
		// taken away (a directory that holds something stands there) is
		// said once, not at every pass.
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			a.logOnce("forget:"+name, "telemetry: %s was not removed: %v", filepath.Base(name), err)
		} else {
			a.unsay("forget:" + name)
		}
	}
}

func (a *Agent) missStore() *missStore {
	if a.misses == nil {
		st, err := loadMisses(a.dir)
		if err != nil {
			a.logf("telemetry: %s was not read and starts empty: %v", FileMisses, err)
		}
		a.misses = st
	}
	a.misses.names = a.published()
	// Nothing of a day that had begun when the 24 hours began is taken,
	// and nothing at all while they have not begun.
	a.misses.from = "9999-12-31"
	if since := a.sendingState().Since; !since.IsZero() {
		a.misses.from = missDate(since)
	}
	return a.misses
}

// published returns the pattern ids a record of this host may name
// (publishedIn). It is read again when an update in force changed.
func (a *Agent) published() *batch.Published {
	key := fmt.Sprintf("%d/%d/%s", a.st.Rules.Sequence, a.st.RulesAuto.Sequence, a.st.RulesAuto.Key)
	if a.pubNames == nil || a.pubKey != key {
		a.pubNames, a.pubKey = publishedIn(a.dir), key
		if a.misses != nil {
			// What is named is checked again with the new set.
			for _, day := range a.misses.Days {
				for _, e := range day {
					e.checked = 0
				}
			}
		}
	}
	return a.pubNames
}

func (a *Agent) saveMisses() {
	if err := a.misses.save(a.dir); err != nil {
		// Said once while it lasts: a pass that changes the store comes
		// every few seconds.
		a.logOnce("misses:save", "telemetry: %s not written, its records are kept in memory only: %v", FileMisses, err)
		return
	}
	a.unsay("misses:save")
}

// placeTelemetry writes the level where each front door reads it and tells
// the front door to read again. A front door with no file runs at level 0,
// so none is written while the level was never above it. A front door that
// could not be told is told again on a slow pass.
func (a *Agent) placeTelemetry(ctx context.Context, level int, slow bool) {
	want := frontdoor.TelemetryFile(level)
	dirs, sites := a.doorDirs()
	for _, dir := range dirs {
		path := filepath.Join(dir, frontdoor.FileTelemetry)
		// The front door's account can write this directory: the file is
		// read and written without following or waiting on what stands in
		// its place (frontdoor.ReadState, frontdoor.PlaceState).
		have, ok, err := frontdoor.ReadState(path, int64(len(want)))
		same := err == nil && ok && bytes.Equal(have, want)
		if err == nil && !ok && level == frontdoor.TelemetryOff {
			continue
		}
		if told, ok := a.telemetryTold[dir]; same && ok && told == level {
			continue
		}
		failed := a.telemetryFailed[dir] == level+1
		if failed && !slow {
			continue
		}
		site := sites[dir]
		err = nil
		if !same {
			err = placeFile(path, want)
		}
		if err == nil {
			err = a.run(ctx, ReloadCommands(a.env.GOOS, site.Port))
		}
		if a.telemetryTold == nil {
			a.telemetryTold, a.telemetryFailed = map[string]int{}, map[string]int{}
		}
		if err != nil {
			if !failed {
				a.logf("telemetry: site %s: the front door was not told level %d: %v", site.Name, level, err)
			}
			a.telemetryFailed[dir] = level + 1
			continue
		}
		a.telemetryTold[dir] = level
		delete(a.telemetryFailed, dir)
		a.logf("telemetry: site %s: the front door runs at level %d", site.Name, level)
	}
}

// missLine is one line of the event file for a record of a miss (SPEC.md
// section 13.2). It names no source and no path, and its time is the day
// of the record and nothing finer: the line is written some time after the
// request, and the time of the writing would still narrow down which
// request it was. The host name is the one every line of the operator's
// own file carries; it is in no record and in no message.
type missLine struct {
	Time    string `json:"@timestamp"`
	Kind    string `json:"event.kind"`
	Dataset string `json:"event.dataset"`
	Product string `json:"observer.product"`
	Type    string `json:"observer.type"`
	Host    string `json:"host.name,omitempty"`
	Tier    string `json:"wafad.miss.tier"`
	Family  string `json:"wafad.miss.family"`
	Where   string `json:"wafad.miss.where"`
	In      string `json:"wafad.miss.in,omitempty"`
	Shape   string `json:"wafad.miss.shape"`
	Count   int    `json:"wafad.miss.count"`
}

// logMisses writes a line for each miss whose count the event file has not
// said, of today and of the day before, whose last counts come in after
// midnight. It reports whether the store changed.
func (a *Agent) logMisses(st *missStore, now time.Time) bool {
	p := a.store.Current()
	if p == nil || p.Site.Thresholds[ThresholdEventLog] == 0 {
		return false
	}
	changed := false
	for _, day := range []string{missDate(now.AddDate(0, 0, -1)), missDate(now)} {
		for _, e := range st.Days[day] {
			if e.Kind != batch.KindMiss || e.Logged == e.N {
				continue
			}
			if a.events == nil {
				a.events = eventlog.Open(filepath.Join(a.dir, FileEvents))
			}
			if mb := p.Site.Thresholds[ThresholdEventLogMB]; mb > 0 {
				a.events.SetMax(int64(mb) << 20)
			}
			a.events.Write(missLine{Time: day, Kind: "event", Dataset: datasetMiss,
				Product: "WAF.ad", Type: "waf", Host: a.cfg.Host, Tier: e.Tier, Family: e.Family, Where: e.Where, In: e.In, Shape: e.Shape, Count: e.N})
			e.Logged, changed = e.N, true
		}
	}
	return changed
}

// missProven asks the front doors of a unit to record, as proven misses,
// the shapes of what passed to the pages the agent ties an event of that
// unit to: the pages that were sent a command pattern shortly before. The
// records come back with the front door's file.
func (a *Agent) missProven(ctx context.Context, s Signal, now time.Time) {
	if s.Unit == "" || a.env.MissPath == nil || a.telemetry() == frontdoor.TelemetryOff {
		return
	}
	if at, ok := a.provenAt[s.Unit]; ok && now.Sub(at) < provenEvery {
		return
	}
	p := a.store.Current()
	asked := false
	for _, site := range a.sitesOfUnit(p, s.Unit) {
		for _, sp := range a.suspects[site.Name] {
			family, ok := frontdoor.MissFamily(sp.rule)
			if !ok || s.At.Sub(sp.at) > suspectWindow {
				continue
			}
			asked = true
			if err := a.doorAnswered(site, a.env.MissPath(ctx, site, family, sp.path)); err != nil {
				a.logf("telemetry: site %s: %v", site.Name, err)
			}
		}
	}
	if asked {
		if a.provenAt == nil {
			a.provenAt = map[string]time.Time{}
		}
		a.provenAt[s.Unit] = now
	}
}

// Take is records taken for one message. Its id names it until it is
// confirmed.
type Take struct {
	ID      uint64
	Class   string
	Records []batch.Record
}

// TakeMisses takes records of one class (TakeMiss or TakeWrong) for one
// message: those no take has had yet, the most counted first, as many as
// fit in budget bytes of a batch (batch.Room). What does not fit stays
// untaken and is in a later take. It returns nil when there is nothing to
// take, and with "telemetry" below 2 it returns nil and marks nothing.
//
// A take is kept with the store, on disk, before it is returned, and stays
// there until ConfirmTake is called with its id: the caller confirms once
// the message built from it is safely kept. Until then TakeMisses returns
// the same take again, with the same id and the same records, also after
// the agent stopped and started: a stop between the take and the message
// loses no record, and a caller that remembers the ids it built a message
// from sends none twice.
//
// A TakeMiss take holds misses and the day's counts of the patterns an
// automated rules update brought (noteHits); a TakeWrong take holds the
// refusals marked as wrong and nothing else.
func (a *Agent) TakeMisses(now time.Time, class string, budget int) *Take {
	return a.takeMisses(now, class, budget, true)
}

// takeMisses is TakeMisses, with rules false for a take that holds no
// record of a rule: the day's messages with such records are sealed
// (batch.RuleBatches), and what waits does so for the next day.
func (a *Agent) takeMisses(now time.Time, class string, budget int, rules bool) *Take {
	if a.telemetry() != frontdoor.TelemetrySend || class != TakeMiss && class != TakeWrong {
		return nil
	}
	st := a.missStore()
	changed := st.prune(now)
	a.saidLapsed(st)
	if class == TakeMiss && st.pendingTake(class) == nil && a.noteHits(st, now) {
		changed = true
	}
	t, took := st.take(class, budget, a.randID(), now, rules)
	if changed || took {
		if err := a.misses.save(a.dir); err != nil {
			// A take that is not on disk is not handed out: its records
			// would be lost with the process.
			a.logf("telemetry: %s not written, nothing is taken: %v", FileMisses, err)
			a.misses = nil
			return nil
		}
	}
	if t == nil {
		return nil
	}
	return &Take{ID: t.ID, Class: t.Class, Records: t.records()}
}

// ConfirmTake ends the take with that id (see TakeMisses).
func (a *Agent) ConfirmTake(id uint64) {
	if st := a.missStore(); st.confirm(id) {
		a.saveMisses()
	}
}

const (
	// hitsSettle is how long after a day ended its counts are read: a
	// front door writes its record once a minute, so by then the file has
	// what was counted in the day's last minute.
	hitsSettle = 5 * time.Minute
	// hitsRetry is how long the agent keeps asking for the counts of a day
	// when an automated update is in force and no front door's record gave
	// one. After it the day is closed with what there is.
	hitsRetry = time.Hour
	// hitsBack is how many ended days are counted in one pass, for a host
	// whose agent did not run for a day or two. The front doors keep the
	// counts of a pattern for that long.
	hitsBack = 3
)

// noteHits keeps the counts of each day that ended for the patterns the
// automated rules update in force brought (SPEC.md sections 6.11 and 11.6):
// one entry a pattern and day, with its count over all front doors and what
// the host does on its hits now (AutoRuleHits). A pattern that matched
// nothing has an entry too, with the count 0. A day is counted once, after
// it ended, and only a day the store saw from its start: the day the store
// begins on is not counted, so nothing from before the level left 0 is
// kept. The entries wait in the store like the day's other records, for
// "agent misses" and for a take. It reports whether the store changed.
func (a *Agent) noteHits(st *missStore, now time.Time) (changed bool) {
	now = now.UTC()
	if st.HitsDay == "" {
		st.HitsDay = missDate(now)
		return true
	}
	due := now.Add(-hitsSettle)
	last := missDate(due.AddDate(0, 0, -1))
	if st.HitsDay >= last {
		return false
	}
	for back := hitsBack - 1; back >= 0; back-- {
		day := missDate(due.AddDate(0, 0, -1-back))
		if day <= st.HitsDay {
			continue
		}
		hits := a.AutoRuleHits(day)
		if len(hits) == 0 && back == 0 {
			// With an update in force a front door's record names its
			// patterns. One that could not be read just now is read on a
			// later pass, for a while.
			start := time.Date(due.Year(), due.Month(), due.Day(), 0, 0, 0, 0, time.UTC).Add(hitsSettle)
			if _, ids := a.autoIDs(); ids != nil && now.Sub(start) < hitsRetry {
				return changed
			}
		}
		if len(hits) > pack.MaxAutoPatterns {
			hits = hits[:pack.MaxAutoPatterns]
		}
		var entries []*hitEntry
		kept := map[string]bool{}
		keep := func(e *hitEntry) {
			if st.check(e.record()) != nil || kept[e.Rule] {
				// Not a record this version makes, or a second one of a
				// rule for the day: dropped and counted.
				st.drop("")
				return
			}
			entries, kept[e.Rule] = append(entries, e), true
		}
		for _, h := range hits {
			keep(&hitEntry{Rule: h.Rule, State: h.State, Seen: batch.Seen(h.N), Wrong: batch.Seen(st.wrongOf(day, h.Rule))})
		}
		// Every other rule that matched in the day: the rules the project
		// published by their ids, the operator's own as one.
		rules := st.Rules[day]
		sort.Slice(rules, func(i, j int) bool { return rules[i].Rule < rules[j].Rule })
		for _, r := range rules {
			if r.N == 0 {
				continue
			}
			state := batch.StateObserve
			if r.Refused > 0 {
				state = batch.StateRefuse
			}
			keep(&hitEntry{Rule: r.Rule, State: state, Seen: batch.Seen(r.N), Wrong: batch.Seen(st.wrongOf(day, r.Rule))})
		}
		delete(st.Rules, day)
		if len(entries) > batch.RuleRecords {
			a.logf("telemetry: day %s has the records of %d rules, and %d are sure to fit in the %d batches a day they are given: those counted least wait for a later day, and one that has waited %d days is let go", day, len(entries), batch.RuleRecords, batch.RuleBatches, MissDays)
		}
		if len(entries) > 0 {
			if st.Hits == nil {
				st.Hits = map[string][]*hitEntry{}
			}
			st.Hits[day] = entries
		}
		st.HitsDay, changed = day, true
	}
	return changed
}

// fileWrongTaking is FileWrongOffered while the agent takes it.
const fileWrongTaking = FileWrongOffered + ".taking"

// takeWrongOffered takes the records "agent report -wrong" left, and loses
// none. The file is first renamed, so what is read is no longer written to
// by a later "agent report" (one that wrote while the file was renamed
// offers its record again, see MarkWrong). The renamed file is removed
// only after the store that holds its records is on disk: an agent that
// stops in between reads it again, and a record kept twice is one record.
// A record the day has no room for stays in the file for a later pass.
func (a *Agent) takeWrongOffered(st *missStore, now time.Time) (changed bool) {
	taking := filepath.Join(a.dir, fileWrongTaking)
	if _, err := os.Lstat(taking); err != nil {
		if err := os.Rename(filepath.Join(a.dir, FileWrongOffered), taking); err != nil {
			return false
		}
	}
	data, ok, err := frontdoor.ReadState(taking, maxWrongOffered)
	if err != nil || !ok {
		a.logf("telemetry: %s was not read and was dropped: %v", FileWrongOffered, err)
		os.Remove(taking)
		return false
	}
	var wait [][]byte
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var w wrongOffer
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if dec.Decode(&w) != nil {
			st.drop("")
			changed = true
			continue
		}
		switch st.addWrong(batch.Wrong(st.names.Rule(w.Rule), w.Where, w.Shape), now) {
		case wrongAdded:
			changed = true
			a.logf("telemetry: a refusal of rule %s was marked as wrong", cleanText(w.Rule))
		case wrongDropped:
			changed = true
			a.logf("telemetry: a refusal marked as wrong was not kept: it is not a record this version makes")
		case wrongFull:
			wait = append(wait, line)
		}
	}
	if changed {
		if err := st.save(a.dir); err != nil {
			// Not on disk: the file stays, and is read again.
			a.logf("telemetry: %s not written: %v", FileMisses, err)
			return true
		}
	}
	if len(wait) > 0 {
		if !a.wrongWaits {
			a.wrongWaits = true
			a.logf("telemetry: the day holds its most records: %d refusals marked as wrong wait for the next day", len(wait))
		}
		if len(wait) != bytes.Count(data, []byte("\n")) {
			if err := writeFile(taking, append(bytes.Join(wait, []byte("\n")), '\n'), 0o600); err != nil {
				a.logf("telemetry: %s not written: %v", fileWrongTaking, err)
			}
		}
		return changed
	}
	a.wrongWaits = false
	os.Remove(taking)
	return changed
}

// wrongOffer is one line of FileWrongOffered.
type wrongOffer struct {
	Rule  string `json:"rule"`
	Where string `json:"where"`
	Shape string `json:"shape"`
}

// rulesInForce returns how a message names what is in force in dir: the
// project's published rules update and nothing of the host's own pack
// (batch.PackName). "u0" when no update is in force or none can be read.
func rulesInForce(dir string) string {
	var rules uint64
	if u, err := RulesInForce(dir); err == nil && u != nil {
		rules = u.Sequence
	}
	return batch.PackName(rules)
}

// PrintMisses is "agent misses": the records of each day kept, as the plain
// text of the batches that would hold them: the misses, the refusals marked
// as wrong, and the day's counts of the patterns an automated rules update
// brought. A day whose records do not fit one batch is printed as several.
func PrintMisses(dir string, w io.Writer) error {
	st, err := loadMisses(dir)
	if err != nil {
		return err
	}
	days := make([]string, 0, len(st.Days)+len(st.Hits))
	for day := range st.Days {
		days = append(days, day)
	}
	for day := range st.Hits {
		if _, ok := st.Days[day]; !ok {
			days = append(days, day)
		}
	}
	sort.Strings(days)
	pack := rulesInForce(dir)
	// The misses and counts of a day that had begun when the 24 hours
	// before the first send began are kept and not sent (sending.go).
	stays := ""
	if sending, _ := loadSending(dir); !sending.Since.IsZero() {
		stays = missDate(sending.Since)
	}
	printed := false
	for _, day := range days {
		recs := st.records(day)
		if len(recs) == 0 {
			continue
		}
		printed = true
		fmt.Fprintf(w, "%s: %d records\n", day, len(recs))
		if day <= stays {
			fmt.Fprintf(w, "  (of this day only a refusal marked as wrong is sent: its misses and counts stay on this host, because the day had begun before the host was told it sends)\n")
		}
		for len(recs) > 0 {
			text, n, err := batchText(pack, recs, st.names)
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "%s\n", text)
			recs = recs[n:]
		}
	}
	if !printed {
		fmt.Fprintln(w, "no records are kept")
	}
	return nil
}

// batchText returns the plain text of the batch that holds as many of recs
// as fit, without the padding, and how many it holds.
func batchText(pack string, recs []batch.Record, names *batch.Published) (text []byte, n int, err error) {
	for n = len(recs); n > 0; n-- {
		b := &batch.Batch{Product: build.Stamp(), Pack: pack, Records: recs[:n], Names: names}
		text, err = b.Encode(shape.Product())
		if err == nil {
			return bytes.TrimRight(text, " "), n, nil
		}
		if !errors.Is(err, batch.ErrTooLarge) {
			return nil, 0, err
		}
	}
	return nil, 0, err
}

// Report is what "agent report" says of one refusal. Rule is the id of the
// pattern when the project published it, and "own" for a pattern of the
// operator's own pack: the report is made to be filed in public, and it
// names nothing of that pack.
type Report struct {
	Case    uint64
	Rule    string
	Where   string
	Product string
	// Pack is the published rules update in force, as a batch names it
	// ("u12", "u0" with none). It says nothing of the host's own pack.
	Pack string
	// Shape is the shape of the refused value, or "" when none was kept:
	// "telemetry" was 0 at the refusal, the request was a sign-in, or no
	// one value was refused by itself.
	Shape string
}

// ErrNoShape says a refusal has no shape to mark as wrong.
var ErrNoShape = errors.New("no shape of the refused value was kept for this case, so there is nothing to keep for a batch; the report above can still be filed")

// ReportCase reads what the directory holds of a refusal case.
func ReportCase(dir string, id uint64) (*Report, error) {
	st := &savedState{}
	if _, err := readJSON(filepath.Join(dir, FileCases), st); err != nil {
		return nil, err
	}
	for _, c := range st.Cases {
		if c.ID != id {
			continue
		}
		if c.Action != cases.Reject {
			return nil, fmt.Errorf("case %d is not a refused request (its action is %s)", id, c.Action)
		}
		r := &Report{Case: id, Rule: publishedIn(dir).Rule(c.Rule), Where: c.Extra.RefusedWhere, Product: build.Stamp(), Pack: rulesInForce(dir)}
		if c.Extra.Refused != "" {
			if misses, err := loadMisses(dir); err == nil {
				if kept, ok := misses.Refused[c.Extra.Refused]; ok && kept.Rule == c.Rule {
					r.Where, r.Shape = kept.Where, kept.Shape
				}
			}
		}
		return r, nil
	}
	return nil, fmt.Errorf("no case %d", id)
}

// Link is the address of a new issue in the public repository with the
// form filled in. Nothing opens it but the operator.
func (r *Report) Link() string {
	q := url.Values{}
	q.Set("template", IssueTemplate)
	q.Set("title", "Wrong refusal: "+r.Rule)
	q.Set("rule", r.Rule)
	q.Set("where", orDash(r.Where))
	q.Set("product", r.Product)
	q.Set("pack", r.Pack)
	q.Set("shape", orDash(r.Shape))
	return IssueURL + "?" + q.Encode()
}

// Print writes the report: the fields of the issue form, then the link.
func (r *Report) Print(w io.Writer) {
	fmt.Fprintf(w, "case: %d\n", r.Case)
	fmt.Fprintf(w, "rule: %s\n", r.Rule)
	fmt.Fprintf(w, "place: %s\n", orDash(r.Where))
	fmt.Fprintf(w, "product: %s\n", r.Product)
	fmt.Fprintf(w, "rules update: %s\n", r.Pack)
	if r.Shape != "" {
		fmt.Fprintf(w, "shape: %s\n", strconv.Quote(r.Shape))
	} else {
		fmt.Fprintln(w, "shape: - (none was kept: \"telemetry\" was 0 when the request was refused, the request was a sign-in, or no one value was refused by itself)")
	}
	fmt.Fprintf(w, "\nThe shape holds no part of the request but its punctuation and, where they stand in their place, keywords of the languages the rules are about.\nTo report the refusal as wrong, open:\n%s\n", r.Link())
}

// refusedRecord is the record a case of a refused request would leave when
// the operator marks the refusal as wrong: the rule, and the place and the
// shape the host kept of the refused value. There is none when nothing was
// kept, when it was marked before, when the setting is 0, or when the shape
// is not one this version makes.
func (a *Agent) refusedRecord(c cases.Case, x *extra) (batch.Record, bool) {
	return a.refusedRecordWith(c, x, a.telemetry() != frontdoor.TelemetryOff)
}

func (a *Agent) refusedRecordWith(c cases.Case, x *extra, telemetryOn bool) (batch.Record, bool) {
	if c.Action != cases.Reject || x.Refused == "" || x.Wrong || !telemetryOn {
		return batch.Record{}, false
	}
	kept, ok := a.missStore().Refused[x.Refused]
	if !ok || kept.Rule != c.Rule || kept.Shape == "" {
		return batch.Record{}, false
	}
	st := a.missStore()
	rec := batch.Wrong(st.names.Rule(c.Rule), kept.Where, kept.Shape)
	if st.check(rec) != nil {
		return batch.Record{}, false
	}
	return rec, true
}

// refusedWrongly is the operator's Refused wrongly on a case: what "agent
// report -wrong" does, from the chat. The record is kept with the day's
// records; the case and the rule stay as they are.
func (a *Agent) refusedWrongly(c cases.Case, now time.Time) error {
	x := a.extra(c.ID)
	rec, ok := a.refusedRecord(c, x)
	if !ok {
		return ErrNotPending
	}
	st := a.missStore()
	st.prune(now)
	a.saidLapsed(st)
	switch st.addWrong(rec, now) {
	case wrongFull:
		// Not kept and not marked: the tap can be made again.
		return errors.New("the day holds its most records; the refusal can be marked again tomorrow")
	case wrongAdded, wrongDropped:
		a.saveMisses()
	}
	x.Wrong = true
	a.logf("telemetry: the refusal of case %d (rule %s) was marked as wrong", c.ID, cleanText(c.Rule))
	return nil
}

// MarkWrong is "agent report -wrong": the record of the refusal is left for
// the running agent, which keeps it with the day's records.
func (r *Report) MarkWrong(dir string) error {
	if r.Shape == "" {
		return ErrNoShape
	}
	rec := batch.Wrong(r.Rule, r.Where, r.Shape)
	if err := rec.CheckNames(shape.Product(), publishedIn(dir)); err != nil {
		return err
	}
	line, err := json.Marshal(wrongOffer{Rule: r.Rule, Where: r.Where, Shape: r.Shape})
	if err != nil {
		return err
	}
	path := filepath.Join(dir, FileWrongOffered)
	if info, err := os.Lstat(path); err == nil && (!info.Mode().IsRegular() || info.Size()+int64(len(line)) >= maxWrongOffered) {
		return fmt.Errorf("%s is full or is not a file; the running agent takes it on its next pass", FileWrongOffered)
	}
	// The running agent takes the file by renaming it. A line written to a
	// file that was renamed meanwhile may have come after the agent read
	// it, so it is written again to the file of that name now; a record
	// offered twice is kept once.
	for try := 0; ; try++ {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return err
		}
		_, err = f.Write(append(line, '\n'))
		mine, serr := f.Stat()
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		if now, lerr := os.Lstat(path); serr == nil && lerr == nil && os.SameFile(mine, now) || try == 3 {
			return nil
		}
	}
}

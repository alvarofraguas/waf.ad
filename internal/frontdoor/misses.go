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
//     through a path (MissPath); the dense shapes of the requests forwarded
//     to that path in the passedFor before are kept.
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

	missSchema = 1
	// MaxMissFile bounds FileMisses.
	MaxMissFile = 256 << 10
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
	// maxMissSources bounds the table of sources that were refused.
	maxMissSources = 4096
	// passedFor is how long the dense shapes forwarded to a path are
	// remembered for the proven tier, maxPassedPaths the paths that have
	// such a memory and maxPassedShapes the shapes of one path.
	passedFor       = 5 * time.Minute
	maxPassedPaths  = 1024
	maxPassedShapes = 16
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
// source, the place and how often.
type MissRecord struct {
	Tier   string `json:"tier"`
	Family string `json:"family"`
	Where  string `json:"where"`
	Shape  string `json:"shape"`
	N      int    `json:"n"`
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
	Schema  int            `json:"schema"`
	Day     string         `json:"day"`
	Records []MissRecord   `json:"records,omitempty"`
	Refused []RefusedShape `json:"refused,omitempty"`
}

// MissFamily is the family of a rule: the part of its id before the first
// dot. ok is false for an id that gives none a record may hold.
func MissFamily(rule string) (family string, ok bool) {
	family, _, _ = strings.Cut(rule, ".")
	if family == "" || len(family) > 32 {
		return "", false
	}
	for i := 0; i < len(family); i++ {
		c := family[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return "", false
		}
	}
	return family, true
}

// familyOK reports whether family is one MissFamily gives.
func familyOK(family string) bool {
	got, ok := MissFamily(family)
	return ok && got == family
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
	where, shape string
	n            int
	at           time.Time
}

// passedPath is the dense shapes forwarded to one path, newest last, and
// how many of them were recorded as proven since window began.
type passedPath struct {
	shapes []passedShape
	window time.Time
	proven int
}

type missTableKey struct{ tier, family, where, shape string }

// misses is the tables of this file.
type misses struct {
	mu       sync.Mutex
	refusals map[missKey]*missRefusal
	passed   map[string]*passedPath
	day      string
	table    map[missTableKey]int
	order    []missTableKey
	refused  []RefusedShape
	dirty    bool
	// live is the number of entries in refusals, read without the lock.
	live atomic.Int64
	// computed counts the shapes computed, and dropped the records a cap
	// left out.
	computed, dropped atomic.Uint64
}

func newMisses() *misses {
	return &misses{refusals: map[missKey]*missRefusal{}, passed: map[string]*passedPath{}, table: map[missTableKey]int{}}
}

func missPath(path string) string {
	if len(path) > maxMissPath {
		path = path[:maxMissPath]
	}
	return path
}

// roll starts the table of a new day. The lock is held.
func (m *misses) roll(now time.Time) {
	if day := missDay(now); day != m.day {
		m.day, m.table, m.order, m.dirty = day, map[missTableKey]int{}, nil, m.dirty || len(m.order) > 0
	}
}

// add counts one record of the day. It reports false when the day holds its
// most and the record is not one of them. The lock is held.
func (m *misses) add(k missTableKey, n int, now time.Time) bool {
	m.roll(now)
	if _, ok := m.table[k]; !ok {
		if len(m.order) >= MissPerDay {
			m.dropped.Add(1)
			return false
		}
		m.order = append(m.order, k)
	}
	m.table[k] += n
	m.dirty = true
	return true
}

// noteRefusal remembers that a pattern rule of family refused src on path.
func (m *misses) noteRefusal(src netip.Addr, path, family string, now time.Time) {
	if !src.IsValid() {
		return
	}
	k := missKey{src, missPath(path)}
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.refusals[k]; r != nil {
		r.family, r.until = family, now.Add(missRefusalFor)
		return
	}
	if len(m.refusals) >= maxMissSources {
		for key, r := range m.refusals {
			if r.gone(now) {
				delete(m.refusals, key)
			}
		}
		if len(m.refusals) >= maxMissSources {
			// The table is full of live entries: this one is not kept.
			m.live.Store(int64(len(m.refusals)))
			return
		}
	}
	m.refusals[k] = &missRefusal{family: family, until: now.Add(missRefusalFor)}
	m.live.Store(int64(len(m.refusals)))
}

// shaped is one dense shape of a request.
type shaped struct{ where, shape string }

// shapes returns the dense shapes of the values of fields, each once. A
// field that holds a secret by its name or by a key around it, and the
// content of an uploaded file, are not looked at (fieldUnread).
func (m *misses) shapes(out []shaped, where string, fields []Field, up []int32, vocab vocabulary) []shaped {
	var buf [shapeMax]byte
	for i, f := range fields {
		if i >= maxMissFields {
			break
		}
		if len(f.Value) == 0 || fieldUnread(fields, up, i) {
			continue
		}
		m.computed.Add(1)
		sh, dense, _ := shapeOf(buf[:0], f.Value[:min(len(f.Value), maxMissValue)], vocab)
		if !dense || len(sh) == 0 {
			continue
		}
		s := shaped{where, string(sh)}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// forwarded looks at a request that was sent on to the web server: its
// dense shapes are remembered for the path, and recorded when its source
// was refused on that path a moment ago.
func (m *misses) forwarded(vocab vocabulary, src netip.Addr, path string, query, body []Field, up []int32, now time.Time) {
	if len(query) == 0 && len(body) == 0 {
		return
	}
	found := m.shapes(nil, "query", query, nil, vocab)
	found = m.shapes(found, "body", body, up, vocab)
	if len(found) == 0 {
		return
	}
	path = missPath(path)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.remember(path, found, now)
	if m.live.Load() == 0 || !src.IsValid() {
		return
	}
	r := m.refusals[missKey{src, path}]
	if r == nil || !now.Before(r.until) {
		return
	}
	if r.shapes == nil || !now.Before(r.window.Add(missWindow)) {
		r.window, r.shapes = now, map[string]bool{}
	}
	for _, s := range found {
		k := missTableKey{TierNear, r.family, s.where, s.shape}
		id := s.where + "\x00" + s.shape
		if !r.shapes[id] {
			if len(r.shapes) >= MissPerSourcePath {
				m.dropped.Add(1)
				continue
			}
			if !m.add(k, 1, now) {
				continue
			}
			r.shapes[id] = true
			continue
		}
		m.add(k, 1, now)
	}
}

// remember keeps the dense shapes of a forwarded request for its path. The
// lock is held.
func (m *misses) remember(path string, found []shaped, now time.Time) {
	path = strings.ToLower(path)
	p := m.passed[path]
	if p == nil {
		if len(m.passed) >= maxPassedPaths {
			for key, old := range m.passed {
				if old.expired(now) {
					delete(m.passed, key)
				}
			}
			if len(m.passed) >= maxPassedPaths {
				return
			}
		}
		p = &passedPath{}
		m.passed[path] = p
	}
	p.shapes = slices.DeleteFunc(p.shapes, func(s passedShape) bool { return now.Sub(s.at) >= passedFor })
next:
	for _, s := range found {
		for i := range p.shapes {
			if p.shapes[i].where == s.where && p.shapes[i].shape == s.shape {
				p.shapes[i].n++
				p.shapes[i].at = now
				continue next
			}
		}
		if len(p.shapes) >= maxPassedShapes {
			p.shapes = p.shapes[1:]
		}
		p.shapes = append(p.shapes, passedShape{s.where, s.shape, 1, now})
	}
}

func (p *passedPath) expired(now time.Time) bool {
	for _, s := range p.shapes {
		if now.Sub(s.at) < passedFor {
			return false
		}
	}
	return p.proven == 0 || !now.Before(p.window.Add(missWindow))
}

// prove records the shapes forwarded to the paths the template names in the
// passedFor before now as proven misses of family, and returns how many.
// A shape is recorded once: it leaves the memory.
func (m *misses) prove(family string, fix EdgeFix, now time.Time) int {
	set := newEdgeSet([]EdgeFix{fix})
	n := 0
	m.mu.Lock()
	defer m.mu.Unlock()
	for path, p := range m.passed {
		if !set.denied(candidatePaths(path)) {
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
			if m.add(missTableKey{TierProven, family, s.where, s.shape}, s.n, now) {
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

// keepRefused keeps the shape of a refused value and returns its id.
func (m *misses) keepRefused(rule, where, sh string) string {
	id := RefusedID(rule, where, sh)
	m.mu.Lock()
	defer m.mu.Unlock()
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

// sweep drops what expired. It runs with the clock, not with a request.
func (m *misses) sweep(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll(now)
	for k, r := range m.refusals {
		if r.gone(now) {
			delete(m.refusals, k)
		}
	}
	m.live.Store(int64(len(m.refusals)))
	for path, p := range m.passed {
		if p.expired(now) {
			delete(m.passed, path)
		}
	}
}

// clear empties every table: the level went to 0.
func (m *misses) clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	empty := len(m.order) == 0 && len(m.refused) == 0
	m.refusals, m.passed = map[missKey]*missRefusal{}, map[string]*passedPath{}
	m.table, m.order, m.refused = map[missTableKey]int{}, nil, nil
	m.live.Store(0)
	m.dirty = m.dirty || !empty
}

// file returns what FileMisses holds now, and whether it changed since the
// last call.
func (m *misses) file(now time.Time) (*MissFile, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll(now)
	changed := m.dirty
	m.dirty = false
	f := &MissFile{Schema: missSchema, Day: m.day, Refused: slices.Clone(m.refused)}
	for _, k := range m.order {
		f.Records = append(f.Records, MissRecord{k.tier, k.family, k.where, k.shape, m.table[k]})
	}
	return f, changed
}

// restore takes the file of an earlier run: the records when they are of
// today, so that the day's cap holds across a restart, and the refused
// shapes.
func (m *misses) restore(f *MissFile, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roll(now)
	if f.Day == m.day {
		for _, r := range f.Records {
			k := missTableKey{r.Tier, r.Family, r.Where, r.Shape}
			if _, ok := m.table[k]; !ok && len(m.order) < MissPerDay {
				m.order = append(m.order, k)
				m.table[k] = r.N
			}
		}
	}
	for _, r := range f.Refused {
		if len(m.refused) < maxRefusedShapes {
			m.refused = append(m.refused, r)
		}
	}
}

// check reports what is wrong with a miss file as a whole. A shape must be
// in the alphabet of a shape here; the agent then checks each record by
// itself with the vocabulary of the product (shape.Product) and drops and
// counts the one that fails, so one record does not cost the file.
func (f *MissFile) check() error {
	if f.Schema != missSchema {
		return fmt.Errorf("schema %d", f.Schema)
	}
	if _, err := time.Parse("2006-01-02", f.Day); err != nil {
		return errors.New("the day is not a date")
	}
	if len(f.Records) > MissPerDay || len(f.Refused) > maxRefusedShapes {
		return errors.New("more entries than a front door keeps")
	}
	for _, r := range f.Records {
		if r.Tier != TierNear && r.Tier != TierProven || !familyOK(r.Family) ||
			r.Where != "query" && r.Where != "body" || !shape.InAlphabet([]byte(r.Shape)) || r.N < 1 {
			return errors.New("a record is not one a front door writes")
		}
	}
	for _, r := range f.Refused {
		if r.ID != RefusedID(r.Rule, r.Where, r.Shape) || r.Rule == "" || len(r.Rule) > maxRecRule ||
			!slices.Contains([]string{"query", "body", "path", "header"}, r.Where) || !shape.InAlphabet([]byte(r.Shape)) {
			return errors.New("a refused shape is not one a front door writes")
		}
	}
	return nil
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
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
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
	// A path that takes credentials has no memory, so it gives no record.
	return s.misses.prove(family, fix, s.opt.Now()), nil
}

// saveMisses writes FileMisses when what it holds changed.
func (s *Server) saveMisses(now time.Time) error {
	if s.opt.StateDir == "" {
		return nil
	}
	f, changed := s.misses.file(now)
	if !changed {
		return nil
	}
	data, err := json.Marshal(f)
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
// name says it holds a secret.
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
			if neverShaped(h.Name) {
				continue
			}
			window, ok := matchWindow(h.Value, func(piece string) bool {
				head := tx.rt.matcher.Head()
				head.Header(h.Name, piece)
				return hasRule(head.Hits(), rule)
			})
			if ok {
				return of("header", window)
			}
		}
		return "", nil
	case "method", "host":
		return "", nil
	}
	in := func(where string, fields []Field, up []int32) (string, []byte) {
		for i, f := range fields {
			if i >= maxMissFields {
				break
			}
			if len(f.Value) == 0 || len(f.Value) > maxMissValue || fieldUnread(fields, up, i) {
				continue
			}
			if tx.rt.valueRefused(rule, where, f.Value) {
				return of(where, f.Value)
			}
		}
		return "", nil
	}
	if place != "body" {
		if where, sh = in("query", tx.query, nil); len(sh) > 0 {
			return where, sh
		}
	}
	if place != "query" && tx.body != nil {
		fields, up := tx.body()
		return in("body", fields, up)
	}
	return "", nil
}

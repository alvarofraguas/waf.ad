package frontdoor

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Session is what the front door saw when a login response set a session
// cookie (section 6.8). It holds keyed hashes only.
type Session struct {
	Hash        [32]byte
	Account     ident
	Captured    ident
	HasCaptured bool
	Source      netip.Addr
	Issued      int64
	LastSource  netip.Addr
	LastSeen    int64
	// legacy marks an entry read from a state file written when the front
	// door tracked one cookie and hashed its value alone.
	legacy bool
}

// maxSessionCookies bounds the cookie names a pack may list in
// session-cookie. A site served from one port often hosts several
// applications, each with its own session cookie.
const maxSessionCookies = 16

// Sessions is the fixed-size session table. "Has a session" means the
// hash of a named cookie and its value is in this table; a cookie the front
// door never saw issued is not a session. The cookie's name is part of the
// hash, so one application's session value under another application's
// cookie name is not a session.
type Sessions struct {
	mu    sync.Mutex
	key   []byte
	slots []Session
	used  []bool
	index map[[32]byte]int
	next  int
	// issued are the session cookie values the web server set, as keyed
	// hashes, the newest len(slots) of them. A login that sets no cookie
	// keeps one of these as its session, never a value only the client
	// ever sent.
	issued     [][32]byte
	issuedAt   map[[32]byte]bool
	issuedNext int
}

// NewSessions returns an empty table of the given size.
func NewSessions(key []byte, size int) *Sessions {
	return &Sessions{key: key, slots: make([]Session, size), used: make([]bool, size), index: map[[32]byte]int{},
		issued: make([][32]byte, size), issuedAt: map[[32]byte]bool{}}
}

func (t *Sessions) hash(name, cookie string) [32]byte {
	return keyed(t.key, "session-cookie", name, cookie)
}

// find returns the slot of a named cookie. An entry of an older state file
// is found by its value alone, for the pack's first cookie name only (the
// one cookie the front door read then), and is rehashed with the name. The
// caller holds the lock.
func (t *Sessions) find(name, cookie string, first bool) (int, bool) {
	h := t.hash(name, cookie)
	if i, ok := t.index[h]; ok {
		return i, true
	}
	if !first {
		return 0, false
	}
	old := keyed(t.key, "session", cookie)
	i, ok := t.index[old]
	if !ok || !t.slots[i].legacy {
		return 0, false
	}
	delete(t.index, old)
	t.slots[i].Hash, t.slots[i].legacy = h, false
	t.index[h] = i
	return i, true
}

func (t *Sessions) put(s Session) {
	if i, ok := t.index[s.Hash]; ok {
		t.slots[i] = s
		return
	}
	i := t.next
	t.next = (t.next + 1) % len(t.slots)
	if t.used[i] {
		delete(t.index, t.slots[i].Hash)
	}
	t.slots[i], t.used[i] = s, true
	t.index[s.Hash] = i
}

// Record stores the session a login response issued under the cookie name.
// When the table is full the oldest entry is replaced.
func (t *Sessions) Record(name, cookie, account, captured string, src netip.Addr, now time.Time) {
	if name == "" || cookie == "" {
		return
	}
	s := Session{
		Hash: t.hash(name, cookie), Account: accountIdent(t.key, account),
		Source: src, Issued: now.Unix(), LastSource: src, LastSeen: now.Unix(),
	}
	if captured != "" {
		s.Captured, s.HasCaptured = identOf(t.key, "captured", strings.ToLower(captured)), true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.put(s)
}

// Lookup returns the session for a named cookie the front door saw issued.
// first says the name is the pack's first session cookie (see find).
// NoteIssued records that the web server set the named session cookie to
// value.
func (t *Sessions) NoteIssued(name, value string) {
	if name == "" || value == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.noteIssued(keyed(t.key, "issued-cookie", name, value))
}

func (t *Sessions) noteIssued(h [32]byte) {
	if t.issuedAt[h] || len(t.issued) == 0 {
		return
	}
	old := t.issued[t.issuedNext]
	delete(t.issuedAt, old)
	t.issued[t.issuedNext], t.issuedAt[h] = h, true
	t.issuedNext = (t.issuedNext + 1) % len(t.issued)
}

// WasIssued reports whether the web server set the named session cookie to
// value, among the values it set most recently.
func (t *Sessions) WasIssued(name, value string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.issuedAt[keyed(t.key, "issued-cookie", name, value)]
}

func (t *Sessions) Lookup(name, cookie string, first bool) (Session, bool) {
	if name == "" || cookie == "" {
		return Session{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	i, ok := t.find(name, cookie, first)
	if !ok {
		return Session{}, false
	}
	return t.slots[i], true
}

// Seen notes that the session was used from src. It returns true when the
// last use was from another source inside the window: the same hash from a
// second source.
func (t *Sessions) Seen(name, cookie string, first bool, src netip.Addr, now time.Time, window time.Duration) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	i, ok := t.find(name, cookie, first)
	if !ok {
		return false
	}
	s := &t.slots[i]
	second := window > 0 && s.LastSource.IsValid() && sourceKey(s.LastSource) != sourceKey(src) &&
		now.Sub(time.Unix(s.LastSeen, 0)) < window
	s.LastSource, s.LastSeen = src, now.Unix()
	return second
}

// MatchesAccount reports whether value names the session's account.
func (t *Sessions) MatchesAccount(s Session, value string) bool {
	return s.Account == accountIdent(t.key, value)
}

// MatchesCaptured reports whether value is the one value captured at login.
func (t *Sessions) MatchesCaptured(s Session, value string) bool {
	return s.HasCaptured && s.Captured == identOf(t.key, "captured", strings.ToLower(value))
}

// Observe is observe mode (section 6.9). A new site, and a rule first seen
// in a later pack, does nothing but count for the observe period.
type Observe struct {
	mu        sync.Mutex
	siteStart time.Time
	rules     map[string]time.Time // first time this front door saw the rule
	counts    map[string]uint64
	// paths counts, per rule, the paths it would have refused: the
	// canonical path only, never a query or a body.
	paths map[string]map[string]uint64
	day   string
}

// The daily report is bounded: paths remembered per rule, rules and paths
// per rule reported.
const (
	maxObservePaths = 64
	observeTopRules = 16
	observeTopPaths = 3
)

func newObserve() *Observe {
	return &Observe{rules: map[string]time.Time{}, counts: map[string]uint64{}, paths: map[string]map[string]uint64{}}
}

// Sync notes the rules of the pack in force. The first pack starts the
// site's observe period; a rule that appears later starts its own.
func (o *Observe) Sync(cfg *Config, now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.siteStart.IsZero() {
		o.siteStart = now
	}
	for _, p := range cfg.Patterns {
		if _, ok := o.rules[p.ID]; !ok {
			o.rules[p.ID] = now
		}
	}
}

// Active reports whether the rule is still in observe mode.
func (o *Observe) Active(cfg *Config, rule string, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if cfg.Promoted[rule] {
		return false
	}
	first, ok := o.rules[rule]
	if !ok {
		// A rule of the front door itself is as old as the site.
		first = o.siteStart
	}
	if cfg.Promoted["site"] && !first.After(o.siteStart) {
		return false
	}
	return now.Sub(first) < cfg.ObservePeriod
}

// Count notes that a rule would have acted on a path. Once a rule has
// maxObservePaths paths, a further path is counted for the rule only.
func (o *Observe) Count(rule, path string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.counts[rule]++
	o.countPath(rule, path, 1)
}

func (o *Observe) countPath(rule, path string, n uint64) {
	if path == "" || len(path) > maxRecPath {
		return
	}
	m := o.paths[rule]
	if m == nil {
		m = map[string]uint64{}
		o.paths[rule] = m
	}
	if _, ok := m[path]; ok || len(m) < maxObservePaths {
		m[path] += n
	}
}

// Daily returns the counts of the day that ended, once, for the one daily
// case. It returns nil while the day is the same or nothing was counted.
func (o *Observe) Daily(now time.Time) (counts map[string]uint64, paths map[string]map[string]uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	day := now.UTC().Format("2006-01-02")
	if o.day == "" {
		o.day = day
	}
	if day == o.day || len(o.counts) == 0 {
		if len(o.counts) == 0 {
			o.day = day
		}
		return nil, nil
	}
	counts, paths = o.counts, o.paths
	o.counts, o.paths, o.day = map[string]uint64{}, map[string]map[string]uint64{}, day
	return counts, paths
}

// observeLine is one line of the daily report: a rule, how often it would
// have refused, and one of its most refused paths.
type observeLine struct {
	Rule  string
	Count uint64
	Path  string
	Hits  uint64
}

// observeLines orders the report: rules by count, then each rule's top
// paths by count. Ties are in name order so the report is the same each time.
func observeLines(counts map[string]uint64, paths map[string]map[string]uint64) []observeLine {
	top := func(m map[string]uint64, n int) []string {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if m[keys[i]] != m[keys[j]] {
				return m[keys[i]] > m[keys[j]]
			}
			return keys[i] < keys[j]
		})
		return keys[:min(n, len(keys))]
	}
	var out []observeLine
	for _, rule := range top(counts, observeTopRules) {
		for _, path := range top(paths[rule], observeTopPaths) {
			out = append(out, observeLine{Rule: rule, Count: counts[rule], Path: path, Hits: paths[rule][path]})
		}
	}
	return out
}

func countsDetail(counts map[string]uint64) (string, uint32) {
	ids := make([]string, 0, len(counts))
	for id := range counts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	var total uint64
	for _, id := range ids {
		total += counts[id]
		if b.Len() < maxRecDetail {
			b.WriteString(id + "=" + strconv.FormatUint(counts[id], 10) + " ")
		}
	}
	return strings.TrimSpace(b.String()), uint32(min(total, 1<<32-1))
}

// savedState is the front door's state file. It holds the table key and
// hashes; it holds no cookie, no account name, and no password.
type savedState struct {
	Schema    int                  `json:"schema"`
	Key       string               `json:"key"`
	SiteStart time.Time            `json:"site_start"`
	Rules     map[string]time.Time `json:"rules"`
	Counts    map[string]uint64    `json:"counts"`
	Day       string               `json:"day"`
	Sessions  []savedSession       `json:"sessions"`
	// Issued are the hashes of the session cookie values the web server
	// set (Sessions.NoteIssued).
	Issued []string         `json:"issued,omitempty"`
	Known  map[string]int64 `json:"known"`
	// Paths are the observe-mode path counts. Fixes are the operator's edge
	// fixes; each one is validated again when the file is read.
	Paths map[string]map[string]uint64 `json:"paths,omitempty"`
	Fixes []EdgeFix                    `json:"fixes,omitempty"`
}

type savedSession struct {
	Hash       string `json:"hash"`
	Account    string `json:"account"`
	Captured   string `json:"captured,omitempty"`
	Source     string `json:"source"`
	Issued     int64  `json:"issued"`
	LastSource string `json:"last_source"`
	LastSeen   int64  `json:"last_seen"`
	// Named is true when the hash covers the cookie's name. An entry
	// without it was written when one cookie was tracked.
	Named bool `json:"named,omitempty"`
}

const stateFile = "frontdoor-state.json"

func newKey() ([]byte, error) {
	key := make([]byte, 32)
	_, err := rand.Read(key)
	return key, err
}

// stateSchema is the schema number of the state file this program writes
// and the highest it reads. A file without the number is schema 1. A new
// field does not change it: a field this program does not know is ignored,
// so the program before an upgrade reads what the newer one wrote.
const stateSchema = 1

var errNewerState = errors.New("a newer front door wrote it")

// loadState reads the state file. A missing file is a new site. A field
// this program does not know is ignored.
func loadState(dir string) (*savedState, error) {
	if dir == "" {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st savedState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	if st.Schema > stateSchema {
		return nil, fmt.Errorf("%w (schema %d; this program reads up to %d)", errNewerState, st.Schema, stateSchema)
	}
	if key, err := hex.DecodeString(st.Key); err != nil || len(key) != 32 {
		return nil, errors.New("frontdoor: state file has no usable key")
	}
	return &st, nil
}

// openState is loadState for New. The state file is a cache (hashes of
// sessions and known sources, the observe-mode clock) and the operator's
// edge fixes; none of it may keep the front door out of the request path. A
// file that cannot be used is moved aside as NAME.corrupt-<time>
// (NAME.newer-<time> for a higher schema number) and the front door starts
// as a new site with a new key; note says so, for the caller to log once.
func openState(dir string, now time.Time) (st *savedState, note string) {
	st, err := loadState(dir)
	if err == nil {
		return st, ""
	}
	kind := "corrupt"
	if errors.Is(err, errNewerState) {
		kind = "newer"
	}
	path := filepath.Join(dir, stateFile)
	aside := path + "." + kind + "-" + now.UTC().Format("20060102T150405Z")
	moved := "it was moved aside as " + filepath.Base(aside)
	if merr := os.Rename(path, aside); merr != nil {
		moved = "it could not be moved aside (" + merr.Error() + ") and the next save replaces it"
	}
	return nil, fmt.Sprintf("state file %s not used: %v; %s. Starting as a new site with a new key: the sessions, known sources, observe-mode counts and edge fixes of that file are not in force", path, err, moved)
}

func identHex(s string) (id ident, ok bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(id) {
		return id, false
	}
	copy(id[:], b)
	return id, true
}

func (t *Sessions) restore(list []savedSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, e := range list {
		h, err := hex.DecodeString(e.Hash)
		acct, ok := identHex(e.Account)
		if err != nil || len(h) != 32 || !ok {
			continue
		}
		s := Session{Account: acct, Issued: e.Issued, LastSeen: e.LastSeen, legacy: !e.Named}
		copy(s.Hash[:], h)
		s.Source, _ = netip.ParseAddr(e.Source)
		s.LastSource, _ = netip.ParseAddr(e.LastSource)
		if c, ok := identHex(e.Captured); ok {
			s.Captured, s.HasCaptured = c, true
		}
		t.put(s)
	}
}

func (t *Sessions) restoreIssued(list []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, e := range list {
		var h [32]byte
		if b, err := hex.DecodeString(e); err == nil && len(b) == len(h) {
			copy(h[:], b)
			t.noteIssued(h)
		}
	}
}

func (t *Sessions) savedIssued() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	// Oldest first, so a restore keeps the same newest values.
	for k := 0; k < len(t.issued); k++ {
		h := t.issued[(t.issuedNext+k)%len(t.issued)]
		if t.issuedAt[h] {
			out = append(out, hex.EncodeToString(h[:]))
		}
	}
	return out
}

func (t *Sessions) saved() []savedSession {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]savedSession, 0, len(t.index))
	// Oldest first, so a restore replaces entries in the same order.
	for k := 0; k < len(t.slots); k++ {
		i := (t.next + k) % len(t.slots)
		if !t.used[i] {
			continue
		}
		s := t.slots[i]
		e := savedSession{
			Hash: hex.EncodeToString(s.Hash[:]), Account: hex.EncodeToString(s.Account[:]),
			Issued: s.Issued, LastSeen: s.LastSeen, Named: !s.legacy,
		}
		if s.Source.IsValid() {
			e.Source = s.Source.String()
		}
		if s.LastSource.IsValid() {
			e.LastSource = s.LastSource.String()
		}
		if s.HasCaptured {
			e.Captured = hex.EncodeToString(s.Captured[:])
		}
		out = append(out, e)
	}
	return out
}

// writeState replaces the state file atomically.
func writeState(dir string, st *savedState) error {
	st.Schema = stateSchema
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeStateBytes(dir, data)
}

// writeStateIfChanged writes the state file only when its serialized bytes
// differ from the last successful write, avoiding periodic fsyncs while idle.
func writeStateIfChanged(dir string, st *savedState, last *[32]byte, saved *bool) error {
	st.Schema = stateSchema
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if *saved && sum == *last {
		return nil
	}
	if err := writeStateBytes(dir, data); err != nil {
		return err
	}
	*last, *saved = sum, true
	return nil
}

func writeStateBytes(dir string, data []byte) error {
	tmp, err := os.CreateTemp(dir, stateFile+".*")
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
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, stateFile))
}

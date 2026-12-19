package pack

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	cases "web-edge-agent/internal/case"
)

// Rule ids of the cases the store opens.
const (
	RuleExpired = "pack.expired"
	RuleNewKey  = "pack.new-signing-key"
)

// Store keeps the last pack that verified. A refused pack never changes it.
type Store struct {
	mu   sync.Mutex
	host string
	path string
	keys *Keyring
	book *cases.Book
	cur  *Pack
	raw  []byte
}

// state is the agent's saved pack state: the keyring and the pack in force,
// exactly as it was received.
type state struct {
	// Schema is the schema number of the file. A file without it is schema
	// 1, and it is not written while it is 1: the release before this one
	// reads the file strictly. A new field does not change the number.
	Schema int      `json:"schema,omitempty"`
	Keys   keyState `json:"keys"`
	Pack   []byte   `json:"pack,omitempty"`
}

// stateSchema is the highest schema number of the state file this program
// reads.
const stateSchema = 1

// decodeState decodes exactly one JSON value of the state file. A field
// this program does not know is ignored, so the program an upgrade put back
// reads what the newer one wrote. What the file holds is still checked in
// full: every key must parse and the saved pack must verify.
func decodeState(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// NewStore returns the store for one host. path is the state file; an empty
// path keeps state in memory only. When the state file exists it is the
// authority and the installer keys are ignored, so a key an operator retired
// does not come back after a restart.
func NewStore(host, path string, book *cases.Book, installer ...ed25519.PublicKey) (*Store, error) {
	if host == "" || book == nil {
		return nil, errors.New("pack: store needs a host name and a case book")
	}
	s := &Store{host: host, path: path, book: book}
	if path != "" {
		data, err := os.ReadFile(path)
		switch {
		case err == nil:
			return s, s.load(data)
		case !errors.Is(err, os.ErrNotExist):
			return nil, err
		}
	}
	keys, err := NewKeyring(installer...)
	if err != nil {
		return nil, err
	}
	s.keys = keys
	return s, nil
}

func (s *Store) load(data []byte) error {
	var st state
	if err := decodeState(data, &st); err != nil {
		return fmt.Errorf("pack: state file %s: %v", s.path, err)
	}
	if st.Schema > stateSchema {
		return fmt.Errorf("pack: state file %s was written by a newer program (schema %d; this program reads up to %d): install that program again", s.path, st.Schema, stateSchema)
	}
	keys, err := loadKeyring(st.Keys)
	if err != nil {
		return fmt.Errorf("pack: state file %s: %w", s.path, err)
	}
	s.keys = keys
	if len(st.Pack) == 0 {
		return nil
	}
	// The pack in force stays in force after its key is retired; a retired
	// key only stops new packs.
	p, err := open(st.Pack, keys, s.host, true)
	if err != nil {
		return fmt.Errorf("pack: state file %s: saved pack: %w", s.path, err)
	}
	s.cur, s.raw = p, st.Pack
	return nil
}

// MergeState merges the pack state of a backup into the pack state a host
// holds now, for "agent restore". A backup is older than what it restores
// onto, so it must not undo what the operator did since:
//
//   - a key retired in either stays retired, and is not accepted or waiting;
//   - a key accepted in either stays accepted;
//   - the rule threshold is the higher of the two;
//   - the pack in force is the one with the higher sequence number, so the
//     sequence floor never goes down; on a tie the host's own stays.
//
// Both files are checked in full, as a store for host would load them.
// keptCurrent is true when the pack in force is the host's own and not the
// backup's, and sequence is the number of the pack in force after the merge
// (0 for none).
func MergeState(current, backup []byte, host string) (merged []byte, keptCurrent bool, sequence uint64, err error) {
	var cur, old state
	if err := decodeState(current, &cur); err != nil {
		return nil, false, 0, fmt.Errorf("pack: the host's state file: %v", err)
	}
	if err := decodeState(backup, &old); err != nil {
		return nil, false, 0, fmt.Errorf("pack: the backup's state file: %v", err)
	}
	if cur.Schema > stateSchema || old.Schema > stateSchema {
		return nil, false, 0, fmt.Errorf("pack: a state file was written by a newer program (schema %d/%d; this program reads up to %d)", cur.Schema, old.Schema, stateSchema)
	}
	curKeys, err := loadKeyring(cur.Keys)
	if err != nil {
		return nil, false, 0, fmt.Errorf("pack: the host's state file: %w", err)
	}
	oldKeys, err := loadKeyring(old.Keys)
	if err != nil {
		return nil, false, 0, fmt.Errorf("pack: the backup's state file: %w", err)
	}
	keys, _ := NewKeyring()
	keys.threshold = max(curKeys.threshold, oldKeys.threshold)
	for _, k := range []*Keyring{curKeys, oldKeys} {
		for id := range k.retired {
			keys.retired[id] = true
		}
	}
	for _, k := range []*Keyring{curKeys, oldKeys} {
		for id, pub := range k.accepted {
			if !keys.retired[id] {
				keys.accepted[id] = pub
			}
		}
	}
	for _, k := range []*Keyring{curKeys, oldKeys} {
		for _, id := range sortedIDs(k.pending) {
			if _, ok := keys.accepted[id]; !ok && !keys.retired[id] && len(keys.pending) < maxPending {
				keys.pending[id] = k.pending[id]
			}
		}
	}
	curPack, err := savedPack(cur.Pack, curKeys, host)
	if err != nil {
		return nil, false, 0, fmt.Errorf("pack: the host's state file: saved pack: %w", err)
	}
	oldPack, err := savedPack(old.Pack, oldKeys, host)
	if err != nil {
		return nil, false, 0, fmt.Errorf("pack: the backup's state file: saved pack: %w", err)
	}
	raw, keptCurrent := old.Pack, false
	switch {
	case curPack == nil && oldPack == nil:
		raw = nil
	case oldPack == nil || curPack != nil && curPack.Sequence >= oldPack.Sequence:
		raw, keptCurrent, sequence = cur.Pack, true, curPack.Sequence
	default:
		sequence = oldPack.Sequence
	}
	if raw != nil {
		// The pack kept must still load under the merged keyring.
		if _, err := savedPack(raw, keys, host); err != nil {
			return nil, false, 0, fmt.Errorf("pack: the merged state: saved pack: %w", err)
		}
	}
	merged, err = json.Marshal(state{Keys: keys.save(), Pack: raw})
	return merged, keptCurrent, sequence, err
}

// savedPack opens the pack a state file holds, as the pack in force. A state
// file with no pack gives nil.
func savedPack(raw []byte, keys *Keyring, host string) (*Pack, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	return open(raw, keys, host, true)
}

// persist writes the state file atomically. Callers hold s.mu.
func (s *Store) persist(raw []byte) error {
	if s.path == "" {
		return nil
	}
	data, err := json.Marshal(state{Keys: s.keys.save(), Pack: raw})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), filepath.Base(s.path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

// Apply offers a pack to the store. The pack takes force only if it verifies
// and its sequence number is higher than the one in force. On any error the
// previous pack stays in force, unchanged.
//
// A pack signed by a new key is refused and opens one needs_help case for
// that key. A pack that is already expired when it arrives still takes force,
// because refusing it could leave a host with an older pack or with none; it
// opens the same needs_help case an expiry in force does.
func (s *Store) Apply(raw []byte, now time.Time) (*Pack, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := Open(raw, s.keys, s.host)
	if err != nil {
		var unknown *UnknownKeyError
		if errors.As(err, &unknown) && s.keys.notePending(unknown.Key) {
			id := KeyID(unknown.Key)
			s.book.OpenOnce(cases.Spec{
				Key: "pack-key:" + id, Rule: RuleNewKey, Action: cases.AlertOnly, State: cases.NeedsHelp,
				Reason: "a pack arrived signed by new key " + id + "; it was refused and waits for an operator",
			}, now)
			s.persist(s.raw)
		}
		return nil, err
	}
	if s.cur != nil && p.Sequence <= s.cur.Sequence {
		return nil, fmt.Errorf("%w: offered %d, in force %d", ErrSequence, p.Sequence, s.cur.Sequence)
	}
	if err := s.persist(raw); err != nil {
		return nil, fmt.Errorf("pack: could not save the pack, the previous pack stays in force: %w", err)
	}
	s.cur, s.raw = p, append([]byte(nil), raw...)
	s.checkExpiry(now)
	return s.current(), nil
}

// Current returns a copy of the pack in force, or nil when there is none.
func (s *Store) Current() *Pack {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current()
}

// Sequence returns the sequence number of the pack in force, or 0 when there
// is none, without copying the pack.
func (s *Store) Sequence() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return 0
	}
	return s.cur.Sequence
}

func (s *Store) current() *Pack {
	if s.cur == nil {
		return nil
	}
	// Deep-copy s.cur so the caller's copy shares no maps or slices with
	// the pack in force, without re-decoding JSON or re-verifying Ed25519
	// signatures on every read.
	return clonePack(s.cur)
}

func cloneStringSliceMap(m map[string][]string) map[string][]string {
	if m == nil {
		return nil
	}
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = slices.Clone(v)
	}
	return out
}

func clonePack(p *Pack) *Pack {
	cp := *p
	cp.RuleSigners = slices.Clone(p.RuleSigners)
	if p.Rule.Patterns != nil {
		total := 0
		for _, pat := range p.Rule.Patterns {
			total += len(pat.Match)
		}
		var buf []byte
		if total > 0 {
			buf = make([]byte, 0, total)
		}
		pats := make([]Pattern, len(p.Rule.Patterns))
		for i, pat := range p.Rule.Patterns {
			if pat.Match != nil {
				if len(pat.Match) == 0 {
					pat.Match = []byte{}
				} else {
					start := len(buf)
					buf = append(buf, pat.Match...)
					pat.Match = buf[start:len(buf):len(buf)]
				}
			}
			pats[i] = pat
		}
		cp.Rule.Patterns = pats
	}
	if p.Rule.Profiles != nil {
		profs := make([]Profile, len(p.Rule.Profiles))
		for i, prof := range p.Rule.Profiles {
			prof.WritableDirs = slices.Clone(prof.WritableDirs)
			profs[i] = prof
		}
		cp.Rule.Profiles = profs
	}
	cp.Rule.Snapshot = slices.Clone(p.Rule.Snapshot)

	cp.Site.Arming = maps.Clone(p.Site.Arming)
	cp.Site.Releases = slices.Clone(p.Site.Releases)
	cp.Site.Thresholds = maps.Clone(p.Site.Thresholds)
	cp.Site.Allowlists = cloneStringSliceMap(p.Site.Allowlists)
	cp.Site.TrustedHops = slices.Clone(p.Site.TrustedHops)
	cp.Site.TrustedNetworks = slices.Clone(p.Site.TrustedNetworks)
	cp.Site.PathMarks = cloneStringSliceMap(p.Site.PathMarks)
	cp.Site.Bindings = maps.Clone(p.Site.Bindings)
	cp.Site.UnitMap = cloneStringSliceMap(p.Site.UnitMap)
	cp.Site.FileHashes = maps.Clone(p.Site.FileHashes)
	return &cp
}

// CheckExpiry is the scheduled check "the pack in force has expired". The
// pack keeps enforcing either way. The first time the check finds the pack
// expired it opens one needs_help case; later checks open nothing. It reports
// whether the pack in force is expired.
func (s *Store) CheckExpiry(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkExpiry(now)
}

func (s *Store) checkExpiry(now time.Time) bool {
	if s.cur == nil || !s.cur.Expired(now) {
		return false
	}
	s.book.OpenOnce(cases.Spec{
		Key: fmt.Sprintf("pack-expired:%d", s.cur.Sequence), Rule: RuleExpired,
		Action: cases.AlertOnly, State: cases.NeedsHelp,
		Reason: fmt.Sprintf("pack %d expired on %s and is still enforcing; sign a new pack",
			s.cur.Sequence, s.cur.Expires.UTC().Format(time.RFC3339)),
	}, now)
	return true
}

// Keys returns the store's keyring for reading. Use AcceptKey and RetireKey
// to change it, so the change is saved.
func (s *Store) Keys() *Keyring { return s.keys }

// AcceptKey accepts a waiting signing key for an authenticated operator
// button and resolves that key's needs_help case. The pack that introduced
// the key is not applied; the center offers it again.
func (s *Store) AcceptKey(id string, now time.Time) error {
	return s.keyButton(id, now, s.keys.Accept)
}

// RetireKey retires a signing key for an authenticated operator button. The
// pack in force keeps enforcing; new packs from that key are refused.
func (s *Store) RetireKey(id string, now time.Time) error {
	return s.keyButton(id, now, s.keys.Retire)
}

// SetRuleThreshold sets, for an authenticated operator button, how many
// different accepted keys must sign both parts of a new pack, and saves
// it. The pack in force keeps enforcing whatever the number; the next pack
// must meet it.
func (s *Store) SetRuleThreshold(n int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.keys.RuleThreshold()
	if err := s.keys.SetRuleThreshold(n); err != nil {
		return err
	}
	if err := s.persist(s.raw); err != nil {
		s.keys.SetRuleThreshold(old)
		return err
	}
	return nil
}

// RequireSignatures sets the threshold to the number the host's own
// configuration names and saves it when it changed. A number above the
// count of accepted keys is taken: no new pack takes force until enough
// keys are accepted, and the pack in force keeps enforcing. It reports how
// many keys are accepted, so the caller can say why packs are refused.
func (s *Store) RequireSignatures(n int) (accepted int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.keys.RuleThreshold()
	accepted, err = s.keys.requireSignatures(n)
	if err != nil || old == n {
		return accepted, err
	}
	if err := s.persist(s.raw); err != nil {
		s.keys.requireSignatures(old)
		return accepted, err
	}
	return accepted, nil
}

func (s *Store) keyButton(id string, now time.Time, act func(string) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := act(id); err != nil {
		return err
	}
	if c, ok := s.book.ByKey("pack-key:" + id); ok && c.State == cases.NeedsHelp {
		s.book.Move(c.ID, cases.Resolved, cases.CauseOperatorActed, now)
	}
	return s.persist(s.raw)
}

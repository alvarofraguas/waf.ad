package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// Rules updates (SPEC.md section 11.6). The project publishes a list of
// patterns it signed. The agent asks the notifier for the published file
// once a day, verifies it with the rules key installed beside it, and hands
// it to each front door, which lays the patterns over those of the pack in
// force. A pattern an update brings acts at once.
//
// An update carries patterns and nothing else. What a host does about a
// pattern, every threshold and every allowlist stay in the operator's pack.
// The rules key signs updates only: it is not an operator key and no pack
// verifies with it.
//
// A host with no rules key takes no update. "rule-updates" 0, in the pack or
// as a host setting, turns the updates off.
const (
	// FileRulesKey is the public key rules updates are verified with, in
	// the agent's directory: PEM, as "packsign keygen" writes it.
	FileRulesKey = "rules.pub"
	// FileRulesUpdate is the update in force, as it was published.
	FileRulesUpdate = "rules.update"
	// FileRulesOffered is an update "agent rules" left for the running
	// agent to take, for a host whose notifier reaches no network.
	FileRulesOffered = "rules.offered"
	// ThresholdRuleUpdates: 1 (the default) takes updates, 0 does not.
	ThresholdRuleUpdates = "rule-updates"
	// RuleRulesUpdate is the rule of the case an update opens.
	RuleRulesUpdate = "rules.update"

	// FileAutoRulesKey is the automation key: the public key automated
	// rules updates are verified with. It is optional, and a host without
	// it takes no automated update. FileAutoRulesUpdate is the automated
	// update in force and FileAutoRulesOffered one left by "agent rules".
	FileAutoRulesKey     = "rules-auto.pub"
	FileAutoRulesUpdate  = "rules-auto.update"
	FileAutoRulesOffered = "rules-auto.offered"

	// rulesEvery is the time between two questions, rulesRetry the wait
	// after one that was not answered, and rulesWait how long an answer is
	// waited for.
	rulesEvery = 24 * time.Hour
	rulesRetry = time.Hour
	rulesWait  = 10 * time.Minute
)

// rulesState is what the agent keeps about rules updates.
type rulesState struct {
	// Sequence is the update in force, or 0.
	Sequence uint64 `json:"sequence,omitempty"`
	// AskID is the question in flight and AskAt when it was asked.
	AskID uint64    `json:"ask_id,omitempty"`
	AskAt time.Time `json:"ask_at,omitzero"`
	// AnsweredAt is when the published file was last read, and FailedAt
	// when a question was last given up.
	AnsweredAt time.Time `json:"answered_at,omitzero"`
	FailedAt   time.Time `json:"failed_at,omitzero"`
	// Refused is the hash of the last file that was refused, so one bad
	// file opens one case.
	Refused string `json:"refused,omitempty"`
	// Key names the key the sequence was counted with (keyIdentity), and
	// TookAt is when the update in force was taken, by this host's clock.
	// Seen is, per key this host had, the highest sequence it took from
	// it; the key used last is last. All three are kept for the automated
	// update only (rulesauto.go).
	Key    string    `json:"key,omitempty"`
	TookAt time.Time `json:"took_at,omitzero"`
	Seen   []keySeen `json:"seen,omitempty"`
	// Silent is true after a question for the automated update that got
	// no answer at all: a notifier of an earlier version does not know the
	// question and says nothing. It is then asked once a day.
	Silent bool `json:"silent,omitempty"`
}

// keySeen is the highest sequence taken from one key.
type keySeen struct {
	Key      string `json:"key"`
	Sequence uint64 `json:"sequence"`
}

// maxKeysSeen is how many keys are remembered.
const maxKeysSeen = 16

// keyIdentity names the keys of a key file by what they are, not by how
// the file is written: a line break more or less changes nothing.
func keyIdentity(keys []ed25519.PublicKey) string {
	all := make([]string, 0, len(keys))
	for _, k := range keys {
		all = append(all, hex.EncodeToString(k))
	}
	sort.Strings(all)
	sum := sha256.Sum256([]byte(strings.Join(all, "\n")))
	return hex.EncodeToString(sum[:])
}

// seen returns the highest sequence taken from key.
func (st *rulesState) seen(key string) uint64 {
	for _, k := range st.Seen {
		if k.Key == key {
			return k.Sequence
		}
	}
	return 0
}

// note keeps the highest sequence taken from key. It reports a change.
func (st *rulesState) note(key string, seq uint64) bool {
	for i, k := range st.Seen {
		if k.Key != key {
			continue
		}
		if seq <= k.Sequence && i == len(st.Seen)-1 {
			return false
		}
		k.Sequence = max(k.Sequence, seq)
		st.Seen = append(append(st.Seen[:i:i], st.Seen[i+1:]...), k)
		return true
	}
	st.Seen = append(st.Seen, keySeen{key, seq})
	if len(st.Seen) > maxKeysSeen {
		st.Seen = append([]keySeen(nil), st.Seen[len(st.Seen)-maxKeysSeen:]...)
	}
	return true
}

// The bound of an answer is the bound of the file format.
var _ = [1]struct{}{}[pack.MaxRulesSize-wire.MaxRules]

// rulesLane is one of the two kinds of rules update. They share the daily
// question, the offered file and the hand-over to the front doors; each has
// its own key, its own file and its own sequence.
type rulesLane struct {
	// auto is true for the automated update.
	auto                 bool
	key, update, offered string
	// doorKey and doorUpdate are the names in a front door's state
	// directory.
	doorKey, doorUpdate string
	st                  *rulesState
	placed              *bool
}

func (a *Agent) rulesLanes() [2]rulesLane {
	return [2]rulesLane{
		{key: FileRulesKey, update: FileRulesUpdate, offered: FileRulesOffered,
			doorKey: frontdoor.FileRulesKey, doorUpdate: frontdoor.FileRules, st: &a.st.Rules, placed: &a.rulesPlaced},
		{auto: true, key: FileAutoRulesKey, update: FileAutoRulesUpdate, offered: FileAutoRulesOffered,
			doorKey: frontdoor.FileAutoRulesKey, doorUpdate: frontdoor.FileAutoRules, st: &a.st.RulesAuto, placed: &a.autoRulesPlaced},
	}
}

// sequenceOf verifies an update of the lane and returns its sequence.
func (l rulesLane) sequenceOf(raw []byte, keys []ed25519.PublicKey) (uint64, error) {
	if l.auto {
		u, err := pack.OpenAutoRules(raw, keys...)
		if err != nil {
			return 0, err
		}
		return u.Sequence, nil
	}
	u, err := pack.OpenRules(raw, keys...)
	if err != nil {
		return 0, err
	}
	return u.Sequence, nil
}

func (a *Agent) ruleUpdatesOn() bool {
	p := a.store.Current()
	return p != nil && a.setting(p, ThresholdRuleUpdates, 1) != 0
}

// pollRules places the updates in force where the front doors read them,
// takes an offered file, and asks for the published ones when it is time.
// "rule-updates" 0 turns both kinds off.
func (a *Agent) pollRules(ctx context.Context, now time.Time) {
	a.tendAutoRules(ctx, now)
	if !a.ruleUpdatesOn() {
		return
	}
	for _, l := range a.rulesLanes() {
		a.pollRulesLane(ctx, l, now)
	}
}

type cachedRuleKeys struct {
	stamp string
	keys  []ed25519.PublicKey
	err   error
}

func (a *Agent) readKeyFileCached(path string) ([]ed25519.PublicKey, error) {
	stamp, stable := stableFileStamp(path)
	if stable && a.ruleKeyCache != nil {
		if c, ok := a.ruleKeyCache[path]; ok && c.stamp == stamp {
			return c.keys, c.err
		}
	}
	keys, err := readKeyFile(path)
	if stable {
		if a.ruleKeyCache == nil {
			a.ruleKeyCache = map[string]cachedRuleKeys{}
		}
		a.ruleKeyCache[path] = cachedRuleKeys{stamp: stamp, keys: keys, err: err}
	}
	return keys, err
}

func (a *Agent) pollRulesLane(ctx context.Context, l rulesLane, now time.Time) {
	keys, err := a.readKeyFileCached(filepath.Join(a.dir, l.key))
	if err != nil || len(keys) == 0 {
		return
	}
	if !*l.placed {
		*l.placed = true
		if raw, err := os.ReadFile(filepath.Join(a.dir, l.update)); err == nil {
			if seq, err := l.sequenceOf(raw, keys); err == nil {
				l.st.Sequence = max(l.st.Sequence, seq)
				a.placeRules(ctx, l, raw)
			}
		}
	}
	offered := filepath.Join(a.dir, l.offered)
	if raw, err := os.ReadFile(offered); err == nil {
		os.Remove(offered)
		a.takeLane(ctx, l, raw, "a file offered on the host", now)
	}
	st := l.st
	if st.AskID != 0 {
		if now.Sub(st.AskAt) < rulesWait && !now.Before(st.AskAt) {
			return
		}
		st.AskID, st.FailedAt, a.dirty = 0, now, true
		if l.auto {
			// No answer is what a notifier of an earlier version gives
			// this question: it does not know it and drops the line.
			st.Silent = true
			a.logf("automated rules update: the question got no answer. A notifier of an earlier version does not know it; it is asked again in a day")
		}
	}
	due := st.AnsweredAt.IsZero() || now.Before(st.AnsweredAt) || now.Sub(st.AnsweredAt) >= rulesEvery
	retry := rulesRetry
	if st.Silent {
		retry = rulesEvery
	}
	if !st.FailedAt.IsZero() && st.FailedAt.After(st.AnsweredAt) && !now.Before(st.FailedAt) && now.Sub(st.FailedAt) < retry {
		due = false
	}
	if !due || a.link == nil || !a.greeted {
		return
	}
	id := a.nextRequest()
	line, err := wire.EncodeRulesGet(id, st.Sequence, l.auto)
	if err != nil {
		return
	}
	if _, err := a.link.Write(line); err != nil {
		return
	}
	st.AskID, st.AskAt, a.dirty = id, now, true
}

func (a *Agent) takeLane(ctx context.Context, l rulesLane, raw []byte, from string, now time.Time) {
	if l.auto {
		a.takeAutoRules(ctx, raw, from, now)
		return
	}
	a.takeRules(ctx, raw, from, now)
}

// handleRulesGot takes the notifier's answer to the agent's own question.
func (a *Agent) handleRulesGot(ctx context.Context, m wire.RulesGot, now time.Time) {
	lanes := a.rulesLanes()
	l := lanes[0]
	if m.ID != 0 && lanes[1].st.AskID == m.ID {
		l = lanes[1]
	}
	st := l.st
	if st.AskID == 0 || st.AskID != m.ID {
		a.Dropped++
		return
	}
	st.AskID, st.Silent, a.dirty = 0, false, true
	if !m.Read || !a.ruleUpdatesOn() {
		st.FailedAt = now
		return
	}
	raw, err := m.Bytes()
	if err != nil {
		st.FailedAt = now
		return
	}
	st.AnsweredAt = now
	a.takeLane(ctx, l, raw, "the published file", now)
}

// takeRules verifies an update and puts it in force. A file that is not
// newer than the update in force changes nothing and says nothing. A file
// that does not verify, or that a front door of this build could not load,
// is refused in one case and changes nothing.
func (a *Agent) takeRules(ctx context.Context, raw []byte, from string, now time.Time) {
	st := &a.st.Rules
	refuse := func(why string) {
		sum := sumOf(raw)
		if st.Refused == sum {
			return
		}
		st.Refused, a.dirty = sum, true
		a.logf("rules update: %s was refused: %s", from, why)
		a.book.OpenOnce(cases.Spec{Key: hashKey(RuleRulesUpdate, "refused\x00"+sum), Rule: RuleRulesUpdate,
			Action: cases.AlertOnly, State: cases.Open,
			Reason: "A rules update (" + from + ") was refused and nothing was changed: " + cleanText(why) + ". The rules in force stay in force."}, now)
	}
	keys, err := readKeyFile(filepath.Join(a.dir, FileRulesKey))
	if err != nil || len(keys) == 0 {
		return
	}
	u, err := pack.OpenRules(raw, keys...)
	if err != nil {
		refuse(err.Error())
		return
	}
	if u.Sequence <= st.Sequence {
		if u.Sequence < st.Sequence {
			refuse(fmt.Sprintf("it is update %d and update %d is in force", u.Sequence, st.Sequence))
		}
		return
	}
	p := a.store.Current()
	var fresh []string
	if p != nil {
		with, _ := pack.WithRules(p, u)
		if _, err := frontdoor.FromPack(with); err != nil {
			refuse("the front door of this build cannot load it over the pack in force (" + err.Error() + ")")
			return
		}
		fresh = pack.NewRules(p, u)
	}
	if err := writeFile(filepath.Join(a.dir, FileRulesUpdate), raw, 0o600); err != nil {
		a.logf("rules update %d: not kept: %v", u.Sequence, err)
		return
	}
	st.Sequence, st.Refused, a.dirty = u.Sequence, "", true
	failed := a.placeRules(ctx, a.rulesLanes()[0], raw)
	sort.Strings(fresh)
	detail := fmt.Sprintf("%d patterns, %d of them not in this host's pack", len(u.Patterns), len(fresh))
	if len(fresh) > 0 {
		shown := fresh
		if len(shown) > 12 {
			shown = shown[:12]
		}
		detail += " (" + strings.Join(shown, ", ")
		if len(fresh) > len(shown) {
			detail += fmt.Sprintf(" and %d more", len(fresh)-len(shown))
		}
		detail += ")"
	}
	reason := fmt.Sprintf("Rules update %d of %s took force from %s: %s. A pattern the update brings acts at once.",
		u.Sequence, u.Issued.UTC().Format("2006-01-02"), from, detail)
	if len(failed) > 0 {
		reason += " It could not be handed to the front door of " + strings.Join(failed, ", ") + "; the agent hands it over again when it starts."
	}
	a.logf("rules update %d: in force, %s", u.Sequence, detail)
	if c, created, err := a.book.OpenOnce(cases.Spec{Key: hashKey(RuleRulesUpdate, fmt.Sprintf("applied\x00%d", u.Sequence)), Rule: RuleRulesUpdate,
		Action: cases.AlertOnly, State: cases.Open, Reason: reason}, now); err == nil && created {
		a.extra(c.ID).Detail = detail
	}
}

// placeRules writes the update and the rules key where each front door
// reads them, and tells the front door to read again. It returns the sites
// whose front door could not be handed the update.
func (a *Agent) placeRules(ctx context.Context, l rulesLane, raw []byte) (failed []string) {
	key, err := os.ReadFile(filepath.Join(a.dir, l.key))
	if err != nil {
		return nil
	}
	done := map[string]bool{}
	for _, site := range a.cfg.Sites {
		if site.HitQueue == "" {
			continue
		}
		dir := filepath.Dir(site.HitQueue)
		if done[dir] {
			continue
		}
		done[dir] = true
		err := placeFile(filepath.Join(dir, l.doorKey), key)
		if err == nil {
			err = placeFile(filepath.Join(dir, l.doorUpdate), raw)
		}
		if err == nil {
			err = a.run(ctx, ReloadCommands(a.env.GOOS, site.Port))
		}
		if err != nil {
			a.logf("rules update: site %s: %v", site.Name, err)
			failed = append(failed, site.Name)
		}
	}
	return failed
}

// placeFile writes a file the front door reads: whole or not at all, and
// left alone when it already holds those bytes. The front door's account
// can write the directory, so nothing in it is followed or waited on
// (frontdoor.PlaceState).
func placeFile(path string, data []byte) error {
	return frontdoor.PlaceState(path, data, 0o644)
}

// ErrNoRulesKey says the host has no rules key.
var ErrNoRulesKey = errors.New("this host has no rules key (" + FileRulesKey + "): it takes no rules update")

// OfferRules is "agent rules DIR FILE": the file is verified with the rules
// key of dir and left for the running agent, which takes it on its next
// pass. It returns the update.
func OfferRules(dir string, raw []byte) (*pack.RulesUpdate, error) {
	keys, err := readKeyFile(filepath.Join(dir, FileRulesKey))
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, ErrNoRulesKey
	}
	u, err := pack.OpenRules(raw, keys...)
	if err != nil {
		return nil, err
	}
	return u, writeFile(filepath.Join(dir, FileRulesOffered), raw, 0o600)
}

// RulesInForce returns the update kept in dir, or nil for none.
func RulesInForce(dir string) (*pack.RulesUpdate, error) {
	keys, err := readKeyFile(filepath.Join(dir, FileRulesKey))
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, ErrNoRulesKey
	}
	raw, err := os.ReadFile(filepath.Join(dir, FileRulesUpdate))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return pack.OpenRules(raw, keys...)
}

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// Automated rules updates (SPEC.md section 11.6). Between two releases the
// project publishes a second pattern list, signed with the automation key.
// A host that has that key (rules-auto.pub, placed by the installer) takes
// it the way it takes the release-key update: the daily question to the
// notifier, the file verified here, the hand-over to each front door.
//
// The automation key is trusted with less. What this host accepts from it
// is checked here, on the host, whatever the file says: it adds patterns
// and nothing else, a bounded number a day, it changes no pattern of the
// pack or of the release-key update, and it removes only what it brought.
// A file that does anything else is refused as a whole, in one case. A
// pattern it brings starts in observe in every front door and earns its
// way to refuse there (the front door's probation).

// ErrNoAutoRulesKey says the host has no automation key.
var ErrNoAutoRulesKey = errors.New("this host has no automation key (" + FileAutoRulesKey + "): it takes no automated rules update")

// IsAutoRules reports whether a file names itself an automated rules
// update. It says nothing about the signature.
func IsAutoRules(raw []byte) bool {
	var env struct {
		Format string `json:"format"`
	}
	return len(raw) <= pack.MaxRulesSize && json.Unmarshal(raw, &env) == nil && env.Format == pack.AutoRulesFormat
}

// autoInForce reads the automated update kept in dir, verified with keys.
func autoInForce(dir string, keys ...ed25519.PublicKey) *pack.AutoRules {
	raw, err := os.ReadFile(filepath.Join(dir, FileAutoRulesUpdate))
	if err != nil {
		return nil
	}
	u, err := pack.OpenAutoRules(raw, keys...)
	if err != nil {
		return nil
	}
	return u
}

// takeAutoRules verifies an automated update and puts it in force. A file
// that is not newer than the one in force changes nothing and says nothing.
// A file that does not verify, that does more than the automation key may,
// or that a front door of this build could not load, is refused in one
// case and changes nothing.
func (a *Agent) takeAutoRules(ctx context.Context, raw []byte, from string, now time.Time) {
	st := &a.st.RulesAuto
	lane := a.rulesLanes()[1]
	refuse := func(why string) {
		sum := sumOf(raw)
		if st.Refused == sum {
			return
		}
		st.Refused, a.dirty = sum, true
		a.logf("automated rules update: %s was refused: %s", from, why)
		a.book.OpenOnce(cases.Spec{Key: hashKey(RuleRulesUpdate, "auto-refused\x00"+sum), Rule: RuleRulesUpdate,
			Action: cases.AlertOnly, State: cases.Open,
			Reason: "An automated rules update (" + from + ") was refused and nothing was changed: " + cleanText(why) + ". The rules in force stay in force."}, now)
	}
	keys, err := readKeyFile(filepath.Join(a.dir, FileAutoRulesKey))
	if err != nil || len(keys) == 0 {
		return
	}
	u, err := pack.OpenAutoRules(raw, keys...)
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
	prev := autoInForce(a.dir, keys...)
	if err := pack.AutoStep(prev, u, now); err != nil {
		refuse(err.Error())
		return
	}
	if p := a.store.Current(); p != nil {
		// The pack as the front door enforces it: with the release-key
		// update over it.
		base := p
		if rkeys, err := readKeyFile(filepath.Join(a.dir, FileRulesKey)); err == nil && len(rkeys) > 0 {
			if rraw, err := os.ReadFile(filepath.Join(a.dir, FileRulesUpdate)); err == nil {
				if ru, err := pack.OpenRules(rraw, rkeys...); err == nil {
					base, _ = pack.WithRules(p, ru)
				}
			}
		}
		if err := pack.AutoAgainst(base, u); err != nil {
			refuse(err.Error())
			return
		}
		with, _ := pack.WithAutoRules(base, u)
		if _, err := frontdoor.FromPack(with); err != nil {
			refuse("the front door of this build cannot load it over the pack in force (" + err.Error() + ")")
			return
		}
	}
	added, withdrawn := len(u.Patterns), 0
	if prev != nil {
		had := map[string]bool{}
		for _, pt := range prev.Patterns {
			had[pt.ID] = true
		}
		added = 0
		for _, pt := range u.Patterns {
			if !had[pt.ID] {
				added++
			}
			delete(had, pt.ID)
		}
		withdrawn = len(had)
	}
	if err := writeFile(filepath.Join(a.dir, FileAutoRulesUpdate), raw, 0o600); err != nil {
		a.logf("automated rules update %d: not kept: %v", u.Sequence, err)
		return
	}
	st.Sequence, st.Refused, a.dirty = u.Sequence, "", true
	failed := a.placeRules(ctx, lane, raw)
	detail := fmt.Sprintf("%d patterns, %d of them new, %d withdrawn", len(u.Patterns), added, withdrawn)
	reason := fmt.Sprintf("Automated rules update %d of %s took force from %s: %s. A new pattern starts in observe: it is counted and refuses nothing until the front door has seen it match only sources that other rules refused.",
		u.Sequence, u.Issued.UTC().Format("2006-01-02"), from, detail)
	if len(failed) > 0 {
		reason += " It could not be handed to the front door of " + strings.Join(failed, ", ") + "; the agent hands it over again when it starts."
	}
	a.logf("automated rules update %d: in force, %s", u.Sequence, detail)
	if c, created, err := a.book.OpenOnce(cases.Spec{Key: hashKey(RuleRulesUpdate, fmt.Sprintf("auto-applied\x00%d", u.Sequence)), Rule: RuleRulesUpdate,
		Action: cases.AlertOnly, State: cases.Open, Reason: reason}, now); err == nil && created {
		a.extra(c.ID).Detail = detail
	}
}

// OfferAutoRules is "agent rules DIR FILE" for an automated update: the
// file is verified with the automation key of dir and left for the running
// agent, which checks what it may do and takes it on its next pass.
func OfferAutoRules(dir string, raw []byte) (*pack.AutoRules, error) {
	keys, err := readKeyFile(filepath.Join(dir, FileAutoRulesKey))
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, ErrNoAutoRulesKey
	}
	u, err := pack.OpenAutoRules(raw, keys...)
	if err != nil {
		return nil, err
	}
	return u, writeFile(filepath.Join(dir, FileAutoRulesOffered), raw, 0o600)
}

// AutoRulesInForce returns the automated update kept in dir, or nil for
// none.
func AutoRulesInForce(dir string) (*pack.AutoRules, error) {
	keys, err := readKeyFile(filepath.Join(dir, FileAutoRulesKey))
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, ErrNoAutoRulesKey
	}
	raw, err := os.ReadFile(filepath.Join(dir, FileAutoRulesUpdate))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return pack.OpenAutoRules(raw, keys...)
}

// AutoRulesStatus is what the front doors of this host say of the patterns
// the automated update brought: how many are in each state. With more than
// one front door a pattern counts once, in the state furthest from refuse
// that any of them has it in.
type AutoRulesStatus struct {
	Sequence uint64 `json:"sequence"`
	Observe  int    `json:"observe"`
	Refuse   int    `json:"refuse"`
	Held     int    `json:"held"`
}

func (s *AutoRulesStatus) String() string {
	return fmt.Sprintf("%d in observe, %d in refuse, %d held", s.Observe, s.Refuse, s.Held)
}

// AutoRuleHits is the count of one day for one pattern of the automation
// key: the "hits" record of the telemetry batch.
type AutoRuleHits struct {
	Rule  string
	State string
	N     uint64
}

// stateRank orders the states for a host with more than one front door.
func stateRank(state string) int {
	switch state {
	case frontdoor.ProbationHeld:
		return 2
	case frontdoor.ProbationObserve:
		return 1
	}
	return 0
}

// probationRecords reads the probation record of every front door of the
// sites.
func probationRecords(sites []Site) []*frontdoor.ProbationRecord {
	var out []*frontdoor.ProbationRecord
	done := map[string]bool{}
	for _, site := range sites {
		if site.HitQueue == "" {
			continue
		}
		dir := filepath.Dir(site.HitQueue)
		if done[dir] {
			continue
		}
		done[dir] = true
		if rec, err := frontdoor.ReadProbation(dir); err == nil && rec != nil {
			out = append(out, rec)
		}
	}
	return out
}

// AutoRuleHits returns, for each pattern the automated update brought, its
// state on this host and how many requests it matched on day (a UTC date,
// "2006-01-02"), over all front doors. The telemetry sender calls it for
// the day that ended; it holds a pattern id, a state and a number, and
// nothing of a request. The list is sorted by id.
func (a *Agent) AutoRuleHits(day string) []AutoRuleHits {
	return autoRuleHits(probationRecords(a.cfg.Sites), day)
}

func autoRuleHits(recs []*frontdoor.ProbationRecord, day string) []AutoRuleHits {
	at := map[string]int{}
	var out []AutoRuleHits
	for _, rec := range recs {
		for id, p := range rec.Patterns {
			i, ok := at[id]
			if !ok {
				i = len(out)
				at[id] = i
				out = append(out, AutoRuleHits{Rule: id, State: p.State})
			}
			if stateRank(p.State) > stateRank(out[i].State) {
				out[i].State = p.State
			}
			out[i].N += p.Days[day]
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Rule < out[j].Rule })
	return out
}

// pollProbation reads what the front doors say of the automated patterns:
// the counts "agent status" shows, and one case for each pattern a front
// door holds.
func (a *Agent) pollProbation(now time.Time) {
	if a.st.RulesAuto.Sequence == 0 {
		a.autoRules = nil
		return
	}
	recs := probationRecords(a.cfg.Sites)
	st := &AutoRulesStatus{Sequence: a.st.RulesAuto.Sequence}
	for _, h := range autoRuleHits(recs, "") {
		switch h.State {
		case frontdoor.ProbationRefuse:
			st.Refuse++
		case frontdoor.ProbationHeld:
			st.Held++
			a.book.OpenOnce(cases.Spec{Key: hashKey(RuleRulesUpdate, "auto-held\x00"+h.Rule), Rule: RuleRulesUpdate,
				Action: cases.AlertOnly, State: cases.Open,
				Reason: "Pattern " + cleanText(h.Rule) + " of the automated rules update matched a request from a source that no other rule refused. It is held on this host: it stays in observe, is counted and refuses nothing. If the request was one the site needs, nothing is to be done; a later update may withdraw the pattern."}, now)
		default:
			st.Observe++
		}
	}
	a.autoRules = st
}

// PrintRules is "agent rules DIR": the update of each kind in force, and
// for the automated one how many patterns are in each state, as the
// running agent last read it from the front doors.
func PrintRules(dir string, w io.Writer) error {
	u, err := RulesInForce(dir)
	switch {
	case err != nil && !errors.Is(err, ErrNoRulesKey):
		return err
	case err != nil:
		fmt.Fprintln(w, err)
	case u == nil:
		fmt.Fprintln(w, "no rules update is in force")
	default:
		fmt.Fprintf(w, "rules update %d of %s (%d patterns) is in force\n", u.Sequence, u.Issued.UTC().Format("2006-01-02"), len(u.Patterns))
	}
	au, aerr := AutoRulesInForce(dir)
	switch {
	case errors.Is(aerr, ErrNoAutoRulesKey):
		// A host without the automation key says nothing of it, unless
		// it has no rules key either.
		if err != nil {
			return err
		}
	case aerr != nil:
		return aerr
	case au == nil:
		fmt.Fprintln(w, "no automated rules update is in force")
	default:
		fmt.Fprintf(w, "automated rules update %d of %s (%d patterns) is in force\n", au.Sequence, au.Issued.UTC().Format("2006-01-02"), len(au.Patterns))
		var run runStatus
		if ok, _ := readJSON(filepath.Join(dir, FileRun), &run); ok && run.AutoRules != nil && run.AutoRules.Sequence == au.Sequence {
			fmt.Fprintf(w, "  patterns: %s\n", run.AutoRules)
		}
	}
	return nil
}

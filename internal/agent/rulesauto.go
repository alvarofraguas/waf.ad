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
// and nothing else, under ids of their own, a bounded number for each whole
// day, and it removes only what it brought. A file that does anything else
// is refused as a whole, in one case. A pattern it brings starts in observe
// in every front door and earns its way to refuse there (the front door's
// probation).
//
// The front doors hold an automated update only while this host has the
// automation key and the update kept here verifies with it. On every pass
// the agent takes the update and the key away from each front door when
// that is no longer so: the key file was removed, or replaced by another
// key. The patterns then leave at once. The sequence is counted per key,
// and what this host took from a key is remembered: a key that comes back
// takes nothing older than that.

// ErrNoAutoRulesKey says the host has no automation key.
var ErrNoAutoRulesKey = errors.New("this host has no automation key (" + FileAutoRulesKey + "): it takes no automated rules update")

// printAutoKey writes the line of "agent status" about the automation key:
// a host without one takes no automated rules update, and says so.
func printAutoKey(dir string, w io.Writer) {
	path := filepath.Join(dir, FileAutoRulesKey)
	keys, err := readKeyFile(path)
	_, statErr := os.Lstat(path)
	switch {
	case err == nil && len(keys) > 0:
		fmt.Fprintf(w, "automation key: present\n")
	case err == nil && errors.Is(statErr, os.ErrNotExist):
		fmt.Fprintf(w, "automation key: none (%s is not there): no automated rules update is taken\n", FileAutoRulesKey)
	default:
		fmt.Fprintf(w, "automation key: %s cannot be used: no automated rules update is taken\n", FileAutoRulesKey)
	}
}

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

// takeAutoRules verifies an automated update and puts it in force. The file
// with the sequence in force changes nothing and says nothing. A file that
// does not verify, that is older than the one in force, that does more
// than the automation key may, or that a front door of this build could not
// load, is refused in one case and changes nothing.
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
	key := keyIdentity(keys)
	prev := autoInForce(a.dir, keys...)
	if err := pack.AutoStep(prev, u, now, st.TookAt, st.seen(key)); err != nil {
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
		with, _ := pack.WithAutoRules(base, u)
		if _, err := frontdoor.FromPack(with); err != nil {
			refuse("the front door of this build cannot load it over the pack in force (" + err.Error() + ")")
			return
		}
	}
	added, withdrawn := pack.AutoDiff(prev, u)
	if err := writeFile(filepath.Join(a.dir, FileAutoRulesUpdate), raw, 0o600); err != nil {
		a.logf("automated rules update %d: not kept: %v", u.Sequence, err)
		return
	}
	st.Sequence, st.Refused, st.TookAt, st.Key, a.dirty = u.Sequence, "", now.UTC(), key, true
	st.note(key, u.Sequence)
	a.autoRulesGone = false
	failed := a.placeRules(ctx, lane, raw)
	detail := fmt.Sprintf("%d patterns, %d of them new, %d withdrawn", len(u.Patterns), added, withdrawn)
	reason := fmt.Sprintf("Automated rules update %d of %s took force from %s: %s. A new pattern starts in observe: it is counted and refuses nothing until the front door has seen it match only sources that other rules refused, for a day at least.",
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
// that any of them has it in. Waiting counts the patterns in observe that
// one or two sources no rule refused keep there (AutoWaiting); Observe
// counts the others in observe.
type AutoRulesStatus struct {
	Sequence uint64 `json:"sequence"`
	Observe  int    `json:"observe"`
	Waiting  int    `json:"waiting,omitempty"`
	Refuse   int    `json:"refuse"`
	Held     int    `json:"held"`
}

func (s *AutoRulesStatus) String() string {
	return fmt.Sprintf("%d in observe, %d waiting, %d in refuse, %d held", s.Observe, s.Waiting, s.Refuse, s.Held)
}

// AutoWaiting is the state the agent shows for a pattern in observe that
// matched requests from one or two sources no rule refused, or a request
// from a shared source: it refuses nothing and does not move to refuse
// while they are noted. They lapse after the time of a hold with no
// further such source (the front door's probation).
const AutoWaiting = "waiting"

// AutoRuleHits is the count of one day for one pattern of the automation
// key: the "hits" record of the telemetry batch.
type AutoRuleHits struct {
	Rule  string
	State string
	N     uint64
	// why is the reason of the hold, for a held pattern.
	why string
}

// stateRank orders the states for a host with more than one front door.
func stateRank(state string) int {
	switch state {
	case frontdoor.ProbationHeld:
		return 3
	case AutoWaiting:
		return 2
	case frontdoor.ProbationObserve:
		return 1
	}
	return 0
}

// tendAutoRules keeps the front doors in step with the automation key of
// this host. It runs on every pass, also with "rule-updates" 0.
//
//   - The key is another key than the one the sequence was counted with:
//     the update kept here, which the new key did not sign, is dropped, and
//     the sequence is the one this host last took from the new key, or
//     none. A key is known by what it is (keyIdentity), not by the bytes of
//     its file.
//   - There is no key, or no update kept here that verifies with it: each
//     front door has its copy of the update and of the key taken away and
//     is told to read again. Its probation states go with the patterns.
//
// A key file that is only missing leaves the sequence and the kept update
// as they are, so the same key put back brings the same update back and
// nothing older. An update kept here that the state knows nothing of (the
// state was lost) counts as taken now: the days a later update may add for
// start again.
func (a *Agent) tendAutoRules(ctx context.Context, now time.Time) {
	st := &a.st.RulesAuto
	keyPath, kept := filepath.Join(a.dir, FileAutoRulesKey), filepath.Join(a.dir, FileAutoRulesUpdate)
	keyStamp, keyStable := stableFileStamp(keyPath)
	keptStamp, keptStable := stableFileStamp(kept)
	if keyStable && keptStable && a.autoTendOK && !a.autoRulesGone && keyStamp == a.autoKeyStamp && keptStamp == a.autoUpdateStamp {
		return
	}
	keys, err := a.readKeyFileCached(keyPath)
	have := err == nil && len(keys) > 0
	if have {
		if key := keyIdentity(keys); st.Key != key {
			if st.Key != "" {
				a.logf("automated rules update: the automation key changed; the patterns of the key before it leave, and the sequence is counted for this key")
				*st = rulesState{Seen: st.Seen}
				os.Remove(kept)
			}
			st.Key, a.dirty = key, true
		}
		switch raw, err := os.ReadFile(kept); {
		case err == nil:
			if u, err := pack.OpenAutoRules(raw, keys...); err == nil {
				if st.note(st.Key, u.Sequence) {
					a.dirty = true
				}
				if st.TookAt.IsZero() {
					st.TookAt, a.dirty = now.UTC(), true
				}
				if a.autoRulesGone {
					// The key is back: the update is handed over again.
					a.autoRulesGone, a.autoRulesPlaced = false, false
				}
				a.autoKeyStamp, a.autoUpdateStamp, a.autoTendOK = keyStamp, keptStamp, keyStable && keptStable
				return
			}
			os.Remove(kept)
			fallthrough
		default:
			if st.Sequence != 0 {
				st.Sequence, st.TookAt, a.dirty = 0, time.Time{}, true
			}
		}
	}
	a.autoTendOK = false
	a.autoRulesGone = true
	lane := a.rulesLanes()[1]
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
		// The update goes first and the key last, after the front door
		// read again: a pass that could not finish is taken up by the
		// next one, which still finds the key.
		update, key := filepath.Join(dir, lane.doorUpdate), filepath.Join(dir, lane.doorKey)
		// The names are looked at, and nothing a link there points to.
		_, uerr := os.Lstat(update)
		_, kerr := os.Lstat(key)
		if uerr != nil && kerr != nil {
			delete(a.autoLeft, dir)
			a.unsay("auto:reload:" + dir)
			continue
		}
		if a.autoLeft[dir] {
			// What still stands there could not be taken away, the front
			// door has read again since, and it was said.
			continue
		}
		// A front door loads an automated update only with the key beside
		// it, and reads neither from a thing that is not a file. So where
		// the update cannot be taken away (a directory that holds
		// something stands in its place) the key still goes: no key of a
		// host that has none stays where a front door reads one.
		left := ""
		if uerr == nil {
			if err := os.Remove(update); err != nil {
				left = err.Error()
				if os.Remove(key) != nil {
					if _, err := os.Lstat(key); err == nil {
						left += "; the key beside it was not removed either"
					}
				}
			}
		}
		if err := a.run(ctx, ReloadCommands(a.env.GOOS, site.Port)); err != nil {
			a.logOnce("auto:reload:"+dir, "automated rules update: site %s: the front door was not told to read again: %v", site.Name, err)
			continue
		}
		a.unsay("auto:reload:" + dir)
		if err := os.Remove(key); err != nil && !errors.Is(err, os.ErrNotExist) {
			if left != "" {
				left += "; "
			}
			left += err.Error()
		}
		if left != "" {
			if a.autoLeft == nil {
				a.autoLeft = map[string]bool{}
			}
			a.autoLeft[dir] = true
			a.logf("automated rules update: site %s: this host has no automated update in force and the front door read again, but not all of it could be taken away from the front door's directory: %s", site.Name, left)
			continue
		}
		a.logf("automated rules update: site %s: this host has no automated update in force; its patterns left the front door", site.Name)
	}
}

// siteProbation is the probation record of one front door.
type siteProbation struct {
	site string
	rec  *frontdoor.ProbationRecord
}

// probationRecords reads the probation record of every front door of the
// sites. A record over the bound of its reader is not read.
func probationRecords(sites []Site) []siteProbation {
	var out []siteProbation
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
			out = append(out, siteProbation{site.Name, rec})
		}
	}
	return out
}

// autoIDs returns the ids of the automated update in force on this host,
// verified with its key; nil when none is.
func (a *Agent) autoIDs() (uint64, map[string]bool) {
	keys, err := readKeyFile(filepath.Join(a.dir, FileAutoRulesKey))
	if err != nil || len(keys) == 0 {
		return 0, nil
	}
	u := autoInForce(a.dir, keys...)
	if u == nil {
		return 0, nil
	}
	ids := make(map[string]bool, len(u.Patterns))
	for _, pt := range u.Patterns {
		ids[pt.ID] = true
	}
	return u.Sequence, ids
}

// AutoRuleHits returns, for each pattern of the automated update in force,
// the state telemetry tells of it (observe, waiting, refuse or held) and
// how many counted requests it matched on day (a UTC date, "2006-01-02"),
// over all front doors. The telemetry sender calls it for the day that
// ended; it holds a pattern id, a state and a number, and nothing of a
// request. Both the state and the number are read from the told part of a
// front door's record, which follows from the matches counted for
// telemetry and from no others: the state the pattern has as a rule, which
// "agent status" and the case of a held pattern tell the operator, is not
// read here. A front door whose record has no such part adds nothing. An
// id a record holds that the update in force does not carry is left out.
// The list is sorted by id.
func (a *Agent) AutoRuleHits(day string) []AutoRuleHits {
	_, ids := a.autoIDs()
	if ids == nil {
		return nil
	}
	var told []siteProbation
	for _, r := range probationRecords(a.cfg.Sites) {
		if r.rec.Told != nil {
			told = append(told, siteProbation{r.site, r.rec.Told})
		}
	}
	return autoRuleHits(told, ids, day)
}

func autoRuleHits(recs []siteProbation, ids map[string]bool, day string) []AutoRuleHits {
	at := map[string]int{}
	var out []AutoRuleHits
	for _, r := range recs {
		for id, p := range r.rec.Patterns {
			if !ids[id] {
				continue
			}
			i, ok := at[id]
			if !ok {
				i = len(out)
				at[id] = i
				out = append(out, AutoRuleHits{Rule: id, State: frontdoor.ProbationRefuse})
			}
			state := p.State
			if state == frontdoor.ProbationObserve && p.Waiting() {
				state = AutoWaiting
			}
			// Of two front doors that hold it, the reason of one that
			// saw it match is the one told.
			if stateRank(state) > stateRank(out[i].State) || state == frontdoor.ProbationHeld && out[i].why == frontdoor.HeldCovered {
				out[i].State, out[i].why = state, ""
				if state == frontdoor.ProbationHeld {
					out[i].why = p.Reason
				}
			}
			out[i].N += p.Days[day]
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Rule < out[j].Rule })
	return out
}

// heldWhy says why the held patterns are held, by the reasons the front
// doors recorded, each with its number when there is more than one reason.
func heldWhy(why map[string]int) string {
	texts := []struct{ reason, text string }{
		{frontdoor.HeldSources, "matched requests from several sources that no other rule refused"},
		{frontdoor.HeldShared, "matched requests from a source that many visitors share, where no refusal says anything of one of them"},
		{frontdoor.HeldBroad, "matched more than a twentieth of the requests the site served in an hour"},
		{frontdoor.HeldCovered, "matched nothing: a hold on this host covers what it looks for"},
	}
	known := 0
	for _, t := range texts {
		known += why[t.reason]
	}
	total := 0
	for _, n := range why {
		total += n
	}
	var parts []string
	for _, t := range texts {
		n := why[t.reason]
		// A record without a reason is of a front door that held for
		// sources no rule refused.
		if t.reason == frontdoor.HeldSources {
			n += total - known
		}
		switch {
		case n == 0:
		case n == total:
			return "Each " + t.text + "."
		default:
			parts = append(parts, fmt.Sprintf("%d %s", n, t.text))
		}
	}
	return "Of them, " + strings.Join(parts, "; ") + "."
}

// heldShown is how many held patterns a case names. An id is 64 bytes at
// most, of a plain alphabet (the update in force was checked).
const heldShown = 5

// pollProbation reads what the front doors say of the patterns of the
// automated update in force: the counts "agent status" shows, one case for
// the patterns the front doors hold, and one for a front door that could
// not load the update.
func (a *Agent) pollProbation(now time.Time) {
	seq, ids := a.autoIDs()
	if ids == nil {
		a.autoRules = nil
		return
	}
	recs := probationRecords(a.cfg.Sites)
	st := &AutoRulesStatus{Sequence: seq}
	var held []string
	why := map[string]int{}
	for _, h := range autoRuleHits(recs, ids, "") {
		switch h.State {
		case frontdoor.ProbationRefuse:
			st.Refuse++
		case frontdoor.ProbationHeld:
			st.Held++
			held = append(held, h.Rule)
			why[h.why]++
		case AutoWaiting:
			st.Waiting++
		default:
			st.Observe++
		}
	}
	a.autoRules = st
	if len(held) > 0 {
		// One case for the update, whatever the number of patterns. Its
		// detail follows the list.
		shown := held
		if len(shown) > heldShown {
			shown = shown[:heldShown]
		}
		detail := fmt.Sprintf("%d held: %s", len(held), strings.Join(shown, ", "))
		if len(held) > len(shown) {
			detail += fmt.Sprintf(" and %d more", len(held)-len(shown))
		}
		c, _, err := a.book.OpenOnce(cases.Spec{Key: hashKey(RuleRulesUpdate, fmt.Sprintf("auto-held\x00%d", seq)), Rule: RuleRulesUpdate,
			Action: cases.AlertOnly, State: cases.Open,
			Reason: fmt.Sprintf("Patterns of automated rules update %d are held on this host (%s). %s A held pattern is counted and refuses nothing, and is tried again after a week. Nothing is to be done; \"agent rules\" prints the numbers.", seq, detail, heldWhy(why))}, now)
		if err == nil {
			if x := a.extra(c.ID); x.Detail != detail {
				x.Detail, a.dirty = detail, true
			}
		}
	}
	for _, r := range recs {
		if r.rec.LeftOut == nil || r.rec.LeftOut.Sequence != seq {
			continue
		}
		a.book.OpenOnce(cases.Spec{Key: hashKey(RuleRulesUpdate, fmt.Sprintf("auto-left-out\x00%d\x00%s", seq, r.site)), Rule: RuleRulesUpdate,
			Unit: r.site, Action: cases.AlertOnly, State: cases.Open,
			Reason: fmt.Sprintf("The front door of site %s left automated rules update %d out: it could not load it over the pack in force (%s). The pack and the release rules update are in force there without it.", r.site, seq, cleanText(r.rec.LeftOut.Reason))}, now)
	}
}

// PrintRules is "agent rules DIR": the update of each kind in force, and
// for the automated one how many patterns are in each state, as the
// running agent last read it from the front doors.
func PrintRules(dir string, w io.Writer) error {
	u, err := RulesInForce(dir)
	switch {
	case err != nil:
		return err
	case u == nil:
		fmt.Fprintln(w, "no rules update is in force")
	default:
		fmt.Fprintf(w, "rules update %d of %s (%d patterns) is in force\n", u.Sequence, u.Issued.UTC().Format("2006-01-02"), len(u.Patterns))
	}
	au, aerr := AutoRulesInForce(dir)
	switch {
	case errors.Is(aerr, ErrNoAutoRulesKey):
		// A host without the automation key says nothing of it.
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

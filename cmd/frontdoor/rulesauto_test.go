package main

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// The front door lays an automated rules update over the pack by itself: it
// verifies the file with the automation key beside it, adds its patterns
// after those of the pack and of the release-key update, and marks them
// for probation. Whatever a file says, the patterns of the pack and of the
// release-key update are in force as they were.
func TestAutomatedRulesOverThePack(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	key := writeKey(t, dir, "signing.pub")
	o := &options{host: "web-fixture-01", packPath: filepath.Join(dir, "host.pack"), pubPath: filepath.Join(dir, "signing.pub"), stateDir: state}
	if err := os.WriteFile(o.packPath, sealed(t, key, 3, nil), 0o644); err != nil {
		t.Fatal(err)
	}
	plain, _, err := loadConfig(o, 0)
	if err != nil {
		t.Fatal(err)
	}
	if plain.AutoSequence != 0 || len(plain.Auto) != 0 {
		t.Fatalf("automated patterns with no update: %+v", plain.Auto)
	}
	issued := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	seal := func(key ed25519.PrivateKey, format string, message func([]byte) []byte, body any) []byte {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(pack.RulesEnvelope{Format: format, Body: b, Sig: ed25519.Sign(key, message(b))})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	place := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(state, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// The release-key update brings one pattern.
	releaseKey := writeKey(t, state, frontdoor.FileRulesKey)
	place(frontdoor.FileRules, seal(releaseKey, pack.RulesFormat, pack.RulesMessage, pack.RulesUpdate{Sequence: 2, Issued: issued,
		Patterns: []pack.Pattern{{ID: "fixture.release-query", Where: "query", Match: []byte("fixture-release")}}}))

	// The automated update: two patterns under ids of their own.
	own := plain.Patterns[0]
	auto := pack.AutoRules{Sequence: 9, Issued: issued, Patterns: []pack.Pattern{
		{ID: "auto.fixture-one-query", Where: "query", Match: []byte("fixture-auto-one")},
		{ID: "auto.fixture-two-body", Where: "body", Match: []byte("fixture-auto-two")},
	}, Withdrawn: []string{"auto.fixture-gone-query"}}
	autoKey := writeKey(t, state, frontdoor.FileAutoRulesKey)
	place(frontdoor.FileAutoRules, seal(autoKey, pack.AutoRulesFormat, pack.AutoRulesMessage, auto))

	cfg, _, err := loadConfig(o, 0)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RulesSequence != 2 || len(cfg.RulesPublished) == 0 || cfg.AutoSequence != 9 || len(cfg.Auto) != 2 || len(cfg.Patterns) != len(plain.Patterns)+3 || cfg.AutoLeftOut != 0 {
		t.Fatalf("release update %d, automated update %d with %d patterns, %d patterns in all", cfg.RulesSequence, cfg.AutoSequence, len(cfg.Auto), len(cfg.Patterns))
	}
	got := map[string]pack.Pattern{}
	for _, pt := range cfg.Patterns {
		got[pt.ID] = pt
	}
	for _, pt := range plain.Patterns {
		if now, ok := got[pt.ID]; !ok || string(now.Match) != string(pt.Match) || now.Where != pt.Where {
			t.Fatalf("pattern %s of the pack is not what it was: %+v", pt.ID, now)
		}
		if _, on := cfg.Auto[pt.ID]; on {
			t.Fatalf("pattern %s of the pack is on probation", pt.ID)
		}
	}
	if string(got["fixture.release-query"].Match) != "fixture-release" || cfg.Auto["fixture.release-query"] != "" {
		t.Fatalf("the release-key pattern: %+v", got["fixture.release-query"])
	}
	for _, id := range []string{"auto.fixture-one-query", "auto.fixture-two-body"} {
		if cfg.Auto[id] != got[id].Sum() || !cfg.Promoted[id] {
			t.Fatalf("%s: sum %q, promoted %v", id, cfg.Auto[id], cfg.Promoted[id])
		}
	}
	if !cfg.Promoted["fixture.release-query"] {
		t.Fatal("the release-key pattern lost its place: it acts at once")
	}

	// Read again, the same files are the same rules: a reload changes
	// nothing. Another file with the same sequence is not the same, nor
	// is the same file loaded once and left out once.
	again, _, err := loadConfig(o, 0)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoDigest == "" || !sameRules(cfg, again) || sameRules(nil, again) {
		t.Fatalf("the same files read twice: digest %q and %q", cfg.AutoDigest, again.AutoDigest)
	}
	other := auto
	other.Patterns = append([]pack.Pattern{}, auto.Patterns...)
	other.Patterns[1] = pack.Pattern{ID: "auto.fixture-two-body", Where: "body", Match: []byte("fixture-auto-other")}
	place(frontdoor.FileAutoRules, seal(autoKey, pack.AutoRulesFormat, pack.AutoRulesMessage, other))
	changed, _, err := loadConfig(o, 0)
	if err != nil {
		t.Fatal(err)
	}
	if changed.AutoSequence != cfg.AutoSequence || sameRules(cfg, changed) {
		t.Fatalf("another file with sequence %d counts as the same rules", changed.AutoSequence)
	}
	out := *again
	out.AutoSequence, out.AutoLeftOut, out.AutoLeftOutWhy = 0, again.AutoSequence, "a fixture"
	if sameRules(again, &out) || sameRules(&out, again) {
		t.Fatal("an update loaded and the same update left out count as the same rules")
	}
	twice := out
	if !sameRules(&out, &twice) {
		t.Fatal("an update left out twice for the same reason is not the same rules")
	}
	place(frontdoor.FileAutoRules, seal(autoKey, pack.AutoRulesFormat, pack.AutoRulesMessage, auto))

	// A signed file that names a pattern after a pattern of the pack, of
	// the release-key update or after a rule of the front door, or that
	// withdraws one, is no automated update: it is left out as a whole,
	// and what it named is in force as it was.
	named := func(p pack.Pattern) []byte {
		u := auto
		u.Patterns = append([]pack.Pattern{p}, auto.Patterns...)
		return seal(autoKey, pack.AutoRulesFormat, pack.AutoRulesMessage, u)
	}
	withdraws := auto
	withdraws.Withdrawn = []string{own.ID}
	for name, raw := range map[string][]byte{
		"the id of a pack pattern":       named(pack.Pattern{ID: own.ID, Where: own.Where, Header: own.Header, Match: []byte("fixture-not-the-pack")}),
		"the id of a release pattern":    named(pack.Pattern{ID: "fixture.release-query", Where: "query", Match: []byte("fixture-not-the-release")}),
		"the id of a front door rule":    named(pack.Pattern{ID: frontdoor.RuleSessionNeeded, Where: "path", Match: []byte("/fixture")}),
		"the id of a value shape":        named(pack.Pattern{ID: frontdoor.RuleQuoteOperator, Where: "query", Match: []byte("fixture")}),
		"a pack pattern named withdrawn": seal(autoKey, pack.AutoRulesFormat, pack.AutoRulesMessage, withdraws),
	} {
		place(frontdoor.FileAutoRules, raw)
		cfg, _, err := loadConfig(o, 0)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.AutoSequence != 0 || len(cfg.Auto) != 0 || len(cfg.Patterns) != len(plain.Patterns)+1 {
			t.Errorf("%s: automated update %d, %d automated patterns, %d patterns", name, cfg.AutoSequence, len(cfg.Auto), len(cfg.Patterns))
		}
		if string(cfg.Patterns[0].Match) != string(own.Match) {
			t.Errorf("%s: the pack's pattern changed", name)
		}
	}

	// A file that does not verify with the automation key is left out as a
	// whole: signed with the release key, or a release-key update under
	// the automated name.
	for name, raw := range map[string][]byte{
		"signed with the release key": seal(releaseKey, pack.AutoRulesFormat, pack.AutoRulesMessage, auto),
		"a release update":            seal(autoKey, pack.RulesFormat, pack.RulesMessage, pack.RulesUpdate{Sequence: 9, Issued: issued, Patterns: auto.Patterns[:1]}),
		"not a file":                  []byte("fixture"),
	} {
		place(frontdoor.FileAutoRules, raw)
		cfg, _, err := loadConfig(o, 0)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.AutoSequence != 0 || len(cfg.Auto) != 0 || len(cfg.Patterns) != len(plain.Patterns)+1 || cfg.RulesSequence != 2 {
			t.Errorf("%s: automated update %d, %d patterns", name, cfg.AutoSequence, len(cfg.Patterns))
		}
	}
	// And the automation key signs no release-key update.
	place(frontdoor.FileAutoRules, seal(autoKey, pack.AutoRulesFormat, pack.AutoRulesMessage, auto))
	place(frontdoor.FileRules, seal(autoKey, pack.RulesFormat, pack.RulesMessage, pack.RulesUpdate{Sequence: 5, Issued: issued,
		Patterns: []pack.Pattern{{ID: own.ID, Where: own.Where, Header: own.Header, Match: []byte("fixture-not-the-pack")}}}))
	cfg, _, err = loadConfig(o, 0)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RulesSequence != 0 || string(cfg.Patterns[0].Match) != string(own.Match) {
		t.Fatalf("a release-key update signed with the automation key took force: update %d", cfg.RulesSequence)
	}
}

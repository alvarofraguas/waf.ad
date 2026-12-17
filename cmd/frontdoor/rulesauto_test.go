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
// verifies the file with the automation key beside it, adds the patterns
// neither the pack nor the release-key update carries, and marks them for
// probation. Whatever the file says, the patterns of the pack and of the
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

	// The automated update: two patterns of its own, one with the id of a
	// pack pattern and one with the id of the release-key pattern, both
	// with other bytes, and both of those named as withdrawn as well.
	own := plain.Patterns[0]
	auto := pack.AutoRules{Sequence: 9, Issued: issued, Patterns: []pack.Pattern{
		{ID: "fixture.auto-one-query", Where: "query", Match: []byte("fixture-auto-one")},
		{ID: own.ID, Where: own.Where, Header: own.Header, Match: []byte("fixture-not-the-pack")},
		{ID: "fixture.release-query", Where: "query", Match: []byte("fixture-not-the-release")},
		{ID: "fixture.auto-two-body", Where: "body", Match: []byte("fixture-auto-two")},
	}, Withdrawn: []string{plain.Patterns[1].ID}}
	autoKey := writeKey(t, state, frontdoor.FileAutoRulesKey)
	place(frontdoor.FileAutoRules, seal(autoKey, pack.AutoRulesFormat, pack.AutoRulesMessage, auto))

	cfg, _, err := loadConfig(o, 0)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RulesSequence != 2 || cfg.AutoSequence != 9 || len(cfg.Auto) != 2 || len(cfg.Patterns) != len(plain.Patterns)+3 {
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
	for _, id := range []string{"fixture.auto-one-query", "fixture.auto-two-body"} {
		if cfg.Auto[id] != got[id].Sum() || !cfg.Promoted[id] {
			t.Fatalf("%s: sum %q, promoted %v", id, cfg.Auto[id], cfg.Promoted[id])
		}
	}
	if !cfg.Promoted["fixture.release-query"] {
		t.Fatal("the release-key pattern lost its place: it acts at once")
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

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// rulesUpdate is a rules update signed with a throwaway key of the test.
func rulesUpdate(t *testing.T, key ed25519.PrivateKey, seq uint64, ids ...string) []byte {
	t.Helper()
	u := pack.RulesUpdate{Sequence: seq, Issued: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	for _, id := range ids {
		u.Patterns = append(u.Patterns, pack.Pattern{ID: id, Where: "query", Match: []byte("match-" + id)})
	}
	body, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(pack.RulesEnvelope{Format: pack.RulesFormat, Body: body, Sig: ed25519.Sign(key, pack.RulesMessage(body))})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func has(cfg *frontdoor.Config, id string) bool {
	for _, p := range cfg.Patterns {
		if p.ID == id {
			return true
		}
	}
	return false
}

// A rules update in the state directory is laid over the pack's patterns
// when it verifies with the rules key beside it, and what it brings acts at
// once. One that does not verify leaves the pack as it is.
func TestRulesUpdateLaidOverThePack(t *testing.T) {
	h := newStartHost(t)
	h.put(sealed(t, h.key, 7, nil))
	var stderr bytes.Buffer
	cfg, _, _, err := loadAtStart(h.o, &stderr)
	if err != nil || cfg.RulesSequence != 0 || has(cfg, "fixture.fresh-query") || len(cfg.RulesPublished) != 0 {
		t.Fatalf("with no update: %+v, %v", cfg.RulesSequence, err)
	}
	before := len(cfg.Patterns)

	rules := writeKey(t, h.state, frontdoor.FileRulesKey)
	put := func(raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(h.state, frontdoor.FileRules), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put(rulesUpdate(t, rules, 2, "fixture.fresh-query"))
	cfg, seq, _, err := loadAtStart(h.o, &stderr)
	if err != nil || seq != 7 || cfg.RulesSequence != 2 || len(cfg.Patterns) != before+1 || !has(cfg, "fixture.fresh-query") {
		t.Fatalf("with an update: rules %d, pack %d, %d patterns, %v", cfg.RulesSequence, seq, len(cfg.Patterns), err)
	}
	if !cfg.Promoted["fixture.fresh-query"] {
		t.Fatal("a pattern the update brought starts an observe period")
	}
	// The ids of the update are the ones the front door counts as
	// published, with those of its version, and no id of the pack is.
	if len(cfg.RulesPublished) != 1 || !cfg.RulesPublished["fixture.fresh-query"] {
		t.Fatalf("the published ids of the update: %v", cfg.RulesPublished)
	}
	// A later update that still carries the pattern keeps it acting; one
	// it brings now is added.
	put(rulesUpdate(t, rules, 3, "fixture.fresh-query", "fixture.later-query"))
	cfg, _, _, err = loadAtStart(h.o, &stderr)
	if err != nil || cfg.RulesSequence != 3 || !cfg.Promoted["fixture.fresh-query"] || !cfg.Promoted["fixture.later-query"] {
		t.Fatalf("with the next update: rules %d, promoted %v, %v", cfg.RulesSequence, cfg.Promoted, err)
	}

	// Signed by the pack's key, not the rules key: not an update.
	put(rulesUpdate(t, h.key, 9, "fixture.stranger-query"))
	cfg, _, _, err = loadAtStart(h.o, &stderr)
	if err != nil || cfg.RulesSequence != 0 || has(cfg, "fixture.stranger-query") || len(cfg.Patterns) != before || len(cfg.RulesPublished) != 0 {
		t.Fatalf("an update the rules key did not sign: rules %d, %d patterns, %v", cfg.RulesSequence, len(cfg.Patterns), err)
	}
	put([]byte("not a rules update"))
	if cfg, _, _, err = loadAtStart(h.o, &stderr); err != nil || cfg.RulesSequence != 0 || len(cfg.Patterns) != before {
		t.Fatalf("a file that is not an update: %v", err)
	}
}

package pack

import (
	"testing"
	"time"
)

// An automated pattern named after a rule the validator knows (a rule of
// the front door, a built-in pattern rule, a rule the agent reads from the
// operating system) is refused, and so is one named as withdrawn: no such
// rule has an id that starts with AutoPrefix.
func TestAutoRulesNamedAfterKnownRules(t *testing.T) {
	issued := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	n := 0
	for _, set := range []map[string]bool{frontDoorRules, builtinPatternRules, osRules} {
		for id := range set {
			n++
			u := AutoRules{Sequence: 1, Issued: issued, Patterns: []Pattern{{ID: id, Where: "path", Match: []byte("/fixture")}}}
			if err := u.Validate(); err == nil {
				t.Errorf("an automated pattern named %s was accepted", id)
			}
			u = AutoRules{Sequence: 1, Issued: issued, Withdrawn: []string{id}}
			if err := u.Validate(); err == nil {
				t.Errorf("an automated update that withdraws %s was accepted", id)
			}
		}
	}
	if n < 50 {
		t.Fatalf("only %d rule ids were tried", n)
	}
}

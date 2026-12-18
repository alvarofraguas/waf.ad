package pack

import (
	"testing"

	"web-edge-agent/rulematch"
	"web-edge-agent/rulematch/autorules"
)

// What this package says of an automated update is what the public package
// says: one definition, for a host, for the signer and for anybody who
// prepares an update outside this module.
func TestAutomatedUpdateIsDefinedOnce(t *testing.T) {
	if MaxRulesSize != autorules.MaxSize || MaxPattern != autorules.MaxMatch {
		t.Fatalf("the sizes differ: a file of %d and %d bytes, a pattern of %d and %d", MaxRulesSize, autorules.MaxSize, MaxPattern, autorules.MaxMatch)
	}
	p := Pattern{ID: "auto.fixture-a", Where: "header", Header: "X-Note", Match: []byte("<Fixture|Mark>")}
	if p.Sum() != autorules.Sum(rulematch.Pattern(p)) || p.Sum() != "be36dcb3f3a7d38462340a6d59bb2e23" {
		t.Fatalf("the sum of a pattern: %q", p.Sum())
	}
	for _, id := range []string{"auto.fixture-a", "a", "", ".a", "A", "a b"} {
		if idRE.MatchString(id) != autorules.IDOK(id) {
			t.Errorf("the id %q is read two ways", id)
		}
	}
	if string(AutoRulesMessage([]byte("{}"))) != string(autorules.Message([]byte("{}"))) {
		t.Fatal("the signed message differs")
	}
}

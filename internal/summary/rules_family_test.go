package summary

import "testing"

// A pattern of an automated rules update is described by its family, which
// its id names after the prefix.
func TestDescribeAnAutomatedPattern(t *testing.T) {
	want := Describe("sqli.fixture-query")
	if want == "" {
		t.Fatal("no words for the family of the fixture")
	}
	for _, id := range []string{"auto.sqli-fixture-query", "auto.sqli.fixture-query"} {
		if got := Describe(id); got != want {
			t.Errorf("Describe(%q) = %q", id, got)
		}
	}
	if got := Describe("auto.fixture-query"); got != "" {
		t.Errorf("a family with no words: %q", got)
	}
}

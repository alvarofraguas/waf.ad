package batch

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// A message holds the day's record of a rule once: the records of one rule
// for two days are two messages, never one list that names the rule twice.
// A batch that holds two is not written, whether their ranges are the same
// or not.
func TestMessageHoldsOneDayRecordOfARule(t *testing.T) {
	const rule = "auto.sqli-fixture-query"
	day := Hits(rule, StateRefuse, 5, 0)
	other := Hits("sqli.quote-operator", StateRefuse, 5, 0)
	for _, days := range []int{2, 3} {
		b := &Batch{Product: "1.0.0", Pack: "u1"}
		for i := 0; i < days; i++ {
			b.Records = append(b.Records, day)
		}
		if plain, err := b.Encode(nil); err == nil {
			t.Fatalf("%d days of one rule in one message: written as %s", days, bytes.TrimRight(plain, " "))
		}
		// Each day by itself, beside another rule of the same ranges, is
		// read back as it was written.
		for i := 0; i < days; i++ {
			one := &Batch{Product: "1.0.0", Pack: "u1", Records: []Record{other, day}}
			plain, err := one.Encode(nil)
			if err != nil {
				t.Fatal(err)
			}
			back, err := Decode(plain, nil)
			if err != nil || len(back.Records) != 2 || back.Records[0] != day || back.Records[1] != other {
				t.Fatalf("day %d of %d: read back %+v, %v", i, days, back, err)
			}
		}
	}
	b := &Batch{Product: "1.0.0", Pack: "u1", Records: []Record{day, Hits(rule, StateRefuse, 50, 0)}}
	if _, err := b.Encode(nil); err == nil {
		t.Fatal("one rule with two ranges in one message was written")
	}
}

// A message is read in one form only: each state and pair of ranges once,
// each rule in one list, and a list in the order of the ids.
func TestHitsRecordsAreReadInOneForm(t *testing.T) {
	head := `{"v":2,"product":"1","pack":"u1","records":[`
	hits := func(seen string, rules ...string) string {
		return fmt.Sprintf(`{"k":"hits","state":"refuse","seen":%q,"wrong":"0","rules":["%s"]}`, seen, strings.Join(rules, `","`))
	}
	for what, recs := range map[string][]string{
		"two records of one state and ranges": {hits("1-9", "own"), hits("1-9", "sqli.quote-operator")},
		"the same record twice":               {hits("1-9", "own"), hits("1-9", "own")},
		"one rule in two records":             {hits("1-9", "own"), hits("10-99", "own")},
		"a list out of order":                 {hits("1-9", "sqli.quote-operator", "own")},
	} {
		if _, err := Decode([]byte(head+strings.Join(recs, ",")+`]}`), nil); err == nil {
			t.Errorf("%s: read", what)
		}
	}
	if _, err := Decode([]byte(head+hits("1-9", "own", "sqli.quote-operator")+","+hits("10-99", "traversal.rooted-file")+`]}`), nil); err != nil {
		t.Fatalf("the one form: %v", err)
	}
	// What is written is in that form, in whatever order the records are
	// given.
	b := &Batch{Product: "1", Pack: "u1", Records: []Record{Hits("sqli.quote-operator", StateRefuse, 5, 0), Hits("traversal.rooted-file", StateRefuse, 50, 0), Hits(Own, StateRefuse, 5, 0)}}
	plain, err := b.Encode(nil)
	want := head + hits("1-9", "own", "sqli.quote-operator") + "," + hits("10-99", "traversal.rooted-file") + `]}`
	if err != nil || string(bytes.TrimRight(plain, " ")) != want {
		t.Fatalf("written as\n%s\n%v, want\n%s", bytes.TrimRight(plain, " "), err, want)
	}
}

package autorules

import (
	"errors"
	"strings"
	"testing"
	"time"

	"web-edge-agent/rulematch"
)

func pattern(id, match string) rulematch.Pattern {
	return rulematch.Pattern{ID: id, Where: "query", Match: []byte(match)}
}

// The sum names a pattern by what it looks for and where: the id is no part
// of it, and neither is how the header name or the bytes are spelled.
func TestSum(t *testing.T) {
	a := rulematch.Pattern{ID: "auto.fixture-a", Where: "header", Header: "X-Note", Match: []byte("<Fixture|Mark>")}
	b := rulematch.Pattern{ID: "auto.fixture-b", Where: "header", Header: "x_note", Match: []byte("<fixture|mark>")}
	if Sum(a) != Sum(b) || len(Sum(a)) != 32 {
		t.Fatalf("the sums of one content: %q and %q", Sum(a), Sum(b))
	}
	// The sums a host gives these patterns: a sum that changed would name
	// another pattern to every host that keeps one.
	if got := Sum(pattern("auto.fixture-q", "<fixture|mark>")); got != "5a7d7062ef0c75d358f7cde02959bb37" {
		t.Fatalf("the sum of the query pattern is %q", got)
	}
	if got := Sum(a); got != "be36dcb3f3a7d38462340a6d59bb2e23" {
		t.Fatalf("the sum of the header pattern is %q", got)
	}
	for what, other := range map[string]rulematch.Pattern{
		"another place":  {ID: a.ID, Where: "query", Match: a.Match},
		"another header": {ID: a.ID, Where: "header", Header: "X-Other", Match: a.Match},
		"other bytes":    {ID: a.ID, Where: "header", Header: "X-Note", Match: []byte("<fixture|other>")},
	} {
		if Sum(other) == Sum(a) {
			t.Errorf("%s has the same sum", what)
		}
	}
	if header, folded := Content(a); header != "x-note" || string(folded) != "<fixture|mark>" {
		t.Errorf("content %q %q", header, folded)
	}
}

func TestIDs(t *testing.T) {
	for id, want := range map[string]bool{
		"auto.sqli-fixture-1": true, "a": true, strings.Repeat("a", 64): true, "0a._-": true,
		"": false, strings.Repeat("a", 65): false, ".a": false, "-a": false, "A": false, "a b": false, "a/b": false, "aé": false,
	} {
		if IDOK(id) != want {
			t.Errorf("IDOK(%q) = %v", id, !want)
		}
	}
	if !Automated("auto.x") || Automated("sqli.x") || Automated("auto") || Prefix != "auto." {
		t.Error("the ids of automated patterns start with \"auto.\" and no other does")
	}
}

func TestCheckPattern(t *testing.T) {
	good := pattern("auto.fixture-q", "<fixture|mark>")
	if err := CheckPattern(good); err != nil {
		t.Fatal(err)
	}
	for what, p := range map[string]rulematch.Pattern{
		"an id of a pack":                   pattern("sqli.fixture-q", "<fixture|mark>"),
		"an unknown place":                  {ID: good.ID, Where: "cookie", Match: good.Match},
		"a header pattern with no name":     {ID: good.ID, Where: "header", Match: good.Match},
		"a header name elsewhere":           {ID: good.ID, Where: "query", Header: "X-Note", Match: good.Match},
		"a header name with a space":        {ID: good.ID, Where: "header", Header: "X Note", Match: good.Match},
		"no bytes":                          {ID: good.ID, Where: "query"},
		"too many bytes":                    pattern(good.ID, strings.Repeat("ab", MaxMatch/2+1)),
		"fewer bytes than it must look for": pattern(good.ID, "<fixt>"),
	} {
		if err := CheckPattern(p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := CheckPattern(rulematch.Pattern{ID: good.ID, Where: "header", Header: rulematch.AnyHeader, Match: good.Match}); err != nil {
		t.Errorf("a pattern for every header: %v", err)
	}
	// A pattern of a pack is checked for its place the same way, with any id.
	if err := CheckPlace(pattern("sqli.fixture-q", "ab")); err != nil {
		t.Errorf("the place of a pattern of a pack: %v", err)
	}
}

func TestCheck(t *testing.T) {
	day := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	one := []rulematch.Pattern{pattern("auto.fixture-1", "<fixture|one>")}
	if err := Check(1, day, one, []string{"auto.fixture-0"}); err != nil {
		t.Fatal(err)
	}
	many := make([]rulematch.Pattern, MaxPatterns+1)
	for i := range many {
		many[i] = pattern("auto.fixture-"+strings.Repeat("a", i%50)+string(rune('a'+i%26)), "<fixture|many>")
	}
	for what, err := range map[string]error{
		"no sequence":                 Check(0, day, one, nil),
		"no date":                     Check(1, time.Time{}, one, nil),
		"nothing":                     Check(1, day, nil, nil),
		"an id twice":                 Check(1, day, append(one[:1:1], one[0]), nil),
		"too many patterns":           Check(1, day, many, nil),
		"too many withdrawn":          Check(1, day, one, make([]string, MaxWithdrawn+1)),
		"withdrawn and carried":       Check(1, day, one, []string{"auto.fixture-1"}),
		"a withdrawn pack id":         Check(1, day, one, []string{"sqli.fixture-1"}),
		"a withdrawn id twice":        Check(1, day, one, []string{"auto.fixture-0", "auto.fixture-0"}),
		"a pattern that is not valid": Check(1, day, []rulematch.Pattern{pattern("auto.fixture-1", "short")}, nil),
	} {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestDiffAndStep(t *testing.T) {
	day := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	list := func(from, to int) []rulematch.Pattern {
		var out []rulematch.Pattern
		for i := from; i < to; i++ {
			out = append(out, pattern("auto.fixture-"+string(rune('a'+i/26))+string(rune('a'+i%26)), "<fixture|step>"))
		}
		return out
	}
	prev := &Update{Sequence: 5, Issued: day, Patterns: list(0, 10)}
	changed := list(1, 12)
	changed[0].Match = []byte("<fixture|other>")
	if added, withdrawn := Diff(prev.Patterns, changed); added != 3 || withdrawn != 2 {
		t.Fatalf("diff: %d added and %d withdrawn, want 3 and 2", added, withdrawn)
	}
	if Days(day, day.Add(8*time.Hour)) != 0 || Days(day, day.Add(10*time.Hour)) != 1 || Days(day.Add(10*time.Hour), day) != -1 {
		t.Fatal("days are those of the calendar in UTC")
	}
	next := func(seq uint64, days int, patterns []rulematch.Pattern) Update {
		return Update{Sequence: seq, Issued: day.AddDate(0, 0, days), Patterns: patterns}
	}
	now := day.AddDate(0, 0, 3)
	ok := map[string]error{
		"the first of a key":         Step(nil, next(MaxFirst, 0, list(0, 400)), now, time.Time{}, 0),
		"a day's patterns":           Step(prev, next(6, 1, list(0, 10+MaxNew)), now, time.Time{}, 0),
		"only taking away, same day": Step(prev, next(6, 0, list(0, 5)), now, time.Time{}, 0),
		"as far ahead as may be":     Step(prev, next(5+MaxAhead, 1, list(0, 10)), now, time.Time{}, 0),
	}
	for what, err := range ok {
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	bad := map[string]error{
		"the first of a key too high":           Step(nil, next(MaxFirst+1, 0, list(0, 1)), now, time.Time{}, 0),
		"more than a day's patterns":            Step(prev, next(6, 1, list(0, 11+MaxNew)), now, time.Time{}, 0),
		"a pattern added the same day":          Step(prev, next(6, 0, list(0, 11)), now, time.Time{}, 0),
		"too far ahead":                         Step(prev, next(6+MaxAhead, 1, list(0, 10)), now, time.Time{}, 0),
		"dated before the one in force":         Step(prev, next(6, -1, list(0, 10)), now, time.Time{}, 0),
		"dated after the clock":                 Step(prev, next(6, 5, list(0, 10)), now, time.Time{}, 0),
		"more than the days since it was taken": Step(prev, next(6, 3, list(0, 10+2*MaxNew)), now, now.AddDate(0, 0, -1), 0),
	}
	for what, err := range bad {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", what, err)
		}
	}
	old := map[string]error{
		"not above the one in force":     Step(prev, next(5, 1, list(0, 10)), now, time.Time{}, 0),
		"below what the key gave before": Step(nil, next(4, 1, list(0, 10)), now, time.Time{}, 9),
	}
	for what, err := range old {
		if !errors.Is(err, ErrOld) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// The signature covers the format, the signature domain and the body.
func TestMessage(t *testing.T) {
	if got := string(Message([]byte(`{"sequence":1}`))); got != "wea-rules-auto/1 rules-auto\n{\"sequence\":1}" {
		t.Fatalf("message %q", got)
	}
}

func TestCheckPatternRejectsInvalidID(t *testing.T) {
	p := rulematch.Pattern{ID: "auto.BAD ID", Where: "query", Match: []byte("union select")}
	if err := CheckPattern(p); !errors.Is(err, ErrInvalid) {
		t.Fatalf("CheckPattern(%q): got %v, want ErrInvalid", p.ID, err)
	}
}

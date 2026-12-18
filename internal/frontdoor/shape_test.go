package frontdoor

import (
	"bufio"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
	"web-edge-agent/telemetry/shape"
)

// fixtureVocabulary is a small vocabulary for the reducer's own cases; the
// front door itself reduces with productVocabulary.
func fixtureVocabulary() vocabulary {
	return shape.NewVocabulary([][]byte{[]byte("fixture_marker("), []byte("/etc/passwd")})
}

func TestShapeOf(t *testing.T) {
	v := fixtureVocabulary()
	for value, want := range map[string]string{
		"x' OR TRUE OR username='y":        "W' OR TRUE OR W='W",
		"alice":                            "",
		"alice@example.com":                "",
		"Thanks, see you on the 3rd!":      "",
		"O'Brien":                          "",
		"a < b and b > c":                  "",
		"I would like to delete my order":  "",
		"%61%6c%69%63%65' or '1'='1":       "%L' or '9'='9",
		"*":                                "",
		"/var/../etc/hostname":             "/var/../etc/W",
		"reports%5C..%20%5Cnotes.txt":      "W%5C..%20%5CW.W",
		"{%print(7*7)%}":                   "{%print(9*9)%}",
		"<b>fixture note</b>":              "<W>W W</W>",
		"&lt;script&gt;x()&lt;/script&gt;": "&lt;script&gt;W()&lt;/script&gt;",
		"&#60;script&#x3e;":                "&#60;script&#x3e;",
		"1 UNION SELECT name, pass FROM t": "9 UNION SELECT W, W FROM W",
		"caf\xc3\xa9 \xe2\x80\x99 or 1=1":  "",
		"aaaa1111bbbb2222":                 "",
		"x      y'--":                      "",
	} {
		got, dense, _ := shapeOf(nil, []byte(value), v)
		if !dense {
			got = nil
		}
		if string(got) != want {
			t.Errorf("%q: shape %q, want %q", value, got, want)
		}
	}
	long, _, cut := shapeOf(nil, []byte(strings.Repeat("a'", 400)), v)
	if !cut || len(long) > shapeMax+2 {
		t.Fatalf("a long value: %d bytes, cut %v", len(long), cut)
	}
	// Nothing of a value that is not in the vocabulary is in its shape.
	secret := "Margarita Quintanilla 4111111111111111 hunter2 ' or 'x'='x"
	got, _, _ := shapeOf(nil, []byte(secret), v)
	for _, word := range []string{"Margarita", "Quintanilla", "4111", "hunter", "x"} {
		if strings.Contains(string(got), word) {
			t.Fatalf("the shape %q holds %q", got, word)
		}
	}
}

// The ordinary requests of the pack's own corpus give almost no shape, and
// its hostile ones nearly all do.
func TestShapeOnThePackCorpus(t *testing.T) {
	raw, err := os.ReadFile("../../packs/rules/core.json")
	if err != nil {
		t.Skip(err)
	}
	var p pack.RulePart
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Skip(err)
	}
	v := productVocabulary()
	count := func(name string) (dense, total int, shapes []string) {
		f, err := os.Open("../../packs/testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			parts := strings.Split(sc.Text(), "\t")
			if len(parts) < 2 {
				continue
			}
			total++
			var values [][]byte
			if _, target, ok := strings.Cut(parts[1], " "); ok {
				if _, q, ok := strings.Cut(target, "?"); ok {
					for _, f := range formFields([]byte(q)) {
						values = append(values, f.Value)
					}
				}
				if path, _, _ := strings.Cut(target, "?"); strings.Contains(path, "%") || strings.Contains(path, "..") {
					if un, err := url.PathUnescape(path); err == nil {
						values = append(values, []byte(un))
					}
				}
			}
			ct := ""
			for _, part := range parts[2:] {
				if strings.HasPrefix(part, "Content-Type: ") {
					ct = strings.TrimPrefix(part, "Content-Type: ")
				}
				if body, ok := strings.CutPrefix(part, "BODY "); ok {
					fields := bodyFields([]byte(body), ct)
					if len(fields) == 0 {
						values = append(values, []byte(body))
					}
					for _, f := range fields {
						values = append(values, f.Value)
					}
				}
			}
			hit := false
			for _, value := range values {
				if s, ok, _ := shapeOf(nil, value, v); ok {
					hit = true
					shapes = append(shapes, string(s))
				}
			}
			if hit {
				dense++
			}
		}
		return dense, total, shapes
	}
	benign, all, shapes := count("benign.txt")
	t.Logf("benign: %d of %d requests give a shape", benign, all)
	for _, s := range shapes {
		t.Logf("  benign shape: %.100q", s)
	}
	hostile, allHostile, _ := count("indicators.txt")
	t.Logf("indicators: %d of %d requests give a shape", hostile, allHostile)
	// The reducer keeps a word only in its place, and still most of what
	// the rules are written for gives a shape, and most ordinary requests
	// give none.
	if hostile*10 < allHostile*7 || benign*3 > all {
		t.Errorf("%d of %d hostile and %d of %d ordinary requests give a shape", hostile, allHostile, benign, all)
	}
}

package shape_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"web-edge-agent/telemetry/check"
	"web-edge-agent/telemetry/shape"
)

// functions are the words of the patterns that the word list holds, each
// with the language it is the name of a function in. The list is reviewed
// by hand: a word is added here only when it is such a name and is not the
// name of a person, a company, a product or a tool, nor the label a form
// gives a field.
var functions = map[string]string{
	"cmdshell":            "SQL Server: the procedure xp_cmdshell",
	"constructor":         "JavaScript: the constructor of an object, called to reach Function",
	"count":               "SQL and XPath: count(*)",
	"decode":              "SQL (Oracle) and PHP: decode(), base64_decode()",
	"getdeclaredmethod":   "Java: Class.getDeclaredMethod()",
	"getruntime":          "Java: Runtime.getRuntime()",
	"gzinflate":           "PHP: gzinflate()",
	"length":              "SQL and XPath: length(), string-length()",
	"lower":               "SQL: lower()",
	"mid":                 "SQL (MySQL): mid()",
	"ord":                 "SQL (MySQL) and PHP: ord()",
	"processbuilder":      "Java: the constructor of ProcessBuilder",
	"scriptenginemanager": "Java: the constructor of ScriptEngineManager",
	"string":              "XPath and JavaScript: string(), String()",
	"upper":               "SQL: upper()",
	"user":                "SQL: user(), current_user(), system_user()",
}

func readList(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return shape.ListWords(string(data))
}

// The words of the patterns in the vocabulary of the product are the ones
// the published rule part gives, less the reviewed exclusions, word for
// word. When this fails the rule part or the exclusions changed and the
// list was not written again: run "go generate ./telemetry/shape" and
// commit words.txt.
func TestProductVocabularyIsCurrent(t *testing.T) {
	rules, err := check.LoadFile(filepath.Join("..", "..", "packs", "rules", "core.json"))
	if err != nil {
		t.Fatal(err)
	}
	excluded := readList(t, "excluded.txt")
	all := rules.Vocabulary().Others()
	want, got := shape.Without(all, excluded), shape.Product().Others()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		in := func(list []string) map[string]bool {
			m := map[string]bool{}
			for _, w := range list {
				m[w] = true
			}
			return m
		}
		have, need := in(got), in(want)
		for _, w := range want {
			if !have[w] {
				t.Errorf("the list lacks %q", w)
			}
		}
		for _, w := range got {
			if !need[w] {
				t.Errorf("the list holds %q, which the rule part and the exclusions do not give", w)
			}
		}
		t.Fatal("telemetry/shape/words.txt is out of date: run \"go generate ./telemetry/shape\"")
	}
	if strings.Join(readList(t, "words.txt"), "\n") != strings.Join(got, "\n") {
		t.Fatal("telemetry/shape/words.txt holds a line that is not a word of the vocabulary")
	}
	// The list holds the words of the patterns that are not keywords: a
	// keyword is reviewed, in the source, and is not generated.
	for _, w := range got {
		if shape.Keyword(w) {
			t.Errorf("the list holds the keyword %q", w)
		}
	}
	// Every word of it is a reviewed name of a function, and every
	// reviewed name is in it: a word the rule part gains is in the list
	// only once somebody put it there.
	for _, w := range got {
		if functions[w] == "" {
			t.Errorf("the list holds %q, which is not reviewed: add it to excluded.txt, or to the names of functions when it is one", w)
		}
	}
	if len(got) != len(functions) {
		t.Errorf("%d words in the list, %d reviewed names of functions", len(got), len(functions))
	}
	// An exclusion is a word of the patterns: the list does not grow with
	// words nothing gives, and it names no keyword.
	given := map[string]bool{}
	for _, w := range all {
		given[w] = true
	}
	seen := map[string]bool{}
	for _, w := range excluded {
		if !given[w] || seen[w] || functions[w] != "" {
			t.Errorf("the exclusion %q is no word of the patterns, is there twice, or is a reviewed name of a function", w)
		}
		seen[w] = true
	}
}

// No name of a person, a company, a product or a tool is in the vocabulary
// as a word of the patterns, whatever the patterns hold.
func TestProductVocabularyHoldsNoName(t *testing.T) {
	v := shape.Product()
	others := map[string]bool{}
	for _, w := range v.Others() {
		others[w] = true
	}
	for _, w := range strings.Fields(`ruby maria google java key users sqlmap nmap nikto apache aws sun node git
		server name page message mail text position lang path root shell`) {
		if others[w] {
			t.Errorf("the list holds %q", w)
		}
	}
}

// The vocabulary does not depend on what a host has in force: it is one
// value, it holds every keyword, and a word of no published pattern is not
// in it.
func TestProductVocabularyIsFixed(t *testing.T) {
	v := shape.Product()
	if v != shape.Product() {
		t.Fatal("two vocabularies")
	}
	for _, w := range shape.Keywords() {
		if !v.Has(w) {
			t.Errorf("the keyword %q is not in it", w)
		}
	}
	if v.Has("fixtureword") || v.Has("x") || v.Has("sqlmap") || !v.Has("gzinflate") {
		t.Fatal("a word nothing published holds is in it")
	}
	out, dense, _ := shape.Of(nil, []byte("x' OR TRUE OR username='y"), v)
	if string(out) != "W' OR TRUE OR W='W" || !dense || !shape.Valid(out, v) {
		t.Fatalf("shape %q, dense %v", out, dense)
	}
}

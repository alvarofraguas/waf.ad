package shape_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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
	"attr":                "Jinja2: the built-in attr() filter used to bypass attribute access",
	"cmdshell":            "SQL Server: the procedure xp_cmdshell",
	"constructor":         "JavaScript: the constructor of an object, called to reach Function",
	"count":               "SQL and XPath: count(*)",
	"cycler":              "Jinja2: the built-in cycler() helper",
	"decode":              "SQL (Oracle) and PHP: decode(), base64_decode()",
	"getdeclaredmethod":   "Java: Class.getDeclaredMethod()",
	"getenv":              "Java, PHP and C: System.getenv(), getenv()",
	"getproperties":       "Java: System.getProperties()",
	"getproperty":         "Java: System.getProperty()",
	"getrealpath":         "Java: ServletContext.getRealPath()",
	"getruntime":          "Java: Runtime.getRuntime()",
	"gzinflate":           "PHP: gzinflate()",
	"joiner":              "Jinja2: the built-in joiner() helper",
	"length":              "SQL and XPath: length(), string-length()",
	"lipsum":              "Jinja2: the built-in lipsum() helper",
	"lower":               "SQL: lower()",
	"mid":                 "SQL (MySQL): mid()",
	"namespace":           "Jinja2: the built-in namespace() helper",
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

// The specification prints the list of words a shape can hold, and it is
// the list of this version: the keywords and the names of functions of the
// published patterns, word for word.
func TestSpecificationPrintsTheWords(t *testing.T) {
	spec, err := os.ReadFile(filepath.Join("..", "..", "SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?m)^- \\*\\*The list of words\\.\\*\\* .*The keywords, (\\d+) words: `([a-z ]+)`\\. The names of functions of the published patterns, (\\d+) words, [^`]*`\\(` [^`]*`([a-z ]+)`\\.").FindSubmatch(spec)
	if m == nil {
		t.Fatal("SPEC.md section 6.11 does not print the list of words")
	}
	for _, list := range []struct {
		what, printed string
		want          []string
	}{
		{"keywords", string(m[2]), shape.Keywords()},
		{"names of functions", string(m[4]), shape.Product().Others()},
	} {
		if list.printed != strings.Join(list.want, " ") {
			t.Errorf("the %s SPEC.md prints are not the ones of this version:\n%s\nwant\n%s", list.what, list.printed, strings.Join(list.want, " "))
		}
	}
	if string(m[1]) != strconv.Itoa(len(shape.Keywords())) || string(m[3]) != strconv.Itoa(len(shape.Product().Others())) {
		t.Errorf("SPEC.md counts %s keywords and %s names of functions", m[1], m[3])
	}
	// The lists of the words of the published patterns, each with its
	// place, as the source has them.
	if !strings.Contains(string(spec), shape.Printed()) {
		t.Errorf("SPEC.md section 6.11 does not print the lists of words of this version:\n%s", shape.Printed())
	}
}

// What is said of the letters a shape holds is the same sentence wherever
// it is printed, and no place says that a shape holds no name: a name that
// is a word of the list is kept where the list has it.
func TestStatementOfWhatAShapeHolds(t *testing.T) {
	const short = "no request, no address; of a value only its punctuation and words of a fixed public list of the keywords and names the published rules look for"
	space := regexp.MustCompile(`'?\s+'?\s*`)
	root := filepath.Join("..", "..")
	for _, name := range []string{
		"README.md", "docs/runbook.md", "internal/agent/sending.go",
		"deploy/linux/agent/install-agent.sh", "deploy/linux/agent/upgrade-agent.sh", "deploy/windows/wea-common.ps1",
	} {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		text := space.ReplaceAllString(string(data), " ")
		if !strings.Contains(text, short) {
			t.Errorf("%s does not say what a shape holds of a value: %q", name, short)
		}
		for _, more := range []string{"no address, no name", "no address and no name", "number and name replaced", "no value of a request)", "typed about themselves"} {
			if strings.Contains(text, more) {
				t.Errorf("%s says %q, which is more than the reducer does", name, more)
			}
		}
	}
	spec, err := os.ReadFile(filepath.Join(root, "SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"A shape holds no letter of a value except words of a fixed list, printed above (\"The list of words\"): words of query, markup and command languages, and the names of files, directories, commands, classes and tools that the published patterns look for",
		"a word a person typed that is on that list stays when it stands where the list has it",
	} {
		if !strings.Contains(string(spec), want) {
			t.Errorf("SPEC.md does not say: %s", want)
		}
	}
	for _, more := range []string{"typed about themselves", "so no name of a person", "later only while the notifier is not connected"} {
		if strings.Contains(string(spec), more) {
			t.Errorf("SPEC.md says %q", more)
		}
	}
}

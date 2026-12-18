package shape

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// publishedPatterns is what the patterns of the published rule part look
// for, in lower case.
func publishedPatterns(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "packs", "rules", "core.json"))
	if err != nil {
		t.Fatal(err)
	}
	var part struct {
		Patterns []struct {
			Match []byte `json:"match"`
		} `json:"patterns"`
	}
	if err := json.Unmarshal(data, &part); err != nil || len(part.Patterns) == 0 {
		t.Fatalf("the rule part: %v", err)
	}
	out := make([]string, len(part.Patterns))
	for i, p := range part.Patterns {
		out[i] = strings.ToLower(string(p.Match))
	}
	return out
}

// Every word of every list is a word of the published rule part: an entry
// stands in a pattern as it is written in the list, and is not a piece of a
// longer word there. Nothing else can be in a list, so nothing a visitor
// typed, and nothing of an operator's own pack, is ever kept for one.
func TestListWordsAreOfThePublishedPatterns(t *testing.T) {
	patterns := publishedPatterns(t)
	held := func(entry string) bool {
		for _, p := range patterns {
			for from := 0; ; {
				i := strings.Index(p[from:], entry)
				if i < 0 {
					break
				}
				i += from
				end := i + len(entry)
				if (i == 0 || !letter(p[i-1]) || !letter(entry[0])) && (end == len(p) || !letter(p[end])) {
					return true
				}
				from = i + 1
			}
		}
		return false
	}
	seen := map[string]bool{}
	n := 0
	for _, l := range Lists() {
		if len(l.Words) == 0 || l.Place == "" {
			t.Errorf("the list %s has no word or no place", l.Name)
		}
		for _, w := range l.Words {
			n++
			if w != strings.ToLower(w) {
				t.Errorf("%s: %q is not in lower case", l.Name, w)
			}
			if !held(w) {
				t.Errorf("%s: %q is in no pattern of the published rule part", l.Name, w)
			}
			if seen[l.Name+" "+w] {
				t.Errorf("%s: %q is there twice", l.Name, w)
			}
			seen[l.Name+" "+w] = true
		}
	}
	if n < 100 {
		t.Fatalf("the lists hold %d words", n)
	}
}

// For each of the families whose signal is a word, a value of that kind
// gives a dense shape that still holds the word, and holds no other letter
// of the value. The values are inert: none is a working request.
func TestFamiliesKeepTheirWord(t *testing.T) {
	v := Product()
	for _, c := range []struct{ family, value, want string }{
		{"cmdi", "x;certutil -f a.txt", "W;certutil -W W.W"},
		{"cmdi", "host&hostname", "W&hostname"},
		{"cmdi", "1|reg query HKLM", "9|reg query W"},
		{"cmdi", "/bin/sh -c id", "/bin/sh -W W"},
		{"cmdi", "cmd.exe /c dir", "cmd.exe /W W"},
		{"cmdi", "x${IFS}y;env", "W${IFS}W;env"},
		{"cmdi", `%windir%\system32\cmd.exe`, `%windir%\W\cmd.exe`},
		{"cmdi", "a;php -r 1", "W;php -W 9"},
		{"traversal", "../../../root/notes.txt", "../../../root/W.W"},
		{"traversal", "/var/www/html/index.php", "/var/www/W/W.W"},
		{"traversal", `..\..\boot.ini`, `..\..\boot.ini`},
		{"traversal", "/private/etc/hosts", "/private/etc/W"},
		{"traversal", `c:\programdata\app`, `W:\programdata\W`},
		{"traversal", "..;/WEB-INF/web.xml", "..;/WEB-INF/W.W"},
		{"traversal", "zip://archive.zip#x.txt", "zip://W.W#W.W"},
		{"rfi", "ftp://files.example/inc.txt", "ftp://W.W/W.W"},
		{"rfi", "zip://files.example/inc.txt", "zip://W.W/W.W"},
		{"rfi", "http://203.0.113.9/inc.txt?", "http://9.9.9.9/W.W?"},
		{"ssrf", "http://localhost/admin", "http://localhost/W"},
		{"ssrf", "http://metadata.google.internal/computeMetadata/v1/", "http://metadata.google.internal/computeMetadata/W/"},
		{"ssrf", "http://203.0.113.9/latest/meta-data/", "http://9.9.9.9/W/meta-data/"},
		{"ssrf", "gopher://localhost:70/x", "gopher://localhost:9/W"},
		{"deser", "org.apache.commons.collections.functors.Fixture", "org.apache.commons.collections.W.W"},
		{"deser", "com.sun.rowset.JdbcRowSetImpl", "com.sun.rowset.JdbcRowSetImpl"},
		{"deser", "<type>System.Diagnostics.Process</type>", "<W>System.Diagnostics.Process</W>"},
		{"deser", "!!python/object/apply:fixture.name", "!!python/object/W:W.W"},
		{"deser", `O:8:"__PHP_Incomplete_Class":0:{}`, `W:9:"__PHP_Incomplete_Class":9:{}`},
		{"deser", "com.fixture.internal.TemplatesImpl", "W.W.W.TemplatesImpl"},
		{"nosql", `{"$ne":null}`, `{"$ne":W}`},
		{"nosql", `{"user":{"$gt":""}}`, `{"W":{"$gt":""}}`},
		{"nosql", "[$ne]=1", "[$ne]=9"},
		{"nosql", "[$regex]=.*", "[$regex]=.*"},
		{"secretfile", "/.env", "/.env"},
		{"secretfile", "/.git/config", "/.git/W"},
		{"secretfile", "/backup.sql", "/backup.sql"},
		{"secretfile", "/wp-config.php.bak", "/wp-config.php.bak"},
		{"secretfile", "/app/settings.php.old", "/W/W.W.old"},
		{"secretfile", "server.key", "W.key"},
		{"secretfile", "/site/web.config", "/W/web.config"},
		{"secretfile", "/home/fixture/.ssh/id_rsa", "/W/W/.ssh/id_rsa"},
		{"scanner", "sqlmap/1.7.2#stable (https://fixture.example)", "sqlmap/9.9.9#W (https://W.W)"},
		{"scanner", "Mozilla/5.00 (Nikto/2.1.6) (Test:Port Check)", "W/9.9 (Nikto/9.9.9) (W:W W)"},
		{"scanner", "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://fixture.example/a.html)", "W/9.9 (W; Nmap Scripting Engine; https://W.W/W.W)"},
		{"scanner", "WPScan v3.8.25 (https://fixture.example/scanner)", "WPScan W.9.9 (https://W.W/W)"},
		{"scanner", "(Hydra)", "(Hydra)"},
		{"scanner", "gobuster/3.6", "gobuster/9.9"},
	} {
		got, dense, cut := Of(nil, []byte(c.value), v)
		if string(got) != c.want || !dense || cut {
			t.Errorf("%s: %q gives %q (dense %v), want %q and dense", c.family, c.value, got, dense, c.want)
		}
		if valid, d := Check(got, v); !valid || !d {
			t.Errorf("%s: the shape %q of %q is valid %v and dense %v to a reader", c.family, got, c.value, valid, d)
		}
	}
}

// The same words in the text a person writes keep no letter: a word of a
// list is kept by its place and never by its letters. Each line below holds
// words of the lists where a sentence, a name or an ordinary value has
// them, and its shape is punctuation and classes only.
func TestOrdinaryTextKeepsNoListWord(t *testing.T) {
	v := Product()
	for _, value := range []string{
		"I ran nikto and hydra against my own server",
		"please route the old key to the root user and save it where it exists",
		"the tree by the private lib was set for the run",
		"my localhost is slow, see boot.ini and web.config",
		"use java.lang.Runtime for that",
		"the price is $gt and $lt",
		"notes.pem is attached here",
		"a backup of the database.sql file",
		"Nikto is a scanner",
		"nuclei - a tool",
		"we use sqlmap/nmap here",
		"Sqlmap, Nessus and OpenVAS are tools",
		"my hostname is fixture and my env is set",
		"local users cache their mail in a spool",
		"the snap of the volumes was not run",
		"regex is hard; where to start?",
		"a private key (old) and a new one",
		"Reg add your name, sc query later",
		"the opt in for mail",
		"cmd.exe is a program and win.ini is a file",
		"old/new and private/public",
		"the .env file and the .git directory",
		"I like ysoserial talks",
		"dear localhost, hello",
		"alice@localhost",
		"users",
		"private",
		"Hydra",
		"where",
		"save",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"curl/8.7.1",
		"python-requests/2.32.3",
		`C:\Users\maria\Documents\old\key notes.txt`,
		"https://www.fixture.example/private/users/old?key=1&save=2",
		`{"where":"here","exists":true,"regex":"a.*","private":"old.key"}`,
		`{"note":"$ne"}`,
		"price[usd]=1",
	} {
		got, _, _ := Of(nil, []byte(value), v)
		for _, l := range Lists() {
			for _, w := range l.Words {
				for _, part := range strings.FieldsFunc(w, func(r rune) bool { return !letter(byte(r)) }) {
					if holdsWord(got, part) {
						t.Errorf("%q gives %q, which holds %q of the list %s", value, got, part, l.Name)
					}
				}
			}
		}
		for _, b := range got {
			if letter(b) && b != Word {
				// Any other letter is one of a keyword in its own place.
				if !strings.Contains(value, "https://") && !strings.Contains(value, `"where"`) {
					t.Errorf("%q gives %q, which holds letters", value, got)
				}
				break
			}
		}
	}
}

// holdsWord reports whether shape holds word as a whole run of letters.
func holdsWord(shape []byte, word string) bool {
	low := bytes.ToLower(shape)
	for from := 0; ; {
		i := bytes.Index(low[from:], []byte(word))
		if i < 0 {
			return false
		}
		i += from
		end := i + len(word)
		if (i == 0 || !letter(low[i-1])) && (end == len(low) || !letter(low[end])) {
			return true
		}
		from = i + 1
	}
}

// The shape of a shape is that shape for values written with the words of
// the lists too: what a reader checks a shape by (Check) holds for every
// shape a host can make with them.
func TestShapeOfAListShapeIsItself(t *testing.T) {
	v := Product()
	var pieces []string
	for _, l := range Lists() {
		pieces = append(pieces, l.Words...)
	}
	pieces = append(pieces, "abc", "Maria", "x1", "42", "7", "etc", "var", "windows", "http", "select", "or")
	marks := []string{"/", "\\", ".", "-", "_", ":", ";", "|", "&", "$", "(", ")", "[", "]", "{", "}", `"`, "'", "%", "=", "?", "#", "!", "~", "@", ",", "<", ">", " ", "  ", "//", "://", "${", "..", "__", "!!", "%00"}
	rng := rand.New(rand.NewSource(7))
	n := 300000
	if testing.Short() {
		n = 30000
	}
	for range n {
		var b []byte
		for k := 2 + rng.Intn(9); k > 0; k-- {
			if rng.Intn(5) < 2 {
				w := pieces[rng.Intn(len(pieces))]
				if rng.Intn(6) == 0 {
					w = strings.ToUpper(w[:1]) + w[1:]
				}
				b = append(b, w...)
			} else {
				b = append(b, marks[rng.Intn(len(marks))]...)
			}
		}
		got, dense, _ := Of(nil, b, v)
		again, denseAgain, cut := Of(nil, got, v)
		if cut || !bytes.Equal(got, again) || dense != denseAgain {
			t.Fatalf("%q gives %q (dense %v), which gives %q (dense %v)", b, got, dense, again, denseAgain)
		}
	}
}

// The name of a field gives a value its operator and nothing else of it.
func TestOperatorOfAFieldName(t *testing.T) {
	for name, want := range map[string]string{
		"user[$ne]": "[$ne]=", "$gt": "[$gt]=", "a[b][$regex]": "[$regex]=",
		"user": "", "$price": "", "user[$NE]": "", "user[ne]": "", "[$ne]x": "", "$": "", "user[$nee]": "",
	} {
		got, ok := Operator([]byte(name))
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q, %v", name, got, ok)
		}
	}
	got, dense, _ := Of(nil, []byte("[$ne]=fixture"), Product())
	if string(got) != "[$ne]=W" || !dense {
		t.Errorf("the shape of a value under an operator: %q, dense %v", got, dense)
	}
}

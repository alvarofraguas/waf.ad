package shape

import (
	"bytes"
	"strings"
	"testing"
)

func fixtureVocabulary() *Vocabulary {
	return NewVocabulary([][]byte{[]byte("union select"), []byte("/etc/passwd")})
}

func TestOf(t *testing.T) {
	v := fixtureVocabulary()
	for value, want := range map[string]string{
		"x' OR TRUE OR username='y":        "W' OR TRUE OR W='W",
		"alice":                            "",
		"alice@example.com":                "",
		"Thanks, see you on the 3rd!":      "",
		"O'Brien":                          "",
		"a < b and b > c":                  "W < W and W > W",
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
		got, dense, _ := Of(nil, []byte(value), v)
		if len(got) > 0 && !Valid(got, v) {
			t.Errorf("%q: the shape %q is not valid", value, got)
		}
		if !dense {
			got = nil
		}
		if string(got) != want {
			t.Errorf("%q: shape %q, want %q", value, got, want)
		}
	}
	long, _, cut := Of(nil, []byte(strings.Repeat("a'", 400)), v)
	if !cut || len(long) > Max+2 {
		t.Fatalf("a long value: %d bytes, cut %v", len(long), cut)
	}
	// Nothing of a value that is not in the vocabulary is in its shape.
	secret := "Margarita Quintanilla 4111111111111111 hunter2 ' or 'x'='x"
	got, _, _ := Of(nil, []byte(secret), v)
	for _, word := range []string{"Margarita", "Quintanilla", "4111", "hunter", "x"} {
		if strings.Contains(string(got), word) {
			t.Fatalf("the shape %q holds %q", got, word)
		}
	}
}

// A shape is appended to what dst holds and is never longer than Max,
// wherever the value is cut: a word or an escape that does not fit is left
// out whole.
func TestOfKeepsToMax(t *testing.T) {
	v := fixtureVocabulary()
	for _, unit := range []string{"a'", "select ", "%41", "&#x1F600;", "\xc3\xa9x", "union(1)", "\\u00e9 select"} {
		for pad := 0; pad < 12; pad++ {
			value := strings.Repeat("'", pad) + strings.Repeat(unit, 300)
			got, _, cut := Of([]byte("kept"), []byte(value), v)
			if !bytes.HasPrefix(got, []byte("kept")) {
				t.Fatalf("%q: dst was not kept", unit)
			}
			got = got[4:]
			if !cut || len(got) > Max || len(got) < Max-16 {
				t.Fatalf("%q, pad %d: %d bytes, cut %v", unit, pad, len(got), cut)
			}
			if !Valid(got, v) {
				t.Fatalf("%q, pad %d: the cut shape %q is not valid", unit, pad, got)
			}
		}
	}
}

func TestVocabulary(t *testing.T) {
	v := NewVocabulary([][]byte{[]byte("Fixture_marker(x"), []byte("a b cd"), nil})
	for word, want := range map[string]bool{
		"fixture": true, "MARKER": true, "Cd": true, "select": true,
		"x": false, "a": false, "fixturemarker": false, "": false, "alice": false,
	} {
		if v.Has(word) != want {
			t.Errorf("Has(%q) = %v", word, !want)
		}
	}
	if base := NewVocabulary(nil).Len(); base < 100 || v.Len() != base+3 {
		t.Fatalf("%d words, want the %d of the keyword list and 3 more", v.Len(), base)
	}
	for _, w := range Keywords() {
		if !v.Has(w) || w != strings.ToLower(w) || len(w) < 2 {
			t.Fatalf("keyword %q", w)
		}
	}
	var none *Vocabulary
	if none.Has("select") || none.Len() != 0 {
		t.Fatal("a nil vocabulary holds a word")
	}
	if got, dense, _ := Of(nil, []byte("1 union select 2"), none); string(got) != "9 W W 9" || dense {
		t.Fatalf("with no vocabulary: %q, dense %v", got, dense)
	}
	// The list handed out is a copy.
	Keywords()[0] = "changed"
	if Keywords()[0] == "changed" {
		t.Fatal("Keywords gave out its own list")
	}
}

func TestValid(t *testing.T) {
	v := fixtureVocabulary()
	for shape, want := range map[string]bool{
		"W' OR TRUE OR W='W":         true,
		"9 UNION SELECT W, W FROM W": true,
		"&#60;script&#x3e;":          true,
		"W%5C..%20%5CW.W":            true,
		"\\x41\\u00e9%7e":            true,
		"WUW U9 UselectU":            true,
		"W\r\nW\tW":                  true,
		"/etc/passwd":                true,
		"'":                          true,

		"":                    false,
		"alice":               false, // a word that is not public
		"W' or alice='W":      false,
		"w":                   false, // the marker is the upper-case letter
		"u":                   false,
		"x":                   false,
		"WW":                  false, // one run of letters is one word
		"selectunion":         false,
		"Wselect":             false,
		"selectW":             false,
		"UU":                  false,
		"99":                  false,
		"4111":                false, // a digit that is not the marker
		"W=1":                 false,
		"%4":                  false, // not an escape: the 4 is a digit
		"\\x4g":               false,
		"&#12345678;":         false, // longer than a reference is kept
		"W   W":               false, // more white space than a shape keeps
		"W \t\nW":             false,
		"W\x00W":              false,
		"W\x7fW":              false,
		"caf\xc3\xa9":         false,
		"W\vW":                false,
		"select\x0cunion":     false,
		"' OR username='root": false,
	} {
		if got := Valid([]byte(shape), v); got != want {
			t.Errorf("Valid(%q) = %v, want %v", shape, got, want)
		}
	}
	for shape, want := range map[string]bool{"W' or alice='W\r\n\t": true, "": false, "W\x00": false, "caf\xc3\xa9": false, "\x7f": false} {
		if InAlphabet([]byte(shape)) != want {
			t.Errorf("InAlphabet(%q) = %v", shape, !want)
		}
	}
	if !InAlphabet(bytes.Repeat([]byte("'"), Max)) || InAlphabet(bytes.Repeat([]byte("'"), Max+1)) {
		t.Fatal("the limit of the alphabet check is not Max bytes")
	}
	// The length is part of it.
	if !Valid(bytes.Repeat([]byte("'"), Max), v) || Valid(bytes.Repeat([]byte("'"), Max+1), v) {
		t.Fatal("the limit is not Max bytes")
	}
	// A word is valid only with the vocabulary that holds it.
	other := NewVocabulary([][]byte{[]byte("fixture")})
	if !Valid([]byte("fixture('W')"), other) || Valid([]byte("fixture('W')"), v) || Valid([]byte("fixture('W')"), nil) {
		t.Fatal("a pattern word is valid without the pattern")
	}
	// A nil vocabulary holds no word at all; one made of no patterns holds
	// the keyword list.
	if Valid([]byte("W' OR 9=9"), nil) || !Valid([]byte("W' OR 9=9"), NewVocabulary(nil)) || !Valid([]byte("W'=9"), nil) {
		t.Fatal("the keywords are not what a vocabulary of no patterns holds")
	}
}

// FuzzValid: Valid never panics on any bytes, and every shape Of makes of
// any value is valid, within Max, and holds nothing but the alphabet.
func FuzzValid(f *testing.F) {
	for _, seed := range []string{
		"", "W' OR TRUE OR W='W", "x' OR TRUE OR username='y", "%", "%4", "%41", "\\x", "\\u00", "&#", "&#x;", "&#x1F600;",
		"UUWW99", "caf\xc3\xa9 \xe2\x80\x99 or 1=1", "a\x00b\x7fc", strings.Repeat("select ", 60), strings.Repeat("&#1234567;", 40),
		" \t\r\n \t\r\n", "selectUunionUW", "\xff\xfe", "/var/../etc/hostname",
	} {
		f.Add([]byte(seed))
	}
	v := fixtureVocabulary()
	f.Fuzz(func(t *testing.T, data []byte) {
		if (Valid(data, v) || Valid(data, nil)) && !InAlphabet(data) {
			t.Fatalf("%q is valid and not in the alphabet", data)
		}
		for _, vocab := range []*Vocabulary{v, nil} {
			got, _, cut := Of(nil, data, vocab)
			if len(got) > Max {
				t.Fatalf("a shape of %d bytes", len(got))
			}
			if len(got) > 0 && !Valid(got, vocab) {
				t.Fatalf("%q gives the shape %q, which is not valid", data, got)
			}
			if !cut && len(got) > len(data) {
				t.Fatalf("the shape of %d bytes is %d bytes", len(data), len(got))
			}
			for _, b := range got {
				if b >= 0x7f || b < 0x20 && !space(b) {
					t.Fatalf("%q gives the shape %q, with the byte %#x", data, got, b)
				}
			}
		}
	})
}

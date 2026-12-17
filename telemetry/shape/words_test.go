package shape_test

import (
	"path/filepath"
	"strings"
	"testing"

	"web-edge-agent/telemetry/check"
	"web-edge-agent/telemetry/shape"
)

// The vocabulary of the product is the one the published rule part gives,
// word for word. When this fails the rule part changed and the list was not
// written again: run "go generate ./telemetry/shape" and commit words.txt.
func TestProductVocabularyIsCurrent(t *testing.T) {
	rules, err := check.LoadFile(filepath.Join("..", "..", "packs", "rules", "core.json"))
	if err != nil {
		t.Fatal(err)
	}
	want, got := rules.Vocabulary().Words(), shape.Product().Words()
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
				t.Errorf("the list holds %q, which the rule part does not give", w)
			}
		}
		t.Fatal("telemetry/shape/words.txt is out of date: run \"go generate ./telemetry/shape\"")
	}
	if len(got) < len(shape.Keywords()) {
		t.Fatalf("only %d words", len(got))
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
	if v.Has("fixtureword") || v.Has("x") {
		t.Fatal("a word nothing published holds is in it")
	}
	out, dense, _ := shape.Of(nil, []byte("x' OR TRUE OR username='y"), v)
	if string(out) != "W' OR TRUE OR W='W" || !dense || !shape.Valid(out, v) {
		t.Fatalf("shape %q, dense %v", out, dense)
	}
}

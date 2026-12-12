package codefix

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func textFile(src string) File { return File{Name: "f.php", Lang: PHP, Source: []byte(src)} }

const header = "--- a/f.php\n+++ b/f.php\n"

func TestDiffPlacedByContent(t *testing.T) {
	src := "<?php\n$a = 1;\n$b = 2;\n$c = 3;\n$d = 4;\n"
	want := "<?php\n$a = 1;\n$b = 20;\n$c = 3;\n$d = 4;\n"
	for name, diff := range map[string]string{
		"right numbers":    header + "@@ -2,3 +2,3 @@\n $a = 1;\n-$b = 2;\n+$b = 20;\n $c = 3;\n",
		"wrong numbers":    header + "@@ -40,3 +40,3 @@\n $a = 1;\n-$b = 2;\n+$b = 20;\n $c = 3;\n",
		"wrong counts":     header + "@@ -2,9 +2,1 @@\n $a = 1;\n-$b = 2;\n+$b = 20;\n $c = 3;\n",
		"git header":       "diff --git a/f.php b/f.php\nindex 1111111..2222222 100644\n" + header + "@@ -3 +3 @@\n-$b = 2;\n+$b = 20;\n",
		"timestamps":       "--- f.php\t2026-12-06 12:00:00\n+++ f.php\t2026-12-06 12:01:00\n@@ -3 +3 @@\n-$b = 2;\n+$b = 20;\n",
		"crlf in the diff": strings.ReplaceAll(header+"@@ -3 +3 @@\n-$b = 2;\n+$b = 20;\n", "\n", "\r\n"),
	} {
		p, err := Validate(textFile(src), []byte(diff), roomy)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if string(p.Result) != want || p.Added != 1 || p.Removed != 1 {
			t.Errorf("%s: %q", name, p.Result)
		}
	}
}

func TestDiffKeepsLineEndings(t *testing.T) {
	diff := []byte(header + "@@ -2,3 +2,4 @@\n $a = 1;\n-$b = 2;\n+$b = 20;\n+$e = 5;\n $c = 3;\n")

	crlf := "<?php\r\n$a = 1;\r\n$b = 2;\r\n$c = 3;\r\n"
	p, err := Validate(textFile(crlf), diff, roomy)
	if err != nil {
		t.Fatal(err)
	}
	if want := "<?php\r\n$a = 1;\r\n$b = 20;\r\n$e = 5;\r\n$c = 3;\r\n"; string(p.Result) != want {
		t.Fatalf("CRLF file: %q", p.Result)
	}

	// A file with no final line ending keeps none, unless the diff
	// changes the last line.
	open := "<?php\n$a = 1;\n$b = 2;\n$c = 3;"
	p, err = Validate(textFile(open), diff, roomy)
	if err != nil {
		t.Fatal(err)
	}
	if want := "<?php\n$a = 1;\n$b = 20;\n$e = 5;\n$c = 3;"; string(p.Result) != want {
		t.Fatalf("open last line: %q", p.Result)
	}
	last := []byte(header + "@@ -3,2 +3,2 @@\n $b = 2;\n-$c = 3;\n\\ No newline at end of file\n+$c = 30;\n\\ No newline at end of file\n")
	p, err = Validate(textFile(open), last, roomy)
	if err != nil {
		t.Fatal(err)
	}
	if want := "<?php\n$a = 1;\n$b = 2;\n$c = 30;"; string(p.Result) != want {
		t.Fatalf("changed last line: %q", p.Result)
	}
	appended := []byte(header + "@@ -4 +4,2 @@\n $c = 3;\n+$d = 4;\n")
	p, err = Validate(textFile(open), appended, roomy)
	if err != nil {
		t.Fatal(err)
	}
	if want := "<?php\n$a = 1;\n$b = 2;\n$c = 3;\n$d = 4;\n"; string(p.Result) != want {
		t.Fatalf("appended line: %q", p.Result)
	}
}

func TestDiffRefused(t *testing.T) {
	src := "<?php\n$a = 1;\n$b = 2;\n$a = 1;\n$b = 2;\n"
	for _, c := range []struct {
		name, diff string
		want       Category
	}{
		{"empty", "", NotADiff},
		{"no hunk", header, NotADiff},
		{"no change", header + "@@ -2,2 +2,2 @@\n $a = 1;\n $b = 2;\n", NotADiff},
		{"same line back", header + "@@ -2 +2 @@\n-$a = 1;\n+$a = 1;\n", NotADiff},
		{"text before", "Sure.\n" + header + "@@ -3 +3 @@\n-$b = 2;\n+$b = 3;\n", NotADiff},
		{"text after", header + "@@ -3 +3 @@\n-$b = 2;\n+$b = 3;\nDone.\n", NotADiff},
		{"another path", "--- a/g.php\n+++ b/g.php\n@@ -3 +3 @@\n-$b = 2;\n+$b = 3;\n", OtherFile},
		{"parent path", "--- a/../f.php\n+++ b/../f.php\n@@ -3 +3 @@\n-$b = 2;\n+$b = 3;\n", OtherFile},
		{"renamed", "--- a/f.php\n+++ b/g.php\n@@ -3 +3 @@\n-$b = 2;\n+$b = 3;\n", OtherFile},
		{"created", "--- /dev/null\n+++ b/f.php\n@@ -0,0 +1 @@\n+<?php\n", OtherFile},
		{"deleted", "--- a/f.php\n+++ /dev/null\n@@ -1 +0,0 @@\n-<?php\n", OtherFile},
		{"second section", header + "@@ -3 +3 @@\n-$b = 2;\n+$b = 3;\n--- a/g.php\n+++ b/g.php\n@@ -1 +1 @@\n-x\n+y\n", OtherFile},
		{"second git section", header + "@@ -3 +3 @@\n-$b = 2;\n+$b = 3;\ndiff --git a/g.php b/g.php\n", OtherFile},
		{"git header for another path", "diff --git a/g.php b/g.php\n" + header + "@@ -3 +3 @@\n-$b = 2;\n+$b = 3;\n", OtherFile},
		{"context not in the file", header + "@@ -2,2 +2,2 @@\n $z = 9;\n-$b = 2;\n+$b = 3;\n", NoApply},
		{"two places, wrong number", header + "@@ -9,2 +9,2 @@\n $a = 1;\n-$b = 2;\n+$b = 3;\n", NoApply},
		{"insertion past the end", header + "@@ -99,0 +100 @@\n+$c = 3;\n", NoApply},
		{"nul byte", header + "@@ -3 +3 @@\n-$b = 2;\n+$b = \x00;\n", NotADiff},
		{"too large", header + "@@ -3 +3 @@\n-$b = 2;\n+" + strings.Repeat("x", MaxDiff) + "\n", NotADiff},
	} {
		p, err := Validate(textFile(src), []byte(c.diff), roomy)
		if p != nil || !errors.Is(err, ErrRefused) || category(err) != c.want {
			t.Errorf("%s: %v", c.name, err)
		}
	}

	// With the right line number the second of two equal places is chosen.
	p, err := Validate(textFile(src), []byte(header+"@@ -4,2 +4,2 @@\n $a = 1;\n-$b = 2;\n+$b = 3;\n"), roomy)
	if err != nil || string(p.Result) != "<?php\n$a = 1;\n$b = 2;\n$a = 1;\n$b = 3;\n" {
		t.Fatalf("stated place: %v", err)
	}
}

// Whatever the bytes, parsing and applying never panic and never return
// both a patch and an error.
func FuzzValidate(f *testing.F) {
	src := "<?php\n$a = 1;\n$b = 2;\n$c = 3;\n"
	for _, s := range []string{
		header + "@@ -2,3 +2,3 @@\n $a = 1;\n-$b = 2;\n+$b = 20;\n $c = 3;\n",
		header + "@@ -0,0 +1 @@\n+x\n",
		header + "@@ -3 +3 @@\n\\ No newline at end of file\n",
		"@@ -1 +1 @@\n", "--- \n+++ \n", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, diff string) {
		p, err := Validate(textFile(src), []byte(diff), roomy)
		if (p == nil) == (err == nil) {
			t.Fatalf("patch %v, err %v", p != nil, err)
		}
		if p != nil && bytes.Equal(p.Result, []byte(src)) {
			t.Fatal("accepted a diff that changes nothing")
		}
	})
}

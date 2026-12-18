package frontdoor

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
	"web-edge-agent/rulematch"
)

// There is one fold: rulematch.FoldPattern and the Folder behind it. The
// check of how much an automated pattern looks for and the sum a hold is
// kept by (rulematch/autorules, which pack and probation.go answer with)
// and the matcher read a pattern's bytes
// with it, so a pattern is never accepted, held or matched by two readings.

// foldNames are the names the fold has had in this module.
var foldNames = map[string]bool{"fold": true, "foldbytes": true, "foldpattern": true, "foldspace": true}

// TestOneFoldInTheSource holds the source to it: outside package rulematch
// a function with one of the fold's names only hands its arguments to
// rulematch, and the packages that check and sum an automated pattern
// (rulematch/autorules and pack) call no fold but rulematch's.
func TestOneFoldInTheSource(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "internal", "pack", "fold.go")); err == nil {
		t.Error("internal/pack/fold.go is back: the fold is rulematch's")
	}
	checked, defined, packCalls := 0, 0, 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "graft" || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		checked++
		dir := filepath.ToSlash(filepath.Dir(rel))
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !foldNames[strings.ToLower(fn.Name.Name)] {
				continue
			}
			if dir == "rulematch" {
				defined++
				continue
			}
			// Elsewhere: one statement, a return of rulematch's own.
			ok = fn.Body != nil && len(fn.Body.List) == 1
			if ok {
				ret, isRet := fn.Body.List[0].(*ast.ReturnStmt)
				ok = isRet && len(ret.Results) == 1
				if ok {
					call, isCall := ret.Results[0].(*ast.CallExpr)
					ok = isCall && callsRulematch(call)
				}
			}
			if !ok {
				t.Errorf("%s: %s folds by itself; the fold is rulematch's", rel, fn.Name.Name)
			}
		}
		if dir == "internal/pack" || dir == "rulematch/autorules" {
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := ""
				switch f := call.Fun.(type) {
				case *ast.Ident:
					name = f.Name
				case *ast.SelectorExpr:
					name = f.Sel.Name
				}
				// strings.EqualFold compares two strings and folds no pattern.
				if strings.Contains(strings.ToLower(name), "fold") && name != "EqualFold" {
					packCalls++
					if !callsRulematch(call) {
						t.Errorf("%s: %s is not rulematch's fold", rel, name)
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 50 || defined < 3 || packCalls < 2 {
		t.Fatalf("%d files, %d folds in rulematch, %d calls where a pattern is checked and summed: the walk is looking in the wrong place", checked, defined, packCalls)
	}
}

func callsRulematch(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "rulematch"
}

// TestOneFoldInWhatItDecides holds the three uses to one answer over
// spellings a fold tells apart or joins: letters in another case, white
// space, inline comments, doubled path separators and carets.
func TestOneFoldInWhatItDecides(t *testing.T) {
	spellings := []string{
		"fixture marker one", "FIXTURE MARKER ONE", "fixture/**/marker \t one", "fixture/*x*/MARKER\none", "fix^ture marker one",
		"fixture marker two", "fixturemarkerone", "fixture//marker", "fixture/./marker", "fixture/marker", "/*!fixture*/marker",
		"abcdefgh", "ABCDEFGH", "abcdefg", "ab/**/cd", "abc/**/defg", "a b c d", "A  B  C  D  E", "ab^cd^ef^gh", "abcd^efg",
		" \t\n ", "/**/", "x", "/* fixture marker one */",
	}
	issued := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	const id = "auto.fixture-one-query"
	read := func(m string) []byte {
		if f := rulematch.FoldPattern([]byte(m)); f != nil {
			return f
		}
		return []byte(m)
	}
	accepted, refused := 0, 0
	for _, a := range spellings {
		pa := pack.Pattern{ID: id, Where: "query", Match: []byte(a)}
		folded := rulematch.FoldPattern([]byte(a))

		// The size check: accepted exactly when the fold leaves enough.
		u := pack.AutoRules{Sequence: 1, Issued: issued, Patterns: []pack.Pattern{pa}}
		want := len(folded) >= pack.MinAutoFolded
		if got := u.Validate() == nil; got != want {
			t.Errorf("%q folds to %d bytes and the size check says %v", a, len(folded), got)
		}
		if want {
			accepted++
		} else {
			refused++
		}

		// The content of a pattern is its fold, and the sum a hold is kept
		// by is the sum of the pattern, however often it is folded.
		if _, content := pa.Content(); !bytes.Equal(content, read(a)) {
			t.Errorf("%q: the content is %q, the fold %q", a, content, read(a))
		}
		cfg := &Config{}
		cfg.SetAuto(1, []pack.Pattern{pa})
		if cfg.Auto[id] != pa.Sum() || contentSum(cfg.autoContent[id]) != pa.Sum() {
			t.Errorf("%q: the sum of the pattern is %s, of its entry %s, of its hold %s", a, pa.Sum(), cfg.Auto[id], contentSum(cfg.autoContent[id]))
		}

		for _, b := range spellings {
			pb := pack.Pattern{ID: id, Where: "query", Match: []byte(b)}
			same := bytes.Equal(read(a), read(b))
			// A hold of one covers the other exactly when they fold alike.
			if got := pa.Sum() == pb.Sum(); got != same {
				t.Errorf("%q and %q: same fold %v, same sum %v", a, b, same, got)
			}
			if got := contentSum(cfg.autoContent[id]) == pb.Sum(); got != same {
				t.Errorf("%q held and %q: same fold %v, covered %v", a, b, same, got)
			}
			// The matcher finds a in a value spelled b exactly when the
			// fold of b holds the fold of a (or b holds a as written).
			if folded == nil {
				continue
			}
			value := "x " + b + " y"
			// The matcher also reads the value with its comments kept, as a
			// program that is not a database reads it.
			wantHit := bytes.Contains(rulematch.FoldBytes(nil, []byte(value)), folded) || strings.Contains(value, a) ||
				bytes.Contains(rulematch.FoldKept(nil, []byte(value)), rulematch.FoldKept(nil, []byte(a)))
			hit := false
			for _, h := range NewMatcher([]pack.Pattern{pa}).MatchHead(&Request{Method: "GET", Path: "/", RawQuery: "q=" + percentAll(value)}) {
				hit = hit || h.ID == id
			}
			if hit != wantHit {
				t.Errorf("pattern %q in a value %q: the fold says %v, the matcher %v", a, b, wantHit, hit)
			}
		}
	}
	if accepted < 8 || refused < 8 {
		t.Fatalf("%d spellings accepted and %d refused: the table tries too little", accepted, refused)
	}
}

// percentAll writes every byte as a percent escape, so the query decodes to
// exactly the value.
func percentAll(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

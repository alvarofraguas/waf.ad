package pack_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const signerImport = "web-edge-agent/internal/pack/signer"

// TestOnlyPacksignCanSign keeps the signing key on the operator workstation.
// The signer package may be imported by cmd/packsign and by tests, and by no
// other program: not the agent, not the front door, not the center. The pack
// reader itself must hold no signing code.
func TestOnlyPacksignCanSign(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found: %v", err)
	}
	checked := 0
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
		checked++
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range file.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == signerImport && !strings.HasPrefix(rel, "cmd/packsign/") {
				t.Errorf("%s imports the signer; only cmd/packsign may sign packs", rel)
			}
		}
		if filepath.ToSlash(filepath.Dir(rel)) == "internal/pack" {
			for _, word := range []string{"ed25519.Sign(", "PrivateKey", "GenerateKey", "NewKeyFromSeed"} {
				if strings.Contains(string(src), word) {
					t.Errorf("%s mentions %s; the pack reader only verifies", rel, word)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 5 {
		t.Fatalf("only %d Go files were checked; the walk is looking in the wrong place", checked)
	}
}

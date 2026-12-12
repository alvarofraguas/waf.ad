package center_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	module       = "web-edge-agent"
	signerImport = module + "/internal/pack/signer"
)

// nonTestFiles returns the non-test Go files of one package directory.
func nonTestFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

func imports(t *testing.T, file string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		out = append(out, p)
	}
	return out
}

// reach returns every import path the program in dir can reach through
// packages of this module, with the chain that reaches it.
func reach(t *testing.T, root, pkg string, chain string, seen map[string]string) {
	t.Helper()
	if _, ok := seen[pkg]; ok {
		return
	}
	seen[pkg] = chain
	if pkg != module && !strings.HasPrefix(pkg, module+"/") {
		return
	}
	dir := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(pkg, module), "/")))
	for _, file := range nonTestFiles(t, dir) {
		for _, imp := range imports(t, file) {
			reach(t, root, imp, chain+" -> "+imp, seen)
		}
	}
}

// TestCenterHoldsNoSigningCode keeps the pack signing key off the center.
// Neither the center package nor its program may reach the signer, even
// through another package, and their source may not handle an ed25519
// private key at all.
func TestCenterHoldsNoSigningCode(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found: %v", err)
	}
	for _, pkg := range []string{module + "/internal/center", module + "/cmd/center"} {
		seen := map[string]string{}
		reach(t, root, pkg, pkg, seen)
		if len(seen) < 5 {
			t.Fatalf("%s: only %d packages reached; the walk is looking in the wrong place", pkg, len(seen))
		}
		if chain, ok := seen[signerImport]; ok {
			t.Errorf("the center can reach the signer: %s", chain)
		}
		if chain, ok := seen[module+"/cmd/packsign"]; ok {
			t.Errorf("the center can reach packsign: %s", chain)
		}
	}
	// The walk does find the signer where it is allowed, so a pass above
	// is not a blind pass.
	seen := map[string]string{}
	reach(t, root, module+"/cmd/packsign", "cmd/packsign", seen)
	if _, ok := seen[signerImport]; !ok {
		t.Fatal("the walk did not find the signer from cmd/packsign")
	}

	files := 0
	for _, dir := range []string{filepath.Join(root, "internal", "center"), filepath.Join(root, "cmd", "center")} {
		for _, file := range nonTestFiles(t, dir) {
			files++
			for _, imp := range imports(t, file) {
				if imp == "crypto/ed25519" {
					t.Errorf("%s imports crypto/ed25519; the center leaves pack keys to the pack reader", file)
				}
			}
			src, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, word := range []string{"ed25519.Sign", "ed25519.PrivateKey", "ed25519.GenerateKey", "NewKeyFromSeed", "signer.Seal"} {
				if strings.Contains(string(src), word) {
					t.Errorf("%s mentions %s; the center never signs a pack", file, word)
				}
			}
		}
	}
	if files < 4 {
		t.Fatalf("only %d center source files were checked", files)
	}
}

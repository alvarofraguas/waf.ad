package watch_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const module = "web-edge-agent"

func sources(t *testing.T, dir string) []string {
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

// reach collects every import path a package reaches through packages of
// this module, with the chain that reaches it.
func reach(t *testing.T, root, pkg, chain string, seen map[string]string) {
	t.Helper()
	if _, ok := seen[pkg]; ok {
		return
	}
	seen[pkg] = chain
	if !strings.HasPrefix(pkg, module+"/") {
		return
	}
	for _, file := range sources(t, filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(pkg, module+"/")))) {
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			reach(t, root, p, chain+" -> "+p, seen)
		}
	}
}

// The watcher holds no signing key and sends nothing to hosts: neither the
// package nor its program reaches the signer, runs a program, or reaches the
// code that acts on a host, and their source handles no ed25519 private key,
// reads no update from Telegram and hands out no pack.
func TestWatcherHoldsNoSigningCodeAndNoHostControl(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found: %v", err)
	}
	for _, pkg := range []string{module + "/internal/watch", module + "/cmd/watch"} {
		seen := map[string]string{}
		reach(t, root, pkg, pkg, seen)
		if len(seen) < 5 {
			t.Fatalf("%s: only %d packages reached; the walk is looking in the wrong place", pkg, len(seen))
		}
		for _, forbidden := range []string{module + "/internal/pack/signer", module + "/cmd/packsign", "os/exec",
			module + "/internal/agent", module + "/internal/notify", module + "/internal/attach", module + "/internal/egress",
			module + "/internal/codefix", module + "/internal/summary", module + "/internal/checks"} {
			if chain, ok := seen[forbidden]; ok {
				t.Errorf("the watcher reaches %s: %s", forbidden, chain)
			}
		}
	}
	// The walk does find the signer where it is allowed, so a pass above is
	// not a blind pass.
	seen := map[string]string{}
	reach(t, root, module+"/cmd/packsign", "cmd/packsign", seen)
	if _, ok := seen[module+"/internal/pack/signer"]; !ok {
		t.Fatal("the walk did not find the signer from cmd/packsign")
	}

	files := 0
	for _, dir := range []string{filepath.Join(root, "internal", "watch"), filepath.Join(root, "cmd", "watch")} {
		for _, file := range sources(t, dir) {
			files++
			src, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, word := range []string{"crypto/ed25519", "ed25519.Sign", "ed25519.PrivateKey", "NewKeyFromSeed", "signer.Seal",
				`"getUpdates"`, "/getUpdates", "setWebhook", "AddPack", ".Pack(", "reply_markup", "callback_data"} {
				if strings.Contains(string(src), word) {
					t.Errorf("%s mentions %s", file, word)
				}
			}
		}
	}
	if files < 3 {
		t.Fatalf("only %d watcher source files were checked", files)
	}
}

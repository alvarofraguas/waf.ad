package agent_test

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

// sources returns the non-test Go files of one package directory, for every
// platform.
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

// The two halves of the binary stay apart. The root agent links no HTTP
// client or server, no summary client, no code-fix model client and no
// signer: it cannot call the internet and cannot mint a pack. The notifier links nothing that runs a
// program or reads a pack.
func TestTheTwoHalvesStayApart(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found: %v", err)
	}
	for pkg, forbidden := range map[string][]string{
		module + "/internal/agent": {"net/http", "net/smtp", "net/rpc", module + "/internal/pack/signer", module + "/internal/summary",
			module + "/internal/center", module + "/internal/notify",
			// The model call for a code fix is the notifier's (SPEC.md
			// section 11.1): the agent links only the checks.
			module + "/internal/codefix/draft"},
		module + "/internal/notify": {"os/exec", module + "/internal/pack", module + "/internal/pack/signer", module + "/internal/attach",
			module + "/internal/egress", module + "/internal/agent", module + "/internal/center", module + "/internal/checks",
			module + "/internal/codefix/syntax", module + "/internal/posture"},
	} {
		seen := map[string]string{}
		reach(t, root, pkg, pkg, seen)
		if len(seen) < 5 {
			t.Fatalf("%s: only %d packages reached; the walk is looking in the wrong place", pkg, len(seen))
		}
		for _, f := range forbidden {
			if chain, ok := seen[f]; ok {
				t.Errorf("%s reaches %s: %s", pkg, f, chain)
			}
		}
	}
}

// No source of the agent names a shell or a shell's command flag: programs
// are started with separate arguments only.
func TestNoShell(t *testing.T) {
	root, _ := filepath.Abs(filepath.Join("..", ".."))
	checked := 0
	for _, dir := range []string{"cmd/agent", "internal/agent", "internal/agent/wire", "internal/notify"} {
		for _, file := range sources(t, filepath.Join(root, filepath.FromSlash(dir))) {
			src, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			checked++
			for _, word := range []string{`"sh"`, `"/bin/sh"`, `"bash"`, `"/bin/bash"`, `"cmd.exe"`, `"cmd"`, `"powershell.exe"`, `"pwsh"`, `"-c"`, `"/c"`, `"-Command"`} {
				if strings.Contains(string(src), word) {
					t.Errorf("%s names %s", file, word)
				}
			}
		}
	}
	if checked < 12 {
		t.Fatalf("only %d files were checked", checked)
	}
}

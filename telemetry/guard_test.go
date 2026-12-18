package telemetry_test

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

const module = "web-edge-agent"

// TestSharedPackagesStandAlone keeps the packages another module builds
// against usable from there: outside their tests they import the standard
// library and each other, and nothing under internal/. They also make no
// key: a key pair is made by whoever holds the private half, never by a
// host, so only tests call GenerateKey.
func TestSharedPackagesStandAlone(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found: %v", err)
	}
	shared := map[string]bool{
		module + "/rulematch": true, module + "/telemetry/shape": true, module + "/telemetry/batch": true,
		module + "/telemetry/seal": true, module + "/telemetry/check": true, module + "/rulematch/autorules": true,
	}
	checked := 0
	for _, dir := range []string{"telemetry", "rulematch"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ImportsOnly)
			if err != nil {
				return err
			}
			checked++
			for _, imp := range file.Imports {
				p, _ := strconv.Unquote(imp.Path.Value)
				first, _, _ := strings.Cut(p, "/")
				switch {
				case shared[p]:
				case strings.Contains(first, ".") || p == module || strings.HasPrefix(p, module+"/"):
					t.Errorf("%s imports %s; a shared package imports the standard library and the other shared packages only", rel, p)
				}
			}
			if strings.Contains(string(src), "GenerateKey(") && !strings.Contains(string(src), "KEM().GenerateKey()") {
				t.Errorf("%s makes a key; only tests do", rel)
			}
			for _, line := range strings.Split(string(src), "\n") {
				if strings.Contains(line, "GenerateKey(") && !strings.HasPrefix(strings.TrimSpace(line), "//") {
					t.Errorf("%s calls GenerateKey; only tests do", rel)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 10 {
		t.Fatalf("only %d Go files were checked; the walk is looking in the wrong place", checked)
	}
}

package posture

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestOnlyApplyWrites keeps the scanner read-only at the source level. No
// file of the package starts a program or opens a socket, so no live site
// can be contacted and no service is restarted from here. Outside apply.go
// and the Windows ACL writer, no file calls anything that changes the disk.
func TestOnlyApplyWrites(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	banned := map[string]bool{"os/exec": true, "net": true, "net/http": true, "unsafe": true, "plugin": true, "log": true, "log/slog": true}
	writes := []string{
		"os.WriteFile", "os.Chmod", "os.Chown", "os.Lchown", "os.Remove", "os.Rename", "os.Create", "os.OpenFile",
		"os.Mkdir", "os.Symlink", "os.Link", "os.Truncate", "os.Chtimes", "SetNamedSecurityInfo", "syscall.Ch",
	}
	writers := map[string]bool{"apply.go": true, "facts_windows.go": true}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if banned[p] {
				t.Errorf("%s imports %q", name, p)
			}
			if strings.HasPrefix(p, "golang.org/x/sys") && name != "facts_windows.go" {
				t.Errorf("%s imports %q", name, p)
			}
		}
		if writers[name] {
			continue
		}
		for _, w := range writes {
			if strings.Contains(string(src), w) {
				t.Errorf("%s calls %s; only apply.go changes the disk", name, w)
			}
		}
	}
	if checked < 8 {
		t.Fatalf("guard read %d source files; the package has at least 8", checked)
	}
}

package checks

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestChecksOnlyRead keeps the scheduled checks read-only. The package may
// not start a program, open a socket, or write a file, so it cannot install
// auditd or Sysmon, turn a log on, repair a rule, or delete a persistence
// item. It reads through io/fs, which has no write call.
func TestChecksOnlyRead(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	banned := map[string]bool{"os": true, "os/exec": true, "syscall": true, "net": true, "net/http": true, "unsafe": true, "plugin": true}
	words := []string{"apt-get", "apt install", "yum install", "dnf install", "auditctl -e", "auditctl -w", "auditctl -a", "Sysmon64.exe", "sysmon -i", "msiexec", "systemctl"}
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
			if banned[p] || strings.HasPrefix(p, "golang.org/x/sys") {
				t.Errorf("%s imports %q; a scheduled check only reads through io/fs", name, p)
			}
		}
		for _, w := range words {
			if strings.Contains(string(src), w) {
				t.Errorf("%s contains %q; the agent does not install or start the exec feed", name, w)
			}
		}
	}
	if checked < 6 {
		t.Fatalf("guard read %d source files; the package has at least 6", checked)
	}
}

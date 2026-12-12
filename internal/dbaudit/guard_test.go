package dbaudit

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestReaderOnlyReads keeps the audit reader read-only. The package may not
// start a program, open a socket, write a file, or hold a database client, so
// it cannot turn an audit log on and cannot install an engine. It reads
// through io/fs, which has no write call.
func TestReaderOnlyReads(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	banned := map[string]bool{"os": true, "os/exec": true, "syscall": true, "net": true, "net/http": true, "unsafe": true, "plugin": true, "database/sql": true}
	words := []string{
		"apt-get", "apt install", "yum install", "dnf install", "msiexec", "systemctl",
		"pgaudit.log =", "shared_preload_libraries", "ALTER SYSTEM", "SET GLOBAL", "INSTALL PLUGIN", "INSTALL SONAME",
		"general_log =", "server_audit_logging", "CREATE SERVER AUDIT", "ALTER SERVER AUDIT", "audit_trail", "AUDIT POLICY",
	}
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
			if banned[p] || strings.HasPrefix(p, "golang.org/x/sys") || strings.Contains(p, "sql") {
				t.Errorf("%s imports %q; the audit reader only reads through io/fs", name, p)
			}
		}
		for _, w := range words {
			if strings.Contains(strings.ToLower(string(src)), strings.ToLower(w)) {
				t.Errorf("%s contains %q; the agent does not enable audit and does not install an engine", name, w)
			}
		}
	}
	if checked < 3 {
		t.Fatalf("guard read %d source files; the package has at least 3", checked)
	}
}

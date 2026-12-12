package codefix

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ordersFile(t testing.TB) File {
	return File{Name: "orders.php", Lang: PHP, Source: fixture(t, "orders.php")}
}

func category(err error) Category {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Category
	}
	return ""
}

// The package holds no credential, reads no environment, carries no model id,
// starts no process and links no HTTP client: the root agent links it.
func TestSourceHoldsNoKeyModelProcessOrClient(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 5 {
		t.Fatalf("sources not found: %v", err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{
			"os.Getenv", "os.LookupEnv", "os.Environ", "OLLAMA_API_KEY", "deepseek",
			`"tools"`, `"tool_choice"`, `"os/exec"`, "exec.Command", "os.StartProcess",
			`"net/http"`, `"net"`, "internal/summary", "internal/attach",
		} {
			if strings.Contains(string(src), banned) {
				t.Errorf("%s contains %q", name, banned)
			}
		}
	}
}

package build

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStampIsBoundedPlainText(t *testing.T) {
	for in, want := range map[string]string{
		"1.0.3":                  "1.0.3",
		"v1.0.3-rc1+g4a9ea3e":    "v1.0.3-rc1+g4a9ea3e",
		"":                       "dev",
		"\n\x00 ":                "dev",
		"1.0\n<b>x</b>":          "1.0bxb",
		strings.Repeat("9", 200): strings.Repeat("9", 64),
	} {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
	if Stamp() != "dev" {
		t.Fatalf("an unstamped build says %q", Stamp())
	}
	if line := Line("agent"); !strings.HasPrefix(line, "agent dev ") {
		t.Fatalf("version line %q", line)
	}
}

func TestIsVersionArg(t *testing.T) {
	for _, yes := range [][]string{{"agent", "-version"}, {"frontdoor", "--version"}} {
		if !IsVersionArg(yes) {
			t.Errorf("%v is a version request", yes)
		}
	}
	for _, no := range [][]string{{"agent"}, {"agent", "run", "-version"}, {"agent", "version"}, nil} {
		if IsVersionArg(no) {
			t.Errorf("%v is not a version request", no)
		}
	}
}

func TestHashFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	const abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got, err := HashFile(path); err != nil || got != abc || HashText("abc") != abc {
		t.Fatalf("HashFile = %q, %v", got, err)
	}
	if _, err := HashFile(path + ".missing"); err == nil {
		t.Fatal("a missing file has no hash")
	}
}

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent"
)

type answers map[string]string

func (a answers) Output(_ context.Context, argv []string) (string, error) {
	if out, ok := a[strings.Join(argv, " ")]; ok {
		return out, nil
	}
	return "", errors.New("not in the fixture")
}

// The commands about the agent's own state as the operator types them: -version, inventory,
// integrity and the refusals of upgrade.
func TestSelfStateCommands(t *testing.T) {
	dir, bin := t.TempDir(), t.TempDir()
	exe := filepath.Join(bin, "wea-agent")
	os.WriteFile(exe, []byte("agent build 1"), 0o755)
	os.WriteFile(filepath.Join(dir, agent.FilePublicKey), []byte("operator key"), 0o644)
	config := filepath.Join(dir, "agent.json")
	os.WriteFile(config, []byte(`{"host":"web-fixture-01","sites":[]}`), 0o600)
	rec := &recorder{}
	host := answers{}
	env := &agent.Env{GOOS: "linux", Now: func() time.Time { return t0 }, Runner: rec, Output: host.Output,
		Root: t.TempDir(), Executable: exe, Sleep: func(time.Duration) {}}
	do := func(args ...string) (string, error) {
		var out, errOut bytes.Buffer
		err := run(context.Background(), args, &out, &errOut, func(string) string { return "" }, env)
		return out.String() + errOut.String(), err
	}

	if out, err := do("-version"); err != nil || !strings.HasPrefix(out, "agent dev "+runtime.GOOS+"/") {
		t.Fatalf("-version: %v %q", err, out)
	}

	if _, err := do("inventory", "-host", "web-01"); err == nil {
		t.Fatal("inventory without a package database")
	}
	host[`dpkg-query -W -f=${Package}\t${Version}\t${source:Package}\t${source:Version}\n`] = "nginx\t1.22.1-9\tnginx\t1.22.1-9\n"
	if out, err := do("inventory", "-host", "web-01"); err != nil || out != "# host=web-01\nnginx\t1.22.1-9\tnginx\t1.22.1-9\n" {
		t.Fatalf("inventory: %v %q", err, out)
	}
	if _, err := do("inventory", "-host", "web-01", "extra"); err == nil {
		t.Fatal("inventory with a stray argument")
	}

	if _, err := do("integrity", "-dir", dir, "-config", config); err == nil {
		t.Fatal("integrity without a record")
	}
	if out, err := do("integrity", "-dir", dir, "-config", config, "-accept"); err != nil || !strings.Contains(out, "2 items recorded") {
		t.Fatalf("integrity -accept: %v %q", err, out)
	}
	if out, err := do("integrity", "-dir", dir, "-config", config); err != nil || !strings.Contains(out, "no drift") || !strings.Contains(out, "binary:agent") {
		t.Fatalf("integrity: %v %q", err, out)
	}
	os.WriteFile(filepath.Join(dir, agent.FilePublicKey), []byte("another key"), 0o644)
	if out, err := do("integrity", "-dir", dir, "-config", config); err == nil || !strings.Contains(out, "drift: key:signing.pub changed") {
		t.Fatalf("integrity with a changed key: %v %q", err, out)
	}
	// -only records the named items and leaves the rest as drift.
	os.WriteFile(filepath.Join(bin, "wea-frontdoor"), []byte("front door build 2"), 0o755)
	if _, err := do("integrity", "-dir", dir, "-config", config, "-only", "binary:frontdoor"); err == nil {
		t.Fatal("-only without -accept")
	}
	if out, err := do("integrity", "-dir", dir, "-config", config, "-accept", "-only", "binary:frontdoor, binary:attach"); err == nil {
		t.Fatalf("-only with a name neither recorded nor on the host: %q", out)
	}
	if out, err := do("integrity", "-dir", dir, "-config", config, "-accept", "-only", "binary:frontdoor"); err != nil || !strings.Contains(out, "1 item recorded") {
		t.Fatalf("integrity -accept -only: %v %q", err, out)
	}
	if out, err := do("integrity", "-dir", dir, "-config", config); err == nil || !strings.Contains(out, "drift: key:signing.pub changed") || strings.Contains(out, "drift: binary:frontdoor") {
		t.Fatalf("integrity after -only: %v %q", err, out)
	}
	os.Remove(filepath.Join(bin, "wea-frontdoor"))
	do("integrity", "-dir", dir, "-config", config, "-accept", "-only", "binary:frontdoor")
	os.WriteFile(filepath.Join(dir, agent.FilePublicKey), []byte("operator key"), 0o644)

	file := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(file, []byte("agent build 2"), 0o755)
	for _, args := range [][]string{
		{"upgrade", "-dir", dir, file},
		{"upgrade", "-dir", dir, "-sha256", strings.Repeat("0", 64), file},
		{"upgrade", "-dir", dir, "-sha256", strings.Repeat("0", 64)},
		{"upgrade", "-sha256", strings.Repeat("0", 64), file},
		{"upgrade", "-dir", dir, "-settle", "0", "-sha256", strings.Repeat("0", 64), file},
		{"upgrade", "-dir", dir, "-rollback", "-sha256", strings.Repeat("0", 64)},
		{"upgrade", "-dir", dir, "-rollback"},
	} {
		var failed *agent.UpgradeError
		if _, err := do(args...); err == nil || errors.As(err, &failed) {
			t.Errorf("%v: %v", args, err)
		}
	}
	if data, _ := os.ReadFile(exe); string(data) != "agent build 1" || len(rec.ran) != 0 {
		t.Fatalf("a refused upgrade changed the host: ran %v", rec.ran)
	}
}

// The three binaries print the stamp the linker set, and nothing else runs.
func TestVersionStampInBuiltBinaries(t *testing.T) {
	if testing.Short() {
		t.Skip("builds three binaries")
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go tool is not installed")
	}
	out := t.TempDir()
	build := exec.Command(gobin, "build", "-ldflags", "-X web-edge-agent/internal/build.Version=9.8.7-test", "-o", out+string(filepath.Separator),
		"web-edge-agent/cmd/agent", "web-edge-agent/cmd/frontdoor", "web-edge-agent/cmd/attach")
	if text, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, text)
	}
	for _, name := range []string{"agent", "frontdoor", "attach"} {
		path := filepath.Join(out, name)
		if runtime.GOOS == "windows" {
			path += ".exe"
		}
		text, err := exec.Command(path, "-version").CombinedOutput()
		if want := name + " 9.8.7-test " + runtime.GOOS + "/" + runtime.GOARCH + "\n"; err != nil || string(text) != want {
			t.Errorf("%s -version: %v %q, want %q", name, err, text, want)
		}
	}
}

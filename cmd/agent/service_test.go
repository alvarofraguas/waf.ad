package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"web-edge-agent/internal/agent"
)

// Finding P-O7: the notifier service reads its configuration from the env
// file itself; there is no PowerShell starter between the service manager
// and the program.
func TestEnvFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify.env")
	text := "\ufeff# Environment of the wea-notify service.\r\n" +
		"WEA_TELEGRAM_BOT_TOKEN= fixture-token-value \r\n" +
		"WEA_TELEGRAM_CHAT_ID=-1001\r\n" +
		"WEA_OLLAMA_MODEL=\r\n" +
		"\r\n" +
		"not a line\r\n" +
		"lower_case=ignored\r\n" +
		"WEA_WATCH_URL=https://watch.example:8444/?a=b\r\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	process := map[string]string{"WEA_OLLAMA_MODEL": "from-process", "HTTPS_PROXY": "http://proxy.example:3128", "lower_case": "process"}
	getenv, err := envFile(path, func(name string) string { return process[name] })
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"WEA_TELEGRAM_BOT_TOKEN": "fixture-token-value",
		"WEA_TELEGRAM_CHAT_ID":   "-1001",
		// The file sets it empty: "no model", whatever the process has.
		"WEA_OLLAMA_MODEL": "",
		"WEA_WATCH_URL":    "https://watch.example:8444/?a=b",
		// Not in the file: the process environment answers.
		"HTTPS_PROXY": "http://proxy.example:3128",
		"lower_case":  "process",
		"WEA_UNSET":   "",
	} {
		if got := getenv(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	// Nothing was put in the process environment.
	if os.Getenv("WEA_TELEGRAM_CHAT_ID") == "-1001" {
		t.Error("the file's values were exported to the process environment")
	}

	if _, err := envFile(filepath.Join(t.TempDir(), "absent.env"), os.Getenv); err == nil {
		t.Error("a missing file was accepted")
	}
	big := filepath.Join(t.TempDir(), "big.env")
	if err := os.WriteFile(big, bytes.Repeat([]byte("A=b\n"), maxEnvFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := envFile(big, os.Getenv); err == nil {
		t.Error("a file over the size limit was accepted")
	}
}

// "notify -env-file" with a file that cannot be read stops before anything
// is contacted, and says which file.
func TestNotifyEnvFileMustBeReadable(t *testing.T) {
	var out, errOut bytes.Buffer
	missing := filepath.Join(t.TempDir(), "notify.env")
	err := run(context.Background(), []string{"notify", "-socket", filepath.Join(t.TempDir(), "s"), "-env-file", missing},
		&out, &errOut, func(string) string { return "" }, agent.HostEnv())
	if err == nil || !strings.Contains(err.Error(), "environment file") {
		t.Fatalf("err = %v", err)
	}
}

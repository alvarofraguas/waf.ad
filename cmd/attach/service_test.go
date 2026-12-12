package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func contextWithTimeout(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), 10*time.Second)
}

type noConsole struct{}

func (noConsole) Write([]byte) (int, error) { return 0, errors.New("the handle is invalid") }

// Finding P-O17 and P-O7: the supervisor runs as a Windows service, with no
// standard output. A write that fails there must not keep the notice from
// the -log file, which is what the agent reads.
func TestSuperviseLogWithoutStandardOutput(t *testing.T) {
	h := &host{}
	logPath := filepath.Join(t.TempDir(), "supervisor.jsonl")
	e := h.env("linux")
	e.stdout = noConsole{}
	ctx, cancel := contextWithTimeout(t)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, e, []string{"supervise", "-map", "80:8080", "-probe", "127.0.0.1:8080", "-start-wait", "0s", "-log", logPath})
	}()
	var data []byte
	for ctx.Err() == nil {
		if data, _ = os.ReadFile(logPath); strings.Contains(string(data), "\n") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"state":"bypassed"`) {
		t.Fatalf("the log holds %q, want the bypass notice", data)
	}
}

// The file is the capped log of package service: it is cut at
// supervisorLogCap, not grown without limit.
func TestSuperviseLogIsCapped(t *testing.T) {
	text, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(text), "service.OpenLog(o.logPath, supervisorLogCap)") || strings.Contains(string(text), "os.OpenFile(o.logPath") {
		t.Fatal("supervise -log is no longer opened as a capped log")
	}
	if supervisorLogCap > 8<<20 {
		t.Fatalf("supervisorLogCap is %d: the agent reads this file at every check", supervisorLogCap)
	}
}

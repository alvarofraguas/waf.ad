//go:build windows

package agent

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// Live finding 2026-12-07: a notifier that opened the notices pipe
// and then gave up before opening taps left the agent waiting on taps with
// notices connected to nobody; with one instance per pipe every later
// notifier was told "all pipe instances are busy" until the agent restarted.
// The agent now frees both pipes after pairTimeout and the next notifier gets
// through.
func TestPipeHalfConnectIsFreed(t *testing.T) {
	old := pairTimeout
	pairTimeout = 300 * time.Millisecond
	defer func() { pairTimeout = old }()

	name := fmt.Sprintf(`\\.\pipe\wea-test-%d`, os.Getpid())
	l, err := listenNotifier(t.TempDir(), &Config{Pipe: name, NotifierSID: "S-1-5-32-544"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	notices, taps := PipeNames(name)

	accepted := make(chan error, 16)
	go func() {
		for {
			c, err := l.Accept()
			accepted <- err
			if err == nil {
				c.Close()
				return
			}
		}
	}()

	// A notifier that opens notices and gives up (its taps open met
	// "busy" in the moment before the agent waited on taps).
	half, err := openWhenListening(notices, os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	half.Close()
	for i := 0; i < 1; i++ {
		select {
		case err := <-accepted:
			if err == nil {
				t.Fatal("a half-made pair was accepted")
			}
			t.Log("accept:", err)
		case <-time.After(5 * time.Second):
			t.Fatal("the agent still waits on taps after the pair timeout")
		}
	}

	// The next notifier gets both pipes.
	n, err := openWhenListening(notices, os.O_RDONLY)
	if err != nil {
		t.Fatalf("notices after the freed pair: %v", err)
	}
	defer n.Close()
	w, err := openWhenListening(taps, os.O_WRONLY)
	if err != nil {
		t.Fatalf("taps after the freed pair: %v", err)
	}
	defer w.Close()
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatalf("full pair not accepted: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("full pair not accepted in time")
	}
}

// openWhenListening opens a pipe end, retrying while the agent is not yet
// waiting on it ("all pipe instances are busy"), as the notifier does.
func openWhenListening(name string, flag int) (*os.File, error) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		f, err := os.OpenFile(name, flag, 0)
		if err == nil || time.Now().After(deadline) {
			return f, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Close must not wait for a notifier: the agent stops when the service
// manager asks even while it waits for one.
func TestPipeCloseEndsAPendingAccept(t *testing.T) {
	name := fmt.Sprintf(`\\.\pipe\wea-test-close-%d`, os.Getpid())
	l, err := listenNotifier(t.TempDir(), &Config{Pipe: name, NotifierSID: "S-1-5-32-544"})
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan error, 1)
	go func() {
		_, err := l.Accept()
		accepted <- err
	}()
	time.Sleep(200 * time.Millisecond)
	closed := make(chan struct{})
	go func() { l.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close blocked while an Accept was waiting")
	}
	select {
	case err := <-accepted:
		if err == nil {
			t.Fatal("Accept returned a connection after Close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Accept still waits after Close")
	}
}

// S-43: with no notifier_sid the pipes are not opened for a default account
// (LOCAL SERVICE is shared by other services); the error says what to set.
func TestEmptyNotifierSIDIsRefused(t *testing.T) {
	name := fmt.Sprintf(`\\.\pipe\wea-test-nosid-%d`, os.Getpid())
	l, err := listenNotifier(t.TempDir(), &Config{Pipe: name})
	if err == nil {
		l.Close()
		t.Fatal("the pipes were opened with no notifier_sid")
	}
	if !strings.Contains(err.Error(), "notifier_sid is not set") {
		t.Fatalf("error %q does not say what to set", err)
	}
}

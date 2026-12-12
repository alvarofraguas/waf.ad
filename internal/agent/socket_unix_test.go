//go:build unix

package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
)

// "agent run" over its real socket: the socket is 0660, nothing is written
// before the notifier's hello, a notice goes out for the new case and is
// acknowledged, oversize and unknown lines are dropped, and the one valid
// tap resolves the case.
func TestSocket(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, f.dir, f.cfg, f.host.env()) }()
	stop := func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
	}
	defer stop()

	socket := filepath.Join(f.dir, FileSocket)
	var conn net.Conn
	for i := 0; ; i++ {
		var err error
		if conn, err = net.Dial("unix", socket); err == nil {
			break
		}
		if i > 200 {
			t.Fatalf("the socket never opened: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer conn.Close()
	info, err := os.Stat(socket)
	if err != nil || info.Mode().Perm() != 0o660 || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket mode %v, %v", info.Mode(), err)
	}

	// Before the hello the agent writes nothing.
	conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _ := conn.Read(make([]byte, 1)); n != 0 {
		t.Fatal("the agent wrote before the notifier said hello")
	}
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	hello, _ := wire.EncodeHello(true)
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	// next reads one message and acknowledges it, as a notifier does once
	// Telegram took it.
	// A heartbeat is status for the watcher: it has no queue id and is not
	// acknowledged.
	var beats []wire.Heartbeat
	var next func() any
	next = func() any {
		line, err := r.ReadBytes('\n')
		if err != nil {
			t.Fatalf("no notice: %v", err)
		}
		m, err := wire.DecodeFromAgent(bytes.TrimSpace(line))
		if err != nil {
			t.Fatalf("the agent sent a line the notifier drops: %s", line)
		}
		if hb, ok := m.(wire.Heartbeat); ok {
			beats = append(beats, hb)
			return next()
		}
		if _, ok := m.(wire.Open); ok {
			// The open list goes with the heartbeat; it is not acknowledged.
			return next()
		}
		var id uint64
		switch m := m.(type) {
		case wire.Notice:
			id = m.ID
		case wire.Digest:
			id = m.ID
		case wire.Backlog:
			id = m.ID
		}
		ack, err := wire.EncodeAck(id)
		if err != nil {
			t.Fatalf("a message without a queue id: %s", line)
		}
		if _, err := conn.Write(ack); err != nil {
			t.Fatal(err)
		}
		return m
	}
	// The hit arrives after the notifier said hello, so it gets a notice of
	// its own and is not part of a backlog summary.
	for i := 0; ; i++ {
		var run runStatus
		if readJSON(filepath.Join(f.dir, FileRun), &run); run.NotifierSending {
			break
		}
		if i > 500 {
			t.Fatal("the agent never took the hello")
		}
		time.Sleep(10 * time.Millisecond)
	}
	writeQueue(t, f.cfg.Sites[0].HitQueue, 64, recordedHits(t)[5:6])
	var hit wire.Notice
	for hit.Rule != "origin.foreign" {
		hit, _ = next().(wire.Notice)
	}
	tap, _ := wire.EncodeTap(hit.CaseID, "acknowledge")
	for _, line := range []string{
		`{"type":"tap","v":1,"case_id":1,"button":"` + strings.Repeat("a", 4*wire.MaxLine) + `"}` + "\n",
		`{"type":"shell","v":1,"case_id":1,"button":"acknowledge"}` + "\n",
		"approve\n",
		string(tap),
	} {
		if _, err := conn.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	var resolved wire.Notice
	for resolved.CaseID != hit.CaseID || resolved.Status != "resolved" {
		resolved, _ = next().(wire.Notice)
	}
	if len(beats) != 1 || beats[0].Host != fixtureHost || beats[0].PackSequence == 0 || len(beats[0].BinaryHash) != 64 {
		t.Fatalf("heartbeats after the hello, want one inside the first minute: %+v", beats)
	}
	var status bytes.Buffer
	if err := Status(f.dir, &status, t0); err != nil || !strings.Contains(status.String(), "notifier: connected") {
		t.Fatalf("status while connected: %v\n%s", err, status.String())
	}
	stop()
	defer func() { cancel() }()
	done <- nil // stop runs again from the defer

	st := &savedState{}
	if _, err := readJSON(filepath.Join(f.dir, FileCases), st); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range st.Cases {
		if c.ID == hit.CaseID {
			found = c.State == cases.Resolved && len(c.History) == 1
		}
	}
	if !found {
		t.Fatalf("the case file does not hold the resolved case: %+v", st.Cases)
	}
	if _, err := os.Stat(filepath.Join(f.dir, FileRun)); err == nil {
		t.Fatal("the heartbeat file outlived the agent")
	}
}

// TestWatchdogStopsWhenLoopBlocks: the env.Watchdog function is called after
// each pass. When the loop is stopped, the watchdog stops being called.
func TestWatchdogStopsWhenLoopBlocks(t *testing.T) {
	// Use a short temp dir so the Unix socket path fits macOS's 104-byte limit.
	short, err := os.MkdirTemp("", "wd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })
	f := newFixture(t)
	f.dir = short
	writePublicKey(t, short, f.key.Public().(ed25519.PublicKey))
	f.addPack(5, nil)

	var pings atomic.Int64
	pingCh := make(chan struct{}, 100)
	env := f.host.env()
	env.Watchdog = func() {
		pings.Add(1)
		select {
		case pingCh <- struct{}{}:
		default:
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, f.dir, f.cfg, env) }()

	// Wait for at least one watchdog ping (the initial pass).
	select {
	case <-pingCh:
	case err := <-done:
		t.Fatalf("Run returned early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the watchdog was never called")
	}
	before := pings.Load()

	// Let a couple of ticker passes run.
	time.Sleep(3 * tickEvery)
	after := pings.Load()
	if after <= before {
		t.Fatalf("the watchdog stopped while the loop was running: %d -> %d", before, after)
	}

	// Stop the loop: no more watchdog pings.
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	stopped := pings.Load()
	time.Sleep(2 * tickEvery)
	if pings.Load() != stopped {
		t.Fatalf("the watchdog was called after the loop stopped: %d -> %d", stopped, pings.Load())
	}
}

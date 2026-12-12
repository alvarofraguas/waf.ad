//go:build unix

package agent

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"web-edge-agent/internal/frontdoor"
)

// The front door's account can write its state directory. What it puts there
// must not stop the root agent: a FIFO in place of the pack record is not
// waited on, a link is not followed, and a queue cut short is not a fault.
func TestFrontDoorFilesCannotStopTheAgent(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, frontdoor.FileInForce), 0o600); err != nil {
		t.Skip("no FIFO here:", err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := frontdoor.ReadInForce(dir)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was read as the record")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading the record waited on a FIFO")
	}

	// A queue file the writer cut short after the header: no fault, no record.
	mem := make([]byte, frontdoor.RingSize(4, 0))
	ring, err := frontdoor.NewRing(mem, 4, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		ring.Put(&frontdoor.Record{Time: t0, Flags: frontdoor.FlagHit, Rule: "login.abuse", Action: "reject_auth", Count: 1})
	}
	queue := filepath.Join(dir, "hits")
	if err := os.WriteFile(queue, mem, 0o600); err != nil {
		t.Fatal(err)
	}
	q, err := openShared(queue, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if err := os.Truncate(queue, queueHeader+8); err != nil {
		t.Fatal(err)
	}
	if recs, _, _, err := readQueue(q.f, q.size, 0, 64); err == nil || len(recs) != 0 {
		t.Fatalf("a queue cut short gave %d records, %v", len(recs), err)
	}

	// A link in the queue's place is not followed, and a FIFO is not a queue.
	os.Remove(queue)
	target := filepath.Join(dir, "elsewhere")
	os.WriteFile(target, mem, 0o600)
	if err := os.Symlink(target, queue); err != nil {
		t.Fatal(err)
	}
	if _, err := openShared(queue, 1<<30); err == nil {
		t.Fatal("a link was followed")
	}
	os.Remove(queue)
	syscall.Mkfifo(queue, 0o600)
	if _, err := openShared(queue, 1<<30); err == nil {
		t.Fatal("a FIFO was opened as a queue")
	}
	if _, ok := readRing(queue, time.Minute); ok {
		t.Fatal("a FIFO was measured as a ring")
	}
}

package agent

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"web-edge-agent/internal/frontdoor"
)

// queueMem lays out a hit queue of slots slots in memory and writes n
// records to it, as the front door does.
func queueMem(t *testing.T, slots, n int) []byte {
	t.Helper()
	mem := make([]byte, frontdoor.RingSize(slots, 0))
	ring, err := frontdoor.NewRing(mem, slots, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		ring.Put(&frontdoor.Record{Time: t0.Add(time.Duration(i) * time.Second), Source: netip.MustParseAddr("203.0.113.9"),
			Flags: frontdoor.FlagHit, Count: 1, Method: "POST", Path: "/login", Rule: "login.abuse", Action: "reject-auth"})
	}
	return mem
}

func setNext(mem []byte, next uint64) { binary.LittleEndian.PutUint64(mem[offNext:], next) }

// S-20: the writer's "next" word moved back below the reader's position
// in a queue whose slots still hold the records already read. The reader
// does not start over and file those records again.
func TestQueueRewoundNextDoesNotReplay(t *testing.T) {
	mem := queueMem(t, 8, 5)
	recs, next, _, err := readQueue(bytes.NewReader(mem), int64(len(mem)), 0, 64)
	if err != nil || len(recs) != 5 || next != 5 {
		t.Fatalf("first pass: %d records, next %d, %v", len(recs), next, err)
	}
	setNext(mem, 2)
	recs, next, lost, _ := readQueue(bytes.NewReader(mem), int64(len(mem)), 5, 64)
	if len(recs) != 0 || next != 5 || lost != 0 {
		t.Fatalf("rewound header: %d records replayed, next %d, lost %d; want none, 5, 0", len(recs), next, lost)
	}
}

// A queue that really was laid out again (a new file, empty slots) is read
// from its start.
func TestQueueLaidOutAgainIsReadFromStart(t *testing.T) {
	mem := queueMem(t, 8, 2)
	recs, next, lost, err := readQueue(bytes.NewReader(mem), int64(len(mem)), 5, 64)
	if err != nil || len(recs) != 2 || next != 2 || lost != 0 {
		t.Fatalf("new queue: %d records, next %d, lost %d, %v; want 2, 2, 0", len(recs), next, lost, err)
	}
	// Also when the new queue has gone round already.
	mem = queueMem(t, 8, 11)
	recs, next, lost, err = readQueue(bytes.NewReader(mem), int64(len(mem)), 40, 64)
	if err != nil || len(recs) != 8 || next != 11 || lost != 3 {
		t.Fatalf("new queue gone round: %d records, next %d, lost %d, %v; want 8, 11, 3", len(recs), next, lost, err)
	}
}

// S-20: a "next" word far ahead of what the slots hold is not taken as a
// count of lost records.
func TestQueueNextAheadOfSlotsIsRefused(t *testing.T) {
	mem := queueMem(t, 8, 5)
	setNext(mem, 1<<40)
	recs, next, lost, err := readQueue(bytes.NewReader(mem), int64(len(mem)), 5, 64)
	if err == nil || len(recs) != 0 || next != 5 || lost != 0 {
		t.Fatalf("header ahead of its slots: %d records, next %d, lost %d, %v; want an error and the cursor kept", len(recs), next, lost, err)
	}
	// A queue that went round for real still reports what was lost.
	mem = queueMem(t, 8, 20)
	recs, next, lost, err = readQueue(bytes.NewReader(mem), int64(len(mem)), 5, 64)
	if err != nil || len(recs) != 8 || next != 20 || lost != 7 {
		t.Fatalf("overrun queue: %d records, next %d, lost %d, %v; want 8, 20, 7", len(recs), next, lost, err)
	}
}

package agent

import (
	"encoding/binary"
	"errors"
	"io"
	"os"

	"web-edge-agent/internal/frontdoor"
)

// The hit queue is a file the front door maps and writes (the layout is in
// internal/frontdoor/ring.go). The agent does not map it: the front door's
// account could shrink a mapped file under the reader, and a read past its
// end is a fault the program cannot recover from. Each pass opens the file
// without following a link and without waiting (frontdoor.OpenState), and
// reads the header and each slot it needs into its own memory. Its position
// is kept in the cases file. The agent reads fixed-size records and never
// parses HTTP.
const (
	queueMagic  = "WEARING1"
	queueHeader = 64
	offSlotSize = 8
	offSlots    = 12
	offCapped   = 16
	offNext     = 24

	maxQueueSlots = 1 << 20
	// maxHitsPerPoll bounds the records one pass takes.
	maxHitsPerPoll = 1024
)

var errQueue = errors.New("agent: not a hit queue")

// sharedFile is a file the front door writes, opened for one pass.
type sharedFile struct {
	f    *os.File
	size int64
}

// openShared opens a file of a front door's state directory: a regular file
// of at least a queue header and at most max bytes.
func openShared(path string, max int64) (*sharedFile, error) {
	f, err := frontdoor.OpenState(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < queueHeader || info.Size() > max {
		f.Close()
		return nil, errQueue
	}
	return &sharedFile{f: f, size: info.Size()}, nil
}

func (s *sharedFile) Close() error { return s.f.Close() }

// readAtFull reads len(p) bytes at off; a short read is an error, so a file
// cut short under the reader is not a queue rather than a fault.
func readAtFull(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	if n == len(p) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = errQueue
	}
	return err
}

// readQueue returns the records from cursor on, oldest first, and the cursor
// for the next pass. lost counts records the writer overwrote before they
// were read. mem is never written.
//
// A slot is copied and its sequence word is read before and after the copy:
// the same even word both times is a whole record. A slot that is being
// written ends the pass, and the next pass starts there.
func readQueue(r io.ReaderAt, size int64, cursor uint64, limit int) (recs []frontdoor.Record, next, lost uint64, err error) {
	le := binary.LittleEndian
	head := make([]byte, queueHeader)
	if size < queueHeader || readAtFull(r, head, 0) != nil || string(head[:8]) != queueMagic {
		return nil, cursor, 0, errQueue
	}
	slots, capped := uint64(le.Uint32(head[offSlots:])), int(le.Uint32(head[offCapped:]))
	if slots < 1 || slots > maxQueueSlots || capped > 1<<16-1 {
		return nil, cursor, 0, errQueue
	}
	slotSize := uint64(frontdoor.RingSize(1, capped) - queueHeader)
	if uint64(le.Uint32(head[offSlotSize:])) != slotSize || uint64(size) < queueHeader+slots*slotSize {
		return nil, cursor, 0, errQueue
	}
	written := le.Uint64(head[offNext:])
	// The "next" word is the writer's, and is checked against the slots
	// before it moves the cursor (S-20): it may not run ahead of the
	// records the slots hold, and it may go back only for a queue that
	// was really laid out again.
	if err := checkNext(r, slots, slotSize, written, cursor > written); err != nil {
		return nil, cursor, 0, err
	}
	if cursor > written {
		// The queue was laid out again; its numbering restarted.
		cursor = 0
	}
	if written-cursor > slots {
		lost = written - cursor - slots
		cursor = written - slots
	}
	// The record decoder belongs to the front door package. A private
	// one-slot ring of the same shape decodes the copied slot.
	scratch := make([]byte, frontdoor.RingSize(1, capped))
	one, err := frontdoor.NewRing(scratch, 1, capped)
	if err != nil {
		return nil, cursor, lost, errQueue
	}
	slot := scratch[queueHeader:]
	after := make([]byte, 8)
	for ; cursor < written && len(recs) < limit; cursor++ {
		off := int64(queueHeader + (cursor%slots)*slotSize)
		if err := readAtFull(r, slot, off); err != nil {
			return recs, cursor, lost, errQueue
		}
		word := le.Uint64(slot)
		if word == 2*(cursor+1)-1 {
			break // being written; read it on the next pass
		}
		if word != 2*(cursor+1) {
			lost++ // overwritten by a later record
			continue
		}
		// The sequence word is read again after the slot: a writer that
		// started on the slot meanwhile changed it.
		if readAtFull(r, after, off) != nil || le.Uint64(after) != word {
			break
		}
		le.PutUint64(slot, 2)
		rec, ok := one.Get(0)
		if !ok {
			lost++ // a field length the layout does not allow
			continue
		}
		rec.Seq = cursor
		recs = append(recs, rec)
	}
	return recs, cursor, lost, nil
}

// checkNext tells whether the header's count of written records agrees with
// the slots. The last record it names must be in its slot (or a later one,
// written since the header was read; or the same one, being amended). When
// the count went back below the reader's position, no slot may hold a
// record numbered at or past it: a queue laid out again starts from cleared
// slots, while a header moved back over the old records would have them
// read and filed a second time.
func checkNext(r io.ReaderAt, slots, slotSize, written uint64, rewound bool) error {
	le := binary.LittleEndian
	word := make([]byte, 8)
	at := func(n uint64) (uint64, error) {
		if err := readAtFull(r, word, int64(queueHeader+(n%slots)*slotSize)); err != nil {
			return 0, errQueue
		}
		return le.Uint64(word), nil
	}
	if written > 1<<62 {
		return errQueue // no sequence word can name it
	}
	if written > 0 {
		w, err := at(written - 1)
		if err != nil {
			return err
		}
		if w < 2*written-1 {
			return errQueue // the header is ahead of its slots
		}
	}
	if !rewound {
		return nil
	}
	for n := uint64(0); n < slots; n++ {
		w, err := at(n)
		if err != nil {
			return err
		}
		// 2*written+1 is the record being written now.
		if w > 2*written && w != 2*written+1 {
			return errQueue
		}
	}
	return nil
}

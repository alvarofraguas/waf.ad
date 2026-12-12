package frontdoor

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"time"
)

// The ring and the hit queue are the two fixed buffers the agent reads
// (section 6.1). Both are a header and a fixed number of fixed-size slots in
// one block of memory, normally a shared mapping. The front door is the only
// writer of slots and never waits for the agent.
//
// Header, little endian, 64 bytes:
//
//	 0  magic    "WEARING1"
//	 8  slotSize uint32
//	12  slots    uint32
//	16  capped   uint32  bytes of capped request data per slot
//	24  next     uint64  records written so far; record n is in slot n % slots
//	32  acked    uint64  written by the agent: records it has consumed
//	40  dropped  uint64  unread records the writer overwrote
//	48  updates  uint64  in-place count updates
//
// Slot: an 8-byte sequence word, then the record. The word is 0 for an empty
// slot, odd while the slot is being written, and 2*(n+1) when it holds
// record n. A reader that sees the same even word before and after its copy
// has a whole record.
const (
	ringMagic  = "WEARING1"
	ringHeader = 64

	offSlotSize = 8
	offSlots    = 12
	offCapped   = 16
	offNext     = 24
	offAcked    = 32
	offDropped  = 40
	offUpdates  = 48
)

// Record field sizes.
const (
	maxRecPath    = 512
	maxRecRule    = 64
	maxRecAction  = 24
	maxRecAccount = 64
	maxRecDetail  = 128
	recFixed      = 8 + 16 + 2 + 2 + 4 // time, source, status, flags, count
)

// Record flags.
const (
	FlagHit      = 1 << iota // a rule fired on this request
	FlagObserved             // the rule was in observe mode and did nothing
	FlagRejected             // the web server received nothing
	FlagAborted              // the connection to the web server was aborted mid-body
	FlagStreamed             // the body was streamed, not held
	FlagAuthPath             // body and query withheld: the path takes credentials
)

// Record is one fixed-size entry of the ring or the hit queue.
type Record struct {
	Seq     uint64
	Time    time.Time
	Source  netip.Addr
	Status  uint16
	Flags   uint16
	Count   uint32
	Method  string
	Path    string
	Rule    string
	Action  string
	Account string
	Detail  string
	Capped  []byte
}

var le = binary.LittleEndian

func slotSize(capped int) int {
	return 8 + recFixed + (2 + maxMethod) + (2 + maxRecPath) + (2 + maxRecRule) +
		(2 + maxRecAction) + (2 + maxRecAccount) + (2 + maxRecDetail) + (2 + capped)
}

// RingSize returns the bytes a ring or queue of this shape needs.
func RingSize(slots, capped int) int { return ringHeader + slots*slotSize(capped) }

// Ring is the writer side of one buffer.
type Ring struct {
	mu     sync.Mutex
	mem    []byte
	slots  uint64
	size   int
	capped int
}

// NewRing lays a buffer out in mem, which must be RingSize bytes. When mem
// already holds a buffer of the same shape, the write position continues from
// it, so a restarted front door does not rewind the agent's cursor.
func NewRing(mem []byte, slots, capped int) (*Ring, error) {
	if slots < 1 || capped < 0 || capped > 1<<16-1 {
		return nil, errors.New("frontdoor: bad ring shape")
	}
	if mem == nil {
		mem = make([]byte, RingSize(slots, capped))
	}
	if len(mem) < RingSize(slots, capped) {
		return nil, errors.New("frontdoor: ring memory is too small")
	}
	r := &Ring{mem: mem, slots: uint64(slots), size: slotSize(capped), capped: capped}
	same := string(mem[:8]) == ringMagic && le.Uint32(mem[offSlotSize:]) == uint32(r.size) &&
		le.Uint32(mem[offSlots:]) == uint32(slots) && le.Uint32(mem[offCapped:]) == uint32(capped)
	if !same {
		clear(mem[:RingSize(slots, capped)])
		le.PutUint32(mem[offSlotSize:], uint32(r.size))
		le.PutUint32(mem[offSlots:], uint32(slots))
		le.PutUint32(mem[offCapped:], uint32(capped))
		copy(mem, ringMagic)
	}
	return r, nil
}

func putField(buf []byte, max int, data string) []byte {
	if len(data) > max {
		data = data[:max]
	}
	le.PutUint16(buf, uint16(len(data)))
	copy(buf[2:2+max], data)
	clear(buf[2+len(data) : 2+max])
	return buf[2+max:]
}

func getField(buf []byte, max int) (string, []byte, bool) {
	n := int(le.Uint16(buf))
	if n > max {
		return "", nil, false
	}
	return string(buf[2 : 2+n]), buf[2+max:], true
}

func (r *Ring) slot(n uint64) []byte {
	off := ringHeader + int(n%r.slots)*r.size
	return r.mem[off : off+r.size]
}

func (r *Ring) encode(buf []byte, rec *Record) {
	le.PutUint64(buf, uint64(rec.Time.UnixNano()))
	src := rec.Source.As16()
	if !rec.Source.IsValid() {
		src = [16]byte{}
	}
	copy(buf[8:24], src[:])
	le.PutUint16(buf[24:], rec.Status)
	le.PutUint16(buf[26:], rec.Flags)
	le.PutUint32(buf[28:], rec.Count)
	buf = buf[recFixed:]
	buf = putField(buf, maxMethod, rec.Method)
	buf = putField(buf, maxRecPath, rec.Path)
	buf = putField(buf, maxRecRule, rec.Rule)
	buf = putField(buf, maxRecAction, rec.Action)
	buf = putField(buf, maxRecAccount, rec.Account)
	buf = putField(buf, maxRecDetail, rec.Detail)
	putField(buf, r.capped, string(rec.Capped))
}

// Put writes a record over the oldest slot and returns its number. It never
// blocks on the reader. When the reader has not consumed the slot being
// overwritten, the dropped counter increments (section 6.6, step 4).
func (r *Ring) Put(rec *Record) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := le.Uint64(r.mem[offNext:])
	acked := min(le.Uint64(r.mem[offAcked:]), n) // the agent's word is a hint, never trusted past n
	if n-acked >= r.slots {
		le.PutUint64(r.mem[offDropped:], le.Uint64(r.mem[offDropped:])+1)
	}
	s := r.slot(n)
	le.PutUint64(s, 2*(n+1)-1)
	r.encode(s[8:], rec)
	le.PutUint64(s, 2*(n+1))
	le.PutUint64(r.mem[offNext:], n+1)
	return n
}

// amend rewrites part of record n in place, if its slot still holds it.
func (r *Ring) amend(n uint64, fn func(rec []byte)) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.slot(n)
	if le.Uint64(s) != 2*(n+1) {
		return false
	}
	le.PutUint64(s, 2*(n+1)-1)
	fn(s[8:])
	le.PutUint64(s, 2*(n+1))
	le.PutUint64(r.mem[offUpdates:], le.Uint64(r.mem[offUpdates:])+1)
	return true
}

// SetResult records the response status, the flags, and the capped bytes of
// a request already in the ring.
func (r *Ring) SetResult(n uint64, status, flags uint16, capped []byte) bool {
	return r.amend(n, func(rec []byte) {
		le.PutUint16(rec[24:], status)
		le.PutUint16(rec[26:], le.Uint16(rec[26:])|flags)
		if capped != nil {
			putField(rec[len(rec)-(2+r.capped):], r.capped, string(capped))
		}
	})
}

// Bump adds one to the count of record n: identical hits inside the
// duplicate window are one record with a count.
func (r *Ring) Bump(n uint64) bool {
	return r.amend(n, func(rec []byte) { le.PutUint32(rec[28:], le.Uint32(rec[28:])+1) })
}

// Next returns the number of records written so far.
func (r *Ring) Next() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return le.Uint64(r.mem[offNext:])
}

// Dropped returns the count of unread records that were overwritten.
func (r *Ring) Dropped() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return le.Uint64(r.mem[offDropped:])
}

// Ack is the reader's side: it records that every record below n has been
// consumed. The agent does this through its own mapping.
func (r *Ring) Ack(n uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	le.PutUint64(r.mem[offAcked:], n)
}

// Get returns record n if its slot still holds it.
func (r *Ring) Get(n uint64) (Record, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.slot(n)
	if le.Uint64(s) != 2*(n+1) {
		return Record{}, false
	}
	rec, ok := decodeRecord(s[8:], r.capped)
	rec.Seq = n
	return rec, ok
}

// Records returns every record still in the buffer, oldest first.
func (r *Ring) Records() []Record {
	next := r.Next()
	first := uint64(0)
	if next > r.slots {
		first = next - r.slots
	}
	var out []Record
	for n := first; n < next; n++ {
		if rec, ok := r.Get(n); ok {
			out = append(out, rec)
		}
	}
	return out
}

func decodeRecord(buf []byte, capped int) (rec Record, ok bool) {
	if len(buf) < slotSize(capped)-8 {
		return rec, false
	}
	rec.Time = time.Unix(0, int64(le.Uint64(buf)))
	var src [16]byte
	copy(src[:], buf[8:24])
	if src != [16]byte{} {
		rec.Source = netip.AddrFrom16(src).Unmap()
	}
	rec.Status = le.Uint16(buf[24:])
	rec.Flags = le.Uint16(buf[26:])
	rec.Count = le.Uint32(buf[28:])
	buf = buf[recFixed:]
	var c string
	if rec.Method, buf, ok = getField(buf, maxMethod); !ok {
		return
	}
	if rec.Path, buf, ok = getField(buf, maxRecPath); !ok {
		return
	}
	if rec.Rule, buf, ok = getField(buf, maxRecRule); !ok {
		return
	}
	if rec.Action, buf, ok = getField(buf, maxRecAction); !ok {
		return
	}
	if rec.Account, buf, ok = getField(buf, maxRecAccount); !ok {
		return
	}
	if rec.Detail, buf, ok = getField(buf, maxRecDetail); !ok {
		return
	}
	if c, _, ok = getField(buf, capped); !ok {
		return
	}
	rec.Capped = []byte(c)
	return rec, true
}

// Hold is the fixed budget of held body memory (section 6.6, step 2). A body
// that does not fit is streamed, or refused on a path that refuses bodies it
// cannot hold. One source may take only its share of the budget (review
// S-08), so a few slow connections from one address do not fill it for
// everyone.
type Hold struct {
	mu    sync.Mutex
	total int64
	used  int64
	// share is the most one source may hold at once; 0 is the whole budget.
	share   int64
	sources map[netip.Addr]int64
}

// NewHold returns a budget of total bytes.
func NewHold(total int64) *Hold { return &Hold{total: total, sources: map[netip.Addr]int64{}} }

// SetShare sets the most one source may hold at once; 0 or less is the whole
// budget.
func (h *Hold) SetShare(n int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.share = n
}

// Reserve takes n bytes from the budget, or reports that they do not fit.
func (h *Hold) Reserve(n int64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if n < 0 || h.used+n > h.total {
		return false
	}
	h.used += n
	return true
}

// ReserveFor takes n bytes from the budget for one source, or reports that
// they do not fit the budget or the source's share.
func (h *Hold) ReserveFor(src netip.Addr, n int64) bool {
	key := sourceKey(src)
	h.mu.Lock()
	defer h.mu.Unlock()
	if n < 0 || h.used+n > h.total || (h.share > 0 && h.sources[key]+n > h.share) {
		return false
	}
	h.used += n
	h.sources[key] += n
	return true
}

// Release returns n bytes to the budget.
func (h *Hold) Release(n int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.used = max(h.used-n, 0)
}

// ReleaseFor returns n bytes a source reserved with ReserveFor.
func (h *Hold) ReleaseFor(src netip.Addr, n int64) {
	if n <= 0 {
		return
	}
	key := sourceKey(src)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.used = max(h.used-n, 0)
	if left := h.sources[key] - n; left > 0 {
		h.sources[key] = left
	} else {
		delete(h.sources, key)
	}
}

// HeldBy returns the bytes one source holds now.
func (h *Hold) HeldBy(src netip.Addr) int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sources[sourceKey(src)]
}

// Used returns the bytes held now.
func (h *Hold) Used() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.used
}

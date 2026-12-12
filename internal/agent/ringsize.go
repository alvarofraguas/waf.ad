package agent

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"time"

	cases "web-edge-agent/internal/case"
)

// Ring sizing (SPEC.md sections 6.1 and 16). The front door keeps the last
// requests of a site in a ring of a fixed number of slots, and an OS event
// is matched with the ring entries of the attribution window before it. A
// ring that the site's traffic fills in less than that window has already
// lost candidate requests when the event arrives.
//
// The agent measures it from the ring itself: the time of the oldest entry
// and of the newest, in a full ring, is how long the ring holds. It maps the
// file read-only and reads two times and the header; no request field is
// read. When a full ring holds less than the attribution window, one
// needs_help case per site and ring size says so and suggests a value for
// "ring-slots" in the site part of the pack. The agent changes nothing: the
// size is the operator's, in the signed pack.
const (
	RuleRingSmall = "ring_too_small"
	// ringFile is the ring's name beside the hit queue (cmd/frontdoor).
	ringFile = "ring"
	// maxRingSlots is the most "ring-slots" the pack may ask for.
	maxRingSlots = 1 << 16
	// ringMargin is the room the suggestion leaves over the measured rate.
	ringMargin = 2
)

// RingRate is what one look at a site's ring showed.
type RingRate struct {
	// Slots is the size of the ring.
	Slots int `json:"slots"`
	// Full is true once every slot has been written.
	Full bool `json:"full"`
	// HoldsSeconds is the time between the oldest and the newest entry.
	HoldsSeconds float64 `json:"holds_seconds"`
	// PerSecond is the request rate over that time.
	PerSecond float64 `json:"per_second"`
	// Suggested is the "ring-slots" value that would hold the attribution
	// window at that rate, 0 when the ring is large enough.
	Suggested int `json:"suggested,omitempty"`
}

// ringPath is where the site's front door keeps its ring.
func ringPath(s Site) string {
	if s.Ring != "" {
		return s.Ring
	}
	return filepath.Join(filepath.Dir(s.HitQueue), ringFile)
}

// slotTime reads the time of record n when its slot holds it whole: the
// sequence word, the time, and the word again.
func slotTime(r io.ReaderAt, slots, size, n uint64) (time.Time, bool) {
	le := binary.LittleEndian
	off := int64(queueHeader + (n%slots)*size)
	var b [16]byte
	if readAtFull(r, b[:], off) != nil {
		return time.Time{}, false
	}
	word, nanos := le.Uint64(b[:]), int64(le.Uint64(b[8:]))
	if word != 2*(n+1) || nanos <= 0 || readAtFull(r, b[:8], off) != nil || le.Uint64(b[:]) != word {
		return time.Time{}, false
	}
	return time.Unix(0, nanos), true
}

// MeasureRing reads how long a ring holds and the request rate it shows.
// mem is the ring as the front door laid it out; it is never written. ok is
// false for memory that is not a ring or holds fewer than two entries.
func MeasureRing(mem []byte, window time.Duration) (r RingRate, ok bool) {
	return measureRing(bytes.NewReader(mem), int64(len(mem)), window)
}

func measureRing(rd io.ReaderAt, total int64, window time.Duration) (r RingRate, ok bool) {
	le := binary.LittleEndian
	mem := make([]byte, queueHeader)
	if total < queueHeader || readAtFull(rd, mem, 0) != nil || string(mem[:8]) != queueMagic {
		return r, false
	}
	slots, size := uint64(le.Uint32(mem[offSlots:])), uint64(le.Uint32(mem[offSlotSize:]))
	if slots < 1 || slots > maxQueueSlots || size < 16 || size > 1<<20 || uint64(total) < queueHeader+slots*size {
		return r, false
	}
	written := le.Uint64(mem[offNext:])
	r.Slots, r.Full = int(slots), written >= slots
	if written < 2 {
		return r, false
	}
	first := uint64(0)
	if r.Full {
		first = written - slots
	}
	// The writer may be on the oldest slot or the newest: a few slots
	// further in are as good.
	var oldest, newest time.Time
	var from, to uint64
	found := false
	for n := first; n < written && n < first+4; n++ {
		if oldest, found = slotTime(rd, slots, size, n); found {
			from = n
			break
		}
	}
	if !found {
		return r, false
	}
	found = false
	for n := written; n > from+1 && n+4 > written; n-- {
		if newest, found = slotTime(rd, slots, size, n-1); found {
			to = n - 1
			break
		}
	}
	if !found || newest.Before(oldest) {
		return r, false
	}
	span := newest.Sub(oldest)
	r.HoldsSeconds = span.Seconds()
	if span <= 0 {
		// Every entry inside one clock tick: faster than can be counted.
		span = time.Millisecond
	}
	r.PerSecond = float64(to-from) / span.Seconds()
	if r.Full && time.Duration(r.HoldsSeconds*float64(time.Second)) < window {
		want := r.PerSecond * window.Seconds() * ringMargin
		r.Suggested = maxRingSlots
		for n := 2 * r.Slots; n < maxRingSlots; n *= 2 {
			if float64(n) >= want {
				r.Suggested = n
				break
			}
		}
	}
	return r, true
}

// readRing opens one ring file and measures it.
func readRing(path string, window time.Duration) (RingRate, bool) {
	f, err := openShared(path, 1<<31)
	if err != nil {
		return RingRate{}, false
	}
	defer f.Close()
	return measureRing(f.f, f.size, window)
}

func ringDetail(r RingRate, window time.Duration) string {
	text := fmt.Sprintf("The ring of %d slots held %.1f s of requests (about %.0f requests/s). The attribution window is %.0f s. ",
		r.Slots, r.HoldsSeconds, r.PerSecond, window.Seconds())
	if r.Slots >= maxRingSlots {
		return text + "ring-slots is already at its largest value."
	}
	return text + "Suggested ring-slots in the site part of the pack: " + strconv.Itoa(r.Suggested) + "."
}

// measureRings looks at every site's ring. A ring that holds less than the
// attribution window opens one needs_help case for that site and ring size;
// a later look at the same ring does not open another.
func (a *Agent) measureRings(now time.Time) {
	window := cases.AttributionWindow
	for _, site := range a.cfg.Sites {
		r, ok := readRing(ringPath(site), window)
		if !ok {
			continue
		}
		// What status shows is the shortest a full ring was seen to hold.
		if old, seen := a.rates[site.Name]; !seen || old.Slots != r.Slots || !old.Full || r.Full && r.HoldsSeconds < old.HoldsSeconds {
			a.rates[site.Name] = r
		}
		if r.Suggested == 0 {
			continue
		}
		c, created, err := a.book.OpenOnce(cases.Spec{Key: RuleRingSmall + ":" + site.Name + ":" + strconv.Itoa(r.Slots),
			Rule: RuleRingSmall, Unit: site.Name, Action: cases.AlertOnly, State: cases.NeedsHelp,
			Reason: "The front door's ring for this site holds less than the attribution window at the site's request rate. An OS event may be matched with too few candidate requests."}, now)
		if err != nil || !created {
			continue
		}
		x := a.extra(c.ID)
		x.Site, x.Detail = site.Name, ringDetail(r, window)
		a.logf("site %s: %s", site.Name, x.Detail)
	}
}

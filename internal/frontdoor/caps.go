package frontdoor

import (
	"net/netip"
	"sync"
	"time"
)

// maxSources bounds every per-source table, so the tables are fixed memory.
const maxSources = 1 << 16

// Caps are the per-source connection caps (section 9). They run inside the
// front door and need nothing from the agent. They are not subject to
// observe mode.
type Caps struct {
	mu      sync.Mutex
	sources map[netip.Addr]*sourceCaps
	// total counts the admitted connections of every capped source, for
	// the site's total connection limit (section 16).
	total int
}

type sourceCaps struct {
	conns  int
	ws     int
	second int64 // the second the rate window covers
	opened int   // connections opened in that second
	// rateUntil is the second the request window ends at, and requests
	// the requests counted in it.
	rateUntil int64
	requests  uint64
	// The long window is an allowance that refills at a steady rate:
	// longLeft is what is left of it at longAt (Unix nanoseconds; 0 before
	// the first request). longFullAt is the second it is whole again, and
	// longReported the second it was last reported as used up.
	longLeft     float64
	longAt       int64
	longFullAt   int64
	longReported int64
	// refusedUntil is the second the window of refused requests ends at,
	// refused the requests counted in it, and shutUntil the second until
	// which every request of the source is refused.
	refusedUntil int64
	refused      uint64
	shutUntil    int64
}

// NewCaps returns an empty cap table.
func NewCaps() *Caps { return &Caps{sources: map[netip.Addr]*sourceCaps{}} }

func (c *Caps) get(key netip.Addr, now time.Time) *sourceCaps {
	if s := c.sources[key]; s != nil {
		return s
	}
	if len(c.sources) >= maxSources {
		for k, s := range c.sources {
			if s.conns == 0 && s.ws == 0 && s.second != now.Unix() && now.Unix() >= s.rateUntil && now.Unix() >= s.longFullAt &&
				now.Unix() >= s.refusedUntil && now.Unix() >= s.shutUntil {
				delete(c.sources, k)
			}
		}
		if len(c.sources) >= maxSources {
			return nil
		}
	}
	s := &sourceCaps{}
	c.sources[key] = s
	return s
}

// Admit counts a new connection from src. It returns the rule that refuses
// it, or "" when the connection is admitted. Every admitted connection must
// be given back with Release. A source on the trusted network, and a trusted
// hop that carries many clients on its own address, are not capped and are
// not counted in the total. The total is checked last, so a source over its
// own cap is refused under its own rule and takes nothing from the total.
func (c *Caps) Admit(cfg *Config, src netip.Addr, now time.Time) string {
	if cfg.Trusted(src) || inPrefixes(cfg.TrustedHops, src) {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.get(sourceKey(src), now)
	if s == nil {
		return RuleCapConnections
	}
	if sec := now.Unix(); s.second != sec {
		s.second, s.opened = sec, 0
	}
	if s.opened >= cfg.NewConnsPerSec {
		return RuleCapRate
	}
	if s.conns >= cfg.ConnsPerSource {
		return RuleCapConnections
	}
	if c.total >= cfg.ConnsTotal {
		return RuleCapTotal
	}
	s.opened++
	s.conns++
	c.total++
	return ""
}

// Release gives back a connection Admit counted.
func (c *Caps) Release(cfg *Config, src netip.Addr) {
	if cfg.Trusted(src) || inPrefixes(cfg.TrustedHops, src) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.sources[sourceKey(src)]; s != nil && s.conns > 0 {
		s.conns--
		c.total--
	}
}

// Request counts one request of src against the two request limits of the
// site. The short window bounds a burst: past its number every request is
// over until the window ends. The long window bounds what a source that
// stays under the short limit can send over minutes. It is an allowance of
// LongRateRequests that refills evenly over LongRateSeconds: a source that
// has used it up is over for each request the refill does not cover, so it
// is held to the steady rate rather than shut out until a window ends. over
// is true for a request past either limit. first is true for the request
// that crossed the short number, and for the long window once in
// LongRateSeconds, so each is reported once. long says the long window is
// the one that is over. A source on the trusted network, and a trusted hop
// that stands for many clients under its own address, are not counted. A
// table that is full counts nothing for a source it does not hold: the
// connection caps still bound it.
func (c *Caps) Request(cfg *Config, src netip.Addr, now time.Time) (over, first, long bool) {
	if (cfg.RateRequests == 0 && cfg.LongRateRequests == 0) || cfg.Trusted(src) || inPrefixes(cfg.TrustedHops, src) {
		return false, false, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.get(sourceKey(src), now)
	if s == nil {
		return false, false, false
	}
	sec := now.Unix()
	if sec >= s.rateUntil {
		s.rateUntil, s.requests = sec+cfg.RateSeconds, 0
	}
	s.requests++
	if cfg.LongRateRequests > 0 && cfg.LongRateSeconds > 0 {
		whole := float64(cfg.LongRateRequests)
		perSecond := whole / float64(cfg.LongRateSeconds)
		ns := now.UnixNano()
		if s.longAt == 0 || ns < s.longAt {
			s.longLeft = whole
		} else if s.longLeft += float64(ns-s.longAt) / 1e9 * perSecond; s.longLeft > whole {
			s.longLeft = whole
		}
		s.longAt = ns
		if s.longLeft < 1 {
			s.longFullAt = sec + cfg.LongRateSeconds
			first = s.longReported == 0 || sec >= s.longReported+cfg.LongRateSeconds || sec < s.longReported
			if first {
				s.longReported = sec
			}
			return true, first, true
		}
		s.longLeft--
		s.longFullAt = sec + int64((whole-s.longLeft)/perSecond) + 1
	}
	if cfg.RateRequests > 0 && s.requests > cfg.RateRequests {
		return true, s.requests == cfg.RateRequests+1, false
	}
	return false, false, false
}

// Refused counts one request of src that a rule refused. A source that is
// refused more than RefusedRequests times in RefusedSeconds is trying one
// request after another against the rules: it is shut out for ShutSeconds,
// so the number of tries it has is bounded. shut is true for the request
// that crossed the number. A source on the trusted network is not counted.
func (c *Caps) Refused(cfg *Config, src netip.Addr, now time.Time) (shut bool) {
	if cfg.RefusedRequests == 0 || cfg.Trusted(src) || inPrefixes(cfg.TrustedHops, src) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.get(sourceKey(src), now)
	if s == nil {
		return false
	}
	sec := now.Unix()
	if sec >= s.refusedUntil {
		s.refusedUntil, s.refused = sec+cfg.RefusedSeconds, 0
	}
	s.refused++
	if s.refused <= cfg.RefusedRequests || sec < s.shutUntil {
		return false
	}
	s.shutUntil, s.refused = sec+cfg.ShutSeconds, 0
	return true
}

// Shut reports whether src is shut out now (Refused).
func (c *Caps) Shut(cfg *Config, src netip.Addr, now time.Time) bool {
	if cfg.RefusedRequests == 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sources[sourceKey(src)]
	return s != nil && now.Unix() < s.shutUntil
}

// AdmitWebSocket counts an upgraded connection under its own cap.
func (c *Caps) AdmitWebSocket(cfg *Config, src netip.Addr, now time.Time) bool {
	if cfg.Trusted(src) || inPrefixes(cfg.TrustedHops, src) {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.get(sourceKey(src), now)
	if s == nil || s.ws >= cfg.WSPerSource {
		return false
	}
	s.ws++
	return true
}

// ReleaseWebSocket gives back an upgraded connection.
func (c *Caps) ReleaseWebSocket(cfg *Config, src netip.Addr) {
	if cfg.Trusted(src) || inPrefixes(cfg.TrustedHops, src) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.sources[sourceKey(src)]; s != nil && s.ws > 0 {
		s.ws--
	}
}

// StreamCap caps the concurrent HTTP/2 streams of one connection.
type StreamCap struct {
	mu   sync.Mutex
	max  int
	open int
}

// NewStreamCap returns a cap of max streams.
func NewStreamCap(max int) *StreamCap { return &StreamCap{max: max} }

// Open counts a new stream, or reports that the connection is at its cap.
func (s *StreamCap) Open() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open >= s.max {
		return false
	}
	s.open++
	return true
}

// Close gives back a stream.
func (s *StreamCap) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open > 0 {
		s.open--
	}
}

// volume counts bytes sent and successful requests per source and path
// (section 9). It never copies a response.
type volume struct {
	mu      sync.Mutex
	entries map[volumeKey]*volumeEntry
	// perSource counts the entries of each source.
	perSource map[netip.Addr]int
}

type volumeKey struct {
	src  netip.Addr
	path string
}

type volumeEntry struct {
	start    time.Time
	bytes    uint64
	requests uint64
	over     bool
}

const (
	maxVolumeEntries = 8192
	// maxVolumePerSource bounds the paths one source has entries for, so
	// one source cannot crowd the table (review S-10).
	maxVolumePerSource = 256
)

func newVolume() *volume {
	return &volume{entries: map[volumeKey]*volumeEntry{}, perSource: map[netip.Addr]int{}}
}

func (v *volume) remove(k volumeKey) {
	if _, ok := v.entries[k]; !ok {
		return
	}
	delete(v.entries, k)
	if n := v.perSource[k.src] - 1; n > 0 {
		v.perSource[k.src] = n
	} else {
		delete(v.perSource, k.src)
	}
}

// evictOne removes the oldest entry of src (or of any source when src is
// the zero address) that is not over a threshold, and with none the oldest
// that is. An entry over a threshold is what a reject acts on, so it goes
// last (review S-10).
func (v *volume) evictOne(src netip.Addr) {
	var oldest, oldestOver volumeKey
	var at, atOver time.Time
	found, foundOver := false, false
	for k, e := range v.entries {
		if src.IsValid() && k.src != src {
			continue
		}
		if e.over {
			if !foundOver || e.start.Before(atOver) {
				oldestOver, atOver, foundOver = k, e.start, true
			}
			continue
		}
		if !found || e.start.Before(at) {
			oldest, at, found = k, e.start, true
		}
	}
	switch {
	case found:
		v.remove(oldest)
	case foundOver:
		v.remove(oldestOver)
	}
}

func (v *volume) entry(cfg *Config, key volumeKey, now time.Time, create bool) *volumeEntry {
	e := v.entries[key]
	if e != nil && now.Sub(e.start) >= cfg.VolumeWindow {
		v.remove(key)
		e = nil
	}
	if e == nil && create {
		// A source at its own bound makes room among its own entries.
		if v.perSource[key.src] >= maxVolumePerSource {
			v.evictOne(key.src)
		}
		if len(v.entries) >= maxVolumeEntries {
			for k, old := range v.entries {
				if now.Sub(old.start) >= cfg.VolumeWindow {
					v.remove(k)
				}
			}
		}
		if len(v.entries) >= maxVolumeEntries {
			v.evictOne(netip.Addr{})
		}
		e = &volumeEntry{start: now}
		v.entries[key] = e
		v.perSource[key.src]++
	}
	return e
}

// Over reports whether the source is already over a threshold on this path.
func (v *volume) Over(cfg *Config, src netip.Addr, path string, now time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	e := v.entry(cfg, volumeKey{sourceKey(src), path}, now, false)
	return e != nil && e.over
}

// Add counts one response. It returns true the first time the source goes
// over a threshold in the window: that is the one case.
func (v *volume) Add(cfg *Config, src netip.Addr, path string, sent uint64, success bool, now time.Time) (crossed bool, bytes, requests uint64) {
	if cfg.SourceBytes == 0 && cfg.SourceRequests == 0 {
		return false, 0, 0
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	e := v.entry(cfg, volumeKey{sourceKey(src), path}, now, true)
	e.bytes += sent
	if success {
		e.requests++
	}
	over := (cfg.SourceBytes > 0 && e.bytes > cfg.SourceBytes) || (cfg.SourceRequests > 0 && e.requests > cfg.SourceRequests)
	crossed = over && !e.over
	e.over = over
	return crossed, e.bytes, e.requests
}

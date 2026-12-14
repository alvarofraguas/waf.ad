package frontdoor

import (
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// concentration watches the share of requests that come from the busiest
// source. A site behind a proxy or a load balancer the operator has not
// named as a trusted hop shows every visitor under that one address: the
// per-source counters then count the proxy, and a reject_auth or a cap
// would hit everyone. The front door only reports it; it never acts on it.
type concentration struct {
	mu       sync.Mutex
	start    time.Time
	total    uint64
	counts   map[netip.Addr]uint64
	reported netip.Addr
	// reportedAt is when reported was last reported.
	reportedAt time.Time
}

// concentrationRepeat is how long the same source is not reported again
// while it stays over the share.
const concentrationRepeat = time.Hour

// maxConcentrationSources bounds the sources counted in one window. A
// source that is most of the traffic is among the first seen.
const maxConcentrationSources = 4096

func newConcentration() *concentration {
	return &concentration{counts: map[netip.Addr]uint64{}}
}

// Add counts one request. It returns the detail of the one report the first
// time a source is over the share; the same source is reported again only
// after concentrationRepeat, or after another one has been.
func (c *concentration) Add(cfg *Config, src netip.Addr, now time.Time) (detail string, report bool) {
	if cfg.ConcentrationPercent == 0 || !src.IsValid() {
		return "", false
	}
	key := sourceKey(src)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.start.IsZero() || now.Sub(c.start) >= cfg.ConcentrationWindow || now.Before(c.start) {
		c.start, c.total, c.counts = now, 0, map[netip.Addr]uint64{}
	}
	c.total++
	if _, ok := c.counts[key]; ok || len(c.counts) < maxConcentrationSources {
		c.counts[key]++
	}
	n := c.counts[key]
	if c.total < cfg.ConcentrationMin || n*100 <= cfg.ConcentrationPercent*c.total {
		return "", false
	}
	if key == c.reported && now.Sub(c.reportedAt) < concentrationRepeat && !now.Before(c.reportedAt) {
		return "", false
	}
	c.reported, c.reportedAt = key, now
	return "top=" + key.String() + " share=" + strconv.FormatUint(n*100/c.total, 10) + "% requests=" +
		strconv.FormatUint(c.total, 10) + " suggest=trusted-hop", true
}

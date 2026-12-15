package notify

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"sync"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/updates"
)

// The notifier's part of SPEC.md section 11.3. The agent names the products
// that serve its sites and the weakness ids of the kinds of attack the
// front door refuses; the notifier answers which known vulnerabilities of
// those kinds each product has at its version.
//
// The source is the National Vulnerability Database of NIST and no other:
// its CVE API 2.0, asked by product name and version. Which of the ids are
// known to be exploited comes from the CISA catalogue advise.go reads. What
// is sent is one product name of the NVD product dictionary with a version
// per call: no weakness id, no host name, address, site name or path.
//
// The reply is untrusted input, read up to a bound and parsed by
// internal/updates. The service's own match is not taken on trust: an id is
// kept only when the entry itself names the product as vulnerable in a
// range that holds the version, and is filed under an asked weakness id.
//
// No API key is configured, so the calls are spaced out to stay under what
// the service allows a client without one, the answers are kept for hours,
// and after a refusal for too many requests nothing is asked for a while.
const (
	nvdAddress = "https://services.nvd.nist.gov/rest/json/cves/2.0"

	// nvdKept is how long the answer for one product and version is used.
	nvdKept = 6 * time.Hour
	// nvdGap is the least time between two calls: the service allows a
	// client without a key 5 requests in 30 seconds.
	nvdGap = 7 * time.Second
	// nvdBackoff is how long nothing is asked after the service refused a
	// call for too many requests; each further refusal doubles it up to
	// nvdBackoffMax.
	nvdBackoff    = 15 * time.Minute
	nvdBackoffMax = 4 * time.Hour
	// lookupTime bounds the whole answer to one question and nvdTime one
	// call.
	lookupTime = 8 * time.Minute
	nvdTime    = 60 * time.Second
	// maxNVD bounds one reply in bytes. nvdPerPage is how many
	// vulnerabilities one call asks for, maxNVDPages the calls for one
	// product and maxNVDCalls the calls for one question; a product beyond
	// them is answered as not looked up.
	maxNVD      = 32 << 20
	nvdPerPage  = 100
	maxNVDPages = 8
	maxNVDCalls = 48
	// maxNVDKept bounds the answers kept.
	maxNVDKept = 256
)

// statusError is a reply that was not 200.
type statusError int

func (e statusError) Error() string { return fmt.Sprintf("status %d", int(e)) }

var errNVDPaused = errors.New("the service refused a call for too many requests; nothing is asked for a while")

// keptCVE is one vulnerability of a product and version: its id and the
// weakness ids it is filed under.
type keptCVE struct {
	id   string
	cwes []string
}

// keptCVEs is the kept answer for one product and version.
type keptCVEs struct {
	at   time.Time
	cves []keptCVE
}

// nvd holds what the notifier read of the vulnerability database, in memory
// only.
type nvd struct {
	// mu makes the answers one at a time.
	mu sync.Mutex
	// address is where the API is. Tests point it at their own server.
	address string
	// gap is the least time between two calls. Tests set it to zero.
	gap time.Duration
	// last is when the last call started. until is when the next call may
	// start after a refusal, and wait the pause that refusal set.
	last, until time.Time
	wait        time.Duration

	kept map[string]keptCVEs
}

func newNVD() nvd {
	return nvd{address: nvdAddress, gap: nvdGap, kept: map[string]keptCVEs{}}
}

// nvdCall makes one call of the API, after the pause the service asks of a
// client without a key.
func (n *Notifier) nvdCall(ctx context.Context, query url.Values) ([]byte, error) {
	v := &n.nvd
	if now := n.cfg.Now(); now.Before(v.until) {
		return nil, errNVDPaused
	}
	if pause := v.gap - time.Since(v.last); !v.last.IsZero() && pause > 0 {
		t := time.NewTimer(pause)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		}
	}
	v.last = time.Now()
	data, err := n.fetch(ctx, v.address+"?"+query.Encode(), maxNVD, nvdTime)
	var status statusError
	switch {
	case err == nil:
		v.wait = 0
	case errors.As(err, &status) && (status == http.StatusForbidden || status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable):
		// The service answers a client that asks too often with one of
		// these.
		v.wait = min(max(2*v.wait, nvdBackoff), nvdBackoffMax)
		v.until = n.cfg.Now().Add(v.wait)
	}
	return data, err
}

// nvdCVEs returns the vulnerabilities the database files for one product at
// one version: those whose entry names the product as vulnerable in a range
// that holds the version. calls counts the calls made for the question at
// hand.
func (n *Notifier) nvdCVEs(ctx context.Context, product updates.CPE, version string, calls *int) ([]keptCVE, error) {
	v, now := &n.nvd, n.cfg.Now()
	name := "cpe:2.3:a:" + product.Vendor + ":" + product.Product + ":" + version + ":*:*:*:*:*:*:*"
	if kept, ok := v.kept[name]; ok && !now.Before(kept.at) && now.Sub(kept.at) < nvdKept {
		return kept.cves, nil
	}
	var found []keptCVE
	seen := map[string]bool{}
	for page, start := 0, 0; ; page++ {
		if page >= maxNVDPages || *calls >= maxNVDCalls {
			return nil, errors.New("the bound on calls for one product or one question is reached")
		}
		*calls++
		query := url.Values{"cpeName": {name}, "resultsPerPage": {strconv.Itoa(nvdPerPage)}, "startIndex": {strconv.Itoa(start)}}
		data, err := n.nvdCall(ctx, query)
		if err != nil {
			return nil, err
		}
		cves, total, err := updates.NVDPage(data)
		if err != nil {
			return nil, err
		}
		for _, c := range cves {
			if !seen[c.ID] && c.Affects(product, version) {
				seen[c.ID] = true
				found = append(found, keptCVE{id: c.ID, cwes: c.CWEs})
			}
		}
		// The page may hold fewer entries than it was asked for: the
		// parser leaves a rejected entry out. The next page starts where
		// the service says this one ended.
		if start += nvdPerPage; start >= total {
			break
		}
	}
	if len(v.kept) >= maxNVDKept {
		v.kept = map[string]keptCVEs{}
	}
	v.kept[name] = keptCVEs{at: now, cves: found}
	return found, nil
}

// cveLooked answers one question about products. A source that cannot be
// read is said in the answer (kev false, or a product not looked up) and in
// the log; the log names the source and never quotes a reply.
func (n *Notifier) cveLooked(ctx context.Context, m wire.CVELookup) []byte {
	n.nvd.mu.Lock()
	defer n.nvd.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, lookupTime)
	defer cancel()

	reply := wire.CVELooked{ID: m.ID, Products: make([]wire.LookedProduct, len(m.Products))}
	n.advice.mu.Lock()
	kev, _, err := n.kevList(ctx)
	n.advice.mu.Unlock()
	if err != nil {
		n.logf("cvelookup %d: the list of known exploited vulnerabilities was not read: %v", m.ID, err)
	} else {
		reply.KEV = true
	}

	calls, missed := 0, 0
	for i, p := range m.Products {
		cves, err := n.nvdCVEs(ctx, updates.CPE{Vendor: p.Vendor, Product: p.Name}, p.Version, &calls)
		if err != nil {
			if missed++; missed == 1 {
				n.logf("cvelookup %d: the vulnerability database was not read: %v", m.ID, err)
			}
			continue
		}
		var exploited, others []wire.LookedCVE
		for _, c := range cves {
			for _, class := range m.Classes {
				if !updates.ValidCVE(c.id) || !contains(c.cwes, class) {
					continue
				}
				if reply.KEV && kev[c.id] {
					exploited = append(exploited, wire.LookedCVE{ID: c.id, CWE: class, Exploited: true})
				} else {
					others = append(others, wire.LookedCVE{ID: c.id, CWE: class})
				}
				break
			}
		}
		// The exploited ids of a product are kept before its others, the
		// newest id first.
		for _, list := range [][]wire.LookedCVE{exploited, others} {
			sort.Slice(list, func(a, b int) bool { return newerCVE(list[a].ID, list[b].ID) })
		}
		ids := append(exploited, others...)
		if len(ids) > wire.MaxLookedCVEs {
			ids = ids[:wire.MaxLookedCVEs]
		}
		reply.Products[i] = wire.LookedProduct{Looked: true, CVEs: ids}
	}
	line, err := wire.EncodeCVELooked(reply)
	if err != nil {
		// An answer that cannot be sent is answered as nothing known.
		line, err = wire.EncodeCVELooked(wire.CVELooked{ID: m.ID, Products: make([]wire.LookedProduct, len(m.Products))})
		if err != nil {
			return nil
		}
	}
	return line
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// newerCVE orders two CVE ids by year and number, the newer first.
func newerCVE(a, b string) bool {
	if len(a) < 9 || len(b) < 9 || a[:8] != b[:8] {
		return a > b
	}
	if len(a) != len(b) {
		return len(a) > len(b)
	}
	return a > b
}

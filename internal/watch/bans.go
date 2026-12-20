package watch

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"web-edge-agent/internal/agent/wire"
)

const (
	bansFile = "bans.json"

	// DefaultThreshold is how many blocked hits across the fleet promote an IP
	// to an active perimeter ban within DefaultWindow.
	DefaultThreshold = 5
	// DefaultWindow is the observation window for non-severe hits.
	DefaultWindow = 15 * time.Minute
	// DefaultBanTTL is how long an active perimeter ban lasts before expiry.
	DefaultBanTTL = time.Hour
	// DefaultMaxBans caps active bans so small firewalls are protected by
	// default; operators can raise or lower max_bans based on firewall capacity.
	DefaultMaxBans = 4096
	// MaxAllowedBans is a sanity ceiling on max_bans to bound watcher memory.
	MaxAllowedBans = 500000
	// defaultMaxCandidates caps unpromoted candidate IPs tracked in memory.
	defaultMaxCandidates = 16384
	// maxBanHosts caps host names listed per ban entry.
	maxBanHosts = 32
)

// Built-in non-routable and special-purpose prefixes that are never banned
// unless explicitly permitted for private-network lab testing (loopback,
// link-local, multicast, and unspecified are unconditionally forbidden).
var privatePrefixes = mustPrefixes(
	"10.0.0.0/8",
	"100.64.0.0/10",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"fc00::/7",
)

var alwaysForbiddenPrefixes = mustPrefixes(
	"0.0.0.0/8",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fe80::/10",
	"ff00::/8",
)

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// BanPolicy controls when attacker IPs reported by enrolled hosts become
// active perimeter firewall bans and how long they last.
type BanPolicy struct {
	// Threshold is the fleet-wide blocked hit count within Window required to
	// promote a non-severe attacker IP. Zero uses DefaultThreshold (5).
	Threshold uint64
	// Window is the observation window for non-severe hits. Zero uses
	// DefaultWindow (15m).
	Window time.Duration
	// TTL is the duration of an active perimeter ban. Zero uses DefaultBanTTL
	// (1h).
	TTL time.Duration
	// MaxBans bounds the number of concurrent active bans. Zero uses
	// DefaultMaxBans (4096).
	MaxBans int
	// Allowlist lists CIDRs/IPs that may never be banned (office IPs, CDNs,
	// load balancers, health checks).
	Allowlist []netip.Prefix
	// AllowPrivate permits banning RFC1918/CGNAT/ULA addresses (e.g. private
	// lab environments). Default false: private addresses are refused.
	AllowPrivate bool
}

func (p BanPolicy) withDefaults() BanPolicy {
	if p.Threshold == 0 {
		p.Threshold = DefaultThreshold
	}
	if p.Window <= 0 {
		p.Window = DefaultWindow
	}
	if p.TTL <= 0 {
		p.TTL = DefaultBanTTL
	}
	if p.MaxBans <= 0 {
		p.MaxBans = DefaultMaxBans
	}
	return p
}

// BanEntry is one active perimeter firewall ban.
type BanEntry struct {
	IP        string    `json:"ip"`
	Rule      string    `json:"rule"`
	Hits      uint64    `json:"hits"`
	Hosts     []string  `json:"hosts,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	ExpiresAt time.Time `json:"expires_at"`
	Severe    bool      `json:"severe,omitempty"`
	Manual    bool      `json:"manual,omitempty"`
}

// BanChange describes one state change produced by the ban table so firewall
// pushers and the ECS event log can act on it.
type BanChange struct {
	Kind  string // "ban", "unban", "expire"
	Entry BanEntry
}

type candidate struct {
	ip        string
	rule      string
	hits      uint64
	hosts     []string
	firstSeen time.Time
	lastSeen  time.Time
}

type bansDoc struct {
	UpdatedAt time.Time   `json:"updated_at"`
	Bans      []*BanEntry `json:"bans"`
}

// BanStore aggregates attacker IP signals from enrolled hosts into active
// perimeter bans with allowlist, threshold, TTL, and capacity guardrails.
type BanStore struct {
	dir    string
	policy BanPolicy

	mu         sync.Mutex
	bans       map[string]*BanEntry
	candidates map[string]*candidate
}

// OpenBanStore loads persisted active bans from dir/bans.json (ignoring
// entries already expired at now) and applies policy defaults.
func OpenBanStore(dir string, policy BanPolicy, now time.Time) (*BanStore, error) {
	if dir == "" {
		return nil, errors.New("watch: ban store requires a directory")
	}
	s := &BanStore{
		dir:        dir,
		policy:     policy.withDefaults(),
		bans:       map[string]*BanEntry{},
		candidates: map[string]*candidate{},
	}
	doc, err := readBans(dir)
	if err != nil {
		return nil, err
	}
	for _, b := range doc.Bans {
		if b == nil || b.IP == "" {
			continue
		}
		if !b.ExpiresAt.After(now) {
			continue
		}
		addr, ok := parseBanIP(b.IP)
		if !ok || s.isProtected(addr) {
			continue
		}
		b.IP = addr.String()
		if len(s.bans) < s.policy.MaxBans {
			s.bans[b.IP] = b
		}
	}
	return s, nil
}

func readBans(dir string) (bansDoc, error) {
	var doc bansDoc
	data, err := os.ReadFile(filepath.Join(dir, bansFile))
	if errors.Is(err, os.ErrNotExist) {
		return doc, nil
	}
	if err != nil {
		return doc, err
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return doc, fmt.Errorf("watch: %s is not a ban table: %v", bansFile, err)
	}
	return doc, nil
}

// parseBanIP parses and canonicalizes an IP address (rejecting zones and
// IPv4-mapped IPv6 forms).
func parseBanIP(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return netip.Addr{}, false
	}
	return addr, true
}

// ParseAllowlist parses CIDR prefixes or bare IP addresses into netip.Prefix
// entries.
func ParseAllowlist(items []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("allowlist entry %q: %v", s, err)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, ok := parseBanIP(s)
		if !ok {
			return nil, fmt.Errorf("allowlist entry %q is not an IP or CIDR", s)
		}
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func (s *BanStore) isProtected(addr netip.Addr) bool {
	for _, p := range alwaysForbiddenPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	if !s.policy.AllowPrivate {
		for _, p := range privatePrefixes {
			if p.Contains(addr) {
				return true
			}
		}
	}
	for _, p := range s.policy.Allowlist {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *BanStore) maxCandidates() int {
	limit := s.policy.MaxBans * 2
	if limit < defaultMaxCandidates {
		limit = defaultMaxCandidates
	}
	if limit > MaxAllowedBans {
		limit = MaxAllowedBans
	}
	return limit
}

// Record ingests attacker source signals reported by one enrolled host and
// returns any newly activated bans (or renewed bans that need a TTL refresh)
// plus any evicted bans when MaxBans is reached.
func (s *BanStore) Record(host string, signals []wire.SourceSignal, now time.Time) ([]BanChange, error) {
	if len(signals) == 0 {
		return nil, nil
	}
	now = now.UTC()
	var changes []BanChange
	dirty := false

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, sig := range signals {
		addr, ok := parseBanIP(sig.IP)
		if !ok || s.isProtected(addr) || sig.Hits == 0 {
			continue
		}
		ip := addr.String()

		// Already actively banned: refresh expiry and merge counters.
		if b, exists := s.bans[ip]; exists && b.ExpiresAt.After(now) {
			b.Hits += sig.Hits
			b.LastSeen = now
			b.Hosts = addHost(b.Hosts, host)
			if sig.Severe && !b.Severe {
				b.Severe = true
				if sig.Rule != "" {
					b.Rule = sig.Rule
				}
			}
			newExp := now.Add(s.policy.TTL)
			if newExp.After(b.ExpiresAt) {
				b.ExpiresAt = newExp
			}
			dirty = true
			continue
		}

		// Accumulate candidate observation inside Window.
		c := s.candidates[ip]
		candCap := s.maxCandidates()
		if c == nil || now.Sub(c.lastSeen) > s.policy.Window {
			if c == nil && len(s.candidates) >= candCap {
				s.pruneCandidatesLocked(now)
			}
			if len(s.candidates) < candCap || c != nil {
				c = &candidate{ip: ip, rule: sig.Rule, firstSeen: now}
				s.candidates[ip] = c
			} else if !sig.Severe {
				continue
			}
		}
		if c != nil {
			c.hits += sig.Hits
			c.lastSeen = now
			c.hosts = addHost(c.hosts, host)
			if sig.Rule != "" && (c.rule == "" || c.rule == "digest" || sig.Severe) {
				c.rule = sig.Rule
			}
		}

		promote := sig.Severe || (c != nil && c.hits >= s.policy.Threshold)
		if !promote {
			continue
		}

		var entry *BanEntry
		if c != nil {
			entry = &BanEntry{
				IP:        ip,
				Rule:      c.rule,
				Hits:      c.hits,
				Hosts:     append([]string(nil), c.hosts...),
				FirstSeen: c.firstSeen,
				LastSeen:  now,
				ExpiresAt: now.Add(s.policy.TTL),
				Severe:    sig.Severe,
			}
			delete(s.candidates, ip)
		} else {
			entry = &BanEntry{
				IP:        ip,
				Rule:      sig.Rule,
				Hits:      sig.Hits,
				Hosts:     addHost(nil, host),
				FirstSeen: now,
				LastSeen:  now,
				ExpiresAt: now.Add(s.policy.TTL),
				Severe:    sig.Severe,
			}
		}
		if evicted := s.evictIfFullLocked(now); evicted != nil {
			changes = append(changes, BanChange{Kind: "expire", Entry: *evicted})
		}
		s.bans[ip] = entry
		changes = append(changes, BanChange{Kind: "ban", Entry: cloneBan(*entry)})
		dirty = true
	}

	if dirty {
		if err := s.saveLocked(now); err != nil {
			return changes, err
		}
	}
	return changes, nil
}

// ManualBan adds or extends a manual ban for ip for ttl (or policy.TTL if <=0).
func (s *BanStore) ManualBan(rawIP string, ttl time.Duration, reason string, now time.Time) (BanChange, error) {
	addr, ok := parseBanIP(rawIP)
	if !ok {
		return BanChange{}, fmt.Errorf("watch: %q is not a valid IP address", rawIP)
	}
	if s.isProtected(addr) {
		return BanChange{}, fmt.Errorf("watch: %s is protected by the allowlist or non-routable range", addr)
	}
	if ttl <= 0 {
		ttl = s.policy.TTL
	}
	if reason = strings.TrimSpace(reason); reason == "" {
		reason = "manual"
	}
	now = now.UTC()
	ip := addr.String()

	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.candidates, ip)
	if _, exists := s.bans[ip]; !exists {
		s.evictIfFullLocked(now)
	}
	entry := &BanEntry{
		IP:        ip,
		Rule:      reason,
		Hits:      1,
		FirstSeen: now,
		LastSeen:  now,
		ExpiresAt: now.Add(ttl),
		Manual:    true,
	}
	s.bans[ip] = entry
	if err := s.saveLocked(now); err != nil {
		return BanChange{}, err
	}
	return BanChange{Kind: "ban", Entry: cloneBan(*entry)}, nil
}

// Unban removes an active ban for rawIP. Returns found=false if not present.
func (s *BanStore) Unban(rawIP string, now time.Time) (BanChange, bool, error) {
	addr, ok := parseBanIP(rawIP)
	if !ok {
		return BanChange{}, false, fmt.Errorf("watch: %q is not a valid IP address", rawIP)
	}
	ip := addr.String()
	now = now.UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.candidates, ip)
	b, exists := s.bans[ip]
	if !exists {
		return BanChange{}, false, nil
	}
	removed := cloneBan(*b)
	delete(s.bans, ip)
	if err := s.saveLocked(now); err != nil {
		return BanChange{}, true, err
	}
	return BanChange{Kind: "unban", Entry: removed}, true, nil
}

// Expire removes all bans expired at or before now and prunes stale candidates.
func (s *BanStore) Expire(now time.Time) ([]BanChange, error) {
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneCandidatesLocked(now)
	var expired []BanChange
	for ip, b := range s.bans {
		if !b.ExpiresAt.After(now) {
			expired = append(expired, BanChange{Kind: "expire", Entry: cloneBan(*b)})
			delete(s.bans, ip)
		}
	}
	if len(expired) == 0 {
		return nil, nil
	}
	sort.Slice(expired, func(i, j int) bool { return expired[i].Entry.IP < expired[j].Entry.IP })
	if err := s.saveLocked(now); err != nil {
		return expired, err
	}
	return expired, nil
}

// Active returns all non-expired bans at now, sorted deterministically by IP.
func (s *BanStore) Active(now time.Time) []BanEntry {
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]BanEntry, 0, len(s.bans))
	for _, b := range s.bans {
		if b.ExpiresAt.After(now) {
			out = append(out, cloneBan(*b))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

func (s *BanStore) pruneCandidatesLocked(now time.Time) {
	for ip, c := range s.candidates {
		if now.Sub(c.lastSeen) > s.policy.Window {
			delete(s.candidates, ip)
		}
	}
}

func (s *BanStore) evictIfFullLocked(now time.Time) *BanEntry {
	if len(s.bans) < s.policy.MaxBans {
		return nil
	}
	// First drop any already-expired entry.
	for ip, b := range s.bans {
		if !b.ExpiresAt.After(now) {
			evicted := cloneBan(*b)
			delete(s.bans, ip)
			return &evicted
		}
	}
	// Otherwise evict the earliest-expiring non-manual entry (falling back to
	// earliest-expiring overall).
	var oldestKey string
	var oldest *BanEntry
	for ip, b := range s.bans {
		if oldest == nil || (oldest.Manual && !b.Manual) || (oldest.Manual == b.Manual && b.ExpiresAt.Before(oldest.ExpiresAt)) {
			oldestKey, oldest = ip, b
		}
	}
	if oldest == nil {
		return nil
	}
	evicted := cloneBan(*oldest)
	delete(s.bans, oldestKey)
	return &evicted
}

func (s *BanStore) saveLocked(now time.Time) error {
	list := make([]*BanEntry, 0, len(s.bans))
	for _, b := range s.bans {
		if b.ExpiresAt.After(now) {
			cp := cloneBan(*b)
			list = append(list, &cp)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].IP < list[j].IP })
	data, err := json.MarshalIndent(bansDoc{UpdatedAt: now.UTC(), Bans: list}, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, bansFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func addHost(hosts []string, host string) []string {
	if host == "" {
		return hosts
	}
	for _, h := range hosts {
		if h == host {
			return hosts
		}
	}
	if len(hosts) >= maxBanHosts {
		return hosts
	}
	hosts = append(hosts, host)
	sort.Strings(hosts)
	return hosts
}

func cloneBan(b BanEntry) BanEntry {
	if len(b.Hosts) > 0 {
		b.Hosts = append([]string(nil), b.Hosts...)
	}
	return b
}

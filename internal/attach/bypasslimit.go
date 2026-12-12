package attach

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The per-source limit while a Windows host is bypassed (SPEC.md section
// 6.4).
//
// Windows Firewall can allow or block; it has no rule that counts. So the
// limit is a rule set the supervisor keeps: at every probe, once a second,
// it reads the host's TCP connection table, counts the connections to the
// public web ports that were not there at the previous reading, and charges
// them to their source address. A source that opens connections faster than
// the limit gets one block rule for BlockTime; the kernel then refuses its
// new connections. Every rule has the one name FirewallRule, and all of them
// are removed when the redirect returns.
//
// This counts what a reading sees. A connection that opens and closes
// between two readings is not counted, so the limit is looser than the
// kernel meter on Linux. It bounds a source that holds or keeps opening
// connections, which is what an unfiltered site has to be protected from.
const (
	// FirewallRule is the name of every block rule of the bypass limit.
	FirewallRule = "wea-bypass-limit"
	// Netstat prints the connection table. It only reads.
	Netstat = "netstat.exe"
	// BlockTime is how long a source that went over the limit is blocked.
	BlockTime = time.Minute
	// maxBlocked bounds the rule set.
	maxBlocked = 1024
	// maxSources bounds the sources tracked between two readings.
	maxSources = 65536
)

// NetstatCommand lists the TCP connections with numeric addresses.
func NetstatCommand() []string { return []string{Netstat, "-n"} }

// Conn is one TCP connection of the connection table.
type Conn struct{ Local, Remote netip.AddrPort }

// ParseNetstat reads the output of NetstatCommand and returns the
// connections from another machine to one of the ports. Lines that are not a
// TCP connection (headings, in any display language, and UDP) are skipped.
func ParseNetstat(text string, ports []uint16) []Conn {
	want := map[uint16]bool{}
	for _, p := range ports {
		want[p] = true
	}
	var out []Conn
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "TCP" {
			continue
		}
		local, err := netip.ParseAddrPort(f[1])
		if err != nil || !want[local.Port()] {
			continue
		}
		remote, err := netip.ParseAddrPort(f[2])
		if err != nil || remote.Port() == 0 {
			continue
		}
		src := remote.Addr().WithZone("").Unmap()
		if src.IsLoopback() || src.IsUnspecified() {
			continue
		}
		out = append(out, Conn{Local: local, Remote: netip.AddrPortFrom(src, remote.Port())})
	}
	return out
}

type bucket struct {
	tokens float64
	at     time.Time
}

// WindowsLimiter decides which sources to block from successive readings of
// the connection table. It runs nothing itself.
type WindowsLimiter struct {
	Limit BypassLimit
	// Ports are the public web ports.
	Ports []uint16

	primed  bool
	seen    map[Conn]struct{}
	buckets map[netip.Addr]*bucket
	blocked map[netip.Addr]time.Time
}

// Reset forgets everything. The next reading is a new baseline.
func (l *WindowsLimiter) Reset() {
	l.primed, l.seen, l.buckets, l.blocked = false, nil, nil, nil
}

// Blocked reports how many sources are blocked now.
func (l *WindowsLimiter) Blocked() int { return len(l.blocked) }

// Sample takes one reading. It returns the sources to block now and the
// sources whose block has run out. The first reading after a Reset is the
// baseline: connections that were already open are not charged to anyone.
func (l *WindowsLimiter) Sample(conns []Conn, now time.Time) (block, release []netip.Addr) {
	limit, err := l.Limit.Norm()
	if err != nil {
		limit, _ = BypassLimit{}.Norm()
	}
	if l.buckets == nil {
		l.buckets, l.blocked = map[netip.Addr]*bucket{}, map[netip.Addr]time.Time{}
	}
	cur := make(map[Conn]struct{}, len(conns))
	fresh := map[netip.Addr]int{}
	for _, c := range conns {
		cur[c] = struct{}{}
		if _, old := l.seen[c]; !old && l.primed {
			fresh[c.Remote.Addr()]++
		}
	}
	l.seen, l.primed = cur, true

	for src, until := range l.blocked {
		if !now.Before(until) {
			delete(l.blocked, src)
			release = append(release, src)
		}
	}
	for src, n := range fresh {
		if _, is := l.blocked[src]; is {
			continue
		}
		b := l.buckets[src]
		if b == nil {
			if len(l.buckets) >= maxSources {
				// A full table does not let a new source through
				// unlimited (S-52): the sources quiet the longest make
				// room.
				l.forgetQuietest(maxSources / 8)
			}
			b = &bucket{tokens: float64(limit.Burst), at: now}
			l.buckets[src] = b
		}
		b.tokens += now.Sub(b.at).Seconds() * float64(limit.Rate)
		if b.tokens > float64(limit.Burst) {
			b.tokens = float64(limit.Burst)
		}
		b.at = now
		b.tokens -= float64(n)
		if b.tokens < 0 {
			if len(l.blocked) >= maxBlocked {
				// Every rule is taken: the block that would end first
				// ends now, so this source is blocked too (S-52).
				release = append(release, l.endFirstBlock())
			}
			delete(l.buckets, src)
			l.blocked[src] = now.Add(BlockTime)
			block = append(block, src)
		}
	}
	// A source that has been quiet long enough to have a full bucket again
	// is forgotten.
	for src, b := range l.buckets {
		if _, active := fresh[src]; !active && b.tokens+now.Sub(b.at).Seconds()*float64(limit.Rate) >= float64(limit.Burst) {
			delete(l.buckets, src)
		}
	}
	sortAddrs(block)
	sortAddrs(release)
	return block, release
}

// forgetQuietest drops the n buckets whose last new connection is oldest.
func (l *WindowsLimiter) forgetQuietest(n int) {
	type aged struct {
		src netip.Addr
		at  time.Time
	}
	all := make([]aged, 0, len(l.buckets))
	for src, b := range l.buckets {
		all = append(all, aged{src, b.at})
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].at.Equal(all[j].at) {
			return all[i].at.Before(all[j].at)
		}
		return all[i].src.Less(all[j].src)
	})
	for _, a := range all[:min(n, len(all))] {
		delete(l.buckets, a.src)
	}
}

// endFirstBlock ends the block that would run out first and returns its
// source.
func (l *WindowsLimiter) endFirstBlock() netip.Addr {
	var first netip.Addr
	var until time.Time
	for src, u := range l.blocked {
		if !first.IsValid() || u.Before(until) || (u.Equal(until) && src.Less(first)) {
			first, until = src, u
		}
	}
	delete(l.blocked, first)
	return first
}

func sortAddrs(a []netip.Addr) {
	sort.Slice(a, func(i, j int) bool { return a[i].Less(a[j]) })
}

func firewall(args ...string) []string {
	return append([]string{Netsh, "advfirewall", "firewall"}, args...)
}

// BlockCommand adds the block rule for one source on the public web ports.
func (l *WindowsLimiter) BlockCommand(src netip.Addr) (Command, error) {
	src = src.WithZone("").Unmap()
	if !src.IsValid() || src.IsLoopback() || src.IsUnspecified() || len(l.Ports) == 0 {
		return Command{}, fmt.Errorf("%w: no block rule for source %s", ErrNotAttachable, src)
	}
	ports := make([]string, len(l.Ports))
	for i, p := range l.Ports {
		ports[i] = strconv.Itoa(int(p))
	}
	return Command{Argv: firewall("add", "rule", "name="+FirewallRule, "dir=in", "action=block", "protocol=TCP",
		"localport="+strings.Join(ports, ","), "remoteip="+src.String())}, nil
}

// ReleaseCommand removes the block rule of one source.
func ReleaseCommand(src netip.Addr) Command {
	return Command{Argv: firewall("delete", "rule", "name="+FirewallRule, "remoteip="+src.WithZone("").Unmap().String()), MayFail: true}
}

// ClearCommand removes every rule of the bypass limit. It fails when there
// is none, which is expected.
func ClearCommand() Command {
	return Command{Argv: firewall("delete", "rule", "name="+FirewallRule), MayFail: true}
}

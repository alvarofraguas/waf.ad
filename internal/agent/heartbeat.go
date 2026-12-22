package agent

import (
	"net/netip"
	"sort"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/build"
	cases "web-edge-agent/internal/case"
)

// The heartbeat (SPEC.md section 13.1). Once a minute, and at once after a
// new notifier connection said hello, the agent writes one status line to the notifier,
// which forwards it to the fleet watcher. It is status only: every field is
// a number, a value from a closed list, the host name, the version stamp or
// a hash. It is not queued and not acknowledged; a heartbeat that could not
// be written is simply the next one.

func feedWord(down bool) string {
	if down {
		return wire.FeedMissing
	}
	return wire.FeedOK
}

// Heartbeat returns the agent's status now.
func (a *Agent) Heartbeat(now time.Time) wire.Heartbeat {
	h := wire.Heartbeat{Host: a.cfg.Host, Version: build.Stamp(), BinaryHash: a.binaryHash,
		ExecFeed: wire.FeedOff, AuditRules: wire.FeedOff, DBAudit: wire.FeedOff,
		Bypass: wire.BypassOff, Integrity: a.integrity, At: now.Unix()}
	h.PackSequence = a.store.Sequence()
	if a.env.GOOS == "linux" || a.env.GOOS == "windows" {
		// The daemon, then its rules. With the daemon gone the rules cannot
		// be listed, so they are missing with it.
		h.ExecFeed = feedWord(a.feedDown)
		h.AuditRules = feedWord(a.feedDown || a.rulesDown)
	}
	if len(a.watchers) > 0 || len(a.badAudit) > 0 {
		h.DBAudit = feedWord(a.auditDown || len(a.badAudit) > 0)
	}
	switch {
	case a.host.State == HostBypassed:
		h.Bypass = wire.BypassOn
	case len(a.cfg.Sites) == 0:
		h.Bypass = wire.BypassUnattached
	}
	// Drift of the attach table is the attachment check's finding; it is the
	// agent's own state all the same.
	h.Integrity = a.integrityState()
	counts := map[cases.State]uint64{}
	for _, c := range a.book.List() {
		counts[c.State]++
	}
	for _, s := range cases.States() {
		if counts[s] > 0 {
			h.Cases = append(h.Cases, wire.Count{Name: string(s), N: counts[s]})
		}
	}
	return h
}

// integrityState returns the agent's current integrity verdict without
// building a full heartbeat.
func (a *Agent) integrityState() string {
	if a.attachDrift && a.integrity != wire.IntegrityUnknown {
		return wire.IntegrityFailed
	}
	return a.integrity
}

const watchUrgentGap = 5 * time.Second

func canonicalWatchAddr(raw netip.Addr) (string, bool) {
	if !raw.IsValid() || raw.Zone() != "" {
		return "", false
	}
	addr := raw.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return "", false
	}
	return addr.String(), true
}

// noteWatchSource records an attacker IP signal for the next heartbeat to the
// fleet watcher, completely decoupled from Telegram notice summaries and case
// deduplication windows.
func (a *Agent) noteWatchSource(raw netip.Addr, rule string, hits uint64, severe bool) {
	ip, ok := canonicalWatchAddr(raw)
	if !ok || rule == "" || hits == 0 {
		return
	}
	if a.watchSources == nil {
		a.watchSources = map[string]wire.SourceSignal{}
	}
	if prev, exists := a.watchSources[ip]; exists {
		prev.Hits += hits
		if severe && !prev.Severe {
			prev.Severe = true
			prev.Rule = rule
		}
		a.watchSources[ip] = prev
	} else if len(a.watchSources) < wire.MaxSources {
		a.watchSources[ip] = wire.SourceSignal{IP: ip, Rule: rule, Hits: hits, Severe: severe}
	} else if severe {
		for k, v := range a.watchSources {
			if !v.Severe {
				delete(a.watchSources, k)
				a.watchSources[ip] = wire.SourceSignal{IP: ip, Rule: rule, Hits: hits, Severe: true}
				break
			}
		}
	}
	if severe {
		a.watchUrgent = true
	}
}

func (a *Agent) snapshotWatchSources() []wire.SourceSignal {
	if len(a.watchSources) == 0 {
		return nil
	}
	out := make([]wire.SourceSignal, 0, len(a.watchSources))
	for _, s := range a.watchSources {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severe != out[j].Severe {
			return out[i].Severe
		}
		if out[i].Hits != out[j].Hits {
			return out[i].Hits > out[j].Hits
		}
		return out[i].IP < out[j].IP
	})
	return out
}

func (a *Agent) drainWatchSources(sent []wire.SourceSignal) {
	if len(sent) == 0 || len(a.watchSources) == 0 {
		return
	}
	for _, s := range sent {
		cur, ok := a.watchSources[s.IP]
		if !ok {
			continue
		}
		if cur.Hits <= s.Hits {
			delete(a.watchSources, s.IP)
		} else {
			cur.Hits -= s.Hits
			if s.Severe {
				cur.Severe = false
			}
			a.watchSources[s.IP] = cur
		}
	}
	a.watchUrgent = false
	for _, s := range a.watchSources {
		if s.Severe {
			a.watchUrgent = true
			break
		}
	}
}

// beat writes the heartbeat when one is due.
func (a *Agent) beat(now time.Time) {
	if a.link == nil || !a.greeted {
		return
	}
	interval := wire.HeartbeatEvery * time.Second
	if a.watchUrgent {
		interval = watchUrgentGap
	}
	if a.beatLink == a.linkN && !a.lastBeat.IsZero() && now.Sub(a.lastBeat) < interval && !now.Before(a.lastBeat) {
		return
	}
	hb := a.Heartbeat(now)
	sources := a.snapshotWatchSources()
	hb.Sources = sources
	line, err := wire.EncodeHeartbeat(hb)
	if err != nil && len(sources) > 0 {
		// Never let oversized source signals block liveness heartbeats.
		for len(sources) > 0 {
			sources = sources[:len(sources)/2]
			hb.Sources = sources
			if line, err = wire.EncodeHeartbeat(hb); err == nil {
				break
			}
		}
	}
	if err != nil {
		// A program whose own hash could not be read has no heartbeat.
		if a.lastBeat.IsZero() {
			a.logf("heartbeat not sent: %v", err)
		}
		a.lastBeat, a.beatLink = now, a.linkN
		a.sendOpen()
		return
	}
	a.lastBeat, a.beatLink = now, a.linkN
	if _, err := a.link.Write(line); err != nil {
		a.logf("the notifier went away: %v", err)
		a.link, a.sending = nil, false
		return
	}
	a.drainWatchSources(sources)
	a.sendOpen()
}

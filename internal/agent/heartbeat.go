package agent

import (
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
	if p := a.store.Current(); p != nil {
		h.PackSequence = p.Sequence
	}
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

// beat writes the heartbeat when one is due.
func (a *Agent) beat(now time.Time) {
	if a.link == nil || !a.greeted {
		return
	}
	if a.beatLink == a.linkN && !a.lastBeat.IsZero() && now.Sub(a.lastBeat) < wire.HeartbeatEvery*time.Second && !now.Before(a.lastBeat) {
		return
	}
	line, err := wire.EncodeHeartbeat(a.Heartbeat(now))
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
	a.sendOpen()
}

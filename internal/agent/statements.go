package agent

import (
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"strconv"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/dbaudit"
)

// Forbidden statements, counted and attributed (SPEC.md section 9).
//
// One case stands for a unit and a statement rule for as long as it is not
// resolved: a further statement raises its count, and the operator hears of
// the case again once per duplicate window, with the count.
//
// The audit log names the database role, not the visitor. The agent names
// the source from the front door's ring: the sources that sent the site a
// request in the time the statements of one pass ran in. A source that is in
// every pass of a run of passes, alone, is the source of the statements. The
// agent reads the time and the address of a ring entry and no request field.
// The address is a value the front door recorded, so it may trigger the
// action the pack arms for the statement rule; block_ip is the one that
// takes an address.
const (
	// ThresholdStatementPasses is how many passes in a row, each with a
	// forbidden statement, one source has to be the only source in before
	// the agent names it.
	ThresholdStatementPasses = "statement_source_passes"
	defaultStatementPasses   = 3
	// statementRunIdle ends a run of passes: statements further apart are
	// not one activity.
	statementRunIdle = 10 * time.Minute
	// maxStatementSources bounds the sources one pass is read for. A pass
	// with more is too busy to say anything about one source.
	maxStatementSources = 4096
)

// statementRun is the run of passes of one unit that had a statement.
type statementRun struct {
	// sources were in the ring in every pass of the run.
	sources map[netip.Addr]bool
	passes  int
	last    time.Time
	// named is the source the run already named.
	named netip.Addr
}

func statementKey(unit, rule string, inCode bool) string {
	return unit + "|" + dbaudit.RuleStatement + "/" + rule + "|" + strconv.FormatBool(inCode)
}

// statement files one forbidden statement no armed hold answered: a new
// case, or one more of the case that stands for its unit and rule. It
// returns that case.
func (a *Agent) statement(m dbaudit.Match, spec cases.Spec, now time.Time) (uint64, bool) {
	key := statementKey(spec.Unit, m.Rule, m.InCode)
	if w, ok := a.st.Windows[key]; ok {
		if c, found := a.book.Get(w.CaseID); found && c.State != cases.Resolved {
			x := a.extras[c.ID]
			if x == nil {
				x = &extra{}
				a.extras[c.ID] = x
			}
			x.Count++
			x.LastAt = now
			if now.Before(w.Until) {
				a.counted = true
				return c.ID, true
			}
			// The window passed: the operator hears of the case again,
			// with what it stands for now.
			a.st.Windows[key] = window{CaseID: c.ID, Until: now.Add(a.duplicateWindow())}
			x.Detail = strconv.FormatUint(x.Count, 10) + " statements of this rule since the case opened."
			x.Sent, a.dirty = "", true
			return c.ID, true
		}
	}
	c, err := a.book.Open(spec, now)
	if err != nil {
		a.logf("audit case not opened: %v", err)
		return 0, false
	}
	x := a.extra(c.ID)
	x.Count, x.LastAt, x.Fold = 1, now, key
	if site, ok := a.unitSite(spec.Unit); ok {
		x.Site = site.Name
	}
	a.st.Windows[key] = window{CaseID: c.ID, Until: now.Add(a.duplicateWindow())}
	return c.ID, true
}

// unitSite returns the site whose unit map names the unit.
func (a *Agent) unitSite(unit string) (Site, bool) {
	p := a.store.Current()
	if p == nil {
		return Site{}, false
	}
	name, ok := siteUnits(p)[unit]
	if !ok {
		return Site{}, false
	}
	return a.site(name)
}

// statementSource takes one pass in which a unit had forbidden statements
// in code, since the pass before at from. It narrows the unit's run to the
// sources of this pass too, and names the source left alone after enough
// passes: on the cases given, and as a signal for the armed action.
func (a *Agent) statementSource(ctx context.Context, unit string, ids []uint64, from, now time.Time) {
	p := a.store.Current()
	site, ok := a.unitSite(unit)
	if p == nil || !ok {
		return
	}
	seen, ok := ringSources(ringPath(site), from.Add(-cases.AttributionWindow), now)
	for addr := range seen {
		// A trusted hop or network is never the source of a block; taking
		// it out here lets the visitor behind a quiet pass stand alone.
		if !blockable(p, addr) {
			delete(seen, addr)
		}
	}
	if !ok || len(seen) == 0 {
		// The ring lost the time of this pass, or holds only sources that
		// are never blocked: the pass says nothing.
		return
	}
	run := a.runs[unit]
	if run != nil && now.Sub(run.last) <= statementRunIdle {
		for addr := range run.sources {
			if !seen[addr] {
				delete(run.sources, addr)
			}
		}
	}
	if run == nil || now.Sub(run.last) > statementRunIdle || len(run.sources) == 0 {
		// The first pass of a run, or no source lasted: begin again here.
		run = &statementRun{sources: seen}
		if a.runs == nil {
			a.runs = map[string]*statementRun{}
		}
		a.runs[unit] = run
	}
	run.passes++
	run.last = now
	if run.passes < threshold(p, ThresholdStatementPasses, defaultStatementPasses) || len(run.sources) != 1 {
		return
	}
	var addr netip.Addr
	for addr = range run.sources {
	}
	for _, id := range ids {
		if x := a.extras[id]; x != nil && x.Source != addr.String() {
			x.Source = addr.String()
			x.Sent, a.dirty = "", true
		}
	}
	run.named = addr
	a.Signal(ctx, Signal{Kind: SignalSource, From: cases.SourceOS, Rule: dbaudit.RuleStatement,
		Site: site.Name, Unit: unit, Addr: addr, At: now}, now)
}

// ringSources returns the sources of the ring entries whose time is in
// [from, to]. It reads the header, and of each entry the sequence word, the
// time and the address; the ring is never written. ok is false when the
// file is not a ring, when the ring no longer holds the entries of from, or
// when the time holds more sources than one pass is read for.
func ringSources(path string, from, to time.Time) (map[netip.Addr]bool, bool) {
	f, err := openShared(path, 1<<31)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	return readSources(f.f, f.size, from, to)
}

func readSources(rd io.ReaderAt, total int64, from, to time.Time) (map[netip.Addr]bool, bool) {
	le := binary.LittleEndian
	head := make([]byte, queueHeader)
	if total < queueHeader || readAtFull(rd, head, 0) != nil || string(head[:8]) != queueMagic {
		return nil, false
	}
	slots, size := uint64(le.Uint32(head[offSlots:])), uint64(le.Uint32(head[offSlotSize:]))
	if slots < 1 || slots > maxQueueSlots || size < 32 || size > 1<<20 || uint64(total) < queueHeader+slots*size {
		return nil, false
	}
	written := le.Uint64(head[offNext:])
	first := uint64(0)
	if written > slots {
		first = written - slots
	}
	out := map[netip.Addr]bool{}
	var b [32]byte
	// Newest first, down to the first entry older than from. Entries are
	// written when a request arrives, so their times only rise.
	for n := written; n > first; n-- {
		off := int64(queueHeader + ((n-1)%slots)*size)
		if readAtFull(rd, b[:], off) != nil {
			return nil, false
		}
		word, nanos := le.Uint64(b[:]), int64(le.Uint64(b[8:]))
		var again [8]byte
		if word != 2*n || nanos <= 0 || readAtFull(rd, again[:], off) != nil || le.Uint64(again[:]) != word {
			// The front door is writing this slot, or has lapped the
			// reader: the entry is not counted.
			continue
		}
		at := time.Unix(0, nanos)
		if at.Before(from) {
			return out, true
		}
		if at.After(to) {
			continue
		}
		var src [16]byte
		copy(src[:], b[16:32])
		if src == [16]byte{} {
			continue
		}
		out[netip.AddrFrom16(src).Unmap()] = true
		if len(out) > maxStatementSources {
			return nil, false
		}
	}
	// Every entry the ring holds is inside the time asked for. A ring that
	// was never full holds all there was; a full one has lost the start.
	return out, written <= slots
}

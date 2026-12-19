package agent

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/telegram"
)

// FileOutbox holds the notices the notifier has not acknowledged yet, the
// open digest windows and the count of notices dropped from a full queue.
const FileOutbox = "outbox.json"

const (
	// maxOutbox bounds the queue. Notices that need the operator are kept
	// beyond it; they are one per case.
	maxOutbox = 512
	// sendWindow is how many messages may be with the notifier and not yet
	// acknowledged. The notifier paces its sends, so a small window keeps a
	// needs_help notice from waiting behind a long line.
	sendWindow = 4
	// defaultDigestWindow is how long the contained hits of one source are
	// gathered into one digest after the first of them was sent on its own.
	defaultDigestWindow = 10 * time.Minute
	// backlogOver is how many waiting notices a notifier that connects is
	// sent one by one. More than that become one backlog summary.
	backlogOver = 20
	// maxDigestCases closes a digest early when one source fills it.
	maxDigestCases = 4096
)

const (
	kindCase    = "case"
	kindDigest  = "digest"
	kindSummary = "summary"
	kindBacklog = "backlog"
)

// outEntry is one undelivered message.
type outEntry struct {
	ID   uint64    `json:"id"`
	Kind string    `json:"kind"`
	At   time.Time `json:"at"`
	// Urgent marks a notice that needs the operator: it is sent first and
	// never dropped or folded into a summary.
	Urgent  bool          `json:"urgent,omitempty"`
	Notice  *wire.Notice  `json:"notice,omitempty"`
	Digest  *wire.Digest  `json:"digest,omitempty"`
	Summary *wire.Summary `json:"summary,omitempty"`
	Backlog *wire.Backlog `json:"backlog,omitempty"`
	// Diff is the validated diff a case notice carries for the operator to
	// read (a code fix that waits for Apply or Discard). It is the diff of
	// the masked file.
	Diff string `json:"diff,omitempty"`

	// link numbers the notifier connection the entry was written to.
	link uint64
}

// sourceWindow is the digest window of one source. Cases are the contained
// cases gathered so far; the first case of the window was sent on its own.
type sourceWindow struct {
	Until time.Time `json:"until"`
	Cases []uint64  `json:"cases,omitempty"`
}

// ThresholdNoticeSummary is the pack's setting for the summary window, in
// minutes. Zero, or no setting, is off: every notice is sent as before.
const ThresholdNoticeSummary = "notice-summary-minutes"

// summaryWindow gathers the notices that did not need the operator while
// the pack asks for a summary: counts only, by rule category and by state.
type summaryWindow struct {
	Until      time.Time         `json:"until"`
	First      time.Time         `json:"first"`
	Last       time.Time         `json:"last"`
	Notices    uint64            `json:"notices"`
	States     map[string]uint64 `json:"states,omitempty"`
	Categories map[string]uint64 `json:"categories,omitempty"`
}

// outbox is the outbox file.
type outbox struct {
	Version int `json:"version"`
	// Next is the highest queue id handed out so far.
	Next uint64 `json:"next"`
	// Dropped counts the notices dropped from a full queue.
	Dropped uint64 `json:"dropped"`
	// FirstSendingAt is when a notifier with a bot token first connected.
	FirstSendingAt time.Time                `json:"first_sending_at,omitzero"`
	Entries        []*outEntry              `json:"entries"`
	Sources        map[string]*sourceWindow `json:"sources,omitempty"`
	// Summary is the open summary window, when the pack asks for one.
	Summary *summaryWindow `json:"summary,omitempty"`

	// skipped counts the entries of the file that were left out when it was
	// read.
	skipped int
}

// loadOutbox reads the outbox file. A missing file is an empty queue. A
// file with a higher schema number is refused; a file that is not the
// expected JSON is an *unreadableError and Open moves it aside. An entry of
// a kind this program does not know (a newer program queued it) is left out
// and counted: the case it stands for is told again from the
// cases file.
func loadOutbox(path string) (*outbox, error) {
	o := &outbox{}
	if _, err := readJSON(path, o); err != nil {
		return nil, err
	}
	if err := checkSchema(path, o.Version); err != nil {
		return nil, err
	}
	o.Version = stateSchema
	if o.Sources == nil {
		o.Sources = map[string]*sourceWindow{}
	}
	kept := o.Entries[:0]
	for _, e := range o.Entries {
		if e == nil {
			continue
		}
		o.Next = max(o.Next, e.ID)
		switch {
		case e.Kind == kindCase && e.Notice != nil, e.Kind == kindDigest && e.Digest != nil, e.Kind == kindBacklog && e.Backlog != nil,
			e.Kind == kindSummary && e.Summary != nil:
			kept = append(kept, e)
		default:
			o.skipped++
		}
	}
	o.Entries = kept
	for source, w := range o.Sources {
		if w == nil {
			delete(o.Sources, source)
		}
	}
	return o, nil
}

func (a *Agent) digestWindow() time.Duration {
	if a.cfg.DigestMinutes > 0 {
		return time.Duration(a.cfg.DigestMinutes) * time.Minute
	}
	return defaultDigestWindow
}

// category is the part of a rule id before its first dot: the rule category
// a digest counts by. It says nothing of the request.
func category(rule string) string {
	if i := strings.IndexByte(rule, '.'); i > 0 {
		rule = rule[:i]
	}
	if len(rule) > 64 {
		rule = rule[:64]
	}
	return rule
}

// rows turns counts into rows, largest first. Rows past the limit of the
// protocol are added up in one row named "other".
func rows(counts map[string]uint64) []wire.Count {
	out := make([]wire.Count, 0, len(counts))
	for name, n := range counts {
		out = append(out, wire.Count{Name: name, N: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > wire.MaxCounts {
		other := wire.Count{Name: "other"}
		for _, r := range out[wire.MaxCounts-1:] {
			other.N += r.N
		}
		out = append(out[:wire.MaxCounts-1], other)
	}
	return out
}

// needsOperator reports whether a case waits for the operator: it needs
// help, or it offers a button that approves, accepts or returns something.
// Acknowledge and the undo of an action that already ran (a reject_auth, a
// block_ip, a quarantine, an applied posture plan, code fix, or install)
// are not approvals, and neither is marking a refusal as wrong. A held unit waits for the operator: its release button
// is one.
func needsOperator(c cases.Case, offer []telegram.Kind) bool {
	if c.State == cases.NeedsHelp {
		return true
	}
	for _, k := range offer {
		if k != telegram.Acknowledge && k != telegram.RemoveRejectAuth && k != telegram.RemoveBlockIP && k != telegram.RestoreFile &&
			k != telegram.UndoPlan && k != telegram.UndoFix && k != telegram.UndoInstall && k != telegram.RefusedWrongly {
			return true
		}
	}
	return false
}

// isAutoApplied reports whether the extra was applied automatically in auto
// mode. The notice carries this so the notifier does not keep reminders.
func (a *Agent) isAutoApplied(x *extra) bool {
	if x == nil {
		return false
	}
	if f := x.Fix; f != nil && f.Auto && (f.Stage == fixApplied || f.Stage == fixKept) {
		return true
	}
	if x.Posture != "" {
		if rec := a.st.Posture[x.Posture]; rec != nil && rec.AutoApplied {
			return true
		}
	}
	if u := x.Updates; u != nil {
		// An install or a restart that started, or will start, without a
		// tap. A restart that waits for its button, and a case that ended
		// badly, wait for the operator.
		switch u.Stage {
		case updReboot:
			return a.rebootPreapproved()
		case updAttention:
			return false
		}
		return u.Auto
	}
	return x.AutoInstalled
}

// digestible reports whether a case is a hit whose action already ran: the
// front door refused the request or the source, and the case names a source.
func digestible(c cases.Case, x *extra) bool {
	return c.State == cases.Contained && (c.Action == cases.Reject || c.Action == cases.RejectAuth) && x.Source != ""
}

// put queues one message. A case has one waiting notice at most: a newer one
// replaces it.
func (a *Agent) put(e *outEntry, now time.Time) {
	if e.Kind == kindCase {
		kept := a.out.Entries[:0]
		for _, old := range a.out.Entries {
			if old.Kind != kindCase || old.Notice.CaseID != e.Notice.CaseID {
				kept = append(kept, old)
			}
		}
		a.out.Entries = kept
	}
	a.out.Next++
	e.ID, e.At = a.out.Next, now.UTC()
	a.out.Entries = append(a.out.Entries, e)
	a.outDirty = true
}

// bound keeps the queue inside its limit. The oldest contained notices go
// first, then the oldest other notices that do not wait for the operator. A
// needs_help notice, an approval notice and a backlog summary are never
// dropped.
func (a *Agent) bound() {
	dropped := 0
	for len(a.out.Entries) > maxOutbox {
		victim := -1
		for i, e := range a.out.Entries {
			if e.Urgent || e.Kind == kindBacklog || e.Kind == kindSummary {
				continue
			}
			if e.Kind == kindDigest || e.Notice.Status == string(cases.Contained) {
				victim = i
				break
			}
			if victim < 0 {
				victim = i
			}
		}
		if victim < 0 {
			break
		}
		if e := a.out.Entries[victim]; e.Kind == kindCase {
			if x := a.extras[e.Notice.CaseID]; x != nil {
				x.Quiet = true
				a.dirty = true
			}
		}
		a.out.Entries = append(a.out.Entries[:victim], a.out.Entries[victim+1:]...)
		a.out.Dropped++
		dropped++
	}
	if dropped > 0 {
		a.outDirty = true
		a.logf("the notice queue is full: %d notices dropped, %d since the queue was created", dropped, a.out.Dropped)
	}
}

// closeDigest queues the digest of one source window and empties it.
func (a *Agent) closeDigest(source string, w *sourceWindow, now time.Time) {
	d := &wire.Digest{Host: a.cfg.Host, Source: source}
	counts := map[string]uint64{}
	seen := map[uint64]bool{}
	for _, id := range w.Cases {
		c, ok := a.book.Get(id)
		if !ok || seen[id] {
			// A case that took hits in several duplicate windows of this
			// digest is one case.
			continue
		}
		seen[id] = true
		d.Cases++
		requests := uint64(1)
		at, last := c.OpenedAt.Unix(), c.OpenedAt.Unix()
		if x := a.extras[id]; x != nil && x.Count > 0 {
			// The hits since the operator was last told of this case.
			requests = x.Count - min(x.Told, x.Count)
			if x.Told > 0 && !x.LastAt.IsZero() {
				at = x.LastAt.Unix()
			}
			if !x.LastAt.IsZero() {
				last = max(last, x.LastAt.Unix())
			}
			x.Told = x.Count
			a.dirty = true
		}
		d.Requests += requests
		if d.First == 0 || at < d.First {
			d.First = at
		}
		d.Last = max(d.Last, last)
		counts[category(c.Rule)]++
	}
	w.Cases = nil
	a.outDirty = true
	if d.Cases == 0 {
		return
	}
	d.Categories = rows(counts)
	a.put(&outEntry{Kind: kindDigest, Digest: d}, now)
}

// summaryEvery is the summary window the pack in force asks for, or zero.
func (a *Agent) summaryEvery() time.Duration {
	p := a.store.Current()
	if p == nil {
		return 0
	}
	return time.Duration(p.Site.Thresholds[ThresholdNoticeSummary]) * time.Minute
}

// summarize counts one notice that does not need the operator in the open
// summary window, and opens the window with the first.
func (a *Agent) summarize(c cases.Case, every time.Duration, now time.Time) {
	w := a.out.Summary
	if w == nil {
		w = &summaryWindow{Until: now.Add(every), First: now.UTC()}
		a.out.Summary = w
	}
	if w.States == nil {
		w.States, w.Categories = map[string]uint64{}, map[string]uint64{}
	}
	w.Notices++
	w.Last = now.UTC()
	w.States[string(c.State)]++
	w.Categories[category(c.Rule)]++
	a.outDirty = true
}

// flushSummary queues the summary of a window that ended, or of an open one
// when the pack no longer asks for summaries. A window with nothing in it
// sends nothing.
func (a *Agent) flushSummary(now time.Time) {
	w := a.out.Summary
	if w == nil || now.Before(w.Until) && a.summaryEvery() > 0 {
		return
	}
	a.out.Summary, a.outDirty = nil, true
	if w.Notices == 0 {
		return
	}
	a.put(&outEntry{Kind: kindSummary, Summary: &wire.Summary{Host: a.cfg.Host, Notices: w.Notices,
		First: w.First.Unix(), Last: max(w.Last.Unix(), w.First.Unix()), States: rows(w.States), Categories: rows(w.Categories)}}, now)
}

// flushDigests queues the digest of every source window that ended.
func (a *Agent) flushDigests(now time.Time) {
	var ended []string
	for source, w := range a.out.Sources {
		if !now.Before(w.Until) {
			ended = append(ended, source)
		}
	}
	sort.Strings(ended)
	for _, source := range ended {
		a.closeDigest(source, a.out.Sources[source], now)
		delete(a.out.Sources, source)
	}
}

// enqueue queues what the operator is to be told about each case that is new
// or changed state. A case that needs the operator, and any case that is not
// a contained hit, gets its own notice. A contained hit gets its own notice
// when it is the first from its source in a digest window; the later ones of
// that window are gathered into the source's digest. Watching cases raise no
// alert.
func (a *Agent) enqueue(now time.Time) {
	queued := map[uint64]bool{}
	for _, e := range a.out.Entries {
		if e.Kind == kindCase {
			queued[e.Notice.CaseID] = true
		}
	}
	p := a.store.Current()
	var every time.Duration
	if p != nil {
		every = time.Duration(p.Site.Thresholds[ThresholdNoticeSummary]) * time.Minute
	}
	telemetryOn := a.telemetryWith(p) != frontdoor.TelemetryOff
	for _, c := range a.book.List() {
		if c.State == cases.Watching {
			continue
		}
		x := a.extras[c.ID]
		if x == nil {
			x = a.extra(c.ID)
		}
		offer := a.pendingWith(c, telemetryOn)
		stamp := fmt.Sprintf("%s@%d@%v", c.State, c.UpdatedAt.UnixNano(), offer)
		if x.Detail != "" {
			// A case whose plan or fix was applied, put back or rolled
			// back says so, even when its state did not change.
			stamp += "@" + x.Detail
		}
		a.logCase(p, c, x, stamp)
		urgent := needsOperator(c, offer)
		switch {
		case x.Sent == stamp:
			// Told already. A notice with buttons goes again to a new
			// notifier connection once it is old enough: a notifier that
			// restarted has forgotten the buttons it issued. A case told
			// in a digest or a summary had no button.
			if len(offer) == 0 || x.Quiet || queued[c.ID] || !a.sending || x.Link == a.linkN || now.Sub(x.SentAt) < resendAfter {
				continue
			}
		case !urgent && x.Quiet && c.State == cases.Resolved:
			// The operator saw this case in a digest or a summary only; its
			// end is not a message of its own.
			x.Sent, x.SentAt = stamp, now
			a.dirty = true
			continue
		case !urgent && every > 0:
			// The pack asks for a summary: a notice that needs no action
			// is counted, and the count is sent when the window ends.
			a.summarize(c, every, now)
			x.Quiet, x.Sent, x.SentAt = true, stamp, now
			a.dirty = true
			continue
		case !urgent && digestible(c, x):
			if w := a.out.Sources[x.Source]; w != nil && now.Before(w.Until) {
				w.Cases = append(w.Cases, c.ID)
				x.Quiet, x.Sent, x.SentAt = true, stamp, now
				a.dirty, a.outDirty = true, true
				if len(w.Cases) >= maxDigestCases {
					a.closeDigest(x.Source, w, now)
				}
				continue
			}
			a.out.Sources[x.Source] = &sourceWindow{Until: now.Add(a.digestWindow())}
			a.outDirty = true
		}
		// Text read from the host (a unit, a file name, a package) is
		// written out where it holds a rune that would not show as itself,
		// so such a name is reported visibly and never drops its own
		// notice.
		n := wire.Notice{CaseID: c.ID, Host: a.cfg.Host, Rule: clip(wire.Visible(c.Rule)), Unit: clip(wire.Visible(c.Unit)), Status: string(c.State),
			Action: string(c.Action), Source: clip(wire.Visible(x.Source)), Destination: clip(wire.Visible(x.Destination)),
			Item: clip(wire.Visible(x.Item)), Path: clip(wire.Visible(x.Path)), Detail: clip(wire.Visible(x.Detail)), Auto: a.isAutoApplied(x)}
		n.Count, n.First = x.Count, c.OpenedAt.Unix()
		if !x.LastAt.IsZero() {
			n.Last = x.LastAt.Unix()
		}
		for _, k := range offer {
			n.Offer = append(n.Offer, string(k))
			if k == telegram.ApproveInstall {
				// The version the install button installs.
				n.Version = clip(wire.Visible(x.Version))
			}
		}
		x.Sent, x.SentAt = stamp, now
		a.dirty = true
		if _, err := wire.EncodeNotice(n); err != nil {
			a.logf("case %d: notice not sent: %v", c.ID, err)
			continue
		}
		x.Quiet, x.Told = false, x.Count
		a.put(&outEntry{Kind: kindCase, Urgent: urgent, Notice: &n, Diff: a.shownDiff(c, x)}, now)
		if !a.sending {
			a.logf("case %d rule=%s unit=%s status=%s action=%s: notice queued, no notifier is sending", c.ID, c.Rule, c.Unit, c.State, c.Action)
		}
	}
}

// collapse folds the waiting notices that do not need the operator into one
// backlog summary: counts by state and by rule category. It does so when a
// notifier with a bot token connects for the first time, and later when more
// than backlogOver notices wait. Notices that need the operator stay as they
// are.
func (a *Agent) collapse(now time.Time, first bool) {
	waiting := 0
	for _, e := range a.out.Entries {
		if !e.Urgent {
			waiting++
		}
	}
	if first {
		for _, w := range a.out.Sources {
			waiting += len(w.Cases)
		}
	}
	if waiting == 0 || !first && waiting <= backlogOver {
		return
	}
	b := &wire.Backlog{Host: a.cfg.Host}
	states, counts := map[string]uint64{}, map[string]uint64{}
	add := func(state string, category string, n uint64) {
		b.Cases += n
		states[state] += n
		counts[category] += n
	}
	kept := a.out.Entries[:0]
	for _, e := range a.out.Entries {
		switch {
		case e.Urgent:
			kept = append(kept, e)
		case e.Kind == kindCase:
			add(e.Notice.Status, category(e.Notice.Rule), 1)
			if x := a.extras[e.Notice.CaseID]; x != nil {
				x.Quiet = true
			}
		case e.Kind == kindSummary:
			// A summary is one message already.
			kept = append(kept, e)
		case e.Kind == kindDigest:
			b.Cases += e.Digest.Cases
			states[string(cases.Contained)] += e.Digest.Cases
			for _, r := range e.Digest.Categories {
				counts[r.Name] += r.N
			}
		case e.Kind == kindBacklog:
			b.Cases += e.Backlog.Cases
			for _, r := range e.Backlog.States {
				states[r.Name] += r.N
			}
			for _, r := range e.Backlog.Categories {
				counts[r.Name] += r.N
			}
		}
	}
	a.out.Entries = kept
	if first {
		for _, w := range a.out.Sources {
			for _, id := range w.Cases {
				if c, ok := a.book.Get(id); ok {
					add(string(cases.Contained), category(c.Rule), 1)
				}
			}
			w.Cases = nil
		}
	}
	a.dirty, a.outDirty = true, true
	if b.Cases == 0 {
		return
	}
	b.States, b.Categories = rows(states), rows(counts)
	a.put(&outEntry{Kind: kindBacklog, Backlog: b}, now)
}

func (e *outEntry) line() ([]byte, error) {
	switch e.Kind {
	case kindCase:
		n := *e.Notice
		n.ID = e.ID
		if e.Diff != "" {
			return wire.EncodeFix(wire.Fix{Notice: n, Diff: e.Diff})
		}
		return wire.EncodeNotice(n)
	case kindDigest:
		d := *e.Digest
		d.ID = e.ID
		return wire.EncodeDigest(d)
	case kindSummary:
		s := *e.Summary
		s.ID = e.ID
		return wire.EncodeSummary(s)
	}
	b := *e.Backlog
	b.ID = e.ID
	return wire.EncodeBacklog(b)
}

// transmit writes waiting messages to a notifier that is sending, the ones
// that need the operator first, and never more than sendWindow that are not
// yet acknowledged. A message stays in the queue until its ack arrives.
func (a *Agent) transmit() {
	if a.link == nil || !a.sending {
		return
	}
	out := 0
	for _, e := range a.out.Entries {
		if e.link == a.linkN {
			out++
		}
	}
	for _, urgent := range []bool{true, false} {
		for i := 0; i < len(a.out.Entries) && out < sendWindow; i++ {
			e := a.out.Entries[i]
			if e.Urgent != urgent || e.link == a.linkN {
				continue
			}
			line, err := e.line()
			if err != nil {
				// It can never be sent as it is.
				a.logf("queued notice %d not sent: %v", e.ID, err)
				a.out.Entries = append(a.out.Entries[:i], a.out.Entries[i+1:]...)
				a.outDirty = true
				i--
				continue
			}
			if _, err := a.link.Write(line); err != nil {
				a.logf("the notifier went away: %v", err)
				a.link, a.sending = nil, false
				return
			}
			e.link = a.linkN
			out++
		}
	}
}

// hello takes the notifier's first line. When the notifier is sending, the
// notices that waited are sent; a backlog becomes one summary first.
func (a *Agent) hello(h wire.Hello, now time.Time) {
	if a.link == nil {
		return
	}
	a.sending, a.greeted = h.Sending, true
	if !h.Sending {
		return
	}
	a.flushDigests(now)
	a.enqueue(now)
	a.flushSummary(now)
	first := a.out.FirstSendingAt.IsZero()
	a.collapse(now, first)
	if first {
		a.out.FirstSendingAt = now.UTC()
		a.outDirty = true
	}
	a.bound()
	a.transmit()
}

// ack takes the notifier's word that Telegram took one message. The message
// leaves the queue only now.
func (a *Agent) ack(id uint64, now time.Time) {
	for i, e := range a.out.Entries {
		if e.ID != id {
			continue
		}
		if e.Kind == kindCase {
			if x := a.extras[e.Notice.CaseID]; x != nil {
				x.Link, x.SentAt = a.linkN, now
				a.dirty = true
			}
		}
		a.out.Entries = append(a.out.Entries[:i], a.out.Entries[i+1:]...)
		a.outDirty = true
		break
	}
	a.transmit()
}

// sendOpen writes the open list to a notifier that is sending: the ids of
// the cases that are not resolved or still offer a button, the only cases
// the notifier may still remind of. It goes with every heartbeat, so the notifier's
// reminders follow the book after a reset, a restore or a missed notice.
// With more such cases than the protocol carries, no list is sent and the
// notifier keeps its reminders as they are.
func (a *Agent) sendOpen() {
	if a.link == nil || !a.sending {
		return
	}
	o := wire.Open{Host: a.cfg.Host, Cases: []uint64{}}
	for _, c := range a.book.List() {
		if c.State != cases.Resolved || len(a.pending(c)) > 0 {
			if len(o.Cases) == wire.MaxOpen {
				return
			}
			o.Cases = append(o.Cases, c.ID)
		}
	}
	line, err := wire.EncodeOpen(o)
	if err != nil {
		a.logf("open list not sent: %v", err)
		return
	}
	if _, err := a.link.Write(line); err != nil {
		a.logf("the notifier went away: %v", err)
		a.link, a.sending = nil, false
	}
}

func (a *Agent) saveOutbox() error {
	if !a.outDirty {
		return nil
	}
	if err := writeJSON(filepath.Join(a.dir, FileOutbox), a.out); err != nil {
		return err
	}
	a.outDirty = false
	return nil
}

// clip keeps a notice field inside the bound of the protocol. A long path
// keeps its end, which names the file.
func clip(s string) string {
	const max = 250
	if len(s) <= max {
		return s
	}
	tail := s[len(s)-max+3:]
	for len(tail) > 0 && tail[0]&0xC0 == 0x80 {
		tail = tail[1:]
	}
	return "..." + tail
}

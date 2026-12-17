package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/telegram"
)

// SPEC.md section 13.1: a needs_help or approval case that has had no
// operator tap is notified again after 15 minutes and then every hour, and
// after the escalation delay it is also sent to the escalation chat. A
// notifier that gets HTTP 409 from getUpdates raises one local needs_help
// notice and tells the watcher.
const (
	// remindFirst is how long after its notice a waiting case is notified
	// again; remindEvery is the time between the notices after that.
	remindFirst = 15 * time.Minute
	remindEvery = time.Hour
	// DefaultEscalateAfter is the escalation delay when EnvEscalateAfter is
	// not set.
	DefaultEscalateAfter = time.Hour
	// remindTick is how often the waiting cases are looked at.
	remindTick = 30 * time.Second
	// maxWaiting bounds the cases the notifier keeps for a reminder.
	maxWaiting = 4096
	// conflictClear is how long getUpdates must work again before a 409 is
	// over. Two pollers take turns to fail, so one good poll is not the end.
	conflictClear = 10 * time.Minute

	waitingFile = "waiting.json"
)

// waiting is a case whose last notice asks for an operator and has had no
// tap since.
type waiting struct {
	Notice wire.Notice `json:"notice"`
	// Summary is the summary line of the notice, made once.
	Summary string `json:"summary,omitempty"`
	// First is when the case began to wait. The escalation delay runs from
	// it. Since is when its current notice was sent; reminders run from it.
	First time.Time `json:"first"`
	Since time.Time `json:"since"`
	// Reminders counts the reminder times that have passed.
	Reminders int `json:"reminders,omitempty"`
	// Escalated is true once the escalation chat has the case. Owed is true
	// while a copy for the escalation chat has not been taken yet.
	Escalated bool `json:"escalated,omitempty"`
	Owed      bool `json:"owed,omitempty"`
}

func waitKey(host string, caseID uint64) string { return fmt.Sprintf("%s\x00%d", host, caseID) }

// waitsForOperator reports whether a notice is of a needs_help case or asks
// for an approval. Acknowledge and the undo of an action that already ran
// are offers, not requests: nothing waits on them. The list is the one the
// agent uses to send a notice at once.
func waitsForOperator(m wire.Notice) bool {
	if m.Status == string(cases.NeedsHelp) {
		return true
	}
	if m.Auto {
		return false
	}
	for _, id := range m.Offer {
		switch telegram.Kind(id) {
		case telegram.Acknowledge, telegram.RemoveRejectAuth, telegram.RemoveBlockIP, telegram.RestoreFile, telegram.UndoInstall, telegram.RefusedWrongly:
		default:
			return true
		}
	}
	return false
}

// track records that the notice of a case was just sent. The caller holds
// noticeMu.
func (n *Notifier) track(m wire.Notice, text string) {
	now := n.cfg.Now()
	key := waitKey(m.Host, m.CaseID)
	n.waitMu.Lock()
	defer n.waitMu.Unlock()
	old := n.waits[key]
	switch {
	case !waitsForOperator(m):
		if old == nil {
			return
		}
		delete(n.waits, key)
	case old == nil && len(n.waits) >= maxWaiting:
		n.logf("case %d: too many cases wait for an operator, this one is not notified again", m.CaseID)
		return
	default:
		w := &waiting{Notice: m, Summary: text, First: now, Since: now}
		if old != nil {
			// Still no tap: the escalation delay keeps running.
			w.First, w.Escalated = old.First, old.Escalated
		}
		n.waits[key] = w
	}
	n.saveWaits()
}

// tapped forgets a case an operator tapped a button of, once the agent has
// the tap. was is the waiting entry at the time of the tap: when the case
// has had a new notice since, it waits for another tap and is kept.
func (n *Notifier) tapped(host string, caseID uint64, was *waiting) {
	n.waitMu.Lock()
	defer n.waitMu.Unlock()
	key := waitKey(host, caseID)
	if n.waits[key] == nil || n.waits[key] != was {
		return
	}
	delete(n.waits, key)
	n.saveWaits()
}

// reconcile takes the agent's open list: the cases of its book that may
// still wait for an operator. A waiting case that is not on it, or that is
// of another host, is no longer reminded of: the agent's directory was reset
// or restored, the host was renamed, or the case ended in a notice this
// notifier did not see as one of its own. The list says nothing to add.
func (n *Notifier) reconcile(o wire.Open) {
	open := make(map[uint64]bool, len(o.Cases))
	for _, id := range o.Cases {
		open[id] = true
	}
	n.waitMu.Lock()
	defer n.waitMu.Unlock()
	dropped := 0
	for key, w := range n.waits {
		if w.Notice.Host != o.Host || !open[w.Notice.CaseID] {
			delete(n.waits, key)
			dropped++
		}
	}
	if dropped > 0 {
		n.logf("%d waiting cases are not open in the agent's case book any more; they are not reminded again", dropped)
		n.saveWaits()
	}
}

// forget stops the reminders of a case, whatever its waiting entry.
func (n *Notifier) forget(host string, caseID uint64) {
	n.waitMu.Lock()
	defer n.waitMu.Unlock()
	key := waitKey(host, caseID)
	if n.waits[key] == nil {
		return
	}
	delete(n.waits, key)
	n.saveWaits()
}

// Waiting returns how many cases wait for an operator's tap.
func (n *Notifier) Waiting() int {
	n.waitMu.Lock()
	defer n.waitMu.Unlock()
	return len(n.waits)
}

// saveWaits writes the waiting cases to the state directory, so a restart
// of the notifier does not end the reminders. The caller holds waitMu.
func (n *Notifier) saveWaits() {
	if n.cfg.StateDir == "" {
		return
	}
	list := make([]*waiting, 0, len(n.waits))
	for _, w := range n.waits {
		list = append(list, w)
	}
	sort.Slice(list, func(i, j int) bool {
		return waitKey(list[i].Notice.Host, list[i].Notice.CaseID) < waitKey(list[j].Notice.Host, list[j].Notice.CaseID)
	})
	data, err := json.Marshal(list)
	if err == nil {
		if err = os.MkdirAll(n.cfg.StateDir, 0o700); err == nil {
			err = writeFileAtomic(filepath.Join(n.cfg.StateDir, waitingFile), data, 0o600)
		}
	}
	if err != nil {
		n.logf("the waiting cases could not be saved: %v", err)
	}
}

// loadWaits reads the waiting cases a notifier before this one saved. An
// entry that is not a valid notice of a waiting case is left out.
func (n *Notifier) loadWaits() {
	if n.cfg.StateDir == "" {
		return
	}
	data, err := os.ReadFile(filepath.Join(n.cfg.StateDir, waitingFile))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			n.logf("the waiting cases could not be read: %v", err)
		}
		return
	}
	var list []*waiting
	if err := json.Unmarshal(data, &list); err != nil {
		n.logf("the saved waiting cases are not readable and are left out")
		return
	}
	for _, w := range list {
		if w == nil || len(n.waits) >= maxWaiting || w.First.IsZero() || w.Since.Before(w.First) || w.Reminders < 0 {
			continue
		}
		if _, err := wire.EncodeNotice(w.Notice); err != nil || !waitsForOperator(w.Notice) || !plainLine(w.Summary) {
			continue
		}
		if w.Summary != "" && !labelled(w.Summary) {
			// Saved by a notifier that kept the sentence without its
			// label. Whose it was is not known: it is shown as the model's.
			w.Summary = ModelSummaryLabel + w.Summary
		}
		n.waits[waitKey(w.Notice.Host, w.Notice.CaseID)] = w
	}
}

func plainLine(s string) bool {
	return len(s) <= 1024 && !strings.ContainsAny(s, "\r\n\x00")
}

// span writes a waiting time to the minute: "15m", "1h", "1h15m".
func span(d time.Duration) string {
	d = d.Round(time.Minute)
	h, m := int(d/time.Hour), int(d%time.Hour/time.Minute)
	switch {
	case h == 0:
		return fmt.Sprintf("%dm", m)
	case m == 0:
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh%dm", h, m)
}

// errGone means the case stopped waiting while its reminder was made.
var errGone = errors.New("notify: the case no longer waits")

// Remind makes one pass over the waiting cases: it sends the reminders that
// are due, the copies the escalation chat is owed, and anything a 409 from
// getUpdates left unsent. A message that fails stays due and is sent by a
// later pass. When Telegram rejects the token or the chat refuses the bot,
// the pass ends there: the next message would fare the same.
func (n *Notifier) Remind(ctx context.Context) {
	if n.reg == nil {
		return
	}
	n.flushConflict(ctx)
	now := n.cfg.Now()
	n.waitMu.Lock()
	due := make([]*waiting, 0, len(n.waits))
	for _, w := range n.waits {
		due = append(due, w)
	}
	n.waitMu.Unlock()
	sort.Slice(due, func(i, j int) bool {
		if !due[i].First.Equal(due[j].First) {
			return due[i].First.Before(due[j].First)
		}
		return due[i].Notice.CaseID < due[j].Notice.CaseID
	})
	for _, w := range due {
		if ctx.Err() != nil {
			return
		}
		if !n.remindOne(ctx, w, now) {
			return
		}
	}
}

// remindOne reports whether the pass should go on to the next case.
func (n *Notifier) remindOne(ctx context.Context, w *waiting, now time.Time) bool {
	key := waitKey(w.Notice.Host, w.Notice.CaseID)
	n.waitMu.Lock()
	current := n.waits[key] == w
	m, text, first := w.Notice, w.Summary, w.First
	remind := !now.Before(w.Since.Add(remindFirst + time.Duration(w.Reminders)*remindEvery))
	late := n.cfg.EscalationChat != 0 && !now.Before(first.Add(n.cfg.EscalateAfter))
	escalate := w.Owed || late && !w.Escalated
	n.waitMu.Unlock()
	if !current {
		return true
	}
	if remind {
		err := n.notice(ctx, m, text, w)
		if errors.Is(err, errGone) {
			return true
		}
		if isUncomposable(err) {
			// notice dropped the entry: it can never be sent.
			n.logf("%v; the case is not reminded again", err)
			return true
		}
		if err != nil {
			n.logf("case %d: reminder not sent yet, it is sent again: %v", m.CaseID, err)
			return !errors.Is(err, errChatRefused) && !tokenRejected(err)
		}
		n.waitMu.Lock()
		// Every reminder time up to now has passed: a notifier that was
		// away sends one reminder, not one per hour it missed.
		w.Reminders = int((now.Sub(w.Since)-remindFirst)/remindEvery) + 1
		if late {
			w.Owed = true
		}
		n.saveWaits()
		n.waitMu.Unlock()
		escalate = escalate || late
	}
	if !escalate {
		return true
	}
	lines := []string{"escalation: no operator tap for " + span(now.Sub(first))}
	body, err := n.reg.Compose(n.cfg.EscalationChat, noticeFields(m), m.CaseID, m.Item)
	if err != nil {
		return true
	}
	// The copy has no button; it names the item the buttons in the host's
	// chat act on all the same (S-40).
	offer := make([]telegram.Kind, len(m.Offer))
	for i, id := range m.Offer {
		offer[i] = telegram.Kind(id)
	}
	lines = append(lines, body.Text+telegram.ItemLines(m.Item, m.Version, offer...)+extraLines(m))
	if text != "" {
		lines = append(lines, text)
	}
	lines = append(lines, "the buttons are in the host's own chat")
	if err := n.plainTo(ctx, n.cfg.EscalationChat, lines); refused(err) {
		// The escalation chat will not take it now either. It is owed
		// again with the case's next reminder.
		n.logf("case %d: the escalation chat refused the message (%v); it is sent again with the next reminder", m.CaseID, err)
	} else if err != nil {
		n.logf("case %d: escalation not sent yet, it is sent again: %v", m.CaseID, err)
		return !tokenRejected(err)
	}
	n.waitMu.Lock()
	w.Escalated, w.Owed = true, false
	if n.waits[key] == w {
		n.saveWaits()
	}
	n.waitMu.Unlock()
	return true
}

// remindLoop runs Remind until ctx ends.
func (n *Notifier) remindLoop(ctx context.Context) {
	tick := time.NewTicker(remindTick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			n.Remind(ctx)
		}
	}
}

// errPollConflict is HTTP 409 from getUpdates: another poller holds the bot.
var errPollConflict = errors.New("telegram: getUpdates: status 409, another poller holds this bot")

// conflict is what the notifier knows about its own long poll.
type conflict struct {
	// active is true from the first 409 until polling has worked again for
	// conflictClear.
	active bool
	// okSince is the first poll that worked after the last 409.
	okSince time.Time
	// The one notice of this 409, and the word to the watcher, while they
	// have not been taken yet.
	chatOwed, escalationOwed, watchOwed bool
}

func (n *Notifier) conflicted() bool {
	n.conflictMu.Lock()
	defer n.conflictMu.Unlock()
	return n.conflict.active
}

// polled takes the result of one getUpdates call. The first 409 raises one
// needs_help notice, in the local log and in the chats, and tells the
// watcher; later ones raise nothing until the conflict is over.
func (n *Notifier) polled(ctx context.Context, err error) {
	now := n.cfg.Now()
	n.conflictMu.Lock()
	c := &n.conflict
	raised, over := false, false
	switch {
	case errors.Is(err, errPollConflict):
		c.okSince = time.Time{}
		if !c.active {
			c.active, raised = true, true
			c.chatOwed, c.escalationOwed, c.watchOwed = true, n.cfg.EscalationChat != 0, n.watch != nil
		}
	case err == nil && c.active:
		if c.okSince.IsZero() {
			c.okSince = now
		} else if now.Sub(c.okSince) >= conflictClear {
			c.active, over = false, true
			c.watchOwed = n.watch != nil
		}
	}
	n.conflictMu.Unlock()
	if raised {
		n.logf("needs_help: HTTP 409 from getUpdates: another poller holds this host's bot; taps may not reach this host until the bot token is replaced")
	}
	if over {
		n.logf("getUpdates has worked for %s: this host polls its bot alone again", span(conflictClear))
	}
	if raised || over {
		n.flushConflict(ctx)
	}
}

// flushConflict sends what a 409 still owes: the word to the watcher, the
// notice to the host's chat, and its copy to the escalation chat. Each is
// owed until it was taken, and is sent once.
func (n *Notifier) flushConflict(ctx context.Context) {
	n.flushMu.Lock()
	defer n.flushMu.Unlock()
	n.conflictMu.Lock()
	c := n.conflict
	n.conflictMu.Unlock()
	if !c.chatOwed && !c.escalationOwed && !c.watchOwed {
		return
	}
	lines := []string{"needs_help: another poller holds this host's bot"}
	if host := n.hostName(); host != "" {
		lines = append(lines, "host: "+host)
	}
	lines = append(lines, "status: needs_help", "getUpdates answered HTTP 409",
		"taps on this bot's buttons may not reach the host; replace the bot token")
	watch := c.watchOwed && n.report(ctx, nil)
	chat := c.chatOwed && n.plainTo(ctx, n.cfg.ChatID, lines) == nil
	// A copy the escalation chat refuses for good is not tried again.
	escalation := false
	if c.escalationOwed {
		err := n.plainTo(ctx, n.cfg.EscalationChat, lines)
		escalation = err == nil || refused(err)
	}
	n.conflictMu.Lock()
	n.conflict.watchOwed = n.conflict.watchOwed && !watch
	n.conflict.chatOwed = n.conflict.chatOwed && !chat
	n.conflict.escalationOwed = n.conflict.escalationOwed && !escalation
	n.conflictMu.Unlock()
}

// sawHost remembers the host name the agent's messages carry.
func (n *Notifier) sawHost(host string) {
	n.conflictMu.Lock()
	n.host = host
	n.conflictMu.Unlock()
}

func (n *Notifier) hostName() string {
	n.conflictMu.Lock()
	defer n.conflictMu.Unlock()
	return n.host
}

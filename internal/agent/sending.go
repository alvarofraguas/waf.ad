package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/build"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/posture"
	"web-edge-agent/telemetry/batch"
	tseal "web-edge-agent/telemetry/seal"
	"web-edge-agent/telemetry/shape"
)

// Sending (SPEC.md section 6.11). With "telemetry" 2 in force and a key file
// in the agent's directory, the agent builds the messages, seals each to
// that key and keeps the sealed bytes in a spool. It hands them, one at a
// time, to the notifier, which posts them and says what became of each: the
// agent makes no outbound call. The agent holds the records and the public
// key, so it is the agent that seals; the notifier is given bytes it cannot
// read and holds no key.
//
// There are three kinds of message. Each has a time of its own, drawn apart
// from the others, and no two kinds are sealed in one pass or leave in the
// same minute:
//
//   - a batch of misses (and the counts of patterns on probation), once a
//     day at a time drawn for the day, and sooner, after a drawn delay of 5
//     to 60 minutes, when the records waiting would fill a batch or one of
//     them is a proven miss;
//   - a batch of the refusals the operator marked as wrong, once a day at a
//     time of its own, never with a record of another kind;
//   - the usage record, once a day at a time of its own.
//
// A kind whose minute passed while the agent did not run is not sealed
// late: a new minute is drawn for it alone in what is left of the day, and
// with too little of the day left it waits for the next day. Two kinds that
// are due in one pass are not sealed together: the earlier one is, the other
// is drawn again. Messages that waited while the notifier was not connected
// each get a delay of their own, by kind, when it is back.
//
// At most 12 batches are sealed and at most 12 are posted in a day; what
// does not fit waits, the most counted first.
//
// The start. The agent opens one case that says telemetry is on, what is
// sent and how to turn it off (notice). The 24 hours begin when the setting
// reads 2, a usable key is there and that case is open; a key that arrives
// later begins them then, and a setting that left 2 and came back begins
// them again. The first messages leave on the first day (UTC) that begins
// after the 24 hours ended, at that day's drawn times. A miss or a count of
// a day that had begun when the 24 hours began never leaves the host. A
// message the intake did not take is handed over again later, with a longer
// wait each time, and is dropped when it is 3 days old. Every time and every
// delay is drawn with crypto/rand.
const (
	// FileTelemetryKey is the public key messages are sealed to, in the
	// agent's directory. A host without it sends nothing.
	FileTelemetryKey = tseal.KeyFileName
	// FileSending holds the schedule and the spool of sealed messages.
	FileSending = "sending.json"

	// sendGrace is how long after the operator was told (notice) nothing
	// is sent; the first messages leave on the first day that begins after
	// it (firstSendDay).
	sendGrace = 24 * time.Hour
	// missedBy is how many minutes after its drawn minute a kind is still
	// sealed; later than that its minute was missed and is drawn again.
	missedBy = 5
	// heldMin and heldMax bound the delay a kind's waiting messages get
	// when the notifier is connected again.
	heldMin = time.Minute
	heldMax = 60 * time.Minute

	// RuleTelemetryOn is the rule of the case that says telemetry is on.
	RuleTelemetryOn = "host.telemetry-on"
	// The notices a host was given, in sendingState.Noticed.
	noticedNoKey   = 1
	noticedSending = 2
	// spoolKept is how long a sealed message is kept, maxSpool how many are
	// kept and maxSpoolBytes how many bytes of them.
	spoolKept     = 3 * 24 * time.Hour
	maxSpool      = 40
	maxSpoolBytes = 768 << 10
	// batchesPerDay is the most batches sealed in a day, and the most
	// posted in one.
	batchesPerDay = 12
	// An early batch leaves after a delay drawn between these two.
	earlyMin = 5 * time.Minute
	earlyMax = 60 * time.Minute
	// sendWait is how long the notifier's answer is waited for, and
	// sendRetry and sendRetryMax the first and the longest wait before a
	// message is handed over again.
	sendWait     = 3 * time.Minute
	sendRetry    = 5 * time.Minute
	sendRetryMax = 6 * time.Hour
	// maxSending is more than FileSending is; a larger file is not read.
	maxSending = 4 << 20
	// takesKept is how many ids of takes already in the spool are
	// remembered.
	takesKept = 64

	kindBatch = "batch"
	kindWrong = "wrong"
	kindUsage = "usage"
)

// spooled is one sealed message that waits to be posted.
type spooled struct {
	ID   uint64 `json:"id"`
	Kind string `json:"kind"`
	// Take is the id of the take a batch was built from.
	Take uint64 `json:"take,omitempty"`
	// At is when it was sealed and Day the day of that.
	At  time.Time `json:"at"`
	Day string    `json:"day"`
	// Data is the envelope (telemetry/seal).
	Data []byte `json:"data"`
	// Tries counts the times it was handed over and not taken, and Next is
	// when it may be handed over again.
	Tries int       `json:"tries,omitempty"`
	Next  time.Time `json:"next,omitzero"`
}

// sendingState is FileSending.
type sendingState struct {
	Schema int `json:"schema"`
	// FirstRun is the day this agent first ran here, for the age of the
	// usage record.
	FirstRun string `json:"first_run,omitempty"`
	// Since is when the 24 hours began: the setting read 2, a usable key
	// was there and the operator had been told. It is zero while one of the
	// three is missing.
	Since time.Time `json:"since,omitzero"`
	// Noticed is the notice the operator was given since the setting last
	// came to read 2: 0 none, 1 that telemetry is on and nothing can be
	// sent without a key, 2 that messages will be sent.
	Noticed int `json:"noticed,omitempty"`
	// Left is the count of the settings file (telemetryLeft) as of the
	// last pass at level 2: another count says the level left 2 since.
	Left uint64 `json:"left,omitempty"`
	// Day is the day the times below were drawn for: the minute of the day
	// each kind of message is due, and whether it was dealt with.
	Day       string `json:"day,omitempty"`
	BatchAt   int    `json:"batch_at,omitempty"`
	WrongAt   int    `json:"wrong_at,omitempty"`
	UsageAt   int    `json:"usage_at,omitempty"`
	BatchDone bool   `json:"batch_done,omitempty"`
	WrongDone bool   `json:"wrong_done,omitempty"`
	UsageDone bool   `json:"usage_done,omitempty"`
	// Sealed and Posted count the day's batches, and RuleSealed those of
	// the sealed ones that hold the day's record of a rule.
	Sealed     int `json:"sealed,omitempty"`
	RuleSealed int `json:"rule_sealed,omitempty"`
	Posted     int `json:"posted,omitempty"`
	// EarlyAt is when an early batch leaves; zero when none is due.
	EarlyAt time.Time `json:"early_at,omitzero"`
	// Handed is, by kind, the minute (of Unix time) a message was last
	// handed to the notifier.
	Handed map[string]int64 `json:"handed,omitempty"`
	// LastSent is the day a message was last taken by the intake.
	LastSent string `json:"last_sent,omitempty"`
	// Next is the id of the last spooled message, and Takes the ids of the
	// takes whose batch reached the spool, newest last.
	Next  uint64     `json:"next,omitempty"`
	Takes []uint64   `json:"takes,omitempty"`
	Spool []*spooled `json:"spool,omitempty"`
}

func loadSending(dir string) (*sendingState, error) {
	st := &sendingState{Schema: 1}
	path := filepath.Join(dir, FileSending)
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return st, nil
	case err == nil && (!info.Mode().IsRegular() || info.Size() > maxSending):
		err = errors.New(FileSending + " is not a file of the size the agent writes")
	case err == nil:
		_, err = readJSON(path, st)
	}
	if err != nil || st.Schema != 1 {
		return &sendingState{Schema: 1}, err
	}
	// Only what this program writes is taken back.
	kept := st.Spool[:0]
	for _, e := range st.Spool {
		if e != nil && e.ID != 0 && (e.Kind == kindBatch || e.Kind == kindWrong || e.Kind == kindUsage) && tseal.EnvelopeSize(len(e.Data)) {
			kept = append(kept, e)
		}
	}
	st.Spool = kept
	return st, nil
}

// same reports whether two states with nothing in the spool are the same
// file.
func (st *sendingState) same(o *sendingState) bool {
	x, _ := json.Marshal(st)
	y, _ := json.Marshal(o)
	return bytes.Equal(x, y)
}

func (st *sendingState) took(take uint64) bool {
	for _, id := range st.Takes {
		if id == take {
			return true
		}
	}
	return false
}

func (st *sendingState) spoolBytes() int {
	n := 0
	for _, e := range st.Spool {
		n += len(e.Data)
	}
	return n
}

// room reports whether the spool takes one more message of the largest
// size.
func (st *sendingState) room() bool {
	return len(st.Spool) < maxSpool && st.spoolBytes()+tseal.MaxEnvelope <= maxSpoolBytes
}

func (a *Agent) sendingState() *sendingState {
	if a.send == nil {
		st, err := loadSending(a.dir)
		if err != nil {
			a.logf("telemetry: %s was not read and starts empty: %v", FileSending, err)
		}
		a.send = st
	}
	return a.send
}

func (a *Agent) saveSending() error {
	err := writeJSON(filepath.Join(a.dir, FileSending), a.send)
	if err != nil {
		a.logOnce("sending:save", "telemetry: %s not written: %v", FileSending, err)
		return err
	}
	a.unsay("sending:save")
	return nil
}

func (a *Agent) random() io.Reader {
	if a.env.Rand != nil {
		return a.env.Rand
	}
	return rand.Reader
}

// randN returns a number from 0 to n-1, every one as likely as another.
func (a *Agent) randN(n int64) int64 {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(a.random(), big.NewInt(n))
	if err != nil {
		return 0
	}
	return v.Int64()
}

// randID returns an id that is not zero and that nothing else has.
func (a *Agent) randID() uint64 {
	var b [8]byte
	for range 8 {
		if _, err := io.ReadFull(a.random(), b[:]); err != nil {
			break
		}
		if id := binary.BigEndian.Uint64(b[:]) >> 1; id != 0 {
			return id
		}
	}
	// No randomness to be had: the clock still gives an id of its own.
	return uint64(a.env.Now().UnixNano())>>1 | 1
}

func minuteOfDay(t time.Time) int {
	t = t.UTC()
	return t.Hour()*60 + t.Minute()
}

// plan draws the day's three times. On a day that has already begun they
// are drawn from what is left of it, so a message is never due the moment
// the agent starts; with too little of the day left, nothing is due today.
// The three are at least two minutes apart.
func (a *Agent) plan(st *sendingState, now time.Time) {
	st.Day = missDate(now)
	st.Sealed, st.RuleSealed, st.Posted = 0, 0, 0
	st.BatchDone, st.WrongDone, st.UsageDone = false, false, false
	from := 0
	if m := minuteOfDay(now); m > 0 {
		from = m + 1
	}
	span := int64(24*60 - from)
	if span < 16 {
		st.BatchDone, st.WrongDone, st.UsageDone = true, true, true
		return
	}
	apart := func(x, y int) bool { return x-y >= 2 || y-x >= 2 }
	st.BatchAt = from + int(a.randN(span))
	for tries := 0; ; tries++ {
		st.UsageAt = from + int(a.randN(span))
		st.WrongAt = from + int(a.randN(span))
		if apart(st.UsageAt, st.BatchAt) && apart(st.WrongAt, st.BatchAt) && apart(st.WrongAt, st.UsageAt) {
			return
		}
		if tries > 64 {
			// A source of randomness that gives one number: still apart.
			st.BatchAt, st.UsageAt, st.WrongAt = from, from+4, from+8
			return
		}
	}
}

// telemetryKey reads the key messages are sealed to. ok is false when the
// host has none.
func (a *Agent) telemetryKey() (key tseal.Key, ok bool) {
	key, err := tseal.ReadKeyFile(filepath.Join(a.dir, FileTelemetryKey))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && !a.sendKeyBad {
			a.sendKeyBad = true
			a.logf("telemetry: %s cannot be used, nothing is sent: %v", FileTelemetryKey, err)
		}
		return tseal.Key{}, false
	}
	a.sendKeyBad = false
	return key, true
}

// firstSendDay is the first day (UTC) that begins after the 24 hours that
// began at since ended: the day the first messages leave.
func firstSendDay(since time.Time) string {
	end := since.Add(sendGrace).UTC()
	day := time.Date(end.Year(), end.Month(), end.Day(), 0, 0, 0, 0, time.UTC)
	if day.Before(end) {
		day = day.AddDate(0, 0, 1)
	}
	return missDate(day)
}

// telemetryOffWords says how telemetry is turned off on a host: with the
// "agent settings" command, or, when the pack in force pins the host
// settings, in the pack, because the command changes nothing there.
func telemetryOffWords(dir string, pinned bool) string {
	if pinned {
		return `the pack in force pins the host settings (` + ThresholdHostSettings + ` 0), so "agent settings" changes nothing here: set "` + ThresholdTelemetry + `" to 0 in the thresholds of the pack (1 keeps the shapes on this host)`
	}
	return "agent settings -dir " + dir + " " + ThresholdTelemetry + " 0 (1 keeps the shapes on this host)"
}

// notice opens the case that tells the operator telemetry is on: what is
// sent, when the first messages leave and how to turn it off. A host is
// told once, and the word is kept with the state, so an agent that starts
// again does not say it again; it is said again only after the setting left
// 2 and came back. A host with no key is told that nothing can be sent, and
// is told again when a key arrived, because that is when sending begins. It
// reports whether the state changed.
func (a *Agent) notice(st *sendingState, key bool, now time.Time) bool {
	want := noticedNoKey
	if key {
		want = noticedSending
	}
	if st.Noticed >= want {
		return false
	}
	// The case names the agent's directory as DIR: a case is read by more
	// people than the host's own, and "agent status" prints the commands
	// with the path.
	off := telemetryOffWords("DIR", !hostSettingsAllowed(a.store.Current()))
	var reason string
	if key {
		since := st.Since
		if since.IsZero() || now.Before(since) {
			since = now
		}
		reason = "Telemetry is on (level 2) on this host. At least once a day, and in up to 12 batches on a day with much to send, the host sends the project, sealed, the shapes of request values that passed the front door after a refusal and of refusals counted as wrong (no request, no address; of a value only its punctuation and words of a fixed public list of the keywords and names the published rules look for), for each published rule that matched in a day what the host did and the range it was seen in (your own rules together are one record with no name), and once a day a usage record of five words; nothing in a message names the host. " +
			"The first messages leave on " + firstSendDay(since) + " (UTC), and no miss and no count recorded before " + missDate(since.AddDate(0, 0, 1)) + " is sent; a refusal you mark as wrong (agent report -wrong) is your own word to send it and leaves with the first messages. To see what would be sent: agent misses -dir DIR. To turn it off: " + off + ". DIR is the agent's directory; \"agent status\" prints these commands with it."
	} else {
		reason = "Telemetry is on (level 2) on this host, and the host has no key to seal a message to (" + FileTelemetryKey + "): the shapes of request values that passed the front door after a refusal are kept on this host and nothing is sent. " +
			"When a release brings the key, a case like this one says so, and nothing is sent in the 24 hours after it. To turn it off: " + off + ". DIR is the agent's directory; \"agent status\" prints the command with it."
	}
	key2 := hashKey("telemetry-on", fmt.Sprintf("%d\x00%d", want, now.Unix()))
	if _, _, err := a.book.OpenOnce(cases.Spec{Key: key2, Rule: RuleTelemetryOn, Action: cases.AlertOnly,
		State: cases.Open, Reason: reason}, now); err != nil {
		// Not told: nothing begins, and the next pass tries again.
		if !a.noticeBad {
			a.noticeBad = true
			a.logf("telemetry: the case that says telemetry is on was not opened, so the 24 hours have not begun: %v", err)
		}
		return false
	}
	a.noticeBad = false
	st.Noticed = want
	a.logf("telemetry: %s", reason)
	return true
}

// stopSending drops what waits to be sent and ends the 24 hours, so they
// begin again. It reports whether the state changed.
func (a *Agent) stopSending(st *sendingState, why string) (changed bool) {
	if !st.Since.IsZero() || len(st.Spool) > 0 || !st.EarlyAt.IsZero() || len(st.Takes) > 0 {
		if n := len(st.Spool); n > 0 {
			a.logf("telemetry: %s: %d sealed messages that waited were dropped", why, n)
		}
		st.Since, st.Spool, st.EarlyAt, st.Takes, st.Day = time.Time{}, nil, time.Time{}, nil, ""
		a.sendFlight = 0
		changed = true
	}
	if a.misses != nil || changed {
		if ms := a.missStore(); len(ms.Takes) > 0 {
			ms.Takes = nil
			a.saveMisses()
		}
	}
	return changed
}

// pollSending is the agent's pass over the sending of section 6.11.
func (a *Agent) pollSending(ctx context.Context, now time.Time) {
	st := a.sendingState()
	changed := false
	if st.FirstRun == "" {
		st.FirstRun, changed = missDate(now), true
	}
	if a.telemetry() != frontdoor.TelemetrySend {
		// Not 2: nothing waits to be sent, and the next time it reads 2
		// the operator is told again and the 24 hours start again.
		if a.stopSending(st, "the setting is no longer 2") {
			changed = true
		}
		// What stays in the file is two days and nothing of a schedule:
		// the day the agent first ran here and the day the project last
		// took a message. The drawn minutes, the counts of the day, the
		// minute a message was last handed over and the notice given go.
		if rest := (sendingState{Schema: 1, FirstRun: st.FirstRun, LastSent: st.LastSent}); !st.same(&rest) {
			*st, changed = rest, true
		}
		if changed {
			a.saveSending()
		}
		return
	}
	if left := telemetryLeft(a.dir); left != st.Left {
		// "agent settings" took the level from 2 since the last pass, and
		// it reads 2 again: as if a pass had seen it below 2. What waited
		// is dropped, the operator is told again and the 24 hours begin
		// again.
		a.stopSending(st, "the setting left 2 and came back")
		*st = sendingState{Schema: 1, FirstRun: st.FirstRun, LastSent: st.LastSent, Left: left}
		changed = true
	}
	key, ok := a.telemetryKey()
	if !ok && st.Noticed == noticedSending {
		// The key went: when one is back the 24 hours begin again, and a
		// new case says so with the new day.
		st.Noticed, changed = noticedNoKey, true
	}
	if a.notice(st, ok, now) {
		changed = true
	}
	if !ok || st.Noticed != noticedSending {
		// No key, or the operator was not told: the 24 hours have not
		// begun, and nothing waits.
		if a.stopSending(st, FileTelemetryKey+" is not there or cannot be used") {
			changed = true
		}
		if changed {
			a.saveSending()
		}
		return
	}
	if st.Since.IsZero() || now.Before(st.Since) {
		// The 24 hours begin, or begin again where the clock went back
		// behind their start: nothing sealed or taken before waits on.
		a.stopSending(st, "the 24 hours begin again")
		if ms := a.missStore(); len(ms.Takes) > 0 {
			ms.Takes = nil
			a.saveMisses()
		}
		st.Since, st.Day, changed = now, "", true
		a.logf("telemetry: the setting reads 2 and the host has a key; the first messages leave on %s (UTC)", firstSendDay(now))
	}
	// Messages that waited 3 days leave, and so does a usage record of
	// another day: it says the host was there on its day and no other.
	today := missDate(now)
	kept, old := st.Spool[:0], 0
	for _, e := range st.Spool {
		if now.Sub(e.At) >= spoolKept || e.Kind == kindUsage && e.Day != today {
			if e.Kind != kindUsage {
				old++
			}
			if a.sendFlight == e.ID {
				a.sendFlight = 0
			}
			changed = true
			continue
		}
		kept = append(kept, e)
	}
	st.Spool = kept
	if old > 0 {
		a.logf("telemetry: %d sealed messages were not posted in 3 days and were dropped", old)
	}
	if today < firstSendDay(st.Since) {
		if changed {
			a.saveSending()
		}
		return
	}
	if st.Day != today {
		a.plan(st, now)
		changed = true
	}
	if a.sendFlight != 0 && (now.Sub(a.sendFlightAt) >= sendWait || now.Before(a.sendFlightAt)) {
		// The notifier did not answer: as if it had said "later".
		a.sendResult(a.sendFlight, wire.TelemetryLater, now)
	}
	if a.held(st, now) {
		changed = true
	}
	if a.sealDue(st, key, now) {
		changed = true
	}
	if a.hand(st, now) {
		changed = true
	}
	if changed {
		a.saveSending()
	}
}

// slot returns the drawn minute of a kind and whether it was dealt with.
func (st *sendingState) slot(kind string) (at *int, done *bool) {
	switch kind {
	case kindUsage:
		return &st.UsageAt, &st.UsageDone
	case kindWrong:
		return &st.WrongAt, &st.WrongDone
	}
	return &st.BatchAt, &st.BatchDone
}

var sendKinds = []string{kindUsage, kindWrong, kindBatch}

// again draws a new minute for one kind, in what is left of the day after
// now and at least two minutes from the minutes the other kinds still wait
// for. With too little of the day left the kind is done for the day.
func (a *Agent) again(st *sendingState, kind string, now time.Time) {
	at, done := st.slot(kind)
	from := minuteOfDay(now) + 1
	span := int64(24*60 - from)
	if span < 16 {
		*done = true
		return
	}
	free := func(m int) bool {
		for _, other := range sendKinds {
			o, d := st.slot(other)
			if other != kind && !*d && m-*o < 2 && *o-m < 2 {
				return false
			}
		}
		return true
	}
	for range 64 {
		if m := from + int(a.randN(span)); free(m) {
			*at = m
			return
		}
	}
	// A source of randomness that gives one number: the first free minute.
	for m := from; m < 24*60; m++ {
		if free(m) {
			*at = m
			return
		}
	}
	*done = true
}

// held gives the messages that waited while the notifier was not connected
// a delay of their own, by kind, when it is connected again: they were
// sealed at times that say nothing of each other, and they do not leave
// one after the other. It reports whether the state changed.
func (a *Agent) held(st *sendingState, now time.Time) (changed bool) {
	if a.link == nil || !a.greeted {
		a.sendLinked = false
		return false
	}
	if a.sendLinked {
		return false
	}
	a.sendLinked = true
	delay := map[string]time.Duration{}
	for _, e := range st.Spool {
		if now.Before(e.Next) || e.ID == a.sendFlight {
			continue
		}
		d, ok := delay[e.Kind]
		if !ok {
			d = heldMin + time.Duration(a.randN(int64(heldMax-heldMin)+1))
			delay[e.Kind] = d
		}
		e.Next, changed = now.Add(d), true
	}
	return changed
}

// sealDue builds and seals the messages that are due and puts them in the
// spool: one kind in a pass. It reports whether the state changed.
func (a *Agent) sealDue(st *sendingState, key tseal.Key, now time.Time) (changed bool) {
	// A take that was not confirmed (the agent stopped after it) is dealt
	// with first: its time had come. One whose batch is already in the
	// spool is confirmed; one that is not is sealed now, and nothing else
	// is sealed in this pass.
	if ms := a.missStore(); len(ms.Takes) > 0 {
		for _, class := range []string{TakeMiss, TakeWrong} {
			switch t := ms.pendingTake(class); {
			case t == nil:
			case st.took(t.ID):
				a.ConfirmTake(t.ID)
			case a.sealTakes(st, key, class, 1, now) > 0:
				return true
			}
		}
	}
	minute := minuteOfDay(now)
	early := func() time.Time {
		return now.Add(earlyMin + time.Duration(a.randN(int64(earlyMax-earlyMin)+1)))
	}
	// The kind that is sealed in this pass: the one whose minute came. A
	// minute that passed more than missedBy minutes ago was missed, and of
	// two that came together the later one waits; both are drawn again.
	due := ""
	for _, kind := range sendKinds {
		at, done := st.slot(kind)
		if *done || minute < *at {
			continue
		}
		switch {
		case minute-*at > missedBy:
			a.again(st, kind, now)
		case due == "":
			due = kind
			continue
		default:
			if first, _ := st.slot(due); *at < *first {
				a.again(st, due, now)
				due = kind
			} else {
				a.again(st, kind, now)
			}
		}
		changed = true
	}
	switch due {
	case kindUsage:
		st.UsageDone, changed = true, true
		a.sealUsage(st, key, now)
	case kindWrong:
		st.WrongDone, changed = true, true
		a.sealTakes(st, key, TakeWrong, batchesPerDay, now)
	case kindBatch:
		st.BatchDone, st.EarlyAt, changed = true, time.Time{}, true
		a.sealTakes(st, key, TakeMiss, batchesPerDay, now)
	}
	switch {
	case st.EarlyAt.IsZero():
		if due == "" && st.Sealed < batchesPerDay && st.room() && a.early() {
			st.EarlyAt, changed = early(), true
		}
	case now.Before(st.EarlyAt):
	case due != "" || now.Sub(st.EarlyAt) > missedBy*time.Minute:
		// Another kind is sealed in this pass, or the time passed while
		// the agent did not run: a delay is drawn again.
		st.EarlyAt, changed = early(), true
	default:
		st.EarlyAt, changed = time.Time{}, true
		a.sealTakes(st, key, TakeMiss, batchesPerDay, now)
	}
	return changed
}

// names is how a message names the product and what is in force.
func (a *Agent) names() (product, rules string) {
	return build.Stamp(), batch.PackName(a.st.Rules.Sequence)
}

// early reports whether the misses that wait should not wait for the day's
// time: one of them is a proven miss, or they would fill a batch.
func (a *Agent) early() bool {
	ms := a.missStore()
	found, changed := ms.waiting(TakeMiss, a.sendingState().RuleSealed < batch.RuleBatches)
	if changed {
		a.saveMisses()
	}
	fit := batch.FitIn(batch.Room(a.names()))
	for _, c := range found {
		if c.rec.Tier == frontdoor.TierProven {
			return true
		}
		if !fit.Add(c.rec) {
			return true
		}
	}
	return false
}

// sealTakes takes records of one class, a batch at a time, seals each and
// puts it in the spool, up to most batches and while the day and the spool
// have room. It returns how many batches reached the spool.
//
// The order is what keeps a record from being lost or sent twice: the take
// is on disk before it is sealed; the sealed batch is on disk, with the id
// of its take, before the take is confirmed; and a take whose id the spool
// already has is confirmed and not sealed again.
func (a *Agent) sealTakes(st *sendingState, key tseal.Key, class string, most int, now time.Time) (n int) {
	product, rules := a.names()
	kind := kindBatch
	if class == TakeWrong {
		kind = kindWrong
	}
	for n < most {
		pending := a.missStore().pendingTake(class)
		if pending != nil && st.took(pending.ID) {
			a.ConfirmTake(pending.ID)
			continue
		}
		if st.Sealed >= batchesPerDay || !st.room() {
			return n
		}
		// The day's records of the rules have batch.RuleBatches of the
		// day's batches: after those, a take holds misses only and the
		// records that are left wait for the next day.
		t := a.takeMisses(now, class, batch.Room(product, rules), st.RuleSealed < batch.RuleBatches)
		if t == nil {
			return n
		}
		b := &batch.Batch{Product: product, Pack: rules, Records: t.Records, Names: a.published()}
		plain, err := b.Encode(shape.Product())
		var sealed []byte
		if err == nil {
			sealed, err = tseal.Seal(key.Public, key.Number, plain)
		}
		if err != nil {
			// Not a batch that can be made: its records are dropped and
			// counted, or the same take would come back for ever.
			a.logf("telemetry: a batch could not be made and its %d records were dropped: %v", len(t.Records), err)
			a.missStore().Dropped += uint64(len(t.Records))
			a.ConfirmTake(t.ID)
			continue
		}
		st.Next++
		st.Spool = append(st.Spool, &spooled{ID: st.Next, Kind: kind, Take: t.ID, At: now, Day: missDate(now), Data: sealed})
		if st.Takes = append(st.Takes, t.ID); len(st.Takes) > takesKept {
			st.Takes = st.Takes[len(st.Takes)-takesKept:]
		}
		st.Sealed++
		for _, r := range t.Records {
			if r.Kind == batch.KindHits {
				st.RuleSealed++
				break
			}
		}
		if a.saveSending() != nil {
			// Not on disk: the take stays unconfirmed and this pass ends.
			// The next one finds its id here and does not seal it again.
			return n
		}
		a.ConfirmTake(t.ID)
		n++
		class, _ := wire.TelemetryClass(len(sealed))
		a.logf("telemetry: a batch of %d records was sealed (%s) and waits to be posted", len(t.Records), class)
	}
	return n
}

// serverKind is the kind of web server behind the front doors, from what
// the configuration states: the kind of the server configuration files of
// the sites. With none stated, or with more than one kind, it is "other".
func (a *Agent) serverKind() string {
	found := map[string]bool{}
	for _, site := range a.cfg.Sites {
		for _, c := range site.Configs {
			switch posture.ConfigKind(c.Kind) {
			case posture.ConfigNginx:
				found["nginx"] = true
			case posture.ConfigApache:
				found["apache"] = true
			case posture.ConfigIIS:
				found["iis"] = true
			case posture.ConfigTomcatServer, posture.ConfigTomcatWeb, posture.ConfigTomcatUsers:
				found["tomcat"] = true
			}
		}
	}
	if len(found) != 1 {
		return "other"
	}
	for kind := range found {
		return kind
	}
	return "other"
}

// firstSeen is the earliest day the agent's own state shows it ran on this
// host: the day sending.json was first written, or the day the oldest case
// the book still holds was opened. The product may have been installed
// before that day and nothing here says when, so the age of the usage
// record is counted from it: a range is claimed only as far as the state
// shows, and "more" only by a host whose state goes back 90 days.
func (a *Agent) firstSeen(st *sendingState) string {
	first := st.FirstRun
	for _, c := range a.book.List() {
		if day := missDate(c.OpenedAt); !c.OpenedAt.IsZero() && (first == "" || day < first) {
			first = day
		}
	}
	return first
}

// ageBucket is how long ago first was, as the usage record says it.
func ageBucket(first string, now time.Time) string {
	day, err := time.Parse("2006-01-02", first)
	if err != nil {
		return "7"
	}
	switch days := int(now.UTC().Sub(day).Hours() / 24); {
	case days < 7:
		return "7"
	case days < 30:
		return "30"
	case days < 90:
		return "90"
	}
	return "more"
}

// usage is the day's usage record.
func (a *Agent) usage(st *sendingState, now time.Time) *batch.Usage {
	return &batch.Usage{OS: a.env.GOOS, Product: build.Stamp(), Rules: batch.UsageRules(a.st.Rules.Sequence), Server: a.serverKind(), Age: ageBucket(a.firstSeen(st), now)}
}

// sealUsage seals the day's usage record into the spool. It is its own
// message and is not counted with the batches.
func (a *Agent) sealUsage(st *sendingState, key tseal.Key, now time.Time) {
	if !st.room() {
		return
	}
	plain, err := a.usage(st, now).Encode()
	var sealed []byte
	if err == nil {
		sealed, err = tseal.Seal(key.Public, key.Number, plain)
	}
	if err != nil {
		// An operating system the record has no word for, or a key that
		// seals nothing: no usage record today.
		return
	}
	st.Next++
	st.Spool = append(st.Spool, &spooled{ID: st.Next, Kind: kindUsage, At: now, Day: missDate(now), Data: sealed})
}

// hand gives the notifier the next message that may leave now: the oldest
// one that is not waiting for its next try. One message is with the
// notifier at a time, and a message is not handed over in the minute, or
// the minute after, one of another kind was. It reports whether the state
// changed.
func (a *Agent) hand(st *sendingState, now time.Time) bool {
	if a.link == nil || !a.greeted || a.sendFlight != 0 {
		return false
	}
	minute := now.Unix() / 60
	for _, e := range st.Spool {
		if now.Before(e.Next) {
			continue
		}
		if e.Kind != kindUsage && st.Posted >= batchesPerDay {
			continue
		}
		clear := true
		for kind, at := range st.Handed {
			if kind != e.Kind && minute-at <= 1 && minute >= at {
				clear = false
			}
		}
		if !clear {
			continue
		}
		line, err := wire.EncodeTelemetry(e.ID, e.Data)
		if err != nil {
			continue
		}
		if _, err := a.link.Write(line); err != nil {
			return false
		}
		if st.Handed == nil {
			st.Handed = map[string]int64{}
		}
		st.Handed[e.Kind] = minute
		a.sendFlight, a.sendFlightAt = e.ID, now
		return true
	}
	return false
}

// handleTelemetrySent takes the notifier's word on a message.
func (a *Agent) handleTelemetrySent(m wire.TelemetryResult, now time.Time) {
	if !a.sendResult(m.ID, m.Result, now) {
		a.Dropped++
	}
}

// sendResult applies what became of the spooled message with that id. It
// reports false when the spool has no such message.
func (a *Agent) sendResult(id uint64, result string, now time.Time) bool {
	st := a.sendingState()
	if a.sendFlight == id {
		a.sendFlight = 0
	}
	for i, e := range st.Spool {
		if e.ID != id {
			continue
		}
		class, _ := wire.TelemetryClass(len(e.Data))
		switch result {
		case wire.TelemetrySent:
			st.Spool = append(st.Spool[:i], st.Spool[i+1:]...)
			st.LastSent = missDate(now)
			if e.Kind != kindUsage {
				st.Posted++
			}
			a.logf("telemetry: a sealed message (%s) was posted; %d wait", class, len(st.Spool))
		case wire.TelemetryDropped:
			st.Spool = append(st.Spool[:i], st.Spool[i+1:]...)
			a.logf("telemetry: a sealed message (%s) was refused where it is posted and was dropped", class)
		default:
			e.Tries++
			wait := sendRetry << min(e.Tries-1, 10)
			if wait > sendRetryMax || wait <= 0 {
				wait = sendRetryMax
			}
			// A quarter more at most, so hosts do not come back together.
			e.Next = now.Add(wait + time.Duration(a.randN(int64(wait/4)+1)))
		}
		a.saveSending()
		return true
	}
	return false
}

// levelInForce returns the value of a host setting in force in dir, as
// "agent settings" would print it: the host's value when there is one and
// the pack allows it, the pack's otherwise, the default with neither.
func levelInForce(dir, name string) uint64 {
	s, _ := hostSetting(name)
	value := s.Default
	var p *pack.Pack
	var host HostRecord
	if _, err := readJSON(filepath.Join(dir, FileHost), &host); err == nil && host.Host != "" {
		if store, err := openStore(dir, host.Host, cases.NewBook()); err == nil {
			p = store.Current()
		}
	}
	if p != nil {
		if v, ok := p.Site.Thresholds[name]; ok {
			value = v
		}
	}
	if values, _, err := ReadHostSettings(dir); err == nil && hostSettingsAllowed(p) {
		if v, ok := values[name]; ok {
			value = v
		}
	}
	if name == ThresholdTelemetry && p == nil {
		// With no pack the agent records nothing and sends nothing.
		return frontdoor.TelemetryOff
	}
	return min(max(value, s.Min), s.Max)
}

// printSending writes the lines of "agent status" about telemetry: the
// level in force, whether the host has a key, when the first message may
// leave, the day of the last one the intake took, and how many wait.
func printSending(dir string, w io.Writer, now time.Time) {
	level := levelInForce(dir, ThresholdTelemetry)
	what := map[uint64]string{
		0: "nothing is recorded and nothing is sent",
		1: "shapes are kept on this host; nothing is sent",
		2: "shapes and a daily usage record are sent, sealed",
	}[level]
	fmt.Fprintf(w, "telemetry: %d (%s)\n", level, what)
	_, err := tseal.ReadKeyFile(filepath.Join(dir, FileTelemetryKey))
	switch {
	case err == nil:
		fmt.Fprintf(w, "telemetry key: present\n")
	case errors.Is(err, os.ErrNotExist):
		fmt.Fprintf(w, "telemetry key: none (%s is not there): nothing is sent\n", FileTelemetryKey)
	default:
		fmt.Fprintf(w, "telemetry key: %s cannot be used: nothing is sent\n", FileTelemetryKey)
	}
	st, _ := loadSending(dir)
	_, keyErr := tseal.ReadKeyFile(filepath.Join(dir, FileTelemetryKey))
	if level == frontdoor.TelemetrySend {
		switch {
		case keyErr != nil:
			fmt.Fprintf(w, "telemetry first send: none without a key; when one is there, not in the 24 hours after it\n")
		case st.Since.IsZero():
			fmt.Fprintf(w, "telemetry first send: on the first day (UTC) that begins 24 hours after the running agent reads the setting\n")
		case missDate(now) < firstSendDay(st.Since):
			fmt.Fprintf(w, "telemetry first send: on %s (UTC), at a time drawn for the day; no miss and no count recorded before %s is sent (a refusal marked as wrong with \"agent report -wrong\" is sent as marked)\n", firstSendDay(st.Since), missDate(st.Since.AddDate(0, 0, 1)))
		default:
			fmt.Fprintf(w, "telemetry first send: the 24 hours have passed\n")
		}
	}
	fmt.Fprintf(w, "telemetry last sent: %s\n", strings.TrimSpace(orNever(st.LastSent)))
	fmt.Fprintf(w, "telemetry messages waiting: %d\n", len(st.Spool))
	if ms, err := loadMisses(dir); err == nil && ms.Dropped > 0 {
		fmt.Fprintf(w, "telemetry records dropped: %d\n", ms.Dropped)
	}
	if level == frontdoor.TelemetrySend {
		fmt.Fprintf(w, "telemetry off: %s\n", telemetryOffWords(dir, pinnedIn(dir)))
	}
}

// pinnedIn reports whether the pack in force in dir pins the host settings.
func pinnedIn(dir string) bool {
	var host HostRecord
	if _, err := readJSON(filepath.Join(dir, FileHost), &host); err == nil && host.Host != "" {
		if store, err := openStore(dir, host.Host, cases.NewBook()); err == nil {
			return !hostSettingsAllowed(store.Current())
		}
	}
	return false
}

func orNever(day string) string {
	if day == "" {
		return "never"
	}
	return day
}

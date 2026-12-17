package agent

import (
	"context"
	"crypto/rand"
	"encoding/binary"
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
// There are three kinds of message, and no two of them leave in the same
// minute:
//
//   - a batch of misses (and the counts of patterns on probation), once a
//     day at a time drawn for the day, and sooner, after a drawn delay of 5
//     to 60 minutes, when the records waiting would fill a batch or one of
//     them is a proven miss;
//   - a batch of the refusals the operator marked as wrong, once a day at a
//     time of its own, never with a record of another kind;
//   - the usage record, once a day at a time of its own.
//
// At most 12 batches are sealed and at most 12 are posted in a day; what
// does not fit waits, the most counted first. Nothing is taken and nothing
// is handed over in the first 24 hours after the setting first read 2. A
// message the intake did not take is handed over again later, with a longer
// wait each time, and is dropped when it is 3 days old. Every time and every
// delay is drawn with crypto/rand.
const (
	// FileTelemetryKey is the public key messages are sealed to, in the
	// agent's directory. A host without it sends nothing.
	FileTelemetryKey = tseal.KeyFileName
	// FileSending holds the schedule and the spool of sealed messages.
	FileSending = "sending.json"

	// sendGrace is how long after the setting first read 2 nothing is sent.
	sendGrace = 24 * time.Hour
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
	// Since is when the setting in force first read 2, and stayed 2 since.
	Since time.Time `json:"since,omitzero"`
	// Day is the day the times below were drawn for: the minute of the day
	// each kind of message is due, and whether it was dealt with.
	Day       string `json:"day,omitempty"`
	BatchAt   int    `json:"batch_at"`
	WrongAt   int    `json:"wrong_at"`
	UsageAt   int    `json:"usage_at"`
	BatchDone bool   `json:"batch_done,omitempty"`
	WrongDone bool   `json:"wrong_done,omitempty"`
	UsageDone bool   `json:"usage_done,omitempty"`
	// Sealed and Posted count the day's batches.
	Sealed int `json:"sealed,omitempty"`
	Posted int `json:"posted,omitempty"`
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
		a.logf("telemetry: %s not written: %v", FileSending, err)
	}
	return err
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
	st.Sealed, st.Posted = 0, 0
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

// pollSending is the agent's pass over the sending of section 6.11.
func (a *Agent) pollSending(ctx context.Context, now time.Time) {
	st := a.sendingState()
	changed := false
	if st.FirstRun == "" {
		st.FirstRun, changed = missDate(now), true
	}
	if a.telemetry() != frontdoor.TelemetrySend {
		// Not 2: nothing waits to be sent, and the 24 hours start again
		// the next time it reads 2.
		if !st.Since.IsZero() || len(st.Spool) > 0 || !st.EarlyAt.IsZero() {
			if n := len(st.Spool); n > 0 {
				a.logf("telemetry: the setting is no longer 2: %d sealed messages that waited were dropped", n)
			}
			st.Since, st.Spool, st.EarlyAt, st.Takes = time.Time{}, nil, time.Time{}, nil
			a.sendFlight = 0
			if ms := a.missStore(); len(ms.Takes) > 0 {
				ms.Takes = nil
				a.saveMisses()
			}
			changed = true
		}
		if changed {
			a.saveSending()
		}
		return
	}
	if st.Since.IsZero() || now.Before(st.Since) {
		st.Since, changed = now, true
		a.logf("telemetry: the setting reads 2; nothing is sent before %s", now.Add(sendGrace).UTC().Format("2006-01-02 15:04 UTC"))
	}
	if st.Day != missDate(now) {
		a.plan(st, now)
		changed = true
	}
	// Messages that waited 3 days leave, and so does a usage record of
	// another day: it says the host was there on its day and no other.
	kept, old := st.Spool[:0], 0
	for _, e := range st.Spool {
		if now.Sub(e.At) >= spoolKept || e.Kind == kindUsage && e.Day != st.Day {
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
	key, ok := a.telemetryKey()
	if !ok || now.Sub(st.Since) < sendGrace {
		if changed {
			a.saveSending()
		}
		return
	}
	if a.sendFlight != 0 && (now.Sub(a.sendFlightAt) >= sendWait || now.Before(a.sendFlightAt)) {
		// The notifier did not answer: as if it had said "later".
		a.sendResult(a.sendFlight, wire.TelemetryLater, now)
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

// sealDue builds and seals the messages that are due and puts them in the
// spool. It reports whether the state changed.
func (a *Agent) sealDue(st *sendingState, key tseal.Key, now time.Time) (changed bool) {
	// A take that was not confirmed (the agent stopped after it) is dealt
	// with first: its time had come. One whose batch is already in the
	// spool is confirmed; one that is not is sealed now, and nothing new
	// is taken with it.
	if ms := a.missStore(); len(ms.Takes) > 0 {
		for _, class := range []string{TakeMiss, TakeWrong} {
			switch t := ms.pendingTake(class); {
			case t == nil:
			case st.took(t.ID):
				a.ConfirmTake(t.ID)
			case a.sealTakes(st, key, class, 1, now) > 0:
				changed = true
			}
		}
	}
	minute := minuteOfDay(now)
	if !st.UsageDone && minute >= st.UsageAt {
		st.UsageDone, changed = true, true
		a.sealUsage(st, key, now)
	}
	if !st.WrongDone && minute >= st.WrongAt {
		st.WrongDone, changed = true, true
		a.sealTakes(st, key, TakeWrong, batchesPerDay, now)
	}
	switch {
	case !st.BatchDone && minute >= st.BatchAt:
		st.BatchDone, st.EarlyAt, changed = true, time.Time{}, true
		a.sealTakes(st, key, TakeMiss, batchesPerDay, now)
	case !st.EarlyAt.IsZero() && !now.Before(st.EarlyAt):
		st.EarlyAt, changed = time.Time{}, true
		a.sealTakes(st, key, TakeMiss, batchesPerDay, now)
	case st.EarlyAt.IsZero() && st.Sealed < batchesPerDay && st.room() && a.early():
		st.EarlyAt, changed = now.Add(earlyMin+time.Duration(a.randN(int64(earlyMax-earlyMin)+1))), true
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
	found, changed := ms.waiting(TakeMiss)
	if changed {
		a.saveMisses()
	}
	room := batch.Room(a.names())
	for _, c := range found {
		if c.rec.Tier == frontdoor.TierProven {
			return true
		}
		if room -= c.rec.Size() + 1; room < 0 {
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
		t := a.TakeMisses(now, class, batch.Room(product, rules))
		if t == nil {
			return n
		}
		b := &batch.Batch{Product: product, Pack: rules, Records: t.Records}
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
	product, rules := a.names()
	return &batch.Usage{OS: a.env.GOOS, Product: product, Pack: rules, Server: a.serverKind(), Age: ageBucket(st.FirstRun, now)}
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

// TelemetryNotice is what an installer prints when the level in force is 2.
const TelemetryNotice = `telemetry is on (level 2). Once a day this host sends the project, sealed:
  - the shapes of request values that passed after their source was refused
    (punctuation and public words only: no request, no path, no address,
    no name, nothing that says which host it is), and
  - a usage record of five words (operating system, version, rules update,
    kind of web server, age of the install as one of four ranges).
Nothing is sent in the first 24 hours. "agent misses -dir DIR" prints what
would be sent. To keep the shapes on this host only: agent settings -dir DIR
telemetry 1. To turn it off: agent settings -dir DIR telemetry 0.`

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
	if level == frontdoor.TelemetrySend {
		switch first := st.Since.Add(sendGrace); {
		case st.Since.IsZero():
			fmt.Fprintf(w, "telemetry first send: not before 24 hours after the running agent reads the setting\n")
		case now.Before(first):
			fmt.Fprintf(w, "telemetry first send: not before %s\n", first.UTC().Format("2006-01-02 15:04 UTC"))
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
		fmt.Fprintf(w, "telemetry off: agent settings -dir DIR telemetry 0 (1 keeps the shapes on this host)\n")
	}
}

func orNever(day string) string {
	if day == "" {
		return "never"
	}
	return day
}

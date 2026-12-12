package cases

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// AttributionWindow is the default time a watching case waits for its second
// signal (SPEC.md section 16).
const AttributionWindow = 10 * time.Second

// maxHistory bounds the steps kept per case. Only needs_help can loop, and
// only by an operator, so this is a guard and not a working limit.
const maxHistory = 32

var (
	ErrUnknownCase   = errors.New("case: unknown case id")
	ErrNotAllowed    = errors.New("case: transition is not in the table")
	ErrBadSpec       = errors.New("case: invalid case")
	ErrWindowRunning = errors.New("case: attribution window has not passed")
	// ErrFull is returned when the book holds its limit of cases.
	ErrFull = errors.New("case: the book is full")
)

// Step is one recorded transition.
type Step struct {
	From  State
	To    State
	Cause Cause
	At    time.Time
}

// Case is one case. Fields are typed values chosen by the agent. Evidence
// text is not stored here and never drives a transition.
type Case struct {
	ID        uint64
	Key       string
	Rule      string
	Unit      string
	Action    Action
	State     State
	Reason    string
	OpenedAt  time.Time
	UpdatedAt time.Time
	History   []Step
}

// Spec describes a case to open.
type Spec struct {
	// Key identifies a condition that must open at most one case, such as
	// "the pack in force has expired". Empty for ordinary cases.
	Key    string
	Rule   string
	Unit   string
	Action Action
	State  State
	Reason string
}

// Book holds cases and applies the transition table. It is safe for
// concurrent use.
type Book struct {
	mu     sync.Mutex
	next   uint64
	cases  map[uint64]*Case
	byKey  map[string]uint64
	window time.Duration
	// limit is the number of cases the book holds at most. Zero is no limit.
	limit int
}

// NewBook returns an empty book with the default attribution window.
func NewBook() *Book {
	return &Book{cases: map[uint64]*Case{}, byKey: map[string]uint64{}, window: AttributionWindow}
}

// SetAttributionWindow sets the window from the site part of the pack.
func (b *Book) SetAttributionWindow(d time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d > 0 {
		b.window = d
	}
}

// SetLimit sets the number of cases the book holds at most. At the limit Open
// and OpenOnce return ErrFull until a case is forgotten or closes. Zero is no
// limit. Restore is not bound by it: what a saved book held is loaded.
func (b *Book) SetLimit(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.limit = max(n, 0)
}

// Len returns the number of cases in the book.
func (b *Book) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.cases)
}

// Next returns the highest case id handed out so far. It is what a saved
// book records so that no id is handed out twice.
func (b *Book) Next() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.next
}

// SetNext raises the highest id handed out to n. It never lowers it.
func (b *Book) SetNext(n uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.next = max(b.next, n)
}

func (b *Book) full() bool { return b.limit > 0 && len(b.cases) >= b.limit }

func checkSpec(s Spec) error {
	if s.Rule == "" {
		return fmt.Errorf("%w: rule is empty", ErrBadSpec)
	}
	if !initial(s.State) {
		return fmt.Errorf("%w: a case cannot start in state %q", ErrBadSpec, s.State)
	}
	if !Usable(s.Action) {
		return fmt.Errorf("%w: action %q is not a catalog action in this build", ErrBadSpec, s.Action)
	}
	if s.State == Containing && s.Action == AlertOnly {
		return fmt.Errorf("%w: alert_only has no action in flight", ErrBadSpec)
	}
	return nil
}

// Open records a new case.
func (b *Book) Open(s Spec, now time.Time) (Case, error) {
	if err := checkSpec(s); err != nil {
		return Case{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.Key != "" {
		if _, dup := b.byKey[s.Key]; dup {
			return Case{}, fmt.Errorf("%w: key %q already has a case", ErrBadSpec, s.Key)
		}
	}
	if b.full() {
		return Case{}, ErrFull
	}
	return b.open(s, now), nil
}

// Restore records a case a saved book held, under the id it had. The id must
// not be in the book. Ids above it are handed out afterwards; ids below it
// that the saved book did not hold are not replayed and not handed out again
// once SetNext has been given the saved highest id.
func (b *Book) Restore(id uint64, s Spec, now time.Time) (Case, error) {
	if err := checkSpec(s); err != nil {
		return Case{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if id == 0 {
		return Case{}, fmt.Errorf("%w: case id is zero", ErrBadSpec)
	}
	if _, dup := b.cases[id]; dup {
		return Case{}, fmt.Errorf("%w: case id %d is repeated", ErrBadSpec, id)
	}
	if s.Key != "" {
		if _, dup := b.byKey[s.Key]; dup {
			return Case{}, fmt.Errorf("%w: key %q already has a case", ErrBadSpec, s.Key)
		}
	}
	c := &Case{
		ID: id, Key: s.Key, Rule: s.Rule, Unit: s.Unit, Action: s.Action,
		State: s.State, Reason: s.Reason, OpenedAt: now, UpdatedAt: now,
	}
	b.cases[id] = c
	if s.Key != "" {
		b.byKey[s.Key] = id
	}
	b.next = max(b.next, id)
	return c.clone(), nil
}

// OpenOnce opens a case for a keyed condition unless the book already holds
// one for that key, in any state. It returns the case and whether it was
// created by this call. This is how "opens one needs_help case" is kept true
// when the same check runs again.
func (b *Book) OpenOnce(s Spec, now time.Time) (Case, bool, error) {
	if s.Key == "" {
		return Case{}, false, fmt.Errorf("%w: OpenOnce needs a key", ErrBadSpec)
	}
	if err := checkSpec(s); err != nil {
		return Case{}, false, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if id, ok := b.byKey[s.Key]; ok {
		return b.cases[id].clone(), false, nil
	}
	if b.full() {
		return Case{}, false, ErrFull
	}
	return b.open(s, now), true, nil
}

func (b *Book) open(s Spec, now time.Time) Case {
	b.next++
	c := &Case{
		ID: b.next, Key: s.Key, Rule: s.Rule, Unit: s.Unit, Action: s.Action,
		State: s.State, Reason: s.Reason, OpenedAt: now, UpdatedAt: now,
	}
	b.cases[c.ID] = c
	if s.Key != "" {
		b.byKey[s.Key] = c.ID
	}
	return c.clone()
}

// Move applies one transition. It fails, and changes nothing, unless the row
// (current state, to, cause) is in the table and fits the case's action.
func (b *Book) Move(id uint64, to State, cause Cause, now time.Time) (Case, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.cases[id]
	if !ok {
		return Case{}, ErrUnknownCase
	}
	if !Allowed(c.State, to, cause) {
		return Case{}, fmt.Errorf("%w: %s -> %s on %s", ErrNotAllowed, c.State, to, cause)
	}
	entry, _ := Lookup(c.Action)
	switch {
	case to == Containing && !entry.Acts:
		return Case{}, fmt.Errorf("%w: %s has no action to put in flight", ErrNotAllowed, c.Action)
	case to == Held && c.Action != HoldService:
		return Case{}, fmt.Errorf("%w: only hold_service leads to held", ErrNotAllowed)
	case c.State == Containing && to == Contained && c.Action == HoldService:
		return Case{}, fmt.Errorf("%w: hold_service leads to held, not contained", ErrNotAllowed)
	case cause == CauseTimedActionEnded && !entry.Timed:
		return Case{}, fmt.Errorf("%w: %s is not a timed action", ErrNotAllowed, c.Action)
	}
	c.History = append(c.History, Step{From: c.State, To: to, Cause: cause, At: now})
	if len(c.History) > maxHistory {
		c.History = c.History[len(c.History)-maxHistory:]
	}
	c.State = to
	c.UpdatedAt = now
	return c.clone(), nil
}

// CloseSilently drops a watching case whose second signal did not arrive
// inside the attribution window. No alert is raised and no state is reached.
// It refuses any other state: needs_help and patching never end on a clock.
func (b *Book) CloseSilently(id uint64, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.cases[id]
	if !ok {
		return ErrUnknownCase
	}
	if c.State != Watching {
		return fmt.Errorf("%w: only a watching case closes silently, this one is %s", ErrNotAllowed, c.State)
	}
	if now.Sub(c.OpenedAt) < b.window {
		return ErrWindowRunning
	}
	delete(b.cases, id)
	if c.Key != "" {
		delete(b.byKey, c.Key)
	}
	return nil
}

// Finished reports whether nothing of a case is in flight or waiting: it is
// resolved, or it is the contained record of a request the front door
// refused (reject), which leaves nothing in force on the host. Only a
// finished case may be forgotten.
func Finished(c Case) bool {
	return c.State == Resolved || c.State == Contained && c.Action == Reject
}

// Forget removes a finished case from the book. Its id is not handed out
// again, and its key is free for a later case of the same condition. It
// refuses every other case: an open, held, needs_help or patching case, and a
// contained case whose action is still in force, never leaves on a clock.
func (b *Book) Forget(id uint64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.cases[id]
	if !ok {
		return ErrUnknownCase
	}
	if !Finished(*c) {
		return fmt.Errorf("%w: a %s %s case is not forgotten", ErrNotAllowed, c.State, c.Action)
	}
	delete(b.cases, id)
	if c.Key != "" {
		delete(b.byKey, c.Key)
	}
	return nil
}

// Get returns a copy of one case.
func (b *Book) Get(id uint64) (Case, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.cases[id]
	if !ok {
		return Case{}, false
	}
	return c.clone(), true
}

// ByKey returns a copy of the case opened for a keyed condition.
func (b *Book) ByKey(key string) (Case, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	id, ok := b.byKey[key]
	if !ok {
		return Case{}, false
	}
	return b.cases[id].clone(), true
}

// List returns copies of all cases ordered by id.
func (b *Book) List() []Case {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Case, 0, len(b.cases))
	for _, c := range b.cases {
		out = append(out, c.clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (c *Case) clone() Case {
	out := *c
	out.History = append([]Step(nil), c.History...)
	return out
}

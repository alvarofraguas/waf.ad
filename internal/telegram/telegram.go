// Package telegram checks operator decision buttons (SPEC.md section 13).
//
// A decision reaches a case one way only: a Telegram callback_query whose
// data is a one-time id this registry issued, tapped by a user id on the
// allowlist. The id maps to the case and to the exact pending action, both
// fixed when the button was issued. Nothing in an update can name an action,
// a case, or a command. Typed messages are ignored, whatever they say.
//
// This package holds no bot token and opens no connection. It parses the
// bytes of a getUpdates reply and builds the body of a sendMessage call; the
// center does the transport.
package telegram

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	cases "web-edge-agent/internal/case"
)

// MaxIDBytes is the most a button id may occupy. It is also Telegram's own
// limit on callback_data.
const MaxIDBytes = 64

// idRandomBytes of randomness per id; 32 bytes once encoded.
const idRandomBytes = 24

// maxPending bounds the buttons waiting for a tap. When it is reached, a new
// button takes the place of the oldest one (Issue).
const maxPending = 4096

// MaxField bounds one text field of a message, and MaxItemBytes the item a
// button names. They are the bounds of the local protocol (internal/agent/
// wire), so a notice the agent may send can always be composed (S-44).
const (
	MaxField     = 253
	MaxItemBytes = MaxField
)

const (
	// recentUpdates is how many update ids are remembered to refuse a
	// replayed update. Ids are not ordered: Telegram picks the next one at
	// random after a week with none (S-41).
	recentUpdates = 1024
	// updatesKept is how long Telegram keeps an update that was not
	// fetched. After that long with no update handled, every update this
	// registry saw is gone from Telegram, and getUpdates asks from the
	// earliest one Telegram still holds instead of from an id that may be
	// above the next, random one.
	updatesKept = 24 * time.Hour
)

// Kind is a decision a button can carry. The list is closed: it is the
// sentence in section 13, one constant per clause.
type Kind string

const (
	Acknowledge       Kind = "acknowledge"
	RemoveRejectAuth  Kind = "remove_reject_auth"
	ApproveInstall    Kind = "approve_install"
	ApproveRestart    Kind = "approve_restart"
	AcceptSigningKey  Kind = "accept_signing_key"
	RetireSigningKey  Kind = "retire_signing_key"
	RemovePersistence Kind = "remove_persistence"
	ReturnHost        Kind = "return_host"
	// The undo of an action the agent ran by itself: lift a block_ip, put a
	// quarantined file back, start a held unit.
	RemoveBlockIP Kind = "remove_block_ip"
	RestoreFile   Kind = "restore_file"
	ReleaseHold   Kind = "release_hold"
	// Posture plans and code fixes (SPEC.md sections 11.1 and 12): apply
	// the plan or the diff the case already holds, put it back, drop a
	// drafted diff, or move aside a file that was refused for a fix.
	ApplyPlan      Kind = "apply_plan"
	UndoPlan       Kind = "undo_plan"
	ApplyFix       Kind = "apply_fix"
	DiscardFix     Kind = "discard_fix"
	UndoFix        Kind = "undo_fix"
	QuarantineFile Kind = "quarantine_file"
	UndoInstall    Kind = "undo_install"
	// RebootHost restarts the host to finish the security updates a case
	// names (SPEC.md section 11).
	RebootHost Kind = "reboot_host"
	// PreapproveReboot sets the host setting that lets the host restart by
	// itself to finish security updates, from this case on.
	PreapproveReboot Kind = "preapprove_reboot"
	// RefusedWrongly marks the refusal a case stands for as wrong: the
	// shape the host kept of the refused value joins the host's telemetry
	// records (SPEC.md section 6.11). It changes nothing on the host.
	RefusedWrongly Kind = "refused_wrongly"
)

type kindInfo struct {
	label     string // fixed button text
	needsItem bool   // the action names one thing, fixed at issue time
}

var kinds = map[Kind]kindInfo{
	Acknowledge:       {"Acknowledge", false},
	RemoveRejectAuth:  {"Remove reject_auth", false},
	ApproveInstall:    {"Approve install", true},
	ApproveRestart:    {"Approve restart", false},
	AcceptSigningKey:  {"Accept signing key", true},
	RetireSigningKey:  {"Retire signing key", true},
	RemovePersistence: {"Remove persistence item", true},
	ReturnHost:        {"Return host to front door", false},
	RemoveBlockIP:     {"Remove block_ip", false},
	RestoreFile:       {"Restore file", false},
	ReleaseHold:       {"Release hold", false},
	ApplyPlan:         {"Apply", false},
	UndoPlan:          {"Undo", false},
	ApplyFix:          {"Apply fix", false},
	DiscardFix:        {"Discard fix", false},
	UndoFix:           {"Undo fix", false},
	QuarantineFile:    {"Quarantine file", false},
	UndoInstall:       {"Undo install", false},
	RebootHost:        {"Restart host", false},
	PreapproveReboot:  {"Restart by itself from now on", false},
	RefusedWrongly:    {"Refused wrongly", false},
}

// Kinds returns every decision kind in spec order.
func Kinds() []Kind {
	return []Kind{Acknowledge, RemoveRejectAuth, ApproveInstall, ApproveRestart,
		AcceptSigningKey, RetireSigningKey, RemovePersistence, ReturnHost,
		RemoveBlockIP, RestoreFile, ReleaseHold,
		ApplyPlan, UndoPlan, ApplyFix, DiscardFix, UndoFix, QuarantineFile, UndoInstall, RebootHost, PreapproveReboot, RefusedWrongly}
}

// Pending is the exact action a button stands for. Every field is chosen by
// the center when the button is issued.
type Pending struct {
	Host   string
	CaseID uint64
	Kind   Kind
	// Item is the one thing the action names: the package, the signing key
	// fingerprint, or the persistence item. Empty for kinds that name none.
	Item string
}

// Decision is a pending action an allowlisted operator tapped.
type Decision struct {
	Pending
	UserID int64
	At     time.Time
}

// Reason says why an update produced no decision.
type Reason string

const (
	ReasonNone        Reason = ""
	ReasonReplayed    Reason = "replayed_update"
	ReasonNotAButton  Reason = "not_a_button"
	ReasonUserNotList Reason = "user_not_on_allowlist"
	ReasonWrongChat   Reason = "wrong_chat"
	ReasonUnknownID   Reason = "unknown_or_used_id"
)

// Outcome is the result of one update.
type Outcome struct {
	UpdateID int64
	// CallbackID is Telegram's id for the tap, so the center can answer it.
	// Empty when the update was not a button.
	CallbackID string
	// Decision is non-nil only for an accepted tap.
	Decision *Decision
	// Button is the one-time id that was spent for the decision. The center
	// gives it to Restore when the decision could not be handed on. Empty
	// when there is no decision.
	Button  string
	Ignored Reason
}

var (
	ErrBadPending  = errors.New("telegram: invalid pending action")
	ErrNoAllowlist = errors.New("telegram: the operator allowlist is empty")
	ErrNotCaseMove = errors.New("telegram: this decision is not a case transition")
)

// Config sets who may decide.
type Config struct {
	// Allow is the list of Telegram user ids whose taps count.
	Allow []int64
	// ChatID, when not zero, is the only chat a tap may come from.
	ChatID int64
	// Rand is the source of button ids. Nil means crypto/rand. Tests set
	// it so that recorded updates carry ids the registry issued.
	Rand io.Reader
}

// Registry issues one-time button ids and checks taps against them. It is
// safe for concurrent use.
type Registry struct {
	mu      sync.Mutex
	allow   map[int64]bool
	chat    int64
	rand    io.Reader
	pending map[string]issued
	// issues counts the buttons issued; it orders them by age.
	issues uint64
	// seen is true once an update was handled; last is the id of the last
	// one and lastAt when it was handled. recent holds the ids of the last
	// recentUpdates updates, oldest first in order, to refuse a replay.
	seen   bool
	last   int64
	lastAt time.Time
	recent map[int64]bool
	order  []int64
}

// issued is a pending action and when its button was issued, as a count.
type issued struct {
	Pending
	seq uint64
}

// New returns a registry. An empty allowlist is refused: a registry nobody
// can tap is a configuration error, not a quiet state.
func New(cfg Config) (*Registry, error) {
	if len(cfg.Allow) == 0 {
		return nil, ErrNoAllowlist
	}
	r := &Registry{allow: map[int64]bool{}, chat: cfg.ChatID, rand: cfg.Rand, pending: map[string]issued{}, recent: map[int64]bool{}}
	for _, id := range cfg.Allow {
		if id <= 0 {
			return nil, fmt.Errorf("%w: user id %d", ErrNoAllowlist, id)
		}
		r.allow[id] = true
	}
	if r.rand == nil {
		r.rand = rand.Reader
	}
	return r, nil
}

// plain reports whether s is printable single-line text of at most max bytes:
// valid UTF-8 with no rune Hidden reports.
func plain(s string, max int) bool {
	if len(s) > max {
		return false
	}
	return Plain(s)
}

// Plain reports whether s is valid UTF-8 with no rune Hidden reports. It
// does not bound the length.
func Plain(s string) bool {
	for _, c := range s {
		if Hidden(c) {
			return false
		}
	}
	return true
}

// Hidden reports whether a rune does not show as itself in a chat: a C0 or
// C1 control, DEL, a line or paragraph separator, a bidi mark, embedding,
// override or isolate, a zero-width or invisible format rune, a byte order
// mark, an interlinear annotation, or the replacement character (which is
// also what a byte that is not UTF-8 decodes to). A name with one of them
// can break a line, reorder its text, or hide part of itself (S-25).
func Hidden(c rune) bool {
	switch {
	case c < 0x20, c >= 0x7f && c <= 0x9f:
		return true
	case c == 0x061c, c == 0x180e, c >= 0x200b && c <= 0x200f, c >= 0x2028 && c <= 0x202e,
		c >= 0x2060 && c <= 0x206f, c == 0xfeff, c >= 0xfff9 && c <= 0xfffb, c == 0xfffd:
		return true
	case c >= 0xe0000 && c <= 0xe007f: // tag characters
		return true
	}
	return false
}

// Visible returns s with every rune Hidden reports written out as an escape:
// a byte below 0x80 or a byte that is not UTF-8 as \xNN, any other rune as
// \uNNNN or \UNNNNNNNN. Every other rune, a backslash included, is kept as
// it is. The result is plain text that still names the same thing, so a file
// whose name holds such a rune is reported, visibly, and not dropped.
func Visible(s string) string {
	if Plain(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		c, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case c == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case !Hidden(c):
			b.WriteString(s[i : i+size])
		case c < 0x80:
			fmt.Fprintf(&b, `\x%02x`, c)
		case c <= 0xffff:
			fmt.Fprintf(&b, `\u%04x`, c)
		default:
			fmt.Fprintf(&b, `\U%08x`, c)
		}
		i += size
	}
	return b.String()
}

func (p Pending) validate() error {
	info, ok := kinds[p.Kind]
	switch {
	case !ok:
		return fmt.Errorf("%w: kind %q is not a button", ErrBadPending, p.Kind)
	case p.Host == "" || !plain(p.Host, 253):
		return fmt.Errorf("%w: host", ErrBadPending)
	case p.CaseID == 0:
		return fmt.Errorf("%w: a button belongs to a case", ErrBadPending)
	case !plain(p.Item, MaxItemBytes):
		return fmt.Errorf("%w: item", ErrBadPending)
	case info.needsItem && p.Item == "":
		return fmt.Errorf("%w: %s names one item", ErrBadPending, p.Kind)
	case !info.needsItem && p.Item != "":
		return fmt.Errorf("%w: %s names no item", ErrBadPending, p.Kind)
	}
	return nil
}

// Issue records a pending action and returns its one-time button id. When
// maxPending buttons already wait, the oldest one is forgotten to make room:
// a new notice is never refused for buttons nobody tapped. A tap on a
// forgotten button is ignored like any unknown id, and the center's reminder
// of a case that still waits issues new ones.
func (r *Registry) Issue(p Pending) (string, error) {
	if err := p.validate(); err != nil {
		return "", err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var raw [idRandomBytes]byte
	if _, err := io.ReadFull(r.rand, raw[:]); err != nil {
		return "", fmt.Errorf("telegram: button id: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(raw[:])
	if _, dup := r.pending[id]; dup {
		return "", fmt.Errorf("telegram: button id repeated; the random source is broken")
	}
	r.put(id, p)
	return id, nil
}

// put records a button, in the place of the oldest ones when the registry
// is full. The caller holds mu.
func (r *Registry) put(id string, p Pending) {
	for len(r.pending) >= maxPending {
		oldest, first := "", true
		for old, e := range r.pending {
			if first || e.seq < r.pending[oldest].seq {
				oldest, first = old, false
			}
		}
		delete(r.pending, oldest)
	}
	r.issues++
	r.pending[id] = issued{Pending: p, seq: r.issues}
}

// Restore makes a spent button id stand for its pending action again. The
// center calls it with the Button and the Decision of an Outcome when the
// decision could not be handed on, so that the operator's next tap on the
// same button counts. An id that waits again already is left as it is.
func (r *Registry) Restore(id string, p Pending) error {
	if err := p.validate(); err != nil {
		return err
	}
	if id == "" || len(id) > MaxIDBytes {
		return fmt.Errorf("%w: button id", ErrBadPending)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, waits := r.pending[id]; !waits {
		r.put(id, p)
	}
	return nil
}

// Drop forgets every button still waiting for a case, for example when the
// case resolved another way. It returns how many were dropped.
func (r *Registry) Drop(host string, caseID uint64) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, p := range r.pending {
		if p.Host == host && p.CaseID == caseID {
			delete(r.pending, id)
			n++
		}
	}
	return n
}

// Waiting returns how many buttons are waiting for a tap.
func (r *Registry) Waiting() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pending)
}

// Offset is the value for the next getUpdates call at now: one past the last
// update handled, which confirms it and everything Telegram sent before it.
// It is zero, the earliest update Telegram still holds, before any update
// was handled and when none was for longer than Telegram keeps one: the
// next id may then be lower than the last (S-41), and an offset above it
// would confirm it unread.
func (r *Registry) Offset(now time.Time) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.seen || now.Sub(r.lastAt) > updatesKept {
		return 0
	}
	return r.last + 1
}

// Handle checks one update. A decision comes back only for a callback_query
// from an allowlisted user whose data is exactly an id still waiting. The id
// is then spent. An ignored update spends nothing. An update id seen in the
// last recentUpdates updates is a replay; ids are not assumed to grow.
func (r *Registry) Handle(u Update, now time.Time) Outcome {
	out := Outcome{UpdateID: u.UpdateID}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.recent[u.UpdateID] {
		out.Ignored = ReasonReplayed
		return out
	}
	r.recent[u.UpdateID] = true
	r.order = append(r.order, u.UpdateID)
	if len(r.order) > recentUpdates {
		delete(r.recent, r.order[0])
		r.order = r.order[1:]
	}
	r.seen, r.last, r.lastAt = true, u.UpdateID, now
	cb := u.CallbackQuery
	if cb == nil {
		out.Ignored = ReasonNotAButton
		return out
	}
	out.CallbackID = cb.ID
	if cb.From == nil || !r.allow[cb.From.ID] {
		out.Ignored = ReasonUserNotList
		return out
	}
	if r.chat != 0 && (cb.Message == nil || cb.Message.Chat == nil || cb.Message.Chat.ID != r.chat) {
		out.Ignored = ReasonWrongChat
		return out
	}
	p, ok := r.pending[cb.Data]
	if !ok || len(cb.Data) > MaxIDBytes {
		out.Ignored = ReasonUnknownID
		return out
	}
	delete(r.pending, cb.Data)
	out.Decision, out.Button = &Decision{Pending: p.Pending, UserID: cb.From.ID, At: now}, cb.Data
	return out
}

// HandleAll parses the bytes of a getUpdates reply and handles each update in
// order. Bytes that are not such a reply, a log line for instance, are an
// error and change nothing.
func (r *Registry) HandleAll(reply []byte, now time.Time) ([]Outcome, error) {
	updates, err := ParseUpdates(reply)
	if err != nil {
		return nil, err
	}
	out := make([]Outcome, 0, len(updates))
	for _, u := range updates {
		out = append(out, r.Handle(u, now))
	}
	return out, nil
}

// Apply performs the case transition for an acknowledge decision on the book
// of the decision's host: open or contained becomes resolved, and a
// needs_help case is resolved because an operator acted. Every other kind
// changes the host first (a key, a package, a redirect) and is carried out by
// its owner; Apply returns ErrNotCaseMove for those and changes nothing.
func Apply(book *cases.Book, d Decision) (cases.Case, error) {
	if d.Kind != Acknowledge {
		return cases.Case{}, fmt.Errorf("%w: %s", ErrNotCaseMove, d.Kind)
	}
	c, ok := book.Get(d.CaseID)
	if !ok {
		return cases.Case{}, cases.ErrUnknownCase
	}
	cause := cases.CauseOperatorAcknowledged
	if c.State == cases.NeedsHelp {
		cause = cases.CauseOperatorActed
	}
	return book.Move(d.CaseID, cases.Resolved, cause, d.At)
}

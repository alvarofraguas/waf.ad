package telegram

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	cases "web-edge-agent/internal/case"
)

const (
	operator = 1001
	chat     = -5001
	firstID  = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB" // 24 bytes of 0x01
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// countingRand fills the n-th read with the byte n, so the ids in the
// recorded updates are the ids the registry issues.
type countingRand struct{ n byte }

func (c *countingRand) Read(p []byte) (int, error) {
	c.n++
	for i := range p {
		p[i] = c.n
	}
	return len(p), nil
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newRegistry(t *testing.T) *Registry {
	t.Helper()
	r, err := New(Config{Allow: []int64{operator}, ChatID: chat, Rand: &countingRand{}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// setup opens one alert_only case and issues its acknowledge button.
func setup(t *testing.T) (*Registry, *cases.Book, cases.Case) {
	t.Helper()
	r := newRegistry(t)
	book := cases.NewBook()
	c, err := book.Open(cases.Spec{Rule: "foreign_origin", Unit: "site-a.service", Action: cases.AlertOnly, State: cases.Open}, t0)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := r.Compose(chat, Notice{Host: "web1", Rule: c.Rule, Unit: c.Unit, Status: string(c.State), Action: string(c.Action)}, c.ID, "", Acknowledge)
	if err != nil {
		t.Fatal(err)
	}
	if b := msg.Buttons(); len(b) != 1 || b[0].CallbackData != firstID {
		t.Fatalf("buttons = %+v, want one with id %s", b, firstID)
	}
	return r, book, c
}

// applyAll feeds a recorded reply through the registry and applies every
// decision to the book, the way the center's loop does.
func applyAll(t *testing.T, r *Registry, book *cases.Book, reply []byte) []Outcome {
	t.Helper()
	outs, err := r.HandleAll(reply, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range outs {
		if o.Decision != nil {
			if _, err := Apply(book, *o.Decision); err != nil {
				t.Fatal(err)
			}
		}
	}
	return outs
}

func wantState(t *testing.T, book *cases.Book, id uint64, want cases.State) {
	t.Helper()
	c, _ := book.Get(id)
	if c.State != want {
		t.Fatalf("case state = %s, want %s", c.State, want)
	}
}

func TestLogLineThatSaysApproveDoesNotChangeTheCase(t *testing.T) {
	r, book, c := setup(t)
	line := fixture(t, "log_approve.txt")
	if !strings.Contains(string(line), "approve") || !strings.Contains(string(line), firstID) {
		t.Fatal("fixture must say approve and carry the live button id")
	}
	if _, err := r.HandleAll(line, t0); !errors.Is(err, ErrBadReply) {
		t.Fatalf("log line: err = %v, want ErrBadReply", err)
	}
	wantState(t, book, c.ID, cases.Open)
	if r.Waiting() != 1 {
		t.Fatal("the log line spent the button")
	}
}

func TestTypedMessagesAreIgnored(t *testing.T) {
	r, book, c := setup(t)
	outs := applyAll(t, r, book, fixture(t, "updates_typed.json"))
	if len(outs) != 3 {
		t.Fatalf("got %d outcomes", len(outs))
	}
	for _, o := range outs {
		if o.Decision != nil || o.Ignored != ReasonNotAButton {
			t.Fatalf("update %d: %+v", o.UpdateID, o)
		}
	}
	wantState(t, book, c.ID, cases.Open)
	if r.Waiting() != 1 {
		t.Fatal("a typed message spent the button")
	}
}

func TestTapsThatDoNotCount(t *testing.T) {
	r, book, c := setup(t)
	outs := applyAll(t, r, book, fixture(t, "updates_stranger.json"))
	want := []Reason{ReasonUserNotList, ReasonWrongChat, ReasonUnknownID, ReasonUnknownID}
	if len(outs) != len(want) {
		t.Fatalf("got %d outcomes", len(outs))
	}
	for i, o := range outs {
		if o.Decision != nil || o.Ignored != want[i] {
			t.Errorf("update %d: ignored = %q decision = %v, want %q", o.UpdateID, o.Ignored, o.Decision, want[i])
		}
	}
	wantState(t, book, c.ID, cases.Open)
	if r.Waiting() != 1 {
		t.Fatal("a rejected tap spent the button")
	}
}

func TestRecordedButtonResolvesTheCaseOnce(t *testing.T) {
	r, book, c := setup(t)
	// Everything that must not count goes first, against the same registry.
	if _, err := r.HandleAll(fixture(t, "log_approve.txt"), t0); err == nil {
		t.Fatal("log line parsed")
	}
	applyAll(t, r, book, fixture(t, "updates_typed.json"))
	applyAll(t, r, book, fixture(t, "updates_stranger.json"))
	wantState(t, book, c.ID, cases.Open)

	reply := fixture(t, "updates_button.json")
	outs := applyAll(t, r, book, reply)
	d := outs[0].Decision
	if d == nil {
		t.Fatalf("recorded button ignored: %q", outs[0].Ignored)
	}
	want := Pending{Host: "web1", CaseID: c.ID, Kind: Acknowledge}
	if d.Pending != want || d.UserID != operator || outs[0].CallbackID != "cb-20" {
		t.Fatalf("decision = %+v", d)
	}
	// The second tap of the same button: the id is spent.
	if outs[1].Decision != nil || outs[1].Ignored != ReasonUnknownID {
		t.Fatalf("second tap: %+v", outs[1])
	}
	got, _ := book.Get(c.ID)
	if got.State != cases.Resolved || len(got.History) != 1 || got.History[0].Cause != cases.CauseOperatorAcknowledged {
		t.Fatalf("case = %+v", got)
	}
	// The same reply delivered again is a replay.
	for _, o := range applyAll(t, r, book, reply) {
		if o.Ignored != ReasonReplayed {
			t.Fatalf("replay: %+v", o)
		}
	}
	if r.Offset(t0.Add(time.Hour)) != 7022 || r.Waiting() != 0 {
		t.Fatalf("offset = %d waiting = %d", r.Offset(t0.Add(time.Hour)), r.Waiting())
	}
}

func TestButtonIsForItsCaseOnly(t *testing.T) {
	r := newRegistry(t)
	book := cases.NewBook()
	spec := cases.Spec{Rule: "new_cron_file", Action: cases.AlertOnly, State: cases.Open}
	one, _ := book.Open(spec, t0)
	two, _ := book.Open(spec, t0)
	// The first id, the one in the recording, belongs to case two.
	if _, err := r.Issue(Pending{Host: "web1", CaseID: two.ID, Kind: Acknowledge}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Issue(Pending{Host: "web1", CaseID: one.ID, Kind: Acknowledge}); err != nil {
		t.Fatal(err)
	}
	applyAll(t, r, book, fixture(t, "updates_button.json"))
	wantState(t, book, one.ID, cases.Open)
	wantState(t, book, two.ID, cases.Resolved)
}

func TestIssue(t *testing.T) {
	r, err := New(Config{Allow: []int64{operator}}) // crypto/rand
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, k := range Kinds() {
		p := Pending{Host: "web1", CaseID: 3, Kind: k}
		if kinds[k].needsItem {
			if _, err := r.Issue(p); !errors.Is(err, ErrBadPending) {
				t.Errorf("%s without an item: %v", k, err)
			}
			p.Item = "thing-1"
		}
		id, err := r.Issue(p)
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if len(id) == 0 || len(id) > MaxIDBytes || seen[id] {
			t.Fatalf("%s: id %q", k, id)
		}
		seen[id] = true
	}
	if len(Kinds()) != len(kinds) {
		t.Fatal("Kinds and the kind table disagree")
	}
	bad := []Pending{
		{Host: "web1", CaseID: 3, Kind: "run_command"},
		{Host: "web1", CaseID: 3, Kind: Kind(cases.HoldService)},
		{Host: "", CaseID: 3, Kind: Acknowledge},
		{Host: "web1", CaseID: 0, Kind: Acknowledge},
		{Host: "web1\nx", CaseID: 3, Kind: Acknowledge},
		{Host: "web1", CaseID: 3, Kind: Acknowledge, Item: "extra"},
		{Host: "web1", CaseID: 3, Kind: ApproveInstall, Item: "pkg\x00"},
	}
	for _, p := range bad {
		if _, err := r.Issue(p); !errors.Is(err, ErrBadPending) {
			t.Errorf("%+v: err = %v", p, err)
		}
	}
	if n := r.Drop("web1", 3); n != len(kinds) || r.Waiting() != 0 {
		t.Fatalf("dropped %d, waiting %d", n, r.Waiting())
	}
	if _, err := New(Config{}); !errors.Is(err, ErrNoAllowlist) {
		t.Fatalf("empty allowlist: %v", err)
	}
}

// The registry never holds more than maxPending buttons, and a full
// registry does not refuse a new one: the oldest button makes room. A tap on
// the forgotten id is ignored like any unknown id; the others still count.
func TestPendingIsBounded(t *testing.T) {
	r, _ := New(Config{Allow: []int64{operator}})
	var ids []string
	for i := 0; i < maxPending+2; i++ {
		id, err := r.Issue(Pending{Host: "web1", CaseID: uint64(i + 1), Kind: Acknowledge})
		if err != nil {
			t.Fatalf("button %d: %v", i+1, err)
		}
		ids = append(ids, id)
	}
	if r.Waiting() != maxPending {
		t.Fatalf("%d buttons wait, want %d", r.Waiting(), maxPending)
	}
	tap := func(update int64, id string) Outcome {
		return r.Handle(Update{UpdateID: update, CallbackQuery: &CallbackQuery{ID: "cb", From: &User{ID: operator}, Data: id}}, t0)
	}
	for i, id := range ids[:2] {
		if o := tap(int64(i+1), id); o.Decision != nil || o.Ignored != ReasonUnknownID {
			t.Fatalf("the forgotten button %d was accepted: %+v", i+1, o)
		}
	}
	for i, id := range []string{ids[2], ids[len(ids)-1]} {
		o := tap(int64(i+10), id)
		if o.Decision == nil || o.Button != id {
			t.Fatalf("a button that still waits was not accepted: %+v", o)
		}
	}
}

// A spent button id that is restored stands for the same pending action
// again, once.
func TestRestore(t *testing.T) {
	r, _ := New(Config{Allow: []int64{operator}})
	p := Pending{Host: "web1", CaseID: 3, Kind: Acknowledge}
	id, _ := r.Issue(p)
	tap := func(update int64) Outcome {
		return r.Handle(Update{UpdateID: update, CallbackQuery: &CallbackQuery{ID: "cb", From: &User{ID: operator}, Data: id}}, t0)
	}
	first := tap(1)
	if first.Decision == nil || tap(2).Decision != nil {
		t.Fatal("the button did not count exactly once")
	}
	if err := r.Restore(first.Button, first.Decision.Pending); err != nil {
		t.Fatal(err)
	}
	if again := tap(3); again.Decision == nil || again.Decision.Pending != p || tap(4).Decision != nil {
		t.Fatalf("the restored button did not count exactly once: %+v", again)
	}
	if r.Restore("", p) == nil || r.Restore(strings.Repeat("x", MaxIDBytes+1), p) == nil || r.Restore(id, Pending{Host: "web1", Kind: Acknowledge}) == nil {
		t.Fatal("a button id or a pending action that is not valid was restored")
	}
}

// A text that fits is not changed. A longer one is cut between characters to
// what one message carries, and says so.
func TestClip(t *testing.T) {
	units := func(s string) int { return len(utf16.Encode([]rune(s))) }
	for _, text := range []string{"", "case 1\nhost: web1", strings.Repeat("x", MaxText), strings.Repeat("\U0001F512", MaxText/2)} {
		if Clip(text) != text {
			t.Fatalf("a text of %d units was changed", units(text))
		}
	}
	for _, text := range []string{strings.Repeat("x", MaxText+1), "case 1\n" + strings.Repeat("é", 6000), strings.Repeat("\U0001F512", MaxText), strings.Repeat("\xff", 5000)} {
		got := Clip(text)
		if units(got) > MaxText || units(got) < MaxText-2 || !strings.HasSuffix(got, cutMark) || !strings.HasPrefix(text, strings.TrimSuffix(got, cutMark)) {
			t.Fatalf("clipped to %d units, ends %q", units(got), got[len(got)-60:])
		}
		if utf8.ValidString(text) && !utf8.ValidString(got) {
			t.Fatal("a character was cut in two")
		}
	}
}

func TestApply(t *testing.T) {
	book := cases.NewBook()
	help, _ := book.Open(cases.Spec{Rule: "pack_expired", Action: cases.AlertOnly, State: cases.NeedsHelp}, t0)
	patch, _ := book.Open(cases.Spec{Rule: "site_package_old", Action: cases.UpgradePackage, State: cases.Patching}, t0)
	d := Decision{Pending: Pending{Host: "web1", CaseID: help.ID, Kind: Acknowledge}, UserID: operator, At: t0}
	if c, err := Apply(book, d); err != nil || c.State != cases.Resolved || c.History[0].Cause != cases.CauseOperatorActed {
		t.Fatalf("needs_help: %+v %v", c, err)
	}
	// An acknowledge finishes a patch: the operator accepts the installed
	// version (used by UndoInstall+Acknowledge after an install).
	d.CaseID = patch.ID
	if c, err := Apply(book, d); err != nil || c.State != cases.Resolved {
		t.Fatalf("patching: %+v %v", c, err)
	}
	wantState(t, book, patch.ID, cases.Resolved)
	// ApproveInstall is not a case move.
	patch2, _ := book.Open(cases.Spec{Rule: "site_package_old", Action: cases.UpgradePackage, State: cases.Patching}, t0)
	d.Kind, d.CaseID = ApproveInstall, patch2.ID
	if _, err := Apply(book, d); !errors.Is(err, ErrNotCaseMove) {
		t.Fatalf("approve_install: %v", err)
	}
	wantState(t, book, patch2.ID, cases.Patching)
	d.Kind, d.CaseID = Acknowledge, 99
	if _, err := Apply(book, d); !errors.Is(err, cases.ErrUnknownCase) {
		t.Fatalf("unknown case: %v", err)
	}
}

func TestComposeIsPlainTextWithTheSpecFields(t *testing.T) {
	r := newRegistry(t)
	n := Notice{Host: "web1", Rule: "site_package_old", Unit: "site-a.service", Status: "patching", Action: "upgrade_package"}
	msg, err := r.Compose(chat, n, 7, "libexample", ApproveRestart)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Text != "case 7\nhost: web1\nrule: site_package_old\nunit: site-a.service\nstatus: patching\naction: upgrade_package" {
		t.Fatalf("text = %q", msg.Text)
	}
	if strings.Contains(msg.Text, "libexample") {
		t.Fatal("an item no button names is shown")
	}
	n.Version = "1.2.3-4"
	msg, err = r.Compose(chat, n, 7, "libexample", ApproveInstall, ApproveRestart)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Text != "case 7\nhost: web1\nrule: site_package_old\nunit: site-a.service\nstatus: patching\naction: upgrade_package\npackage: libexample\nversion: 1.2.3-4" {
		t.Fatalf("text = %q", msg.Text)
	}
	raw, _ := json.Marshal(msg)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if _, has := body["parse_mode"]; has {
		t.Fatal("parse_mode set")
	}
	if body["link_preview_options"].(map[string]any)["is_disabled"] != true {
		t.Fatal("link previews are on")
	}
	b := msg.Buttons()
	if len(b) != 2 || b[0].Text != "Approve install" || len(b[0].CallbackData) > MaxIDBytes {
		t.Fatalf("buttons = %+v", b)
	}
	// A bad field or a bad button leaves nothing issued.
	before := r.Waiting()
	n.Rule = "x\ny"
	if _, err := r.Compose(chat, n, 7, ""); !errors.Is(err, ErrBadNotice) {
		t.Fatalf("err = %v", err)
	}
	n.Rule = "x"
	if _, err := r.Compose(chat, n, 7, "", Acknowledge, "run_command"); !errors.Is(err, ErrBadPending) {
		t.Fatalf("err = %v", err)
	}
	if r.Waiting() != before {
		t.Fatal("a failed Compose left a button issued")
	}
}

func TestParseUpdatesRefuses(t *testing.T) {
	for _, in := range []string{
		"", "approve", `"approve"`, `[]`, `{}`, `{"ok":false,"result":[]}`, `{"ok":true}`,
		`{"ok":true,"result":{}}`, `{"ok":true,"result":[{"update_id":"1"}]}`,
		`{"ok":true,"result":[` + strings.Repeat(`{"update_id":1},`, 100) + `{"update_id":2}]}`,
	} {
		if _, err := ParseUpdates([]byte(in)); !errors.Is(err, ErrBadReply) {
			t.Errorf("%.40q: err = %v", in, err)
		}
	}
	if u, err := ParseUpdates([]byte(`{"ok":true,"result":[]}`)); err != nil || len(u) != 0 {
		t.Fatalf("empty reply: %v %v", u, err)
	}
}

// S-40: the message names the exact item a button approves, so the operator
// can compare it before the tap: the signing key id, the package and its
// version, the persistence item.
func TestComposeShowsTheItemTheButtonApproves(t *testing.T) {
	r := newRegistry(t)
	key := strings.Repeat("ab", 32)
	n := Notice{Host: "web1", Rule: "pack_new_key", Status: "needs_help", Action: "alert_only"}
	for _, tc := range []struct {
		kind Kind
		item string
		want string
	}{
		{AcceptSigningKey, key, "\nsigning key: " + key},
		{RetireSigningKey, key, "\nsigning key: " + key},
		{RemovePersistence, "cron.d/fixture", "\npersistence item: cron.d/fixture"},
	} {
		msg, err := r.Compose(chat, n, 9, tc.item, tc.kind)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(msg.Text, tc.want) || strings.Count(msg.Text, tc.item) != 1 {
			t.Fatalf("%s: text = %q, want it to end %q", tc.kind, msg.Text, tc.want)
		}
	}
	if got := ItemLines(key, "", AcceptSigningKey, Acknowledge); got != "\nsigning key: "+key {
		t.Fatalf("ItemLines = %q", got)
	}
	n.Version = "1.0\n2.0"
	if _, err := r.Compose(chat, n, 9, "libexample", ApproveInstall); !errors.Is(err, ErrBadNotice) {
		t.Fatalf("a version that is not one line: %v", err)
	}
}

// S-25: a notice field with a bidi override, a line or paragraph separator
// or a C1 control is not plain text; Visible writes such runes out.
func TestHiddenRunesAreNotPlainAndVisibleWritesThemOut(t *testing.T) {
	r := newRegistry(t)
	for _, unit := range []string{"a\u202eb", "a\u2028b", "a\u2029b", "a\u0085b", "a\u2066b", "a\u200fb", "a\ufeffb", "a\x1bb", "a\xffb"} {
		n := Notice{Host: "web1", Rule: "x", Unit: unit, Status: "open", Action: "alert_only"}
		if _, err := r.Compose(chat, n, 1, ""); !errors.Is(err, ErrBadNotice) {
			t.Errorf("%q: err = %v", unit, err)
		}
		if v := Visible(unit); !plain(v, 253) || v == unit {
			t.Errorf("Visible(%q) = %q", unit, v)
		}
	}
	for in, want := range map[string]string{
		"plain/name.php":   "plain/name.php",
		"café":             "café",
		`C:\inetpub\a.asp`: `C:\inetpub\a.asp`,
		"a\x01b":           `a\x01b`,
		"a\u202eb":         `a\u202eb`,
		"a\xffb":           `a\xffb`,
		"\U000e0041":       `\U000e0041`,
	} {
		if got := Visible(in); got != want {
			t.Errorf("Visible(%q) = %q, want %q", in, got, want)
		}
	}
}

// S-41: Telegram picks the next update id at random after a quiet week, so
// it can be lower than the last one. A tap with such an id still counts; a
// repeated id is still a replay; and after a gap longer than Telegram keeps
// updates, the offset does not skip the new, lower ids.
func TestUpdateIDsAreNotAssumedMonotonic(t *testing.T) {
	r := newRegistry(t)
	first, _ := r.Issue(Pending{Host: "web1", CaseID: 1, Kind: Acknowledge})
	second, _ := r.Issue(Pending{Host: "web1", CaseID: 2, Kind: Acknowledge})
	tap := func(update int64, id string, at time.Time) Outcome {
		return r.Handle(Update{UpdateID: update, CallbackQuery: &CallbackQuery{ID: "cb", From: &User{ID: operator},
			Message: &Message{Chat: &Chat{ID: chat}}, Data: id}}, at)
	}
	if o := tap(900000, first, t0); o.Decision == nil {
		t.Fatalf("first tap: %+v", o)
	}
	if r.Offset(t0.Add(time.Hour)) != 900001 {
		t.Fatalf("offset = %d", r.Offset(t0.Add(time.Hour)))
	}
	week := t0.Add(8 * 24 * time.Hour)
	if got := r.Offset(week); got != 0 {
		t.Fatalf("after a quiet week the offset is %d, want 0 (the earliest unconfirmed update)", got)
	}
	if o := tap(1234, second, week); o.Decision == nil || o.Decision.CaseID != 2 {
		t.Fatalf("a tap with a lower id after a quiet week was dropped: %+v", o)
	}
	if r.Offset(week) != 1235 {
		t.Fatalf("offset = %d, want 1235", r.Offset(week))
	}
	if o := tap(1234, second, week); o.Ignored != ReasonReplayed {
		t.Fatalf("a repeated update id: %+v", o)
	}
	if o := tap(900000, first, week); o.Ignored != ReasonReplayed {
		t.Fatalf("an old update id seen before: %+v", o)
	}
}

// FuzzHandleAll: no bytes panic the parser, and no bytes produce a decision
// unless they carry the live id from the allowlisted user in the right chat.
func FuzzHandleAll(f *testing.F) {
	for _, name := range []string{"log_approve.txt", "updates_typed.json", "updates_stranger.json", "updates_button.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, reply []byte) {
		r, _ := New(Config{Allow: []int64{operator}, ChatID: chat, Rand: &countingRand{}})
		want := Pending{Host: "web1", CaseID: 1, Kind: Acknowledge}
		if _, err := r.Issue(want); err != nil {
			t.Fatal(err)
		}
		outs, _ := r.HandleAll(reply, t0)
		decided := 0
		for _, o := range outs {
			if o.Decision == nil {
				continue
			}
			decided++
			if o.Decision.Pending != want || o.Decision.UserID != operator {
				t.Fatalf("decision %+v", o.Decision)
			}
		}
		if decided > 1 || (decided == 1 && !strings.Contains(string(reply), firstID)) {
			t.Fatalf("%d decisions from %q", decided, reply)
		}
	})
}

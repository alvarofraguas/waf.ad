package cases

import (
	"errors"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

// specTable is SPEC.md section 15 written out by hand, so a change to the
// table in state.go has to be made twice and on purpose.
var specTable = map[Transition]bool{
	{Watching, Open, CauseSecondSignal}:              true,
	{Watching, Containing, CauseSecondSignal}:        true,
	{Open, Resolved, CauseOperatorAcknowledged}:      true,
	{Containing, Contained, CauseActionSucceeded}:    true,
	{Containing, Held, CauseServiceHeld}:             true,
	{Containing, NeedsHelp, CauseCommandFailed}:      true,
	{Contained, Resolved, CauseTimedActionEnded}:     true,
	{Contained, Resolved, CauseOperatorAcknowledged}: true,
	{Held, Resolved, CauseReleaseTrue}:               true,
	{Patching, Resolved, CauseVersionMatched}:        true,
	{Patching, Resolved, CauseOperatorAcknowledged}:  true,
	{NeedsHelp, Watching, CauseOperatorActed}:        true,
	{NeedsHelp, Open, CauseOperatorActed}:            true,
	{NeedsHelp, Containing, CauseOperatorActed}:      true,
	{NeedsHelp, Contained, CauseOperatorActed}:       true,
	{NeedsHelp, Held, CauseOperatorActed}:            true,
	{NeedsHelp, Patching, CauseOperatorActed}:        true,
	{NeedsHelp, Resolved, CauseOperatorActed}:        true,
	{NeedsHelp, Resolved, CauseConditionCleared}:     true,
}

var allCauses = []Cause{
	CauseSecondSignal, CauseOperatorAcknowledged, CauseActionSucceeded, CauseServiceHeld,
	CauseCommandFailed, CauseTimedActionEnded, CauseReleaseTrue, CauseVersionMatched, CauseOperatorActed,
	CauseConditionCleared,
}

func TestTransitionTableIsExactlyTheSpec(t *testing.T) {
	if got := len(Table()); got != len(specTable) {
		t.Fatalf("table has %d rows, spec has %d", got, len(specTable))
	}
	for _, from := range States() {
		for _, to := range States() {
			for _, cause := range allCauses {
				tr := Transition{from, to, cause}
				if got := Allowed(from, to, cause); got != specTable[tr] {
					t.Errorf("Allowed(%s, %s, %s) = %v, spec says %v", from, to, cause, got, specTable[tr])
				}
			}
		}
	}
}

func TestResolvedIsTerminalAndOnlyOperatorLeavesNeedsHelp(t *testing.T) {
	for _, tr := range Table() {
		if tr.From == Resolved {
			t.Errorf("resolved must be terminal, found %v", tr)
		}
		// needs_help is left by an operator, or to resolved alone when the
		// agent observed that the reported condition cleared.
		if tr.From == NeedsHelp && tr.Cause != CauseOperatorActed && !(tr.Cause == CauseConditionCleared && tr.To == Resolved) {
			t.Errorf("needs_help left by %s to %s", tr.Cause, tr.To)
		}
		if tr.Cause == CauseConditionCleared && tr.From != NeedsHelp {
			t.Errorf("%s leaves %s; it may only leave needs_help", tr.Cause, tr.From)
		}
		if tr.From == Patching && tr.Cause != CauseVersionMatched && tr.Cause != CauseOperatorAcknowledged {
			t.Errorf("patching left by %s", tr.Cause)
		}
	}
}

func open(t *testing.T, b *Book, s Spec) Case {
	t.Helper()
	c, err := b.Open(s, t0)
	if err != nil {
		t.Fatalf("Open(%+v): %v", s, err)
	}
	return c
}

func move(t *testing.T, b *Book, id uint64, to State, cause Cause) Case {
	t.Helper()
	c, err := b.Move(id, to, cause, t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("Move(%d, %s, %s): %v", id, to, cause, err)
	}
	return c
}

func TestCasePaths(t *testing.T) {
	b := NewBook()

	alert := open(t, b, Spec{Rule: "login.success-after-failures", Action: AlertOnly, State: Open})
	if c := move(t, b, alert.ID, Resolved, CauseOperatorAcknowledged); c.State != Resolved || len(c.History) != 1 {
		t.Fatalf("alert case: %+v", c)
	}

	timed := open(t, b, Spec{Rule: "login.abuse", Action: RejectAuth, State: Watching})
	move(t, b, timed.ID, Containing, CauseSecondSignal)
	move(t, b, timed.ID, Contained, CauseActionSucceeded)
	move(t, b, timed.ID, Resolved, CauseTimedActionEnded)

	hold := open(t, b, Spec{Rule: "site.hold", Unit: "site.service", Action: HoldService, State: Containing})
	if _, err := b.Move(hold.ID, Contained, CauseActionSucceeded, t0); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("hold_service must not reach contained: %v", err)
	}
	move(t, b, hold.ID, Held, CauseServiceHeld)
	move(t, b, hold.ID, Resolved, CauseReleaseTrue)

	failed := open(t, b, Spec{Rule: "file.new-script", Action: Quarantine, State: Containing})
	move(t, b, failed.ID, NeedsHelp, CauseCommandFailed)
	move(t, b, failed.ID, Resolved, CauseOperatorActed)

	patch := open(t, b, Spec{Rule: "version.snapshot", Action: UpgradePackage, State: Patching})
	move(t, b, patch.ID, Resolved, CauseVersionMatched)
}

func TestMoveRefusals(t *testing.T) {
	b := NewBook()

	quarantine := open(t, b, Spec{Rule: "file.new-script", Action: Quarantine, State: Containing})
	if _, err := b.Move(quarantine.ID, Held, CauseServiceHeld, t0); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("only hold_service may reach held: %v", err)
	}
	move(t, b, quarantine.ID, Contained, CauseActionSucceeded)
	if _, err := b.Move(quarantine.ID, Resolved, CauseTimedActionEnded, t0); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("quarantine is not timed: %v", err)
	}

	alert := open(t, b, Spec{Rule: "r", Action: AlertOnly, State: Watching})
	if _, err := b.Move(alert.ID, Containing, CauseSecondSignal, t0); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("alert_only has nothing to contain: %v", err)
	}

	help := open(t, b, Spec{Rule: "r", Action: AlertOnly, State: NeedsHelp})
	patch := open(t, b, Spec{Rule: "r", Action: UpgradePackage, State: Patching})
	for _, id := range []uint64{help.ID, patch.ID} {
		before, _ := b.Get(id)
		if _, err := b.Move(id, Resolved, CauseTimedActionEnded, t0.Add(1000*time.Hour)); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s moved because time passed: %v", before.State, err)
		}
		if err := b.CloseSilently(id, t0.Add(1000*time.Hour)); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s closed because time passed: %v", before.State, err)
		}
		if after, _ := b.Get(id); after.State != before.State || len(after.History) != 0 {
			t.Errorf("refused move changed the case: %+v", after)
		}
	}

	if _, err := b.Move(999, Resolved, CauseOperatorActed, t0); !errors.Is(err, ErrUnknownCase) {
		t.Errorf("unknown id: %v", err)
	}
}

func TestOpenRefusals(t *testing.T) {
	b := NewBook()
	bad := []Spec{
		{Rule: "", Action: AlertOnly, State: Open},
		{Rule: "r", Action: AlertOnly, State: Contained},
		{Rule: "r", Action: HoldService, State: Held},
		{Rule: "r", Action: AlertOnly, State: Resolved},
		{Rule: "r", Action: AlertOnly, State: "approved"},
		{Rule: "r", Action: "lock_outbound", State: Open},
		{Rule: "r", Action: LockExtension, State: Open},
		{Rule: "r", Action: "", State: Open},
		{Rule: "r", Action: AlertOnly, State: Containing},
	}
	for _, s := range bad {
		if _, err := b.Open(s, t0); !errors.Is(err, ErrBadSpec) {
			t.Errorf("Open(%+v) = %v, want ErrBadSpec", s, err)
		}
	}
	if len(b.List()) != 0 {
		t.Fatalf("refused specs left cases behind: %+v", b.List())
	}
}

func TestWatchingClosesSilentlyOnlyAfterTheWindow(t *testing.T) {
	b := NewBook()
	c := open(t, b, Spec{Rule: "r", Action: KillChild, State: Watching})
	if err := b.CloseSilently(c.ID, t0.Add(AttributionWindow-time.Nanosecond)); !errors.Is(err, ErrWindowRunning) {
		t.Fatalf("closed inside the window: %v", err)
	}
	if err := b.CloseSilently(c.ID, t0.Add(AttributionWindow)); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Get(c.ID); ok {
		t.Fatal("silently closed case is still in the book")
	}
}

func TestOpenOnceOpensOneCase(t *testing.T) {
	b := NewBook()
	s := Spec{Key: "pack-expired:7", Rule: "pack.expired", Action: AlertOnly, State: NeedsHelp}
	first, created, err := b.OpenOnce(s, t0)
	if err != nil || !created {
		t.Fatalf("first OpenOnce: created=%v err=%v", created, err)
	}
	for i := 0; i < 3; i++ {
		again, created, err := b.OpenOnce(s, t0.Add(time.Hour))
		if err != nil || created || again.ID != first.ID {
			t.Fatalf("repeat OpenOnce: %+v created=%v err=%v", again, created, err)
		}
	}
	// Still one case after an operator resolves it: the condition is the same.
	move(t, b, first.ID, Resolved, CauseOperatorActed)
	if _, created, _ := b.OpenOnce(s, t0.Add(2*time.Hour)); created {
		t.Fatal("a resolved keyed case was opened a second time")
	}
	if n := len(b.List()); n != 1 {
		t.Fatalf("book has %d cases, want 1", n)
	}
	if _, _, err := b.OpenOnce(Spec{Rule: "r", Action: AlertOnly, State: Open}, t0); !errors.Is(err, ErrBadSpec) {
		t.Fatalf("OpenOnce without a key: %v", err)
	}
	if c, ok := b.ByKey(s.Key); !ok || c.ID != first.ID {
		t.Fatalf("ByKey: %+v %v", c, ok)
	}
}

func TestCatalog(t *testing.T) {
	want := []Action{AlertOnly, Reject, BlockIP, RejectAuth, Quarantine, KillChild, BlockDestination, HoldService, LockExtension, UpgradePackage}
	got := Catalog()
	if len(got) != len(want) {
		t.Fatalf("catalog has %d entries, spec has %d", len(got), len(want))
	}
	for i, e := range got {
		if e.Action != want[i] {
			t.Errorf("catalog[%d] = %s, want %s", i, e.Action, want[i])
		}
		if e.Acts == (e.Action == AlertOnly) {
			t.Errorf("%s: Acts = %v", e.Action, e.Acts)
		}
	}
	if Usable("lock_outbound") {
		t.Error("lock_outbound is not an action in this build")
	}
	if Usable(LockExtension) {
		t.Error("lock_extension is not in this build")
	}
	if e, _ := Lookup(BlockIP); !e.Timed || e.Duration != time.Hour {
		t.Errorf("block_ip is one hour: %+v", e)
	}
	// Returned slices are copies.
	got[0].Action = "tampered"
	Table()[0].To = Resolved
	if _, ok := Lookup(AlertOnly); !ok || !Allowed(Watching, Open, CauseSecondSignal) {
		t.Error("callers can modify the catalog or the table")
	}
	if !ValidRelease(CodeFixed) || !ValidRelease(PermissionsApplied) || !ValidRelease(VendorPatch) || ValidRelease("approved") {
		t.Error("release list does not match the spec")
	}
}

func TestTrustTable(t *testing.T) {
	allowed := map[Source][]Action{
		SourceOS:          {AlertOnly, Reject, BlockIP, RejectAuth, Quarantine, KillChild, BlockDestination, HoldService, UpgradePackage},
		SourceFrontDoor:   {AlertOnly, Reject, RejectAuth},
		SourcePackPattern: {AlertOnly, Reject},
		SourceUntrusted:   {AlertOnly},
		"log_line":        {AlertOnly},
	}
	for src, actions := range allowed {
		ok := map[Action]bool{}
		for _, a := range actions {
			ok[a] = true
		}
		for _, e := range Catalog() {
			if got := MayTrigger(src, e.Action); got != ok[e.Action] {
				t.Errorf("MayTrigger(%s, %s) = %v, want %v", src, e.Action, got, ok[e.Action])
			}
		}
	}
}

// A finished case can be forgotten; a case that waits for someone cannot. A
// forgotten id is not handed out again and its key is free.
func TestForgetOnlyFinishedCases(t *testing.T) {
	b := NewBook()
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	open, _ := b.Open(Spec{Key: "k", Rule: "r", Action: AlertOnly, State: Open}, now)
	help, _ := b.Open(Spec{Rule: "r", Action: AlertOnly, State: NeedsHelp}, now)
	refused, _ := b.Open(Spec{Rule: "r", Action: Reject, State: Containing}, now)
	blocked, _ := b.Open(Spec{Rule: "r", Action: BlockIP, State: Containing}, now)
	for _, id := range []uint64{refused.ID, blocked.ID} {
		if err := b.Forget(id); !errors.Is(err, ErrNotAllowed) {
			t.Fatalf("a containing case was forgotten: %v", err)
		}
		if _, err := b.Move(id, Contained, CauseActionSucceeded, now); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []uint64{open.ID, help.ID, blocked.ID} {
		if err := b.Forget(id); !errors.Is(err, ErrNotAllowed) {
			t.Fatalf("case %d, which is not finished, was forgotten: %v", id, err)
		}
	}
	if err := b.Forget(refused.ID); err != nil {
		t.Fatalf("the contained record of a refused request: %v", err)
	}
	if _, err := b.Move(open.ID, Resolved, CauseOperatorAcknowledged, now); err != nil {
		t.Fatal(err)
	}
	if err := b.Forget(open.ID); err != nil {
		t.Fatalf("a resolved case: %v", err)
	}
	if err := b.Forget(open.ID); !errors.Is(err, ErrUnknownCase) {
		t.Fatalf("forgetting twice: %v", err)
	}
	if b.Len() != 2 || b.Next() != 4 {
		t.Fatalf("%d cases, next %d", b.Len(), b.Next())
	}
	again, created, err := b.OpenOnce(Spec{Key: "k", Rule: "r", Action: AlertOnly, State: Open}, now)
	if err != nil || !created || again.ID != 5 {
		t.Fatalf("the key of a forgotten case: id %d created %v err %v, want a new case 5", again.ID, created, err)
	}
}

// The book refuses a new case at its limit and takes one again when a case
// left. Restore keeps ids, replays no gap and is not bound by the limit.
func TestLimitAndRestore(t *testing.T) {
	b := NewBook()
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	const high = 1 << 40
	if _, err := b.Restore(high, Spec{Key: "k", Rule: "r", Action: AlertOnly, State: Open}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Restore(7, Spec{Rule: "r", Action: AlertOnly, State: Open}, now); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint64{0, 7, high} {
		if _, err := b.Restore(id, Spec{Rule: "r", Action: AlertOnly, State: Open}, now); !errors.Is(err, ErrBadSpec) {
			t.Fatalf("restore of id %d: %v", id, err)
		}
	}
	if _, err := b.Restore(9, Spec{Key: "k", Rule: "r", Action: AlertOnly, State: Open}, now); !errors.Is(err, ErrBadSpec) {
		t.Fatalf("restore of a repeated key: %v", err)
	}
	b.SetNext(high + 10)
	b.SetNext(3) // never lowers
	b.SetLimit(3)
	c, err := b.Open(Spec{Rule: "r", Action: AlertOnly, State: Open}, now)
	if err != nil || c.ID != high+11 {
		t.Fatalf("the case after a restore: id %d, %v", c.ID, err)
	}
	if _, err := b.Open(Spec{Rule: "r", Action: AlertOnly, State: Open}, now); !errors.Is(err, ErrFull) {
		t.Fatalf("a case past the limit: %v", err)
	}
	if _, _, err := b.OpenOnce(Spec{Key: "n", Rule: "r", Action: AlertOnly, State: NeedsHelp}, now); !errors.Is(err, ErrFull) {
		t.Fatalf("a keyed case past the limit: %v", err)
	}
	if got, created, err := b.OpenOnce(Spec{Key: "k", Rule: "r", Action: AlertOnly, State: Open}, now); err != nil || created || got.ID != high {
		t.Fatalf("the case a key already has, at the limit: %+v %v %v", got, created, err)
	}
	if b.Next() != high+11 {
		t.Fatalf("a refused case used an id: next %d", b.Next())
	}
	if _, err := b.Move(7, Resolved, CauseOperatorAcknowledged, now); err != nil {
		t.Fatal(err)
	}
	if err := b.Forget(7); err != nil {
		t.Fatal(err)
	}
	if c, err := b.Open(Spec{Rule: "r", Action: AlertOnly, State: Open}, now); err != nil || c.ID != high+12 {
		t.Fatalf("a case after one left: id %d, %v", c.ID, err)
	}
}

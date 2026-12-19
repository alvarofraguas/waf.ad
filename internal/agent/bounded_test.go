package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
)

// Tests of the bounded case store. Every source
// address is a documentation or a made-up address; nothing is sent anywhere.

func hitFrom(source netip.Addr, rule, action string, at time.Time) *frontdoor.Record {
	return &frontdoor.Record{Time: at, Source: source, Flags: frontdoor.FlagHit, Count: 1, Method: "GET",
		Path: "/fixture", Rule: rule, Action: action}
}

func addrN(n uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], 0x0b000000+n) // 11.0.0.0 and up
	return netip.AddrFrom4(b)
}

func casesFile(t *testing.T, dir string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, FileCases))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// After the retention time a resolved case is gone from the book and from the
// saved file, and its id is not handed out again, also after a restart.
func TestResolvedCasesAreDropped(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	a := f.open()
	site := a.cfg.Sites[0]
	src := netip.MustParseAddr("203.0.113.9")
	a.fileHit(site, hitFrom(src, "origin.foreign", "alert_only", t0))
	a.fileHit(site, hitFrom(netip.MustParseAddr("198.51.100.7"), "origin.foreign", "alert_only", t0))
	list := a.Book().List()
	if len(list) != 2 {
		t.Fatalf("%d cases, want 2", len(list))
	}
	gone, stays := list[0], list[1]
	if err := a.HandleTap(context.Background(), wire.Tap{CaseID: gone.ID, Button: "acknowledge"}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// One second short of the retention time the resolved case is kept.
	f.host.now = t0.Add(time.Minute + caseRetention - time.Second)
	a.Tick(ctx, f.host.now, false)
	if _, ok := a.Book().Get(gone.ID); !ok {
		t.Fatal("the resolved case was dropped before the retention time")
	}
	if !bytes.Contains(casesFile(t, f.dir), []byte(`"source":"203.0.113.9"`)) {
		t.Fatal("the resolved case is not in the saved file before the retention time")
	}
	f.host.now = t0.Add(time.Minute + caseRetention)
	a.Tick(ctx, f.host.now, false)
	for _, c := range a.Book().List() {
		if c.ID == gone.ID {
			t.Fatalf("the resolved case is still listed after the retention time: %+v", c)
		}
	}
	if _, ok := a.Book().Get(stays.ID); !ok {
		t.Fatal("an open case was dropped: only a finished case leaves on a clock")
	}
	if _, ok := a.extras[gone.ID]; ok {
		t.Fatal("what the agent kept beside the dropped case is still in memory")
	}
	saved := casesFile(t, f.dir)
	if bytes.Contains(saved, []byte(`"source":"203.0.113.9"`)) || bytes.Contains(saved, []byte(fmt.Sprintf(`"id":%d,`, gone.ID))) {
		t.Fatalf("the dropped case is still in the saved file:\n%s", saved)
	}
	// The same hit again is a new case with a new id, now and after a restart
	// with the dropped case as the highest id ever handed out.
	a.fileHit(site, hitFrom(src, "origin.foreign", "alert_only", f.host.now))
	high := a.Book().Next()
	if c, ok := a.Book().Get(high); !ok || high <= stays.ID || c.Rule != "origin.foreign" {
		t.Fatalf("the hit after the drop: case %d %+v", high, c)
	}
	if err := a.HandleTap(ctx, wire.Tap{CaseID: high, Button: "acknowledge"}, f.host.now); err != nil {
		t.Fatal(err)
	}
	f.host.now = f.host.now.Add(caseRetention)
	a.Tick(ctx, f.host.now, false)
	if _, ok := a.Book().Get(high); ok {
		t.Fatal("the second resolved case was not dropped")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	b := f.open()
	c, err := b.Book().Open(cases.Spec{Rule: "r", Action: cases.AlertOnly, State: cases.Open}, f.host.now)
	if err != nil || c.ID != high+1 {
		t.Fatalf("after the restart the next case is %d (%v), want %d: a dropped id was handed out again", c.ID, err, high+1)
	}
}

// The contained record of a refused request leaves after the retention time
// without a hit; a contained case whose action is still in force does not.
func TestQuietRefusedRequestCasesAgeOut(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	a := f.open()
	site := a.cfg.Sites[0]
	src := netip.MustParseAddr("203.0.113.9")
	a.fileHit(site, hitFrom(src, "fixture.path-marker", "reject", t0))
	ctx := context.Background()
	a.Tick(ctx, t0, false) // the operator is told
	id := a.Book().List()[0].ID
	// A hit six days later keeps the case for seven more days.
	a.fileHit(site, hitFrom(src, "fixture.path-marker", "reject", t0.Add(6*24*time.Hour)))
	f.host.now = t0.Add(caseRetention + time.Hour)
	a.Tick(ctx, f.host.now, false)
	if c, ok := a.Book().Get(id); !ok || a.extras[id].Count != 2 {
		t.Fatalf("a case that still takes hits was dropped: %+v %v", c, ok)
	}
	f.host.now = t0.Add(6*24*time.Hour + caseRetention)
	a.Tick(ctx, f.host.now, false)
	if _, ok := a.Book().Get(id); ok {
		t.Fatal("a contained refused-request case with no hit for the retention time is still in the book")
	}
	if len(a.st.Windows) != 0 {
		t.Fatalf("the window of the dropped case stayed: %+v", a.st.Windows)
	}
	// The book itself refuses to forget a case that waits for someone.
	open, _ := a.Book().Open(cases.Spec{Rule: "r", Action: cases.AlertOnly, State: cases.NeedsHelp}, t0)
	if err := a.Book().Forget(open.ID); err == nil {
		t.Fatal("a needs_help case was forgotten")
	}
}

// One million hits from distinct sources leave the book at its cap, the heap
// small, one needs_help case that names the overflow, and the count of the
// dropped hits in "agent status".
func TestCaseCap(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	a := f.open()
	site := a.cfg.Sites[0]
	const hits = 1_000_000
	for i := uint32(0); i < hits; i++ {
		a.fileHit(site, hitFrom(addrN(i), "origin.foreign", "alert_only", t0.Add(time.Duration(i)*time.Millisecond)))
	}
	limit := maxHitCases + caseReserve
	if n := a.Book().Len(); n > limit || n < maxHitCases {
		t.Fatalf("the book holds %d cases, want %d to %d", n, maxHitCases, limit)
	}
	var over []cases.Case
	for _, c := range a.Book().List() {
		if c.Rule == RuleCaseLimit {
			over = append(over, c)
		}
	}
	if len(over) != 1 || over[0].State != cases.NeedsHelp || !strings.Contains(over[0].Reason, fmt.Sprint(maxHitCases)) {
		t.Fatalf("the overflow cases: %+v", over)
	}
	if want := uint64(hits - maxHitCases); a.st.DroppedHits != want {
		t.Fatalf("%d hits counted as dropped, want %d", a.st.DroppedHits, want)
	}
	// A hit from a source that has a case is still added to it at the cap.
	a.fileHit(site, hitFrom(addrN(0), "origin.foreign", "alert_only", t0.Add(time.Hour)))
	if x := a.extras[a.st.Windows[hitKey(site.Name, "origin.foreign", cases.AlertOnly, addrN(0).String())].CaseID]; x == nil || x.Count != 2 {
		t.Fatalf("a repeated hit at the cap was not added to its case: %+v", x)
	}
	// Cases that do not come from hits still open in the reserve, and the
	// book refuses past its own limit.
	if _, err := a.Book().Open(cases.Spec{Rule: RuleShell, Action: cases.AlertOnly, State: cases.Open}, t0); err != nil {
		t.Fatalf("a case of another origin did not open at the hit cap: %v", err)
	}
	a.Tick(context.Background(), t0.Add(2*time.Hour), false)
	if n := a.Book().Len(); n > limit {
		t.Fatalf("after a pass the book holds %d cases, over the limit %d", n, limit)
	}
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	if m.HeapAlloc > 64<<20 {
		t.Fatalf("heap after one million hits: %d MiB, want under 64", m.HeapAlloc>>20)
	}
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Status(f.dir, &out, t0); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("hits dropped at the case limit: %d\n", hits-maxHitCases); !strings.Contains(out.String(), want) {
		t.Fatalf("status lacks %q:\n%s", want, out.String())
	}
	if !strings.Contains(out.String(), "needs_help: 1\n") {
		t.Fatalf("status does not show the overflow case:\n%s", out.String())
	}

	// Acknowledged cases make room: the oldest resolved cases leave early,
	// the overflow case ends by itself and new sources are filed again.
	now := t0.Add(3 * time.Hour)
	acked := 0
	for _, c := range a.Book().List() {
		if c.State == cases.Open && acked < maxHitCases/4 {
			if _, err := a.Book().Move(c.ID, cases.Resolved, cases.CauseOperatorAcknowledged, now); err != nil {
				t.Fatal(err)
			}
			acked++
		}
	}
	a.Tick(context.Background(), now, false)
	if n := a.Book().Len(); n > a.lowWater() {
		t.Fatalf("%d cases after resolved cases made room, want at most %d", n, a.lowWater())
	}
	if c, _ := a.Book().Get(over[0].ID); c.State != cases.Resolved {
		t.Fatalf("the overflow case did not end when the book had room: %+v", c)
	}
	before := a.Book().Len()
	a.fileHit(site, hitFrom(addrN(hits+1), "origin.foreign", "alert_only", now))
	if a.Book().Len() != before+1 {
		t.Fatal("a hit from a new source was not filed after the book had room")
	}
}

// With the cap reached one save is small and quick, a pass with nothing new
// writes nothing, and a pass that only raised counters is not written until
// the counters interval has passed.
func TestSaveCostIsBounded(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	a := f.open()
	site := a.cfg.Sites[0]
	// Contained cases with a history step are the largest a hit opens.
	for i := uint32(0); a.st.DroppedHits == 0; i++ {
		a.fileHit(site, hitFrom(addrN(i), "fixture.path-marker", "reject", t0))
	}
	ctx := context.Background()
	a.Tick(ctx, t0, false) // every case is told: the largest state there is
	if a.Book().Len() < maxHitCases {
		t.Fatalf("the book holds %d cases, the cap was not reached", a.Book().Len())
	}
	// One save as the agent makes it, synced to the disk.
	a.dirty = true
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}
	// The budget is the agent's own work: building and writing the state.
	// The sync that ends a save takes what the test machine's disk takes
	// (a Windows CI runner: 105 to 153 ms on some days, for the same 5 MB
	// this machine syncs in 26 ms), so the timed saves do not sync. The
	// size check below bounds what a sync has to write.
	defer func(s func(*os.File) error) { syncFile = s }(syncFile)
	syncFile = func(*os.File) error { return nil }
	best := time.Hour
	for i := 0; i < 10 && best >= 50*time.Millisecond*raceSlowdown; i++ {
		a.dirty = true
		start := time.Now()
		if err := a.Save(); err != nil {
			t.Fatal(err)
		}
		best = min(best, time.Since(start))
	}
	info, err := os.Stat(filepath.Join(f.dir, FileCases))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() >= 8<<20 || int64(a.savedBytes) != info.Size() {
		t.Fatalf("one save wrote %d bytes (counted %d), want under 8 MiB", info.Size(), a.savedBytes)
	}
	// The budget is for a normal build; the race detector (CI runs Linux
	// with -race) makes the same save several times slower.
	if budget := 100 * time.Millisecond * raceSlowdown; best >= budget {
		t.Fatalf("one save took %v, want under %v (race detector: %v)", best, budget, raceEnabled)
	}
	t.Logf("%d cases: %d bytes, %v", a.Book().Len(), info.Size(), best)

	// A pass with no change writes nothing.
	a.Tick(ctx, t0.Add(2*time.Second), true) // settles what the saves above left
	saves, was := a.saves, casesFile(t, f.dir)
	stamp, _ := os.Stat(filepath.Join(f.dir, FileCases))
	for i := 2; i <= 6; i++ {
		a.Tick(ctx, t0.Add(time.Duration(2*i)*time.Second), i == 4)
	}
	after, _ := os.Stat(filepath.Join(f.dir, FileCases))
	if a.saves != saves || !bytes.Equal(was, casesFile(t, f.dir)) || !os.SameFile(stamp, after) {
		t.Fatalf("passes with no change wrote the cases file %d times", a.saves-saves)
	}

	// A repeated hit raises a counter only: it waits for the interval.
	a.fileHit(site, hitFrom(addrN(0), "fixture.path-marker", "reject", t0.Add(13*time.Second)))
	a.Tick(ctx, t0.Add(14*time.Second), false)
	if a.saves != saves {
		t.Fatal("a change of a counter alone was written at once")
	}
	a.Tick(ctx, t0.Add(14*time.Second+countersEvery), false)
	if a.saves != saves+1 || !bytes.Contains(casesFile(t, f.dir), []byte(`"count":2`)) {
		t.Fatalf("the counter was not written after the interval (%d saves)", a.saves-saves)
	}
	// Close writes counters whatever the interval.
	a.fileHit(site, hitFrom(addrN(0), "fixture.path-marker", "reject", t0.Add(50*time.Second)))
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(casesFile(t, f.dir), []byte(`"count":3`)) {
		t.Fatal("Close did not write the counters")
	}
}

// A cases file whose highest id is far above the old replay limit, with ten
// live cases, loads at once.
func TestRestartAfterManyIDs(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	const next = 4_194_304 + 1_000_000
	st := &savedState{Version: 1, Next: next}
	for i := uint64(0); i < 10; i++ {
		id := next - 500_000*i - 7
		st.Cases = append(st.Cases, savedCase{ID: id, Rule: "origin.foreign", Unit: "fixture-site", Action: cases.AlertOnly,
			State: cases.Open, OpenedAt: t0, UpdatedAt: t0, Extra: extra{Site: "fixture-site", Source: addrN(uint32(i)).String(), Count: 1}})
	}
	if _, err := writeCases(filepath.Join(f.dir, FileCases), st); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	book, extras, loaded, err := loadCases(filepath.Join(f.dir, FileCases))
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if took >= 100*time.Millisecond {
		t.Fatalf("the load took %v, want under 100 ms", took)
	}
	if book.Len() != 10 || len(extras) != 10 || loaded.Next != next || book.Next() != next {
		t.Fatalf("loaded %d cases, next %d", book.Len(), book.Next())
	}
	a := f.open() // the agent starts over that file
	c, err := a.Book().Open(cases.Spec{Rule: "r", Action: cases.AlertOnly, State: cases.Open}, t0)
	if err != nil || c.ID != next+1 {
		t.Fatalf("the next case is %d (%v), want %d", c.ID, err, next+1)
	}
	if got, ok := a.Book().Get(next - 7); !ok || got.State != cases.Open {
		t.Fatalf("a live case was lost: %+v", got)
	}
	// A repeated or zero id is still refused, not loaded.
	st.Cases[1].ID = st.Cases[0].ID
	if _, _, err := restoreBook(st); err == nil {
		t.Fatal("a cases file with a repeated id was loaded")
	}
	st.Cases[1].ID = 0
	if _, _, err := restoreBook(st); err == nil {
		t.Fatal("a cases file with a zero id was loaded")
	}
}

// The same source and rule one hour apart, the case still open: its count is
// raised, no second case opens, and the operator is told of it again.
func TestRepeatHitsFoldIntoOpenCase(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	a := f.open()
	link := &captured{}
	connect(t, a, link, t0)
	site := a.cfg.Sites[0]
	src := netip.MustParseAddr("203.0.113.9")
	a.fileHit(site, hitFrom(src, "origin.foreign", "alert_only", t0))
	a.Flush(t0)
	list := a.Book().List()
	if len(list) != 1 || list[0].State != cases.Open {
		t.Fatalf("cases after the first hit: %+v", list)
	}
	id := list[0].ID
	told := len(link.notices(t))
	if told != 1 {
		t.Fatalf("%d notices after the first hit, want 1", told)
	}
	later := t0.Add(time.Hour)
	a.fileHit(site, hitFrom(src, "origin.foreign", "alert_only", later))
	a.Flush(later)
	list = a.Book().List()
	if len(list) != 1 || list[0].ID != id || list[0].State != cases.Open {
		t.Fatalf("cases after the hit one hour later: %+v", list)
	}
	if x := a.extras[id]; x.Count != 2 || !x.LastAt.Equal(later) {
		t.Fatalf("the case stands for %+v, want count 2", x)
	}
	if n := link.notices(t); len(n) != 2 || n[1].CaseID != id {
		t.Fatalf("the operator was not told again of the same case: %d notices", len(n))
	}
	// Inside the new window a hit only raises the count.
	a.fileHit(site, hitFrom(src, "origin.foreign", "alert_only", later.Add(time.Second)))
	a.Flush(later.Add(time.Second))
	if x := a.extras[id]; x.Count != 3 || len(link.notices(t)) != 2 || a.Book().Len() != 1 {
		t.Fatalf("a hit inside the window: count %d, %d notices, %d cases", x.Count, len(link.notices(t)), a.Book().Len())
	}
	// Once the operator acknowledged the case, the next hit is a new case.
	if err := a.HandleTap(context.Background(), wire.Tap{CaseID: id, Button: "acknowledge"}, later.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	a.fileHit(site, hitFrom(src, "origin.foreign", "alert_only", later.Add(2*time.Minute)))
	if list = a.Book().List(); len(list) != 2 || list[1].State != cases.Open || a.extras[list[1].ID].Count != 1 {
		t.Fatalf("a hit after the acknowledgement: %+v", list)
	}
}

// A refused-request case that takes hits in several windows is one case in
// the source's digest, with the hits since the operator was last told.
func TestDigestCountsAFoldedCaseOnce(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	a := f.open()
	link := &captured{}
	connect(t, a, link, t0)
	site := a.cfg.Sites[0]
	src := netip.MustParseAddr("203.0.113.9")
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	a.fileHit(site, hitFrom(src, "fixture.path-marker", "reject", at(0)))
	a.Flush(at(0)) // the first case of the source: its own notice
	for _, s := range []int{30, 70, 100, 140, 200} {
		a.fileHit(site, hitFrom(src, "fixture.path-marker", "reject", at(s)))
		a.Flush(at(s))
	}
	if a.Book().Len() != 1 {
		t.Fatalf("%d cases, want 1", a.Book().Len())
	}
	a.Flush(t0.Add(a.digestWindow() + time.Second))
	var digests []wire.Digest
	for _, m := range link.messages(t) {
		if d, ok := m.(wire.Digest); ok {
			digests = append(digests, d)
		}
	}
	if len(digests) != 1 || digests[0].Cases != 1 || digests[0].Requests != 5 || digests[0].Last != at(200).Unix() {
		t.Fatalf("digests: %+v, want one with 1 case and the 5 requests after the first notice", digests)
	}
}

// Routine audit lines that emit no signals advance the saved cursor on the
// counter interval rather than rewriting cases.json on every 2-second pass.
func TestAuditCursorAdvanceBatchesSaves(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	logPath := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(logPath, []byte("type=SYSCALL msg=audit(1700000000.001:1): arch=c000003e syscall=59 success=yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := f.open()
	a.cfg.ExecFeed = logPath
	ctx := context.Background()

	// Initial pass records the starting offset and saves immediately.
	a.Tick(ctx, t0, false)
	if !a.st.Feed.Started || a.st.Feed.Offset == 0 {
		t.Fatalf("initial feed state not recorded: %+v", a.st.Feed)
	}
	savesAfterInit := a.saves
	offsetAfterInit := a.st.Feed.Offset

	// Append a routine non-signal line; the cursor advances in memory without
	// rewriting cases.json before countersEvery.
	appendLine := func(line string) {
		t.Helper()
		fh, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer fh.Close()
		if _, err := fh.WriteString(line); err != nil {
			t.Fatal(err)
		}
	}
	appendLine("type=PROCTITLE msg=audit(1700000002.001:2): proctitle=6E6674\n")
	a.Tick(ctx, t0.Add(2*time.Second), false)
	if a.st.Feed.Offset <= offsetAfterInit {
		t.Fatalf("cursor did not advance: %d <= %d", a.st.Feed.Offset, offsetAfterInit)
	}
	if a.saves != savesAfterInit {
		t.Fatalf("routine cursor advance rewrote cases.json at once (%d saves, want %d)", a.saves, savesAfterInit)
	}

	// After countersEvery, the advanced cursor is persisted.
	a.Tick(ctx, t0.Add(2*time.Second+countersEvery), false)
	if a.saves != savesAfterInit+1 {
		t.Fatalf("cursor advance was not saved after countersEvery (%d saves, want %d)", a.saves, savesAfterInit+1)
	}

	// Another cursor advance is flushed immediately on Close.
	offsetBeforeClose := a.st.Feed.Offset
	appendLine("type=PROCTITLE msg=audit(1700000040.001:3): proctitle=6E6674\n")
	a.Tick(ctx, t0.Add(4*time.Second+countersEvery), false)
	if a.st.Feed.Offset <= offsetBeforeClose || a.saves != savesAfterInit+1 {
		t.Fatalf("pre-close state: offset=%d (prev %d), saves=%d", a.st.Feed.Offset, offsetBeforeClose, a.saves)
	}
	wantOffset := a.st.Feed.Offset
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	_, _, loaded, err := loadCases(filepath.Join(f.dir, FileCases))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Feed.Offset != wantOffset {
		t.Fatalf("saved feed offset after Close = %d, want %d", loaded.Feed.Offset, wantOffset)
	}
}

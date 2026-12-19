package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

const fixtureCommand = "cmdi.fixture-marker"

// reachSite is a site with a page that runs a command, listed for code
// fixes.
func reachSite(root string, site *Site) {
	data, err := os.ReadFile(filepath.Join("testdata", "codefix", "reach.php"))
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(root, "reach.php"), data, 0o644); err != nil {
		panic(err)
	}
	site.Probes = []string{probeHealth, probeReplay}
}

func holdArmed(more ...func(*pack.SitePart)) func(*pack.RulePart, *pack.SitePart) {
	return func(r *pack.RulePart, s *pack.SitePart) {
		arm(RuleShell, cases.HoldService)(r, s)
		fixSites(more...)(r, s)
	}
}

func newPages(t *testing.T, more ...func(*pack.SitePart)) *wired {
	t.Helper()
	w := newWired(t, "linux", reachSite, holdArmed(more...))
	w.host.outputs[askPS] = fixturePS
	w.host.outputs[askMainPID] = "100\n"
	return w
}

func (w *wired) stops() int {
	n := 0
	for _, argv := range w.host.argvs() {
		if strings.Contains(argv, "stop") {
			n++
		}
	}
	return n
}

func (w *wired) pagesAsked(verb operator.Verb) []string {
	var out []string
	for _, e := range w.edges {
		if e.verb == verb {
			out = append(out, e.arg)
		}
	}
	return out
}

// A shell from a unit whose page was sent a command pattern: the page is
// refused at the front door and the unit keeps running. A shell of a
// request that was already in progress is counted; a later one stops the
// unit.
func TestShellClosesThePageFirst(t *testing.T) {
	w := newPages(t)
	ctx := context.Background()
	w.hitRule(t, fixtureCommand, "/Reach.php/extra?host=x", 1)
	w.a.Signal(ctx, child(300, t0.Add(10*time.Second)), t0.Add(10*time.Second))

	held := w.byAction(cases.HoldService)
	if len(held) != 1 || held[0].State != cases.Held || w.stops() != 0 {
		t.Fatalf("held cases %d, stop commands %d: %v", len(held), w.stops(), w.host.argvs())
	}
	k := w.a.extras[held[0].ID].Contain
	if k.HoldKind != holdKindPath || len(k.HoldPaths) != 1 || k.HoldPaths[0] != "/reach.php" {
		t.Fatalf("hold: %+v", k)
	}
	if got := w.pagesAsked(operator.DenyPath); len(got) != 1 || got[0] != "/reach.php" {
		t.Fatalf("asked of the front door: %+v", w.edges)
	}
	// The page is a candidate for its fix.
	if d := w.draft(t, t0.Add(11*time.Second)); d.ID == 0 {
		t.Fatal("no draft for the page")
	}

	w.a.Signal(ctx, child(301, t0.Add(12*time.Second)), t0.Add(12*time.Second))
	if len(w.byAction(cases.HoldService)) != 1 || w.stops() != 0 || w.a.extras[held[0].ID].Count != 2 {
		t.Fatalf("a shell inside the grace: %d cases, %d stops", len(w.byAction(cases.HoldService)), w.stops())
	}

	w.a.Signal(ctx, child(302, t0.Add(time.Minute)), t0.Add(time.Minute))
	if len(w.byAction(cases.HoldService)) != 2 || w.stops() != 1 {
		t.Fatalf("a later shell: %d cases, %d stops: %v", len(w.byAction(cases.HoldService)), w.stops(), w.host.argvs())
	}
}

// With no page to point at, or a front door that does not take the rule,
// the unit is stopped as before.
func TestShellWithNoPageStopsTheUnit(t *testing.T) {
	w := newPages(t)
	w.a.Signal(context.Background(), child(300, t0.Add(time.Second)), t0.Add(time.Second))
	if w.stops() != 1 || len(w.edges) != 0 {
		t.Fatalf("no suspect page: %d stops, %+v", w.stops(), w.edges)
	}

	// A pattern of another family names no page for a shell.
	w = newPages(t)
	w.hitRule(t, "sqli.fixture-marker", "/reach.php", 1)
	w.a.Signal(context.Background(), child(300, t0.Add(2*time.Second)), t0.Add(2*time.Second))
	if w.stops() != 1 || len(w.pagesAsked(operator.DenyPath)) != 0 {
		t.Fatalf("another family: %d stops, %+v", w.stops(), w.edges)
	}

	// A page hit long before is not a suspect.
	w = newPages(t)
	w.hitRule(t, fixtureCommand, "/reach.php", 1)
	late := t0.Add(suspectWindow + time.Minute)
	w.a.Signal(context.Background(), child(300, late), late)
	if w.stops() != 1 || len(w.pagesAsked(operator.DenyPath)) != 0 {
		t.Fatalf("an old hit: %d stops, %+v", w.stops(), w.edges)
	}

	w = newPages(t)
	w.hitRule(t, fixtureCommand, "/reach.php", 1)
	w.edgeFail = true
	w.a.Signal(context.Background(), child(300, t0.Add(2*time.Second)), t0.Add(2*time.Second))
	held := w.byAction(cases.HoldService)
	if w.stops() != 1 || len(held) != 1 || w.a.extras[held[0].ID].Contain.HoldKind == holdKindPath {
		t.Fatalf("front door refused: %d stops, %d cases", w.stops(), len(held))
	}
}

// The operator's release serves the page again, and a shell after it stops
// the unit.
func TestReleaseServesThePageAgain(t *testing.T) {
	w := newPages(t)
	ctx := context.Background()
	w.hitRule(t, fixtureCommand, "/reach.php", 1)
	w.a.Signal(ctx, child(300, t0.Add(2*time.Second)), t0.Add(2*time.Second))
	c := w.byAction(cases.HoldService)[0]
	if err := w.tap(c.ID, "release_hold", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := w.pagesAsked(operator.RemoveDenyPath); len(got) != 1 || got[0] != "/reach.php" {
		t.Fatalf("asked of the front door: %+v", w.edges)
	}
	if c, _ = w.a.book.Get(c.ID); c.State != cases.Resolved || w.stops() != 0 {
		t.Fatalf("after release: %s, %d stops", c.State, w.stops())
	}
	w.a.Signal(ctx, child(301, t0.Add(2*time.Minute)), t0.Add(2*time.Minute))
	if w.stops() != 1 {
		t.Fatalf("a shell after release: %d stops", w.stops())
	}
}

// The page is served again by itself once its fix is in place, and a page
// with its fix is no longer a suspect.
func TestFixedPageIsServedAgain(t *testing.T) {
	w := newPages(t, armTemplate("guard-command", 10))
	ctx := context.Background()
	w.hitRule(t, fixtureCommand, "/reach.php", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	w.a.Signal(ctx, child(300, t0.Add(3*time.Second)), t0.Add(3*time.Second))
	c := w.byAction(cases.HoldService)[0]
	w.a.checkReleases(ctx, t0.Add(4*time.Second))
	if c, _ = w.a.book.Get(c.ID); c.State != cases.Held {
		t.Fatalf("before the fix: %s", c.State)
	}

	before := sentOf[wire.Probe](t, w)[0]
	w.probed(t, before.ID, 200, 404)
	w.host.now = t0.Add(5 * time.Second)
	w.answer(t, d.ID, "guard.masked.diff", w.host.now)
	fix := w.one(t, RuleFix)
	if rec := w.a.extras[fix.ID].Fix; rec.Template != "guard-command" || rec.Stage != fixApplied {
		t.Fatalf("fix: %+v", rec)
	}
	w.a.checkReleases(ctx, t0.Add(6*time.Second))
	if c, _ = w.a.book.Get(c.ID); c.State != cases.Resolved || w.a.extras[c.ID].Contain.Released != string(cases.CodeFixed) {
		t.Fatalf("after the fix: %s, released by %q", c.State, w.a.extras[c.ID].Contain.Released)
	}
	if got := w.pagesAsked(operator.RemoveDenyPath); len(got) != 1 || w.stops() != 0 {
		t.Fatalf("asked of the front door: %+v, %d stops", w.edges, w.stops())
	}

	// Another pattern for the fixed page, then a shell: the page is not
	// the way in, so the unit is stopped.
	w.hitRule(t, fixtureCommand, "/reach.php", 20)
	w.a.Signal(ctx, child(301, t0.Add(30*time.Second)), t0.Add(30*time.Second))
	if w.stops() != 1 || len(w.pagesAsked(operator.DenyPath)) != 1 {
		t.Fatalf("a shell with the page fixed: %d stops, %+v", w.stops(), w.edges)
	}
}

func TestPageTemplate(t *testing.T) {
	root := t.TempDir()
	put(t, filepath.Join(root, "reach.php"), "<?php\n", 0o644)
	site := Site{Name: "fixture-site", Root: root}
	for in, want := range map[string]string{
		"/reach.php":            "/reach.php",
		"/REACH.php?host=x":     "/reach.php",
		"/reach.php/more/parts": "/reach.php",
		"//reach.php":           "/reach.php",
		"/api/v1/run":           "/api/v1/run",
		"/a/*":                  "",
		"/a/{id}":               "",
		"/a b":                  "",
		"/a%2fb":                "",
		"":                      "",
		"/":                     "",
		"/1/2/3/4/5/6/7/8/9":    "",
	} {
		if got, _ := pageTemplate(site, in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// In steps: a shell closes the page it came through and its process is
// ended; the unit keeps running. A shell after the page was closed came
// another way, and stops the unit.
func TestShellInStepsClosesThePage(t *testing.T) {
	w := newPages(t, stepped)
	ctx := context.Background()
	w.hitRule(t, fixtureCommand, "/Reach.php/extra?host=x", 1)
	w.a.Signal(ctx, child(120, t0.Add(10*time.Second)), t0.Add(10*time.Second))
	if got := w.pagesAsked(operator.DenyPath); len(got) != 1 || got[0] != "/reach.php" || w.stops() != 0 {
		t.Fatalf("asked of the front door: %+v, ran %v", w.edges, w.host.argvs())
	}
	if got := w.host.argvs(); len(got) != 1 || got[0] != "kill -KILL 120 121" {
		t.Fatalf("the process: ran %v", got)
	}
	w.a.Signal(ctx, child(122, t0.Add(time.Minute)), t0.Add(time.Minute))
	if w.stops() != 1 {
		t.Fatalf("a shell after the page was closed: %v", w.host.argvs())
	}
}

// In steps with no page to point at: the process is ended, the shell is a
// case, and the unit keeps running.
func TestShellInStepsWithNoPage(t *testing.T) {
	w := newPages(t, stepped)
	w.a.Signal(context.Background(), child(120, t0.Add(time.Second)), t0.Add(time.Second))
	if w.stops() != 0 || len(w.edges) != 0 || len(w.byAction(cases.KillChild)) != 1 || len(w.byAction(cases.HoldService)) != 0 {
		t.Fatalf("no suspect page: ran %v, edges %+v, cases %+v", w.host.argvs(), w.edges, w.a.Book().List())
	}
}

// Strict/banking packs set page-hold=0: a shell immediately stops the whole
// service rather than leaving the unit running behind a path hold.
func TestPageHoldZeroForcesFullServiceStop(t *testing.T) {
	w := newPages(t, func(s *pack.SitePart) {
		if s.Thresholds == nil {
			s.Thresholds = map[string]uint64{}
		}
		s.Thresholds[ThresholdPageHold] = 0
	})
	ctx := context.Background()
	w.hitRule(t, fixtureCommand, "/Reach.php?host=x", 1)
	w.a.Signal(ctx, child(300, t0.Add(10*time.Second)), t0.Add(10*time.Second))
	if w.stops() != 1 || len(w.edges) != 0 {
		t.Fatalf("page-hold=0: stops=%d edges=%+v (want 1 stop, 0 path holds)", w.stops(), w.edges)
	}
}

// When an exploit bypasses the front door (200 OK, no prior command hit),
// holdPages correlates recent non-static requests from the front-door ring
// and isolates only the triggering path instead of stopping the service.
func TestRingCorrelatedPageHoldOnBypass(t *testing.T) {
	w := newPages(t)
	ctx := context.Background()
	ringFile := filepath.Join(t.TempDir(), "ring")
	mem := make([]byte, frontdoor.RingSize(16, 0))
	ring, err := frontdoor.NewRing(mem, 16, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Static asset, rejected probe, and stale request must all be ignored;
	// only the recent 200 OK /intranet/hello bypass request should be held.
	ring.Put(&frontdoor.Record{Time: t0.Add(-30 * time.Second), Method: "GET", Path: "/old/page", Status: 200})
	ring.Put(&frontdoor.Record{Time: t0.Add(8 * time.Second), Method: "GET", Path: "/static/app.css", Status: 200})
	ring.Put(&frontdoor.Record{Time: t0.Add(9 * time.Second), Method: "GET", Path: "/blocked/probe", Status: 403, Flags: frontdoor.FlagRejected})
	ring.Put(&frontdoor.Record{Time: t0.Add(9 * time.Second), Method: "GET", Path: "/intranet/hello", Status: 200})
	if err := os.WriteFile(ringFile, mem, 0o600); err != nil {
		t.Fatal(err)
	}
	w.a.cfg.Sites[0].Ring = ringFile

	w.a.Signal(ctx, child(300, t0.Add(10*time.Second)), t0.Add(10*time.Second))
	if w.stops() != 0 {
		t.Fatalf("ring correlation should keep unit running, got stops=%d (%v)", w.stops(), w.host.argvs())
	}
	if got := w.pagesAsked(operator.DenyPath); len(got) != 1 || got[0] != "/intranet/hello" {
		t.Fatalf("correlated deny paths = %v, want [/intranet/hello]", got)
	}
}

package agent

import (
	"bytes"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

var attacker = netip.MustParseAddr("203.0.113.7")

// attack files n hits of one rule the front door refused for the fixture
// site.
func (u *updHost) attack(rule string, n int, at time.Time) {
	for i := 0; i < n; i++ {
		u.a.fileHit(u.cfg.Sites[0], hitFrom(attacker, rule, "reject", at))
	}
}

// lookups returns the cvelookup requests on the link.
func (u *updHost) lookups(t *testing.T) []wire.CVELookup {
	t.Helper()
	var out []wire.CVELookup
	for _, m := range u.link.messages(t) {
		if q, ok := m.(wire.CVELookup); ok {
			out = append(out, q)
		}
	}
	return out
}

// looked answers the last cvelookup request for its first product.
func (u *updHost) looked(t *testing.T, now time.Time, cves ...wire.LookedCVE) {
	t.Helper()
	asked := u.lookups(t)
	if len(asked) == 0 {
		t.Fatal("no cvelookup request was sent")
	}
	q := asked[len(asked)-1]
	reply := wire.CVELooked{ID: q.ID, KEV: true, Products: make([]wire.LookedProduct, len(q.Products))}
	for i := range reply.Products {
		reply.Products[i].Looked = true
	}
	reply.Products[0].CVEs = cves
	u.line(t, now)(wire.EncodeCVELooked(reply))
}

func (u *updHost) attackCases() []cases.Case {
	var out []cases.Case
	for _, c := range u.a.Book().List() {
		if c.Rule == RuleAttackedCVE {
			out = append(out, c)
		}
	}
	return out
}

// attackedHost is the fixture host with two pending security updates, the
// first of which (apache2) fixes CVE-2026-2222, after a pass at now.
func attackedHost(t *testing.T, mode uint64, more map[string]uint64) *updHost {
	t.Helper()
	values := map[string]uint64{ThresholdSecurityUpdates: mode}
	for name, v := range more {
		values[name] = v
	}
	u := newUpdates(t, thresholds(values))
	u.scan(t0)
	u.advised(t, t0.Add(time.Second), true)
	return u
}

// The front door refuses path traversal for the site, and the web server
// has a pending security update that fixes a vulnerability of that kind:
// the agent asks, names it on one case, and the set counts as exploited.
func TestAttackedCVE(t *testing.T) {
	u := attackedHost(t, 2, nil)
	now := t0.Add(time.Minute)

	// One stray request is not an attack: nothing is asked.
	u.attack("traversal.rooted-file", 2, now)
	u.a.matchCVEs(ctxb, now)
	if got := u.lookups(t); len(got) != 0 {
		t.Fatalf("asked after two refusals: %+v", got)
	}
	// A rule that names no kind of attack counts for nothing.
	u.attack("scanner.fixture", 5, now)
	u.attack("request.path-dots", 1, now)
	u.a.matchCVEs(ctxb, now)
	asked := u.lookups(t)
	want := wire.CVELookup{Type: wire.TypeCVELookup, V: wire.Version, Classes: []string{"CWE-22", "CWE-23", "CWE-36"},
		Products: []wire.LookupProduct{{Vendor: "apache", Name: "http_server", Version: "2.4.71"}}}
	if len(asked) != 1 {
		t.Fatalf("questions: %+v", asked)
	}
	want.ID = asked[0].ID
	if !reflect.DeepEqual(asked[0], want) {
		t.Fatalf("the question: %+v", asked[0])
	}
	// Nothing of the site, the request or its source is in the line.
	for _, l := range u.link.lines {
		if !bytes.Contains(l, []byte(wire.TypeCVELookup)) {
			continue
		}
		for _, private := range []string{u.cfg.Sites[0].Name, "/fixture", attacker.String(), u.cfg.Host, "deb12", "libc6", "glibc", "traversal"} {
			if bytes.Contains(l, []byte(private)) {
				t.Fatalf("the question holds %q: %s", private, l)
			}
		}
	}
	// The same pass again asks nothing more.
	u.a.matchCVEs(ctxb, now.Add(time.Minute))
	if got := u.lookups(t); len(got) != 1 {
		t.Fatalf("asked twice: %+v", got)
	}

	// The answer: one id the pending update fixes, one it does not (the
	// distribution carries fixes back, so its version alone names nothing),
	// and one of a weakness id that was not asked.
	now = now.Add(2 * time.Minute)
	u.looked(t, now,
		wire.LookedCVE{ID: "CVE-2026-2222", CWE: "CWE-22"},
		wire.LookedCVE{ID: "CVE-2026-10009", CWE: "CWE-22", Exploited: true},
		wire.LookedCVE{ID: "CVE-2026-10010", CWE: "CWE-89"})
	found := u.attackCases()
	if len(found) != 1 || found[0].State != cases.NeedsHelp || found[0].Unit != u.cfg.Sites[0].Name {
		t.Fatalf("cases: %+v", found)
	}
	detail := u.a.extras[found[0].ID].Detail
	if detail != "Requests of class path traversal were refused 3 times in 24 hours. apache2 2.4.71 has known vulnerabilities of that class: CVE-2026-2222. A pending security update fixes them." {
		t.Fatalf("detail: %q", detail)
	}
	c, rec := u.theCase(t)
	if got := u.a.exploitedIDs(rec); !reflect.DeepEqual(got, []string{"CVE-2026-2222"}) || len(rec.Exploited) != 0 {
		t.Fatalf("exploited: %v, on the list %v", got, rec.Exploited)
	}
	if d := u.a.extras[c.ID].Detail; d != "2 security updates pending: apache2, libc6. Of a kind of attack refused on this host: CVE-2026-2222." {
		t.Fatalf("the detail of the updates: %q", d)
	}
	// More refusals change no text: the operator is not told again.
	u.attack("traversal.rooted-file", 40, now)
	u.a.matchCVEs(ctxb, now)
	if d := u.a.extras[found[0].ID].Detail; d != detail {
		t.Fatalf("detail after more refusals: %q", d)
	}

	// Threshold 2: the set installs without a tap, as with an id of the
	// list of known exploited vulnerabilities.
	if len(u.ran()) != 0 {
		t.Fatalf("ran before the pass: %v", u.ran())
	}
	u.pass(now.Add(time.Minute))
	u.pass(now.Add(2 * time.Minute))
	if got := u.ran(); len(got) == 0 || got[0] != runTwo {
		t.Fatalf("an attacked set: ran %v", got)
	}
	_, rec = u.theCase(t)
	if !rec.Auto {
		t.Fatalf("record: %+v", rec)
	}
	// Installed: nothing is pending for the product, and the case ends.
	u.answerProbe(t, now.Add(3*time.Minute), 200)
	u.a.matchCVEs(ctxb, now.Add(4*time.Minute))
	if found := u.attackCases(); len(found) != 1 || found[0].State != cases.Resolved {
		t.Fatalf("after the install: %+v", found)
	}
	if st := u.a.st.CVE; len(st.Own) != 0 {
		t.Fatalf("own hits after the install: %+v", st.Own)
	}
}

// Threshold 1: the vulnerability is named and the install waits for its
// button. When the attacks stop, the case ends and the set no longer counts
// as exploited.
func TestAttackedCVEWaitsAndEnds(t *testing.T) {
	u := attackedHost(t, 1, nil)
	now := t0.Add(time.Minute)
	u.attack("traversal.short-name", 3, now)
	u.a.matchCVEs(ctxb, now)
	u.looked(t, now.Add(time.Minute), wire.LookedCVE{ID: "CVE-2026-2222", CWE: "CWE-23", Exploited: true})
	u.pass(now.Add(2 * time.Minute))
	found := u.attackCases()
	if len(found) != 1 || len(u.ran()) != 0 {
		t.Fatalf("cases %+v, ran %v", found, u.ran())
	}
	if d := u.a.extras[found[0].ID].Detail; !strings.HasSuffix(d, "of that class: CVE-2026-2222 (known exploited). A pending security update fixes them.") {
		t.Fatalf("detail: %q", d)
	}
	// What is kept survives a restart of the agent.
	if err := u.a.Save(); err != nil {
		t.Fatal(err)
	}
	if st := u.a.st.CVE; len(st.Refused) != 1 || len(st.Found) != 1 || !reflect.DeepEqual(st.Own, []string{"CVE-2026-2222"}) {
		t.Fatalf("state: %+v", st)
	}

	// A day later nothing of the kind was refused any more.
	later := now.Add(25 * time.Hour)
	u.a.matchCVEs(ctxb, later)
	if found := u.attackCases(); len(found) != 1 || found[0].State != cases.Resolved {
		t.Fatalf("after the attacks stopped: %+v", found)
	}
	c, rec := u.theCase(t)
	if got := u.a.exploitedIDs(rec); len(got) != 0 {
		t.Fatalf("still exploited: %v", got)
	}
	if d := u.a.extras[c.ID].Detail; d != "2 security updates pending: apache2, libc6." {
		t.Fatalf("the detail of the updates: %q", d)
	}
	// The next attack opens a new case.
	u.attack("traversal.short-name", 3, later)
	u.a.matchCVEs(ctxb, later)
	open := 0
	for _, c := range u.attackCases() {
		if c.State == cases.NeedsHelp {
			open++
		}
	}
	if open != 1 || len(u.attackCases()) != 2 {
		t.Fatalf("after the next attack: %+v", u.attackCases())
	}
}

// No vulnerability to name: no case, and nothing new is said. A kind of
// attack no pending product could have: no question at all.
func TestAttackedCVENothingToName(t *testing.T) {
	u := attackedHost(t, 2, nil)
	now := t0.Add(time.Minute)
	u.attack("sqli.fixture", 4, now)
	u.a.matchCVEs(ctxb, now)
	if got := u.lookups(t); len(got) != 1 || !reflect.DeepEqual(got[0].Classes, []string{"CWE-89"}) {
		t.Fatalf("questions: %+v", got)
	}
	u.looked(t, now.Add(time.Minute))
	u.pass(now.Add(2 * time.Minute))
	c, rec := u.theCase(t)
	if len(u.attackCases()) != 0 || len(u.ran()) != 0 || len(u.a.exploitedIDs(rec)) != 0 {
		t.Fatalf("cases %+v, ran %v", u.attackCases(), u.ran())
	}
	if d := u.a.extras[c.ID].Detail; d != "2 security updates pending: apache2, libc6." {
		t.Fatalf("the detail of the updates: %q", d)
	}

	// An id of another weakness id than the kind refused names nothing,
	// and an answer for another question is dropped.
	u.attack("xxe.external-entity", 3, now)
	u.a.matchCVEs(ctxb, now.Add(3*time.Minute))
	asked := u.lookups(t)
	if len(asked) != 2 {
		t.Fatalf("questions: %+v", asked)
	}
	dropped := u.a.Dropped
	stale := wire.CVELooked{ID: asked[0].ID, KEV: true, Products: []wire.LookedProduct{{Looked: true, CVEs: []wire.LookedCVE{{ID: "CVE-2026-2222", CWE: "CWE-89"}}}}}
	u.line(t, now.Add(4*time.Minute))(wire.EncodeCVELooked(stale))
	if u.a.Dropped != dropped+1 || len(u.attackCases()) != 0 {
		t.Fatalf("a stale answer: dropped %d, cases %+v", u.a.Dropped-dropped, u.attackCases())
	}
	long := wire.CVELooked{ID: asked[1].ID, KEV: true, Products: make([]wire.LookedProduct, 2)}
	u.line(t, now.Add(4*time.Minute))(wire.EncodeCVELooked(long))
	if u.a.Dropped != dropped+2 || len(u.attackCases()) != 0 {
		t.Fatalf("an answer for two products: dropped %d", u.a.Dropped-dropped)
	}
}

// The threshold turns the question off; a host with no pending update of a
// known product, or with no CVE ids known for it, asks nothing either.
func TestAttackedCVEOffAndNothingPending(t *testing.T) {
	off := attackedHost(t, 2, map[string]uint64{ThresholdCVELookup: 0})
	now := t0.Add(time.Minute)
	off.attack("traversal.rooted-file", 9, now)
	off.a.matchCVEs(ctxb, now)
	if got := off.lookups(t); len(got) != 0 {
		t.Fatalf("asked with the threshold at 0: %+v", got)
	}

	// The CVE ids of the set are not known yet: nothing could be named.
	early := newUpdates(t, nil)
	early.scan(t0)
	early.attack("traversal.rooted-file", 9, now)
	early.a.matchCVEs(ctxb, now)
	if got := early.lookups(t); len(got) != 0 {
		t.Fatalf("asked before the ids of the set were known: %+v", got)
	}

	// No answer: the question is given up and asked again later, and
	// nothing is said meanwhile.
	u := attackedHost(t, 2, nil)
	u.attack("traversal.rooted-file", 3, now)
	u.a.matchCVEs(ctxb, now)
	u.a.matchCVEs(ctxb, now.Add(cveWait))
	u.a.matchCVEs(ctxb, now.Add(cveWait+time.Minute))
	if got := u.lookups(t); len(got) != 1 || len(u.attackCases()) != 0 || u.a.st.CVE.AskID != 0 {
		t.Fatalf("a question with no answer: %+v", got)
	}
	u.attack("traversal.rooted-file", 3, now.Add(cveWait+cveRetry))
	u.a.matchCVEs(ctxb, now.Add(cveWait+cveRetry))
	if got := u.lookups(t); len(got) != 2 {
		t.Fatalf("asked again: %+v", got)
	}
}

// A Windows host: the products are the packages of the pack's snapshot the
// Windows package manager installs, at the version it lists. That version
// is the publisher's own, so a vulnerability is named by it, and the case
// says so. Nothing is installed for it here.
func TestAttackedCVEWindowsSnapshot(t *testing.T) {
	const nodePkg = "OpenJS.NodeJS.LTS"
	w := newWin(t, func(r *pack.RulePart, s *pack.SitePart) {
		r.Snapshot = []pack.SnapshotLine{
			{Product: "fixture-node", FixedVersion: "20.11.1", Package: nodePkg, Installer: pack.InstallerWinget},
			{Product: "fixture-tomcat", FixedVersion: winVersion, Package: winPkg, Installer: pack.InstallerWinget},
		}
		delete(s.Allowlists, "restart:fixture-runtime")
	})
	w.host.outputs[w.ask(wingetListArgv(w.a.env, nodePkg))] = "Name    Id                Version Source\n---------------------------------------\nNode.js OpenJS.NodeJS.LTS 20.10.0 winget\n"
	link := &captured{}
	connect(t, w.a, link, t0)
	now := t0.Add(time.Minute)
	for i := 0; i < 3; i++ {
		w.a.fileHit(w.cfg.Sites[0], hitFrom(attacker, "cmdi.fixture", "reject", now))
	}
	w.a.matchCVEs(ctxb, now)
	var asked []wire.CVELookup
	for _, m := range link.messages(t) {
		if q, ok := m.(wire.CVELookup); ok {
			asked = append(asked, q)
		}
	}
	// The package of the snapshot that is in no product table is not asked
	// about.
	if len(asked) != 1 || !reflect.DeepEqual(asked[0].Classes, []string{"CWE-77", "CWE-78"}) ||
		!reflect.DeepEqual(asked[0].Products, []wire.LookupProduct{{Vendor: "nodejs", Name: "node.js", Version: "20.10.0"}}) {
		t.Fatalf("questions: %+v", asked)
	}
	line, err := wire.EncodeCVELooked(wire.CVELooked{ID: asked[0].ID, Products: []wire.LookedProduct{{Looked: true, CVEs: []wire.LookedCVE{{ID: "CVE-2026-10011", CWE: "CWE-78"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	w.a.HandleLine(ctxb, bytes.TrimSpace(line), now.Add(time.Minute))
	var found []cases.Case
	for _, c := range w.a.Book().List() {
		if c.Rule == RuleAttackedCVE {
			found = append(found, c)
		}
	}
	if len(found) != 1 || found[0].State != cases.NeedsHelp {
		t.Fatalf("cases: %+v", found)
	}
	if d := w.a.extras[found[0].ID].Detail; d != "Requests of class command injection were refused 3 times in 24 hours. fixture-node 20.10.0 has known vulnerabilities of that class: CVE-2026-10011. They are named by the version alone." {
		t.Fatalf("detail: %q", d)
	}
}

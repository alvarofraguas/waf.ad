package frontdoor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// dailyLines returns the per-rule, per-path lines of the daily observe
// report: the observe.daily records that carry a path.
func (s *site) dailyLines() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Event
	for _, ev := range s.events {
		if ev.Rule == RuleObserveDaily && ev.Path != "" {
			out = append(out, ev)
		}
	}
	return out
}

func (s *site) eventsOf(rule string) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Event
	for _, ev := range s.events {
		if ev.Rule == rule {
			out = append(out, ev)
		}
	}
	return out
}

func markerBody() []byte { return append([]byte("note="), marker...) }

// Review C2: a signed per-path exception. The rule is counted as observed
// on the excepted paths and still refuses everywhere else.
func TestPathException(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["except:fixture.body-marker"] = []string{"/api/import", "/reports/{id}/notes"}
	})
	form := "application/x-www-form-urlencoded"
	want(t, s.do(srcA, post("/api/import", form, markerBody())), 200)
	want(t, s.do(srcA, post("/API/Import", form, markerBody())), 200)
	want(t, s.do(srcA, post("/api/%69mport", form, markerBody())), 200) // an encoded spelling of the same path
	want(t, s.do(srcA, post("/reports/41/notes", form, markerBody())), 200)
	if got := s.web.got(); len(got) != 4 || !bytes.Contains(got[0].Body, marker) {
		t.Fatalf("the web server got %d requests", len(got))
	}
	evs := s.eventsOf("fixture.body-marker")
	if len(evs) != 4 {
		t.Fatalf("excepted hits recorded: %d", len(evs))
	}
	for _, ev := range evs {
		if !ev.Observed || ev.Action != cases.Reject {
			t.Fatalf("an excepted hit was not recorded as observed: %+v", ev)
		}
	}
	if s.srv.Stats.Observed.Load() != 4 || s.srv.Stats.Rejected.Load() != 0 {
		t.Fatalf("observed=%d rejected=%d", s.srv.Stats.Observed.Load(), s.srv.Stats.Rejected.Load())
	}

	// The same rule on any other path, and any other rule on the excepted
	// path, still refuse.
	want(t, s.do(srcA, post("/form", form, markerBody())), 403)
	want(t, s.do(srcA, post("/api/import/extra", form, markerBody())), 403)
	want(t, s.do(srcA, post("/reports/41", form, markerBody())), 403)
	want(t, s.do(srcA, get("/api/import?q=fixture+marker%3Dquery")), 403)
	if len(s.web.got()) != 4 {
		t.Fatal("the web server received a refused request")
	}

	// The exception is reported with the daily counts.
	s.srv.Tick()
	s.advance(24 * time.Hour)
	s.srv.Tick()
	lines := s.dailyLines()
	if len(lines) != 2 || lines[0].Path != "/api/import" || lines[0].Detail != "rule=fixture.body-marker would-block=4 path-hits=3" ||
		lines[1].Path != "/reports/41/notes" {
		t.Fatalf("daily lines = %+v", lines)
	}
}

func TestPathExceptionConfig(t *testing.T) {
	for name, edit := range map[string]func(al map[string][]string){
		"framing":          func(al map[string][]string) { al["except:"+RuleFraming] = []string{"/x"} },
		"connection cap":   func(al map[string][]string) { al["except:"+RuleCapConnections] = []string{"/x"} },
		"reject_auth":      func(al map[string][]string) { al["except:"+RuleLoginAbuse] = []string{"/login"} },
		"operator deny":    func(al map[string][]string) { al["except:"+RuleDenyPath] = []string{"/x"} },
		"no rule":          func(al map[string][]string) { al["except:"] = []string{"/x"} },
		"relative path":    func(al map[string][]string) { al["except:fixture.body-marker"] = []string{"api/import"} },
		"star in the path": func(al map[string][]string) { al["except:fixture.body-marker"] = []string{"/a/*/b"} },
	} {
		p := fixturePack(t)
		edit(p.Site.Allowlists)
		if _, err := FromPack(p); err == nil {
			t.Errorf("%s: the pack was accepted", name)
		}
	}
	p := fixturePack(t)
	p.Site.Allowlists["except:fixture.body-marker"] = []string{"/api/*"}
	p.Site.Allowlists["except:"+RuleSessionNeeded] = []string{"/export/public"}
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.excepted("fixture.body-marker", candidatePaths("/api/a/b")) || cfg.excepted("fixture.body-marker", candidatePaths("/apix")) ||
		cfg.excepted("fixture.path-marker", candidatePaths("/api/a")) {
		t.Fatal("exception templates do not match as path marks do")
	}
}

// An exception also covers a rule of the front door itself.
func TestPathExceptionForFrontDoorRule(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.PathMarks["/export/*"] = []string{MarkSession}
		p.Site.Allowlists["except:"+RuleSessionNeeded] = []string{"/export/public"}
	})
	want(t, s.do(srcA, get("/export/public")), 200)
	want(t, s.do(srcA, get("/export/private")), 403)
	if ev, ok := s.event(RuleSessionNeeded); !ok || !ev.Observed {
		t.Fatalf("session.required on the excepted path = %+v, %v", ev, ok)
	}
}

// The daily observe case carries, per rule, how often it would have refused
// and its top paths. Paths only: no query and no body reach the report.
func TestObserveDailyReport(t *testing.T) {
	dir := t.TempDir()
	state := func(o *Options) { o.StateDir = dir }
	observing := func(p *pack.Pack) { delete(p.Site.Allowlists, "promoted") }
	s := newSite(t, observing, state)
	form := "application/x-www-form-urlencoded"
	for i := 0; i < 3; i++ {
		want(t, s.do(srcA, post("/api/import?token=fixture-query-value", form, markerBody())), 200)
	}
	want(t, s.do(srcB, post("/form", form, markerBody())), 200)
	want(t, s.do(srcB, post("/form", form, markerBody())), 200)
	for _, p := range []string{"/c", "/d", "/e"} {
		want(t, s.do(srcC, post(p, form, markerBody())), 200)
	}
	want(t, s.do(srcA, get("/api/import", "User-Agent: fixture-marker-agent")), 200)

	// The counts and the paths survive a restart inside the day.
	if err := s.srv.Close(); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(saved, []byte("fixture-query-value")) || bytes.Contains(saved, marker) {
		t.Fatal("the state file holds a query or a body")
	}
	r := newSite(t, observing, state)
	want(t, r.do(srcA, post("/api/import", form, markerBody())), 200)
	r.srv.Tick()
	if r.count(RuleObserveDaily) != 0 {
		t.Fatal("the daily case opened before the day ended")
	}
	r.advance(24 * time.Hour)
	r.srv.Tick()
	r.srv.Tick()

	all := r.eventsOf(RuleObserveDaily)
	if len(all) != 5 || all[0].Path != "" || all[0].Detail != "fixture.body-marker=9 fixture.header-marker=1" {
		t.Fatalf("daily records = %+v", all)
	}
	type line struct{ path, detail string }
	var got []line
	for _, ev := range r.dailyLines() {
		if ev.Action != cases.AlertOnly || ev.Source.IsValid() || ev.Account != "" || ev.Method != "" {
			t.Fatalf("a daily line carries more than a rule and a path: %+v", ev)
		}
		got = append(got, line{ev.Path, ev.Detail})
	}
	wantLines := []line{
		{"/api/import", "rule=fixture.body-marker would-block=9 path-hits=4"},
		{"/form", "rule=fixture.body-marker would-block=9 path-hits=2"},
		{"/c", "rule=fixture.body-marker would-block=9 path-hits=1"},
		{"/api/import", "rule=fixture.header-marker would-block=1 path-hits=1"},
	}
	if fmt.Sprint(got) != fmt.Sprint(wantLines) {
		t.Fatalf("daily lines:\n got %v\nwant %v", got, wantLines)
	}
	// The hit queue holds the same records: one case for the agent, which
	// keys a case by rule, action and source.
	n := 0
	for _, rec := range r.srv.Queue().Records() {
		if rec.Rule == RuleObserveDaily {
			n++
			if rec.Source.IsValid() || rec.Action != string(cases.AlertOnly) || strings.Contains(rec.Path, "?") {
				t.Fatalf("daily record = %+v", rec)
			}
		}
	}
	if n != 5 {
		t.Fatalf("%d daily records in the hit queue", n)
	}
	// The next day starts empty.
	r.advance(24 * time.Hour)
	r.srv.Tick()
	if r.count(RuleObserveDaily) != 5 {
		t.Fatal("a day with no observed hit was reported")
	}
}

func TestObservePathsAreBounded(t *testing.T) {
	o := newObserve()
	for i := 0; i < 4*maxObservePaths; i++ {
		o.Count("fixture.rule", fmt.Sprintf("/p/%d", i))
	}
	o.Count("fixture.rule", "/p/0")
	o.Count("fixture.rule", "/"+strings.Repeat("a", maxRecPath))
	if len(o.paths["fixture.rule"]) != maxObservePaths || o.counts["fixture.rule"] != 4*maxObservePaths+2 || o.paths["fixture.rule"]["/p/0"] != 2 {
		t.Fatalf("paths=%d count=%d", len(o.paths["fixture.rule"]), o.counts["fixture.rule"])
	}
	counts := map[string]uint64{}
	paths := map[string]map[string]uint64{}
	for i := 0; i < 2*observeTopRules; i++ {
		id := fmt.Sprintf("fixture.rule-%02d", i)
		counts[id] = uint64(100 - i)
		paths[id] = map[string]uint64{"/a": 5, "/b": 7, "/c": 7, "/d": 1}
	}
	lines := observeLines(counts, paths)
	if len(lines) != observeTopRules*observeTopPaths || lines[0].Rule != "fixture.rule-00" || lines[0].Path != "/b" ||
		lines[1].Path != "/c" || lines[2].Path != "/a" || lines[3].Rule != "fixture.rule-01" {
		t.Fatalf("lines = %+v", lines[:4])
	}
}

// Review B6: on a path marked refuse-unheld a body over the hold limit is
// refused with 413 instead of streamed, and the web server receives nothing.
func TestRefuseUnheldPath(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.PathMarks["/api/*"] = []string{MarkRefuseUnheld} })
	large := bytes.Repeat([]byte("0123456789abcdef"), 6000) // 96 KiB, over the 64 KiB hold limit
	want(t, s.do(srcA, post("/api/submit", "application/octet-stream", large)), 413)

	var chunked bytes.Buffer
	chunked.WriteString("POST /api/submit HTTP/1.1\r\nHost: www.fixture.example\r\nTransfer-Encoding: chunked\r\n\r\n")
	for off := 0; off < len(large); off += 7000 {
		chunked.Write(appendChunk(nil, large[off:min(off+7000, len(large))]))
	}
	chunked.WriteString("0\r\n\r\n")
	want(t, s.do(srcA, chunked.Bytes()), 413)
	if len(s.web.bytes()) != 0 || s.srv.Stats.Streamed.Load() != 0 {
		t.Fatal("the web server received part of a refused body")
	}
	evs := s.eventsOf(RuleUnheld)
	if len(evs) != 1 || evs[0].Action != cases.Reject || evs[0].Observed || evs[0].Detail != "over-limit" || evs[0].Path != "/api/submit" {
		t.Fatalf("body.unheld = %+v", evs)
	}
	if s.srv.Hold().Used() != 0 {
		t.Fatalf("hold not released: %d", s.srv.Hold().Used())
	}
	ring := s.srv.Ring().Records()
	if last := ring[len(ring)-1]; last.Status != 413 || last.Flags&FlagRejected == 0 || last.Flags&FlagStreamed != 0 {
		t.Fatalf("ring record = %+v", last)
	}

	// A body that fits is held and served there; a large body on a path
	// without the mark is streamed as before.
	small := []byte("a=1&b=2")
	want(t, s.do(srcA, post("/api/submit", "application/x-www-form-urlencoded", small)), 200)
	want(t, s.do(srcA, post("/upload", "application/octet-stream", large)), 200)
	got := s.web.got()
	if len(got) != 2 || !bytes.Equal(got[0].Body, small) || !bytes.Equal(got[1].Body, large) || s.srv.Stats.Streamed.Load() != 1 {
		t.Fatalf("served %d requests, streamed %d", len(got), s.srv.Stats.Streamed.Load())
	}

	// With the hold pool full the marked path refuses and the others stream.
	if !s.srv.Hold().Reserve(s.cfg.HoldTotal) {
		t.Fatal("could not fill the hold")
	}
	want(t, s.do(srcB, post("/api/submit", "application/x-www-form-urlencoded", small)), 503)
	var smallChunked bytes.Buffer
	smallChunked.WriteString("POST /api/submit HTTP/1.1\r\nHost: www.fixture.example\r\nTransfer-Encoding: chunked\r\n\r\n")
	smallChunked.Write(appendChunk(nil, small))
	smallChunked.WriteString("0\r\n\r\n")
	want(t, s.do(srcC, smallChunked.Bytes()), 503)
	if len(s.web.got()) != 2 {
		t.Fatal("the web server received a body the full hold could not take")
	}
	if ev := s.eventsOf(RuleUnheld); len(ev) != 3 || ev[1].Detail != "hold-full" || ev[2].Detail != "hold-full" {
		t.Fatalf("body.unheld = %+v", ev)
	}
	want(t, s.do(srcB, post("/form", "application/x-www-form-urlencoded", small)), 200)
	want(t, s.do(srcB, get("/api/status")), 200) // no body: nothing to hold
	if s.srv.Stats.Streamed.Load() != 2 || s.srv.Hold().Used() != s.cfg.HoldTotal {
		t.Fatalf("streamed=%d held=%d", s.srv.Stats.Streamed.Load(), s.srv.Hold().Used())
	}
}

// The site threshold refuses on every path but the ones marked upload.
func TestRefuseUnheldSite(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["refuse-unheld-bodies"] = 1
		p.Site.PathMarks["/upload"] = []string{MarkUpload}
		p.Site.PathMarks["/media/*"] = []string{MarkUpload, MarkRefuseUnheld}
	})
	if !s.cfg.RefuseUnheld {
		t.Fatal("the threshold was not read")
	}
	large := bytes.Repeat([]byte("0123456789abcdef"), 6000)
	want(t, s.do(srcA, post("/form", "application/octet-stream", large)), 413)
	want(t, s.do(srcA, post("/anything/else", "application/octet-stream", large)), 413)
	if len(s.web.bytes()) != 0 {
		t.Fatal("the web server received a refused body")
	}
	want(t, s.do(srcA, post("/upload", "application/octet-stream", large)), 200)
	want(t, s.do(srcA, post("/media/a.bin", "application/octet-stream", large)), 200) // upload wins
	if got := s.web.got(); len(got) != 2 || !bytes.Equal(got[0].Body, large) || !got[1].Whole {
		t.Fatal("an upload did not arrive whole")
	}
	// A pattern in a streamed upload still aborts it.
	body := append(bytes.Repeat([]byte("x"), 70000), marker...)
	want(t, s.do(srcA, post("/upload", "application/octet-stream", body)), 403)

	if d := newSite(t, nil); d.cfg.RefuseUnheld {
		t.Fatal("the refusal is on without the threshold")
	}
	p := fixturePack(t)
	p.Site.PathMarks["/x"] = []string{"refuse_unheld"}
	if _, err := FromPack(p); err == nil {
		t.Fatal("an unknown mark was accepted")
	}
}

// In observe mode the refusal only counts, like every rule that refuses, and
// a signed exception turns it off for one path.
func TestRefuseUnheldObservedAndExcepted(t *testing.T) {
	large := bytes.Repeat([]byte("0123456789abcdef"), 6000)
	o := newSite(t, func(p *pack.Pack) {
		delete(p.Site.Allowlists, "promoted")
		p.Site.Thresholds["refuse-unheld-bodies"] = 1
	})
	want(t, o.do(srcA, post("/form", "application/octet-stream", large)), 200)
	if ev, ok := o.event(RuleUnheld); !ok || !ev.Observed || o.srv.Stats.Streamed.Load() != 1 {
		t.Fatalf("observed refusal = %+v, %v", ev, ok)
	}
	e := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["refuse-unheld-bodies"] = 1
		p.Site.Allowlists["except:"+RuleUnheld] = []string{"/legacy/import"}
	})
	want(t, e.do(srcA, post("/legacy/import", "application/octet-stream", large)), 200)
	want(t, e.do(srcA, post("/form", "application/octet-stream", large)), 413)
}

func TestNewEdgeFix(t *testing.T) {
	for _, c := range []struct{ kind, arg, value, wantArg, wantValue string }{
		{FixDenyPath, "/Admin//Tools/*", "", "/admin/tools/*", ""},
		{FixDenyPath, "/files/{name}/raw", "", "/files/{name}/raw", ""},
		{FixDenyPath, "/.git/*", "", "/.git/*", ""},
		{FixStripHeader, "X-Powered-By", "", "x-powered-by", ""},
		{FixStripHeader, "Server", "", "server", ""},
		{FixAddHeader, "x-frame-options", "DENY", "X-Frame-Options", "DENY"},
		{FixAddHeader, "X-Frame-Options", "SAMEORIGIN", "X-Frame-Options", "SAMEORIGIN"},
		{FixAddHeader, "X-Content-Type-Options", "nosniff", "X-Content-Type-Options", "nosniff"},
		{FixAddHeader, "Referrer-Policy", "strict-origin-when-cross-origin", "Referrer-Policy", "strict-origin-when-cross-origin"},
		{FixAddHeader, "Strict-Transport-Security", "max-age=31536000", "Strict-Transport-Security", "max-age=31536000"},
		{FixAddHeader, "Strict-Transport-Security", "max-age=0086400; includeSubDomains", "Strict-Transport-Security", "max-age=86400; includeSubDomains"},
		{FixAddHeader, "Content-Security-Policy", "frame-ancestors 'none'", "Content-Security-Policy", "frame-ancestors 'none'"},
		{FixAddHeader, "Content-Security-Policy", "frame-ancestors 'self'", "Content-Security-Policy", "frame-ancestors 'self'"},
	} {
		f, err := NewEdgeFix(c.kind, c.arg, c.value)
		if err != nil || f.Kind != c.kind || f.Arg != c.wantArg || f.Value != c.wantValue {
			t.Errorf("%s %q %q = %+v, %v", c.kind, c.arg, c.value, f, err)
		}
	}
	for _, c := range []struct{ kind, arg, value string }{
		{"restart", "/x", ""},
		{"", "", ""},
		{FixDenyPath, "", ""},
		{FixDenyPath, "/", ""},
		{FixDenyPath, "/*", ""},
		{FixDenyPath, "/{any}/*", ""},
		{FixDenyPath, "admin", ""},
		{FixDenyPath, "/a/*/b", ""},
		{FixDenyPath, "/a b", ""},
		{FixDenyPath, "/a\nb", ""},
		{FixDenyPath, "/a\x00", ""},
		{FixDenyPath, "/café", ""},
		{FixDenyPath, "/admin", "value"},
		{FixDenyPath, "/" + strings.Repeat("a", MaxFixTemplate), ""},
		{FixStripHeader, "", ""},
		{FixStripHeader, "X Powered", ""},
		{FixStripHeader, "X-Powered-By:", ""},
		{FixStripHeader, "Server", "value"},
		{FixStripHeader, "Content-Length", ""},
		{FixStripHeader, "Transfer-Encoding", ""},
		{FixStripHeader, "Content-Type", ""},
		{FixStripHeader, "Set-Cookie", ""},
		{FixStripHeader, "Location", ""},
		{FixStripHeader, strings.Repeat("a", MaxFixHeader+1), ""},
		{FixAddHeader, "X-Frame-Options", ""},
		{FixAddHeader, "X-Frame-Options", "ALLOWALL"},
		{FixAddHeader, "X-Frame-Options", "deny"},
		{FixAddHeader, "X-Frame-Options", "DENY\r\nSet-Cookie: a=b"},
		{FixAddHeader, "X-Content-Type-Options", "sniff"},
		{FixAddHeader, "Referrer-Policy", "unsafe-url"},
		{FixAddHeader, "Strict-Transport-Security", "max-age=0"},
		{FixAddHeader, "Strict-Transport-Security", "max-age=31536000; preload"},
		{FixAddHeader, "Strict-Transport-Security", "max-age=99999999999"},
		{FixAddHeader, "Strict-Transport-Security", "max-age=-1"},
		{FixAddHeader, "Strict-Transport-Security", "includeSubDomains"},
		{FixAddHeader, "Content-Security-Policy", "default-src *"},
		{FixAddHeader, "Content-Security-Policy", "frame-ancestors *"},
		{FixAddHeader, "Content-Security-Policy", "frame-ancestors 'none'; script-src *"},
		{FixAddHeader, "Set-Cookie", "a=b"},
		{FixAddHeader, "Access-Control-Allow-Origin", "*"},
		{FixAddHeader, "Location", "https://other.example/"},
		{FixAddHeader, "X-Custom", "nosniff"},
	} {
		if f, err := NewEdgeFix(c.kind, c.arg, c.value); err == nil {
			t.Errorf("%s %q %q was accepted as %+v", c.kind, c.arg, c.value, f)
		}
	}
	if f, err := NewEdgeFixRemoval(FixAddHeader, "strict-transport-security"); err != nil || f.Arg != "Strict-Transport-Security" || f.Value != "" {
		t.Fatalf("removal = %+v, %v", f, err)
	}
	if _, err := NewEdgeFixRemoval(FixAddHeader, "Set-Cookie"); err == nil {
		t.Fatal("a removal named a header outside the list")
	}
}

func mustFix(t *testing.T, kind, arg, value string) EdgeFix {
	t.Helper()
	f, err := NewEdgeFix(kind, arg, value)
	if err != nil {
		t.Fatalf("%s %s %s: %v", kind, arg, value, err)
	}
	return f
}

// Review A1: a denied path is refused before the web server sees it, in
// every spelling, and stops being refused when the fix is removed.
func TestEdgeFixDenyPath(t *testing.T) {
	s := newSite(t, nil)
	want(t, s.do(srcA, get("/server-status")), 200)
	if err := s.srv.AddEdgeFix(EdgeFix{Kind: FixDenyPath, Arg: "/Server-Status"}); err != nil {
		t.Fatal(err)
	}
	if err := s.srv.AddEdgeFix(mustFix(t, FixDenyPath, "/.git/*", "")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/server-status", "/SERVER-STATUS", "/server-status/", "/%73erver-status", "/x/../server-status",
		"/server-status?auto", "/.git/config", "/.git/objects/aa/bb"} {
		want(t, s.do(srcA, get(path)), 403)
	}
	want(t, s.do(srcA, post("/server-status", "text/plain", []byte("x"))), 403)
	if len(s.web.got()) != 1 {
		t.Fatal("the web server received a request for a denied path")
	}
	if ev, ok := s.event(RuleDenyPath); !ok || ev.Action != cases.Reject || ev.Observed || ev.Source != mustAddr(srcA) {
		t.Fatalf("edge.deny-path = %+v, %v", ev, ok)
	}
	want(t, s.do(srcA, get("/server-status-page")), 200)
	want(t, s.do(srcA, get("/git/config")), 200)

	if err := s.srv.RemoveEdgeFix(EdgeFix{Kind: FixDenyPath, Arg: "/server-status"}); err != nil {
		t.Fatal(err)
	}
	want(t, s.do(srcA, get("/server-status")), 200)
	want(t, s.do(srcA, get("/.git/config")), 403)
	if err := s.srv.RemoveEdgeFix(EdgeFix{Kind: FixDenyPath, Arg: "/server-status"}); err == nil {
		t.Fatal("removing a fix that is not in force was reported as done")
	}
	// A denied path is refused in observe mode too: the operator chose it.
	o := newSite(t, func(p *pack.Pack) { delete(p.Site.Allowlists, "promoted") })
	if err := o.srv.AddEdgeFix(mustFix(t, FixDenyPath, "/backup/*", "")); err != nil {
		t.Fatal(err)
	}
	want(t, o.do(srcA, get("/backup/site.zip")), 403)
}

// Header fixes: a stripped header is removed from every response, an added
// one replaces the site's own, and a frame policy is sent beside the site's
// content security policy.
func TestEdgeFixHeaders(t *testing.T) {
	s := newSite(t, nil)
	s.web.route("/page", canned("200 OK", "fixture page", "Content-Type: text/plain", "Server: fixture-httpd/1.2.3",
		"X-Powered-By: fixture-lang/8", "X-Frame-Options: ALLOWALL", "Content-Security-Policy: default-src 'self'",
		"Set-Cookie: theme=dark"))
	before := s.do(srcA, get("/page"))
	want(t, before, 200)
	if before.Header.Get("Server") == "" || before.Header.Get("X-Frame-Options") != "ALLOWALL" {
		t.Fatalf("the fixture response changed without a fix: %v", before.Header)
	}
	for _, f := range []EdgeFix{
		mustFix(t, FixStripHeader, "Server", ""),
		mustFix(t, FixStripHeader, "X-Powered-By", ""),
		mustFix(t, FixAddHeader, "X-Frame-Options", "DENY"),
		mustFix(t, FixAddHeader, "X-Content-Type-Options", "nosniff"),
		mustFix(t, FixAddHeader, "Referrer-Policy", "same-origin"),
		mustFix(t, FixAddHeader, "Content-Security-Policy", "frame-ancestors 'none'"),
		mustFix(t, FixAddHeader, "Strict-Transport-Security", "max-age=31536000"),
	} {
		if err := s.srv.AddEdgeFix(f); err != nil {
			t.Fatal(err)
		}
	}
	r := s.do(srcA, get("/page"))
	want(t, r, 200)
	h := r.Header
	if h.Get("Server") != "" || h.Get("X-Powered-By") != "" {
		t.Fatalf("a stripped header was relayed: %v", h)
	}
	if got := h.Values("X-Frame-Options"); len(got) != 1 || got[0] != "DENY" {
		t.Fatalf("X-Frame-Options = %q", got)
	}
	if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "same-origin" {
		t.Fatalf("added headers missing: %v", h)
	}
	if got := h.Values("Content-Security-Policy"); len(got) != 2 || got[0] != "default-src 'self'" || got[1] != "frame-ancestors 'none'" {
		t.Fatalf("Content-Security-Policy = %q", got)
	}
	// Not an HTTPS site: no strict transport security is sent.
	if h.Get("Strict-Transport-Security") != "" {
		t.Fatal("strict transport security was sent on a plain HTTP site")
	}
	if r.Body != "fixture page" || h.Get("Content-Type") != "text/plain" || h.Get("Set-Cookie") != "theme=dark" {
		t.Fatalf("the response was changed beyond the fixes: %q %v", r.Body, h)
	}
	// The web server is sent the same request with or without fixes.
	if got := s.web.got(); len(got) != 2 || fmt.Sprint(got[0].Header) != fmt.Sprint(got[1].Header) {
		t.Fatal("a response fix changed the request")
	}

	// Replacing a value, and removal.
	if err := s.srv.AddEdgeFix(mustFix(t, FixAddHeader, "x-frame-options", "SAMEORIGIN")); err != nil {
		t.Fatal(err)
	}
	if got := s.do(srcA, get("/page")).Header.Values("X-Frame-Options"); len(got) != 1 || got[0] != "SAMEORIGIN" {
		t.Fatalf("X-Frame-Options = %q", got)
	}
	if err := s.srv.RemoveEdgeFix(EdgeFix{Kind: FixAddHeader, Arg: "X-Frame-Options"}); err != nil {
		t.Fatal(err)
	}
	if err := s.srv.RemoveEdgeFix(EdgeFix{Kind: FixStripHeader, Arg: "server"}); err != nil {
		t.Fatal(err)
	}
	h = s.do(srcA, get("/page")).Header
	if h.Get("X-Frame-Options") != "ALLOWALL" || h.Get("Server") == "" || h.Get("X-Powered-By") != "" {
		t.Fatalf("after removal: %v", h)
	}

	// On an HTTPS site the header is sent, once, also when the pack's own
	// change would add one.
	tlsSite := newSite(t, func(p *pack.Pack) { p.Site.Allowlists["front-door-changes"] = []string{ChangeHSTS, ChangeFrameDeny} })
	tlsSite.cfg.HTTPS = true
	if err := tlsSite.srv.AddEdgeFix(mustFix(t, FixAddHeader, "Strict-Transport-Security", "max-age=86400; includeSubDomains")); err != nil {
		t.Fatal(err)
	}
	tlsSite.web.route("/page", fixture(t, "responses/html-page.http"))
	h = tlsSite.do(srcA, get("/page")).Header
	if got := h.Values("Strict-Transport-Security"); len(got) != 1 || got[0] != "max-age=86400; includeSubDomains" {
		t.Fatalf("Strict-Transport-Security = %q", got)
	}
	if got := h.Values("X-Frame-Options"); len(got) != 1 || got[0] != "DENY" {
		t.Fatalf("the pack's frame denial = %q", got)
	}
	// An edge fix that would loosen it (the posture scan proposes
	// SAMEORIGIN for a page without the header) does not: external test,
	// one port sent SAMEORIGIN while the others sent DENY.
	if err := tlsSite.srv.AddEdgeFix(mustFix(t, FixAddHeader, "X-Frame-Options", "SAMEORIGIN")); err != nil {
		t.Fatal(err)
	}
	if got := tlsSite.do(srcA, get("/page")).Header.Values("X-Frame-Options"); len(got) != 1 || got[0] != "DENY" {
		t.Fatalf("an edge fix loosened the pack's frame denial: %q", got)
	}
}

// The fixes are bounded, listed in a fixed order, kept in the state file,
// and checked again when the file is read.
func TestEdgeFixesBoundedAndSaved(t *testing.T) {
	dir := t.TempDir()
	state := func(o *Options) { o.StateDir = dir }
	s := newSite(t, nil, state)
	for _, f := range []EdgeFix{
		{Kind: FixStripHeader, Arg: "Server"},
		{Kind: FixDenyPath, Arg: "/.env"},
		{Kind: FixAddHeader, Arg: "X-Content-Type-Options", Value: "nosniff"},
		{Kind: FixDenyPath, Arg: "/.ENV"}, // the same fix again
	} {
		if err := s.srv.AddEdgeFix(f); err != nil {
			t.Fatal(err)
		}
	}
	wantList := "[{add-header X-Content-Type-Options nosniff} {deny-path /.env } {strip-header server }]"
	if got := fmt.Sprint(s.srv.EdgeFixes()); got != wantList {
		t.Fatalf("fixes = %s", got)
	}
	for _, f := range []EdgeFix{{Kind: FixAddHeader, Arg: "Set-Cookie", Value: "a=b"}, {Kind: FixDenyPath, Arg: "/*"}, {Kind: "reload"}} {
		if err := s.srv.AddEdgeFix(f); err == nil {
			t.Fatalf("%+v was put in force", f)
		}
	}
	// Saved at once, not only at shutdown.
	var st savedState
	saved, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil || json.Unmarshal(saved, &st) != nil || fmt.Sprint(st.Fixes) != wantList {
		t.Fatalf("state file fixes = %v, %v", st.Fixes, err)
	}

	for i := 0; len(s.srv.EdgeFixes()) < MaxEdgeFixes; i++ {
		if err := s.srv.AddEdgeFix(EdgeFix{Kind: FixDenyPath, Arg: fmt.Sprintf("/denied/%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.srv.AddEdgeFix(EdgeFix{Kind: FixDenyPath, Arg: "/one-more"}); err == nil {
		t.Fatal("a fix over the bound was put in force")
	}
	// Replacing a value does not need a free place.
	if err := s.srv.AddEdgeFix(EdgeFix{Kind: FixAddHeader, Arg: "X-Content-Type-Options", Value: "nosniff"}); err != nil {
		t.Fatal(err)
	}
	if err := s.srv.Close(); err != nil {
		t.Fatal(err)
	}

	r := newSite(t, nil, state)
	if len(r.srv.EdgeFixes()) != MaxEdgeFixes {
		t.Fatalf("%d fixes after a restart", len(r.srv.EdgeFixes()))
	}
	want(t, r.do(srcA, get("/.env")), 403)
	want(t, r.do(srcA, get("/denied/7")), 403)
	if h := r.do(srcA, get("/")).Header; h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("header fix lost in a restart: %v", h)
	}
	if err := r.srv.Close(); err != nil {
		t.Fatal(err)
	}

	// A state file edited by hand: what is not a fix of the list is left
	// out, and so is everything over the bound.
	if err := json.Unmarshal(saved, &st); err != nil {
		t.Fatal(err)
	}
	st.Fixes = []EdgeFix{
		{Kind: FixAddHeader, Arg: "Set-Cookie", Value: "session=fixture"},
		{Kind: FixAddHeader, Arg: "X-Frame-Options", Value: "DENY\r\nX-Injected: 1"},
		{Kind: FixDenyPath, Arg: "/*"},
		{Kind: FixStripHeader, Arg: "Content-Length"},
		{Kind: "exec", Arg: "/bin/true"},
		{Kind: FixDenyPath, Arg: "/kept"},
		{Kind: FixDenyPath, Arg: "/KEPT/"},
	}
	for i := 0; i < 2*MaxEdgeFixes; i++ {
		st.Fixes = append(st.Fixes, EdgeFix{Kind: FixDenyPath, Arg: fmt.Sprintf("/more/%d", i)})
	}
	if err := writeState(dir, &st); err != nil {
		t.Fatal(err)
	}
	e := newSite(t, nil, state)
	list := e.srv.EdgeFixes()
	if len(list) != MaxEdgeFixes {
		t.Fatalf("%d fixes read from an edited state file", len(list))
	}
	kept := 0
	for _, f := range list {
		if f.Kind != FixDenyPath || f.Arg == "/*" {
			t.Fatalf("an invalid fix was read: %+v", f)
		}
		if f.Arg == "/kept" {
			kept++
		}
	}
	if kept != 1 {
		t.Fatalf("/kept read %d times", kept)
	}
	want(t, e.do(srcA, get("/")), 200)
}

// A fix that cannot be saved is not left in force.
func TestEdgeFixNotSavedIsNotInForce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s := newSite(t, nil, func(o *Options) { o.StateDir = dir })
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := s.srv.AddEdgeFix(EdgeFix{Kind: FixDenyPath, Arg: "/admin"}); err == nil {
		t.Fatal("a fix was reported as applied without its state file")
	}
	if len(s.srv.EdgeFixes()) != 0 {
		t.Fatal("a fix that was not saved is in force")
	}
	want(t, s.do(srcA, get("/admin")), 200)
}

// Review B7: one source sending most of the requests is reported once, as a
// hint that a proxy in front of the site is not named as a trusted hop.
func TestSourceConcentration(t *testing.T) {
	cfg, err := FromPack(fixturePack(t))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConcentrationPercent != 50 || cfg.ConcentrationMin != 1000 || cfg.ConcentrationWindow != 10*time.Minute {
		t.Fatalf("defaults: %d%% of %d in %v", cfg.ConcentrationPercent, cfg.ConcentrationMin, cfg.ConcentrationWindow)
	}
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	proxy, other := mustAddr("198.51.100.7"), mustAddr("203.0.113.1")
	spread := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}) }

	// 999 requests from one source: under the minimum.
	c := newConcentration()
	for i := 0; i < 999; i++ {
		if _, report := c.Add(cfg, proxy, now); report {
			t.Fatalf("reported after %d requests", i+1)
		}
	}
	detail, report := c.Add(cfg, proxy, now)
	if !report || detail != "top=198.51.100.7 share=100% requests=1000 suggest=trusted-hop" {
		t.Fatalf("report = %q, %v", detail, report)
	}
	for i := 0; i < 5000; i++ {
		if _, again := c.Add(cfg, proxy, now.Add(time.Duration(i)*time.Second)); again {
			t.Fatal("the same source was reported twice")
		}
	}

	// A source that stays over the share is reported again after an hour,
	// and not before.
	c = newConcentration()
	reports := 0
	for i := 0; i < 3*3600; i++ {
		for j := 0; j < 2; j++ {
			if _, report := c.Add(cfg, proxy, now.Add(time.Duration(i)*time.Second)); report {
				reports++
			}
		}
	}
	if reports != 3 {
		t.Fatalf("%d reports in three hours", reports)
	}

	// Exactly half is not over half; one more request is.
	c = newConcentration()
	for i := 0; i < 600; i++ {
		c.Add(cfg, spread(i), now)
	}
	for i := 0; i < 599; i++ {
		if _, report := c.Add(cfg, proxy, now); report {
			t.Fatal("reported under the share")
		}
	}
	if _, report := c.Add(cfg, proxy, now); report {
		t.Fatal("reported at exactly half")
	}
	if detail, report := c.Add(cfg, proxy, now); !report || detail != "top=198.51.100.7 share=50% requests=1201 suggest=trusted-hop" {
		t.Fatalf("report = %q, %v", detail, report)
	}

	// Requests older than the window do not count.
	c = newConcentration()
	for i := 0; i < 900; i++ {
		c.Add(cfg, proxy, now)
	}
	for i := 0; i < 900; i++ {
		if _, report := c.Add(cfg, proxy, now.Add(10*time.Minute)); report {
			t.Fatal("two windows were added up")
		}
	}

	// Many sources and no leader: nothing, and the table stays bounded.
	c = newConcentration()
	for i := 0; i < 3*maxConcentrationSources; i++ {
		if _, report := c.Add(cfg, spread(i), now); report {
			t.Fatal("reported without a leading source")
		}
	}
	if len(c.counts) != maxConcentrationSources {
		t.Fatalf("%d sources counted", len(c.counts))
	}

	// An IPv6 source is counted by its /64.
	c = newConcentration()
	for i := 0; i < 1000; i++ {
		a := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)})
		if detail, report = c.Add(cfg, a, now); report && i != 999 {
			t.Fatal("reported early")
		}
	}
	if !report || !strings.HasPrefix(detail, "top=2001:db8:0:1:: ") {
		t.Fatalf("report = %q, %v", detail, report)
	}

	// Percent 0 turns the check off.
	off := *cfg
	off.ConcentrationPercent = 0
	c = newConcentration()
	for i := 0; i < 2000; i++ {
		if _, report := c.Add(&off, proxy, now); report {
			t.Fatal("reported with the check off")
		}
	}
	_ = other
}

// Through the front door: one hit record, no source on it, nothing refused.
func TestSourceConcentrationRecord(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["concentration-min-requests"] = 40 })
	a, b := s.connect("198.51.100.7"), s.connect(srcB)
	defer a.close()
	defer b.close()
	for i := 0; i < 10; i++ {
		want(t, b.send(get("/")), 200)
	}
	for i := 0; i < 60; i++ {
		want(t, a.send(get(fmt.Sprintf("/page/%d", i))), 200)
	}
	evs := s.eventsOf(RuleConcentration)
	if len(evs) != 1 {
		t.Fatalf("%d source.concentration records", len(evs))
	}
	ev := evs[0]
	if ev.Action != cases.AlertOnly || ev.Observed || ev.Source.IsValid() || ev.Path != "" ||
		ev.Detail != "top=198.51.100.7 share=75% requests=40 suggest=trusted-hop" {
		t.Fatalf("source.concentration = %+v", ev)
	}
	if s.srv.Stats.Rejected.Load() != 0 || len(s.web.got()) != 70 {
		t.Fatal("a request was refused because of the share of its source")
	}
	found := false
	for _, rec := range s.srv.Queue().Records() {
		if rec.Rule == RuleConcentration {
			found = rec.Flags&FlagHit != 0 && rec.Flags&FlagObserved == 0 && !rec.Source.IsValid()
		}
	}
	if !found {
		t.Fatal("no source.concentration record in the hit queue")
	}

	// Once the proxy is a trusted hop, requests are counted under the
	// client it names and no source leads.
	h := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["concentration-min-requests"] = 40
		p.Site.TrustedHops = mustPrefixes("198.51.100.7/32")
	})
	c := h.connect("198.51.100.7")
	defer c.close()
	for i := 0; i < 80; i++ {
		want(t, c.send(get("/", fmt.Sprintf("X-Forwarded-For: 203.0.113.%d", i))), 200)
	}
	if h.count(RuleConcentration) != 0 {
		t.Fatal("reported behind a trusted hop")
	}
}

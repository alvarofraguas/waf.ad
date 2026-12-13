package agent

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/dbaudit"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// Every address here is a documentation address; nothing is sent anywhere.

func appendLog(t *testing.T, log string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString(strings.Join(lines, ""))
}

func statementCases(a *Agent) []cases.Case {
	var out []cases.Case
	for _, c := range a.Book().List() {
		if c.Rule == dbaudit.RuleStatement {
			out = append(out, c)
		}
	}
	return out
}

// Repeats of one statement rule are one case with a count. The operator
// hears of it again once per duplicate window, with the count, and a case
// the operator resolved is followed by a new one.
func TestForbiddenStatementsAreOneCase(t *testing.T) {
	ctx := context.Background()
	line := pgLine("app", "SELECT usename, passwd FROM pg_shadow")
	c, log := newStatements(t, "", "read_secrets||pg_shadow", "write_file||into outfile")

	appendLog(t, log, line, line, line)
	c.a.pollAudit(ctx, t0.Add(10*time.Second))
	appendLog(t, log, line, line)
	c.a.pollAudit(ctx, t0.Add(20*time.Second))
	list := statementCases(c.a)
	if len(list) != 1 || list[0].State != cases.Open || list[0].Action != cases.AlertOnly {
		t.Fatalf("five statements of one rule: %+v", list)
	}
	x := c.a.extras[list[0].ID]
	if x.Count != 5 || x.Detail != "" {
		t.Fatalf("count %d, detail %q", x.Count, x.Detail)
	}
	c.a.Flush(t0.Add(21 * time.Second))
	if x.Sent == "" {
		t.Fatal("the case was not told")
	}

	// Past the window the case is told again, with what it stands for.
	later := t0.Add(20*time.Second + c.a.duplicateWindow())
	appendLog(t, log, line)
	c.a.pollAudit(ctx, later)
	if len(statementCases(c.a)) != 1 || x.Count != 6 || x.Sent != "" || !strings.HasPrefix(x.Detail, "6 statements") {
		t.Fatalf("after the window: count %d, sent %q, detail %q, cases %+v", x.Count, x.Sent, x.Detail, statementCases(c.a))
	}
	if strings.Contains(x.Detail, "pg_shadow") || strings.Contains(list[0].Reason, "passwd") {
		t.Fatal("statement text is in the case")
	}

	// Another rule of the same unit is another case.
	appendLog(t, log, pgLine("app", "SELECT 1 INTO OUTFILE '/tmp/x'"))
	c.a.pollAudit(ctx, later.Add(10*time.Second))
	if got := statementCases(c.a); len(got) != 2 {
		t.Fatalf("two rules: %+v", got)
	}

	// A resolved case does not take the next statement.
	if _, err := c.a.Book().Move(list[0].ID, cases.Resolved, cases.CauseOperatorAcknowledged, later.Add(11*time.Second)); err != nil {
		t.Fatal(err)
	}
	appendLog(t, log, line)
	c.a.pollAudit(ctx, later.Add(20*time.Second))
	if got := statementCases(c.a); len(got) != 3 {
		t.Fatalf("after the operator resolved the case: %+v", got)
	}
}

func ringLines(at int, sources ...string) []hitLine {
	var out []hitLine
	for _, s := range sources {
		out = append(out, hitLine{At: at, Source: s, Path: "/"})
	}
	return out
}

// The source that is in the ring in every pass that had a statement, alone,
// is named on the case and, with block_ip armed, dropped. Two sources that
// both last are not told apart, and a trusted network is never the one.
func TestForbiddenStatementSource(t *testing.T) {
	ctx := context.Background()
	line := pgLine("app", "SELECT usename, passwd FROM pg_shadow")
	const visitor, other, trusted = "203.0.113.7", "203.0.113.99", "198.51.100.20"
	pass := func(c *containFixture, log string, n int, sources ...string) {
		t.Helper()
		writeQueue(t, ringPath(c.cfg.Sites[0]), 64, ringLines(10*n-5, sources...))
		appendLog(t, log, line)
		c.a.pollAudit(ctx, t0.Add(time.Duration(10*n)*time.Second))
	}
	trust := func(s *pack.SitePart) {
		s.TrustedNetworks = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	}
	open := func(arming cases.Action) (*containFixture, string) {
		t.Helper()
		log := t.TempDir() + "/postgresql.log"
		if err := os.WriteFile(log, nil, 0o640); err != nil {
			t.Fatal(err)
		}
		c := newContain(t, "linux", func(_ *pack.RulePart, s *pack.SitePart) {
			s.Releases = nil
			s.Allowlists[KeyAudit+"postgresql:fixture.service"] = []string{log, "read_secrets||pg_shadow"}
			if arming != "" {
				s.Arming[dbaudit.RuleStatement] = arming
			}
			trust(s)
		})
		c.a.pollAudit(ctx, t0)
		return c, log
	}

	c, log := open(cases.BlockIP)
	pass(c, log, 1, visitor, other, trusted)
	pass(c, log, 2, visitor, trusted)
	if len(c.host.ran) != 0 || len(c.a.st.Blocks) != 0 {
		t.Fatalf("two passes: ran %v", c.host.argvs())
	}
	pass(c, log, 3, visitor, trusted)
	blocks := c.byAction(cases.BlockIP)
	if len(blocks) != 1 || blocks[0].State != cases.Contained || blocks[0].Rule != dbaudit.RuleStatement ||
		c.a.extras[blocks[0].ID].Source != visitor {
		t.Fatalf("three passes: blocks %+v, ran %v", blocks, c.host.argvs())
	}
	if len(c.door) != 1 || c.door[0].source != visitor || !c.door[0].on {
		t.Fatalf("front door asked %+v", c.door)
	}
	var alert cases.Case
	for _, k := range statementCases(c.a) {
		if k.Action == cases.AlertOnly {
			alert = k
		}
	}
	if x := c.a.extras[alert.ID]; x == nil || x.Source != visitor || x.Count != 3 {
		t.Fatalf("the statement case: %+v %+v", alert, x)
	}
	// A further pass does not block the source again.
	ran := len(c.host.ran)
	pass(c, log, 4, visitor)
	if len(c.host.ran) != ran || len(c.byAction(cases.BlockIP)) != 1 {
		t.Fatalf("fourth pass: ran %v", c.host.argvs())
	}

	// Unarmed: the source is named, nothing is run.
	c, log = open("")
	for n := 1; n <= 3; n++ {
		pass(c, log, n, visitor)
	}
	list := statementCases(c.a)
	if len(list) != 1 || c.a.extras[list[0].ID].Source != visitor || len(c.host.ran) != 0 || len(c.a.st.Blocks) != 0 {
		t.Fatalf("unarmed: %+v, ran %v", list, c.host.argvs())
	}

	// Two sources in every pass: neither is named.
	c, log = open(cases.BlockIP)
	for n := 1; n <= 5; n++ {
		pass(c, log, n, visitor, other)
	}
	list = statementCases(c.a)
	if len(list) != 1 || c.a.extras[list[0].ID].Source != "" || len(c.host.ran) != 0 {
		t.Fatalf("two lasting sources: %+v, ran %v", list, c.host.argvs())
	}
	// Once one of them stops, the other is. The time read for a pass
	// reaches back over the pass before it.
	pass(c, log, 6, other)
	pass(c, log, 7, other)
	if got := c.byAction(cases.BlockIP); len(got) != 1 || c.a.extras[got[0].ID].Source != other {
		t.Fatalf("one source left: %+v", got)
	}

	// Only a trusted network, or a pass with no ring entry: nothing.
	c, log = open(cases.BlockIP)
	for n := 1; n <= 4; n++ {
		pass(c, log, n, trusted)
	}
	appendLog(t, log, line)
	c.a.pollAudit(ctx, t0.Add(10*time.Minute))
	if len(c.host.ran) != 0 || len(c.a.st.Blocks) != 0 {
		t.Fatalf("trusted only: ran %v", c.host.argvs())
	}

	// A statement that is only text the application stored names no one.
	c, log = open(cases.BlockIP)
	for n := 1; n <= 4; n++ {
		writeQueue(t, ringPath(c.cfg.Sites[0]), 64, ringLines(10*n-5, visitor))
		appendLog(t, log, pgLine("app", "INSERT INTO notes VALUES ('see pg_shadow')"))
		c.a.pollAudit(ctx, t0.Add(time.Duration(10*n)*time.Second))
	}
	if len(c.host.ran) != 0 || len(c.a.st.Blocks) != 0 {
		t.Fatalf("stored text: ran %v", c.host.argvs())
	}
}

// The ring reader takes the entries of the time asked for, and says so when
// the ring no longer holds the start of that time.
func TestRingSources(t *testing.T) {
	mem := make([]byte, frontdoor.RingSize(8, 64))
	ring, err := frontdoor.NewRing(mem, 8, 64)
	if err != nil {
		t.Fatal(err)
	}
	put := func(sec int, src string) {
		ring.Put(&frontdoor.Record{Time: t0.Add(time.Duration(sec) * time.Second), Source: netip.MustParseAddr(src), Method: "GET", Path: "/not/read"})
	}
	put(1, "203.0.113.1")
	put(5, "203.0.113.2")
	put(6, "2001:db8::6")
	put(9, "203.0.113.3")
	got, ok := readSources(bytes.NewReader(mem), int64(len(mem)), t0.Add(4*time.Second), t0.Add(7*time.Second))
	if !ok || len(got) != 2 || !got[netip.MustParseAddr("203.0.113.2")] || !got[netip.MustParseAddr("2001:db8::6")] {
		t.Fatalf("got %v, %v", got, ok)
	}
	// Not yet full: the ring holds all there was.
	if got, ok := readSources(bytes.NewReader(mem), int64(len(mem)), t0.Add(-time.Hour), t0.Add(time.Hour)); !ok || len(got) != 4 {
		t.Fatalf("whole ring: %v, %v", got, ok)
	}
	for i := 10; i < 20; i++ {
		put(i, "203.0.113.4")
	}
	// Full, and the time asked for starts before its oldest entry.
	if _, ok := readSources(bytes.NewReader(mem), int64(len(mem)), t0, t0.Add(time.Hour)); ok {
		t.Fatal("a ring that lost the start of the time was read as whole")
	}
	if got, ok := readSources(bytes.NewReader(mem), int64(len(mem)), t0.Add(15*time.Second), t0.Add(time.Hour)); !ok || len(got) != 1 {
		t.Fatalf("recent: %v, %v", got, ok)
	}
	if _, ok := readSources(bytes.NewReader(mem[:40]), 40, t0, t0.Add(time.Hour)); ok {
		t.Fatal("a short file was read as a ring")
	}
}

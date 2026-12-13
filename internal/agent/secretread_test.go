package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// readLines are the audit records of one open of a watched file, as auditd
// writes them for a rule keyed wea_read. The lines are made up for the
// fixture host.
func readLines(serial, pid, ppid int, name string, ok bool) []string {
	success, exit := "yes", "3"
	if !ok {
		success, exit = "no", "-13"
	}
	id := fmt.Sprintf("audit(1796551300.010:%d)", serial)
	return []string{
		fmt.Sprintf("type=SYSCALL msg=%s: arch=c000003e syscall=257 success=%s exit=%s a0=ffffff9c a1=7ffe a2=0 a3=0 items=1 ppid=%d pid=%d auid=4294967295 uid=33 gid=33 comm=\"worker\" exe=\"/usr/sbin/fixture-worker\" key=\"wea_read\"\n", id, success, exit, ppid, pid),
		fmt.Sprintf("type=CWD msg=%s: cwd=\"/var/www/fixture\"\n", id),
		fmt.Sprintf("type=PATH msg=%s: item=0 name=\"%s\" inode=77 dev=fd:00 mode=0100640 ouid=0 ogid=42 rdev=00:00 nametype=NORMAL\n", id, name),
		fmt.Sprintf("type=PROCTITLE msg=%s: proctitle=\"worker\"\n", id),
	}
}

func readCases(a *Agent) []cases.Case {
	var out []cases.Case
	for _, c := range a.Book().List() {
		if c.Rule == RuleSecretRead {
			out = append(out, c)
		}
	}
	return out
}

// A site unit that opens a key file or a system secret is one case per file
// and hour, which names the file. A read the system refused is a case of
// its own. A process of no site unit, and a file the pack says the unit
// reads, are not cases.
func TestSecretReadByASiteUnit(t *testing.T) {
	ctx := context.Background()
	c, log := newFeed(t, nil)
	const key = "/etc/ssl/private/site.key"
	feed := func(at time.Duration, lines ...[]string) {
		t.Helper()
		for _, l := range lines {
			c.feedLog(t, log, l...)
		}
		c.a.pollFeed(ctx, t0.Add(at))
	}
	feed(10*time.Second, readLines(950, 110, 100, key, true), readLines(951, 110, 100, key, true))
	list := readCases(c.a)
	if len(list) != 1 || list[0].State != cases.Open || list[0].Action != cases.AlertOnly || list[0].Unit != "fixture.service" {
		t.Fatalf("two reads of one file: %+v", list)
	}
	if x := c.a.extras[list[0].ID]; x == nil || x.Path != key {
		t.Fatalf("the case does not name the file: %+v", x)
	}
	if len(c.host.ran) != 0 {
		t.Fatalf("an alert ran %v", c.host.argvs())
	}

	// A refused read, another file, and a process of no site unit.
	feed(20*time.Second,
		readLines(952, 110, 100, "/etc/shadow", false),
		readLines(953, 110, 100, "/etc/letsencrypt/live/site/privkey.pem", true),
		readLines(954, 7001, 1, key, true))
	list = readCases(c.a)
	if len(list) != 3 {
		t.Fatalf("three files: %+v", list)
	}
	refused := 0
	for _, k := range list {
		if strings.Contains(k.Reason, "refused the read") {
			refused++
			if c.a.extras[k.ID].Path != "/etc/shadow" {
				t.Fatalf("the refused read names %q", c.a.extras[k.ID].Path)
			}
		}
	}
	if refused != 1 {
		t.Fatalf("%d refused reads", refused)
	}

	// The next hour the same file is told again.
	feed(time.Hour+30*time.Second, readLines(955, 110, 100, key, true))
	if got := readCases(c.a); len(got) != 4 {
		t.Fatalf("the next hour: %+v", got)
	}

	// The pack names what the unit reads in normal use.
	d, log2 := newFeed(t, func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists[KeyReads+"fixture.service"] = []string{"/etc/ssl/private", "/etc/shadow"}
	})
	d.feedLog(t, log2, readLines(960, 110, 100, key, true)...)
	d.feedLog(t, log2, readLines(961, 110, 100, "/etc/shadow", true)...)
	d.feedLog(t, log2, readLines(962, 110, 100, "/etc/gshadow", true)...)
	d.a.pollFeed(ctx, t0.Add(10*time.Second))
	if got := readCases(d.a); len(got) != 1 || d.a.extras[got[0].ID].Path != "/etc/gshadow" {
		t.Fatalf("with an allowlist: %+v", got)
	}

	// hold_service armed: a read that went through holds the unit.
	h, log3 := newFeed(t, arm(RuleSecretRead, cases.HoldService, func(s *pack.SitePart) { s.Releases = nil }))
	h.feedLog(t, log3, readLines(970, 110, 100, "/etc/shadow", false)...)
	h.a.pollFeed(ctx, t0.Add(10*time.Second))
	if len(h.host.ran) != 0 || len(h.byState(cases.Held)) != 0 {
		t.Fatalf("a refused read held the unit: %v", h.host.argvs())
	}
	h.feedLog(t, log3, readLines(971, 110, 100, key, true)...)
	h.a.pollFeed(ctx, t0.Add(20*time.Second))
	if held := h.byState(cases.Held); len(held) != 1 || held[0].Rule != RuleSecretRead {
		t.Fatalf("armed hold: %+v, ran %v", h.a.Book().List(), h.host.argvs())
	}
}

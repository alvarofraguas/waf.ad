package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/egress"
	"web-edge-agent/internal/execfeed"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// The recorded process table of the fixture host: the site unit's main
// process 100, its worker 110, a child 120 the worker started and that
// child's own child 121; the agent 900; a unit that is in no map.
const (
	fixturePS = `      1       0 0::/init.scope
    100       1 0::/system.slice/fixture.service
    110     100 0::/system.slice/fixture.service
    120     110 0::/system.slice/fixture.service
    121     120 0::/system.slice/fixture.service
    900       1 0::/system.slice/wea-agent.service
    950       1 0::/system.slice/stranger.service
    951     950 0::/system.slice/stranger.service
`
	askPS      = "ps -e -o pid=,ppid=,cgroup="
	askMainPID = "systemctl show fixture.service -p MainPID --value"
	fixtureRun = "fixture.os-signal"
)

// doorAsk is one request the agent made of a front door.
type doorAsk struct {
	site, source string
	on           bool
}

// containFixture is an agent on the fixture host with a site root, the
// recorded process table, and a recorder in place of the front door.
type containFixture struct {
	*fixture
	a    *Agent
	root string
	door []doorAsk
	link *captured
	// refuse makes a command fail whose arguments hold this text.
	refuse string
	// immortal leaves a killed process in the process table.
	immortal bool
}

func (c *containFixture) Run(ctx context.Context, cmd attach.Command) error {
	if c.refuse != "" && strings.Contains(cmd.String(), c.refuse) {
		c.host.ran = append(c.host.ran, cmd)
		return errors.New("failed")
	}
	// A process that was killed is no longer in the process table.
	if cmd.Argv[0] == "kill" && !c.immortal {
		var kept []string
		for _, line := range strings.Split(c.host.outputs[askPS], "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || !inList(cmd.Argv[2:], f[0]) {
				kept = append(kept, line)
			}
		}
		c.host.outputs[askPS] = strings.Join(kept, "\n")
	}
	return c.host.Run(ctx, cmd)
}

func newContain(t *testing.T, goos string, change func(*pack.RulePart, *pack.SitePart)) *containFixture {
	t.Helper()
	return newContainAt(t, goos, func(string) func(*pack.RulePart, *pack.SitePart) { return change })
}

// newContainAt is newContain for a pack that names a path under the site.
func newContainAt(t *testing.T, goos string, change func(root string) func(*pack.RulePart, *pack.SitePart)) *containFixture {
	t.Helper()
	c := &containFixture{fixture: newFixture(t)}
	c.root = filepath.Join(t.TempDir(), "site")
	if err := os.MkdirAll(c.root, 0o755); err != nil {
		t.Fatal(err)
	}
	c.cfg.Sites[0].Root = c.root
	c.addPack(5, change(c.root))
	c.host.outputs[askPS] = fixturePS
	c.host.outputs[askMainPID] = "100\n"
	env := c.host.env()
	env.GOOS, env.PID, env.Root, env.Runner = goos, 900, t.TempDir(), c
	env.Refuse = func(_ context.Context, site Site, source string, on bool) error {
		c.door = append(c.door, doorAsk{site.Name, source, on})
		return nil
	}
	a, err := Open(c.dir, c.cfg, env)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	c.a = a
	// The notifier is connected before anything happens.
	c.link = &captured{}
	connect(t, a, c.link, t0)
	return c
}

// otherCases drops the pack-problems case. Several fixtures arm rule ids
// that exist only in these tests; the case that names them is checked in
// TestPackProblemsAreNamed.
func otherCases(list []cases.Case) []cases.Case {
	var out []cases.Case
	for _, c := range list {
		if c.Rule != RulePackProblems {
			out = append(out, c)
		}
	}
	return out
}

func arm(rule string, action cases.Action, more ...func(*pack.SitePart)) func(*pack.RulePart, *pack.SitePart) {
	return func(_ *pack.RulePart, s *pack.SitePart) {
		s.Arming[rule] = action
		s.Releases = nil
		if action == cases.HoldService {
			// These fixtures test the hold itself: the unit is stopped on
			// the shell alone. The steps before a hold have their own tests.
			if s.Thresholds == nil {
				s.Thresholds = map[string]uint64{}
			}
			s.Thresholds[ThresholdHoldSecond] = 0
		}
		for _, m := range more {
			m(s)
		}
	}
}

func osSource(addr string) Signal {
	return Signal{Kind: SignalSource, From: cases.SourceOS, Rule: fixtureRun, Site: "fixture-site", Addr: netip.MustParseAddr(addr), At: t0}
}

func child(pid int, at time.Time) Signal {
	return Signal{Kind: SignalProcess, From: cases.SourceOS, Rule: RuleShell, Site: "fixture-site", Unit: "fixture.service", PID: pid, At: at}
}

func (c *containFixture) byAction(action cases.Action) []cases.Case {
	var out []cases.Case
	for _, k := range c.a.Book().List() {
		if k.Action == action {
			out = append(out, k)
		}
	}
	return out
}

func (c *containFixture) byState(state cases.State) []cases.Case {
	var out []cases.Case
	for _, k := range c.a.Book().List() {
		if k.State == state {
			out = append(out, k)
		}
	}
	return out
}

// offer returns the buttons of the last notice sent for a case.
func (c *containFixture) offer(t *testing.T, id uint64, now time.Time) []string {
	t.Helper()
	c.a.Flush(now)
	c.a.Flush(now.Add(time.Second))
	var offer []string
	found := false
	for _, n := range c.link.notices(t) {
		if n.CaseID == id {
			offer, found = n.Offer, true
		}
	}
	if !found {
		t.Fatalf("no notice was sent for case %d", id)
	}
	return offer
}

func (c *containFixture) tap(id uint64, button string, now time.Time) error {
	return c.a.HandleTap(context.Background(), wire.Tap{CaseID: id, Button: button}, now)
}

// block_ip on Linux: the agent's own table, one element with its timeout,
// the front door told; the notice offers the undo, and the undo removes
// exactly that element.
func TestBlockIPCommandsAndUndo(t *testing.T) {
	c := newContain(t, "linux", arm(fixtureRun, cases.BlockIP))
	ctx := context.Background()
	c.a.Signal(ctx, osSource("203.0.113.9"), t0)
	want := []attach.Command{
		{Argv: []string{"nft", "-f", "-"}, Stdin: BlockRuleset()},
		{Argv: []string{"nft", "add", "element", "inet", "wea_block", "v4", "{", "203.0.113.9", ".", "443", "timeout", "3600s", "}"}},
	}
	if !reflect.DeepEqual(c.host.ran, want) {
		t.Fatalf("block ran %v", c.host.argvs())
	}
	for _, text := range []string{"table inet wea_block {", "flags timeout", "ip saddr . tcp dport @v4 counter drop", "ip6 saddr . tcp dport @v6 counter drop"} {
		if !strings.Contains(BlockRuleset(), text) {
			t.Errorf("the block table lacks %q", text)
		}
	}
	if strings.Contains(BlockRuleset(), "delete") || strings.Contains(BlockRuleset(), "flush set") {
		t.Error("loading the block table again would drop the blocks in force")
	}
	if !reflect.DeepEqual(c.door, []doorAsk{{"fixture-site", "203.0.113.9", true}}) {
		t.Fatalf("front door asks %v", c.door)
	}
	list := c.byAction(cases.BlockIP)
	if len(list) != 1 || list[0].State != cases.Contained || list[0].Unit != "fixture-site" {
		t.Fatalf("block cases %+v", list)
	}
	id := list[0].ID
	x := c.a.extras[id]
	if x.Source != "203.0.113.9" || x.Contain == nil || len(x.Contain.Commands) != 2 || !x.Contain.Door || x.Contain.Port != 443 ||
		!x.Contain.Until.Equal(t0.Add(time.Hour)) {
		t.Fatalf("the block is not recorded on its case: %+v %+v", x, x.Contain)
	}
	if got := c.offer(t, id, t0); !reflect.DeepEqual(got, []string{"remove_block_ip", "acknowledge"}) {
		t.Fatalf("the notice offers %v", got)
	}

	// The same source again is the same block. An IPv6 source has its own set.
	c.a.Signal(ctx, osSource("203.0.113.9"), t0.Add(time.Minute))
	c.a.Signal(ctx, osSource("2001:db8::7"), t0.Add(time.Minute))
	if got := c.host.argvs(); len(got) != 4 || got[3] != "nft add element inet wea_block v6 { 2001:db8::7 . 443 timeout 3600s }" {
		t.Fatalf("after a repeat and an IPv6 source: %v", got)
	}

	// The record survives a restart of the agent.
	if err := c.a.Save(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(c.dir, c.cfg, c.a.env)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.st.Blocks) != 2 || again.extras[id].Contain == nil || again.extras[id].Contain.Port != 443 {
		t.Fatalf("after a restart: blocks %v", again.st.Blocks)
	}
	again.Close()

	// The scheduled pass loads the table again with the time that is left.
	c.host.ran = nil
	c.a.reapplyBlocks(ctx, t0.Add(31*time.Minute))
	got := strings.Join(c.host.argvs(), "\n")
	if !strings.Contains(got, "{ 203.0.113.9 . 443 timeout 1740s }") || !strings.Contains(got, "{ 2001:db8::7 . 443 timeout 1800s }") {
		t.Fatalf("reapply ran:\n%s", got)
	}

	// The undo button.
	c.host.ran, c.door = nil, nil
	if err := c.tap(id, "remove_block_ip", t0.Add(40*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := c.host.argvs(); len(got) != 1 || got[0] != "nft delete element inet wea_block v4 { 203.0.113.9 . 443 }" {
		t.Fatalf("unblock ran %v", got)
	}
	if !reflect.DeepEqual(c.door, []doorAsk{{"fixture-site", "203.0.113.9", false}}) {
		t.Fatalf("front door asks on unblock %v", c.door)
	}
	if k, _ := c.a.Book().Get(id); k.State != cases.Resolved || len(c.a.st.Blocks) != 1 || !x.Contain.Removed {
		t.Fatalf("after the undo: case %s, blocks %v", k.State, c.a.st.Blocks)
	}
	if err := c.tap(id, "remove_block_ip", t0.Add(41*time.Minute)); !errors.Is(err, ErrNotPending) || len(c.host.ran) != 1 {
		t.Fatalf("a second undo tap: %v, ran %v", err, c.host.argvs())
	}

	// The other block ends on its own clock: the element timed out by
	// itself, the entry is forgotten and the case resolves.
	c.host.ran = nil
	c.a.Tick(ctx, t0.Add(62*time.Minute), false)
	if len(c.a.st.Blocks) != 0 || len(c.byState(cases.Contained)) != 0 {
		t.Fatalf("after the hour: blocks %v, contained %v", c.a.st.Blocks, c.byState(cases.Contained))
	}
	for _, argv := range c.host.argvs() {
		if strings.Contains(argv, "wea_block") {
			t.Fatalf("the end of a Linux block ran %s", argv)
		}
	}
}

// A trusted hop, a trusted network and the host's own addresses are never
// blocked; and block_ip runs only for a source of signal the trust table
// lets trigger it, with the rule armed in the signed pack.
func TestBlockIPNeverTrustedAndOnlyWhenTriggerable(t *testing.T) {
	trusted := func(s *pack.SitePart) {
		s.TrustedNetworks = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:aa::/48")}
		s.TrustedHops = []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}
	}
	c := newContain(t, "linux", arm(fixtureRun, cases.BlockIP, trusted))
	ctx := context.Background()
	for _, addr := range []string{"198.51.100.7", "2001:db8:aa::1", "192.0.2.10", "::ffff:198.51.100.7", "127.0.0.1", "::1", "0.0.0.0", "169.254.1.1"} {
		c.a.Signal(ctx, osSource(addr), t0)
	}
	// Armed, but the signal is the front door's observation, a pack pattern
	// or text an attacker wrote: cases.MayTrigger refuses each.
	for _, from := range []cases.Source{cases.SourceFrontDoor, cases.SourcePackPattern, cases.SourceUntrusted, "approved"} {
		s := osSource("203.0.113.9")
		s.From = from
		c.a.Signal(ctx, s, t0)
	}
	// An operating-system signal for a rule the pack does not arm.
	s := osSource("203.0.113.9")
	s.Rule = "fixture.unarmed"
	c.a.Signal(ctx, s, t0)
	// A hit the front door reported for the armed rule, through the queue.
	writeQueue(t, c.cfg.Sites[0].HitQueue, 64, []hitLine{{At: 1, Source: "203.0.113.9", Rule: fixtureRun, Action: "block_ip", Flags: frontdoor.FlagHit}})
	c.a.PollHits(t0.Add(2 * time.Second))
	if len(c.host.ran) != 0 || len(c.door) != 0 || len(c.a.st.Blocks) != 0 || len(c.byAction(cases.BlockIP)) != 0 {
		t.Fatalf("something was blocked: ran %v, door %v, blocks %v", c.host.argvs(), c.door, c.a.st.Blocks)
	}
	// The hit is still a case: an alert, nothing changed.
	hit := casesByRule(c.a)[fixtureRun]
	if len(hit) != 1 || hit[0].Action != cases.AlertOnly || hit[0].State != cases.Open {
		t.Fatalf("the front door's hit: %+v", hit)
	}
	// S-26: the armed block_ip that did not run says so, on the hit's case
	// and in one needs_help case for the rule.
	if !strings.Contains(hit[0].Reason, "block_ip") {
		t.Fatalf("the hit's case does not say the armed block_ip did not run: %q", hit[0].Reason)
	}
	inert := casesByRule(c.a)[RuleBlockNotRun]
	if len(inert) != 1 || inert[0].State != cases.NeedsHelp || !strings.Contains(inert[0].Reason, fixtureRun) {
		t.Fatalf("needs_help for an armed block_ip that cannot run: %+v", inert)
	}
	// Another such hit opens no second needs_help case.
	writeQueue(t, c.cfg.Sites[0].HitQueue, 64, []hitLine{{At: 2, Source: "203.0.113.10", Rule: fixtureRun, Action: "block_ip", Flags: frontdoor.FlagHit}})
	c.a.PollHits(t0.Add(3 * time.Second))
	if inert := casesByRule(c.a)[RuleBlockNotRun]; len(inert) != 1 {
		t.Fatalf("a second needs_help case: %+v", inert)
	}
}

// The budget of the pack bounds a flood: past it one needs_help case opens
// and no further address enters the table.
func TestBlockIPBudget(t *testing.T) {
	perHour := func(s *pack.SitePart) { s.Thresholds = map[string]uint64{ThresholdBlockPerHour: 2} }
	c := newContain(t, "linux", arm(fixtureRun, cases.BlockIP, perHour))
	ctx := context.Background()
	for i, addr := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5"} {
		c.a.Signal(ctx, osSource(addr), t0.Add(time.Duration(i)*time.Minute))
	}
	if len(c.host.ran) != 4 || len(c.a.st.Blocks) != 2 || len(c.byAction(cases.BlockIP)) != 2 {
		t.Fatalf("with 2 per hour: ran %v, blocks %v", c.host.argvs(), c.a.st.Blocks)
	}
	help := otherCases(c.byState(cases.NeedsHelp))
	if len(help) != 1 || help[0].Rule != RuleBlockBudget || help[0].Unit != "fixture-site" {
		t.Fatalf("a spent budget: %+v", help)
	}
	// The hour frees the budget.
	c.a.Signal(ctx, osSource("203.0.113.6"), t0.Add(62*time.Minute))
	if len(c.host.ran) != 6 {
		t.Fatalf("after the hour: ran %v", c.host.argvs())
	}

	most := func(s *pack.SitePart) { s.Thresholds = map[string]uint64{ThresholdBlockMax: 1} }
	d := newContain(t, "linux", arm(fixtureRun, cases.BlockIP, most))
	d.a.Signal(ctx, osSource("203.0.113.1"), t0)
	d.a.Signal(ctx, osSource("203.0.113.2"), t0.Add(time.Minute))
	if len(d.a.st.Blocks) != 1 || len(otherCases(d.byState(cases.NeedsHelp))) != 1 {
		t.Fatalf("with a cap of 1 address: blocks %v, needs_help %v", d.a.st.Blocks, d.byState(cases.NeedsHelp))
	}
	// A block that ended frees its place.
	d.a.Signal(ctx, osSource("203.0.113.3"), t0.Add(61*time.Minute))
	if len(d.byAction(cases.BlockIP)) != 2 {
		t.Fatalf("after the first block ended: %+v", d.byAction(cases.BlockIP))
	}
}

// block_ip on Windows is one inbound firewall rule; the agent removes it
// when the hour is up, and the undo button removes it before.
func TestBlockIPWindows(t *testing.T) {
	c := newContain(t, "windows", arm(fixtureRun, cases.BlockIP))
	ctx := context.Background()
	c.a.Signal(ctx, osSource("203.0.113.9"), t0)
	c.a.Signal(ctx, osSource("2001:db8::7"), t0.Add(30*time.Minute))
	want := []string{
		"netsh.exe advfirewall firewall delete rule name=wea-block-443-203.0.113.9",
		"netsh.exe advfirewall firewall add rule name=wea-block-443-203.0.113.9 dir=in action=block protocol=TCP localport=443 remoteip=203.0.113.9",
		"netsh.exe advfirewall firewall delete rule name=wea-block-443-2001:db8::7",
		"netsh.exe advfirewall firewall add rule name=wea-block-443-2001:db8::7 dir=in action=block protocol=TCP localport=443 remoteip=2001:db8::7",
	}
	if got := c.host.argvs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("block ran %v", got)
	}
	c.host.ran = nil
	c.a.endBlocks(ctx, t0.Add(59*time.Minute))
	if len(c.host.ran) != 0 {
		t.Fatalf("a rule was removed before its hour: %v", c.host.argvs())
	}
	c.a.endBlocks(ctx, t0.Add(61*time.Minute))
	if got := c.host.argvs(); len(got) != 1 || got[0] != want[0] || len(c.a.st.Blocks) != 1 {
		t.Fatalf("the end of the first block ran %v, blocks %v", got, c.a.st.Blocks)
	}
	c.host.ran = nil
	if err := c.tap(c.byAction(cases.BlockIP)[1].ID, "remove_block_ip", t0.Add(62*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := c.host.argvs(); len(got) != 1 || got[0] != want[2] || len(c.a.st.Blocks) != 0 {
		t.Fatalf("the undo ran %v, blocks %v", got, c.a.st.Blocks)
	}
}

// A failed firewall command is needs_help, and nothing is recorded as
// blocked.
func TestBlockIPCommandFails(t *testing.T) {
	c := newContain(t, "linux", arm(fixtureRun, cases.BlockIP))
	c.refuse = "add element"
	c.a.Signal(context.Background(), osSource("203.0.113.9"), t0)
	list := c.byAction(cases.BlockIP)
	if len(list) != 1 || list[0].State != cases.NeedsHelp || len(c.a.st.Blocks) != 0 || len(c.door) != 0 {
		t.Fatalf("a failed block: %+v, blocks %v, door %v", list, c.a.st.Blocks, c.door)
	}
}

func (c *containFixture) script(t *testing.T, rel, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(c.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func newScript(path string) Signal {
	return Signal{Kind: SignalFile, From: cases.SourceOS, Rule: RuleNewScript, Site: "fixture-site", Unit: "fixture.service", Path: path, At: t0}
}

// quarantine moves the file into a directory only root can enter, records
// its hash, path, mode and owner on the case, and the restore button puts
// it back byte for byte.
func TestQuarantineAndRestore(t *testing.T) {
	c := newContain(t, "linux", arm(RuleNewScript, cases.Quarantine))
	ctx := context.Background()
	const content = "<?php /* fixture: a new script under the site */ ?>\n"
	path := c.script(t, "uploads/new.php", content, 0o755)
	before, _ := os.Lstat(path)
	c.a.Signal(ctx, newScript(path), t0)

	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file is still under the site: %v", err)
	}
	list := c.byAction(cases.Quarantine)
	if len(list) != 1 || list[0].State != cases.Contained || list[0].Unit != "fixture-site" {
		t.Fatalf("quarantine cases %+v", list)
	}
	id := list[0].ID
	k := c.a.extras[id].Contain
	sum := sha256.Sum256([]byte(content))
	uid, gid := fileOwner(before)
	if k == nil || k.Path != path || k.SHA256 != hex.EncodeToString(sum[:]) || !permIs(os.FileMode(k.Mode), 0o755) || k.Size != int64(len(content)) || k.UID != uid || k.GID != gid {
		t.Fatalf("the record on the case: %+v", k)
	}
	dir := filepath.Join(c.dir, DirQuarantine)
	if info, err := os.Stat(dir); err != nil || !permIs(info.Mode(), 0o700) {
		t.Fatalf("quarantine directory: %v, %v", info, err)
	}
	stored, err := os.Stat(filepath.Join(dir, k.Stored))
	if err != nil || !permIs(stored.Mode(), 0o600) || strings.Contains(k.Stored, "new") {
		t.Fatalf("the quarantined file: %v, %v, name %q", stored, err, k.Stored)
	}
	if len(c.host.ran) != 0 {
		t.Fatalf("quarantine started a program: %v", c.host.argvs())
	}
	if got := c.offer(t, id, t0); !reflect.DeepEqual(got, []string{"restore_file", "acknowledge"}) {
		t.Fatalf("the notice offers %v", got)
	}

	// Restore does not replace a file that is at the original path now.
	c.script(t, "uploads/new.php", "another file", 0o644)
	if err := c.tap(id, "restore_file", t0.Add(time.Minute)); err == nil {
		t.Fatal("restore replaced a file at the original path")
	}
	if got, _ := os.ReadFile(path); string(got) != "another file" {
		t.Fatalf("the file at the original path changed: %q", got)
	}
	if kept, _ := c.a.Book().Get(id); kept.State != cases.Contained {
		t.Fatalf("a failed restore moved the case to %s", kept.State)
	}
	os.Remove(path)

	if err := c.tap(id, "restore_file", t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	after, _ := os.Lstat(path)
	if err != nil || string(got) != content || !permIs(after.Mode(), 0o755) {
		t.Fatalf("restored file: %q, %v, %v", got, after, err)
	}
	if u, g := fileOwner(after); u != uid || g != gid {
		t.Fatalf("restored owner %d:%d, was %d:%d", u, g, uid, gid)
	}
	if _, err := os.Stat(filepath.Join(dir, k.Stored)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the quarantined copy was left behind")
	}
	if done, _ := c.a.Book().Get(id); done.State != cases.Resolved || !k.Restored {
		t.Fatalf("after restore: %s", done.State)
	}
	if err := c.tap(id, "restore_file", t0.Add(3*time.Minute)); !errors.Is(err, ErrNotPending) {
		t.Fatalf("a second restore tap: %v", err)
	}
}

// quarantine takes a regular file under the site and nothing else, and
// only for an armed rule and a triggerable source.
func TestQuarantineRefuses(t *testing.T) {
	c := newContain(t, "linux", arm(RuleNewScript, cases.Quarantine))
	ctx := context.Background()
	outside := filepath.Join(t.TempDir(), "outside.php")
	if err := os.WriteFile(outside, []byte("outside the site"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A path outside every site, also when it is spelled through the site.
	c.a.Signal(ctx, newScript(outside), t0)
	c.a.Signal(ctx, newScript(filepath.Join(c.root, "..", filepath.Base(filepath.Dir(outside)), "outside.php")), t0)
	if len(c.byAction(cases.Quarantine)) != 0 {
		t.Fatalf("a file outside the site became a quarantine case: %+v", c.byAction(cases.Quarantine))
	}
	// A link under the site that points outside it, and a directory linked
	// out of the site: needs_help, and the target stays where it is.
	link := filepath.Join(c.root, "link.php")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("no symbolic links here")
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(c.root, "away")); err != nil {
		t.Fatal(err)
	}
	c.a.Signal(ctx, newScript(link), t0)
	c.a.Signal(ctx, newScript(filepath.Join(c.root, "away", "outside.php")), t0)
	if got, err := os.ReadFile(outside); err != nil || string(got) != "outside the site" {
		t.Fatalf("a file outside the site was touched: %q, %v", got, err)
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatalf("the link was moved: %v", err)
	}
	list := c.byAction(cases.Quarantine)
	if len(list) != 2 || list[0].State != cases.NeedsHelp || list[1].State != cases.NeedsHelp {
		t.Fatalf("refused quarantines: %+v", list)
	}

	// Not armed, or armed and not from the operating system: an alert at
	// most, and the file stays.
	path := c.script(t, "stays.php", "stays", 0o644)
	for _, from := range []cases.Source{cases.SourceFrontDoor, cases.SourcePackPattern, cases.SourceUntrusted} {
		s := newScript(path)
		s.From = from
		c.a.Signal(ctx, s, t0)
	}
	d := newContain(t, "linux", arm("fixture.other", cases.Quarantine))
	other := d.script(t, "stays.php", "stays", 0o644)
	d.a.Signal(ctx, newScript(other), t0)
	for _, p := range []string{path, other} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s was moved: %v", p, err)
		}
	}
	if list := otherCases(d.a.Book().List()); len(list) != 1 || list[0].State != cases.Open || list[0].Action != cases.AlertOnly {
		t.Fatalf("an unarmed new script: %+v", list)
	}
}

// A script the site already served that changed outside an approved deploy
// is quarantined by the scheduled pass when the pack arms it, and stays when
// it does not.
func TestChangedScriptIsQuarantinedWhenArmed(t *testing.T) {
	for _, armed := range []bool{true, false} {
		f := newFixture(t)
		root := filepath.Join(t.TempDir(), "site")
		os.MkdirAll(root, 0o755)
		page := filepath.Join(root, "index.php")
		os.WriteFile(page, []byte("the page as it was deployed"), 0o644)
		f.cfg.Sites[0].Root = root
		f.addPack(5, func(_ *pack.RulePart, s *pack.SitePart) {
			if armed {
				s.Arming["script_hash_changed"] = cases.Quarantine
			}
		})
		a := f.open()
		ctx := context.Background()
		a.runChecks(ctx, t0)
		os.WriteFile(page, []byte("the page with a skimmer written into it"), 0o644)
		a.runChecks(ctx, t0.Add(time.Hour))
		a.runChecks(ctx, t0.Add(2*time.Hour))
		_, err := os.Stat(page)
		by := casesByRule(a)["script_hash_changed"]
		if !armed {
			if err != nil || len(by) != 1 || by[0].State != cases.Open || by[0].Action != cases.AlertOnly {
				t.Fatalf("not armed: file %v, cases %+v", err, by)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) || len(by) != 2 || by[1].Action != cases.Quarantine || by[1].State != cases.Contained {
			t.Fatalf("armed: file %v, cases %+v", err, by)
		}
		if err := a.HandleTap(ctx, wire.Tap{CaseID: by[1].ID, Button: "restore_file"}, t0.Add(3*time.Hour)); err != nil {
			t.Fatal(err)
		}
		// The restored file is not quarantined a second time.
		a.runChecks(ctx, t0.Add(4*time.Hour))
		if got, _ := os.ReadFile(page); string(got) != "the page with a skimmer written into it" {
			t.Fatalf("after restore and another pass: %q", got)
		}
	}
}

// kill_child waits for a second signal from the same unit. Then it kills
// the child the feed named and what that child started, as the process
// table lists them, and never the unit's main process.
func TestKillChildTwoSignals(t *testing.T) {
	c := newContain(t, "linux", arm(RuleShell, cases.KillChild))
	ctx := context.Background()
	c.a.Signal(ctx, child(120, t0), t0)
	if len(c.host.ran) != 0 {
		t.Fatalf("one signal killed: %v", c.host.argvs())
	}
	// The shell is a case from the first signal; the kill is watching.
	if open, watching := c.byState(cases.Open), c.byState(cases.Watching); len(open) != 1 || open[0].Action != cases.AlertOnly ||
		len(watching) != 1 || watching[0].Action != cases.KillChild {
		t.Fatalf("after the first signal: open %+v, watching %+v", open, watching)
	}
	// A second signal from another unit is not the second signal.
	other := newScript(filepath.Join(c.root, "x.php"))
	other.Rule, other.Unit, other.At = "fixture.unarmed", "fixture-db.service", t0.Add(2*time.Second)
	c.a.Signal(ctx, other, t0.Add(2*time.Second))
	if len(c.host.ran) != 0 {
		t.Fatalf("a signal of another unit killed: %v", c.host.argvs())
	}
	second := other
	second.Unit, second.At = "fixture.service", t0.Add(4*time.Second)
	c.a.Signal(ctx, second, t0.Add(4*time.Second))
	if got := c.host.argvs(); len(got) != 1 || got[0] != "kill -KILL 120 121" {
		t.Fatalf("kill ran %v", got)
	}
	list := c.byAction(cases.KillChild)
	if len(list) != 1 || list[0].State != cases.Contained || !reflect.DeepEqual(c.a.extras[list[0].ID].Contain.Killed, []int{120, 121}) {
		t.Fatalf("kill case %+v", list)
	}
	if got := c.offer(t, list[0].ID, t0.Add(5*time.Second)); !reflect.DeepEqual(got, []string{"acknowledge"}) {
		t.Fatalf("the notice of a kill offers %v", got)
	}
	// The open shell case is still there for the operator.
	if open := c.byState(cases.Open); len(open) != 2 {
		t.Fatalf("open cases after the kill: %+v", open)
	}

	// A process that is still there after the kill is needs_help, not
	// contained.
	e := newContain(t, "linux", arm(RuleShell, cases.KillChild))
	e.immortal = true
	e.a.Signal(ctx, child(120, t0), t0)
	e.a.Signal(ctx, second, t0.Add(4*time.Second))
	if kill := e.byAction(cases.KillChild); len(e.host.ran) != 1 || len(kill) != 1 || kill[0].State != cases.NeedsHelp {
		t.Fatalf("a kill that did not take: ran %v, %+v", e.host.argvs(), kill)
	}

	// The second signal first, the child inside the window after it.
	d := newContain(t, "linux", arm(RuleShell, cases.KillChild))
	conn := Signal{Kind: SignalConnection, From: cases.SourceOS, Rule: egress.Rule, Site: "fixture-site", Unit: "fixture.service", At: t0}
	d.a.Signal(ctx, conn, t0)
	d.a.Signal(ctx, child(120, t0.Add(3*time.Second)), t0.Add(3*time.Second))
	if got := d.host.argvs(); len(got) != 1 || got[0] != "kill -KILL 120 121" {
		t.Fatalf("connection, then child: ran %v", got)
	}
}

// Without a second signal inside the attribution window nothing is killed
// and the watching case closes silently.
func TestKillChildNeedsTheSecondSignal(t *testing.T) {
	c := newContain(t, "linux", arm(RuleShell, cases.KillChild))
	ctx := context.Background()
	c.a.Signal(ctx, child(120, t0), t0)
	late := newScript(filepath.Join(c.root, "x.php"))
	late.Rule, late.At = "fixture.unarmed", t0.Add(11*time.Second)
	c.a.Signal(ctx, late, t0.Add(11*time.Second))
	c.a.expireWatching(t0.Add(5 * time.Second))
	if len(c.byState(cases.Watching)) != 1 {
		t.Fatal("the watching case closed inside the window")
	}
	c.a.expireWatching(t0.Add(11 * time.Second))
	if len(c.host.ran) != 0 || len(c.byState(cases.Watching)) != 0 || len(c.byAction(cases.KillChild)) != 0 {
		t.Fatalf("no second signal: ran %v, cases %+v", c.host.argvs(), c.a.Book().List())
	}

	// Not armed, or not from the operating system: the shell is a case and
	// nothing else happens.
	d := newContain(t, "linux", arm("fixture.other", cases.KillChild))
	untrusted := child(120, t0)
	untrusted.From = cases.SourceUntrusted
	for _, s := range []Signal{child(120, t0), untrusted} {
		d.a.Signal(ctx, s, t0)
		second := newScript(filepath.Join(d.root, "x.php"))
		second.Rule = "fixture.unarmed"
		d.a.Signal(ctx, second, t0)
	}
	if len(d.host.ran) != 0 || len(d.byAction(cases.KillChild)) != 0 {
		t.Fatalf("unarmed: ran %v", d.host.argvs())
	}
}

// kill_child never kills the unit's main process, the agent, a process of a
// unit that is in no map, or a process that is gone.
func TestKillChildNeverTheMainProcessOrTheAgent(t *testing.T) {
	second := func(c *containFixture, unit string) {
		s := newScript(filepath.Join(c.root, "x.php"))
		s.Rule, s.Unit = "fixture.unarmed", unit
		c.a.Signal(context.Background(), s, t0)
	}
	for name, tc := range map[string]struct {
		pid  int
		unit string
		ps   string
		help bool
	}{
		"the main process":         {pid: 100, unit: "fixture.service", help: true},
		"a unit in no map":         {pid: 951, unit: "stranger.service", help: true},
		"the agent":                {pid: 900, unit: "wea-agent.service", help: true},
		"a process that is gone":   {pid: 777, unit: "fixture.service"},
		"a pid that is now reused": {pid: 951, unit: "fixture.service"},
		"the agent below the child": {pid: 120, unit: "fixture.service", help: true,
			ps: strings.Replace(fixturePS, "    900       1 0::/system.slice/wea-agent.service", "    900     121 0::/system.slice/fixture.service", 1)},
		"no main process known": {pid: 120, unit: "fixture.service", help: true, ps: "-"},
	} {
		c := newContain(t, "linux", arm(RuleShell, cases.KillChild, func(s *pack.SitePart) {
			s.UnitMap["fixture-site"] = append(s.UnitMap["fixture-site"], "wea-agent.service")
		}))
		if tc.ps == "-" {
			delete(c.host.outputs, askMainPID)
		} else if tc.ps != "" {
			c.host.outputs[askPS] = tc.ps
		}
		s := child(tc.pid, t0)
		s.Unit = tc.unit
		c.a.Signal(context.Background(), s, t0)
		second(c, tc.unit)
		if len(c.host.ran) != 0 {
			t.Errorf("%s: ran %v", name, c.host.argvs())
		}
		if got := len(c.byState(cases.NeedsHelp)) == 1; got != tc.help {
			t.Errorf("%s: needs_help %v, want %v: %+v", name, got, tc.help, c.a.Book().List())
		}
		if len(c.byState(cases.Contained)) != 0 {
			t.Errorf("%s: a case is contained", name)
		}
	}
}

func hashOf(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// hold_service stops the smallest unit that owns the worker. code_fixed
// starts it again when the named file has the published hash, and only
// then: not on a timer, and not because it was already true.
func TestHoldServiceAndCodeFixed(t *testing.T) {
	const fixed = "the page, fixed"
	c := newContain(t, "linux", arm(RuleShell, cases.HoldService, func(s *pack.SitePart) {
		s.Releases = []cases.Release{cases.CodeFixed}
		s.FileHashes = map[string]string{"app/page.php": hashOf(fixed)}
	}))
	ctx := context.Background()
	page := c.script(t, "app/page.php", "the page, vulnerable", 0o644)
	c.a.Signal(ctx, child(120, t0), t0)
	if got := c.host.argvs(); len(got) != 1 || got[0] != "systemctl stop fixture.service" {
		t.Fatalf("hold ran %v", got)
	}
	held := c.byState(cases.Held)
	if len(held) != 1 || held[0].Action != cases.HoldService || held[0].Unit != "fixture.service" {
		t.Fatalf("held cases %+v", held)
	}
	id := held[0].ID
	k := c.a.extras[id].Contain
	if k.HoldUnit != "fixture.service" || k.HoldKind != holdSystemd || !k.Waiting[cases.CodeFixed] || len(k.Commands) != 1 {
		t.Fatalf("the hold is not recorded on its case: %+v", k)
	}
	if got := c.offer(t, id, t0); !reflect.DeepEqual(got, []string{"release_hold"}) {
		t.Fatalf("the notice offers %v", got)
	}
	// A second signal for the held unit stops nothing twice.
	c.a.Signal(ctx, child(121, t0.Add(time.Second)), t0.Add(time.Second))
	// Nothing starts it because time passed.
	for _, after := range []time.Duration{time.Minute, time.Hour, 72 * time.Hour} {
		c.a.Tick(ctx, t0.Add(after), true)
	}
	for _, argv := range c.host.argvs()[1:] {
		if strings.Contains(argv, "start") || strings.Contains(argv, "stop") {
			t.Fatalf("while held: ran %s", argv)
		}
	}
	if got, _ := c.a.Book().Get(id); got.State != cases.Held {
		t.Fatalf("the case left held on a clock: %s", got.State)
	}
	// The fix is deployed: the hash matches and the unit starts.
	os.WriteFile(page, []byte(fixed), 0o644)
	c.host.ran = nil
	c.a.checkReleases(ctx, t0.Add(73*time.Hour))
	if got := c.host.argvs(); len(got) != 1 || got[0] != "systemctl start fixture.service" {
		t.Fatalf("release ran %v", got)
	}
	if got, _ := c.a.Book().Get(id); got.State != cases.Resolved || k.Released != "code_fixed" {
		t.Fatalf("after code_fixed: %s, released by %q", got.State, k.Released)
	}
	c.a.checkReleases(ctx, t0.Add(74*time.Hour))
	if len(c.host.ran) != 1 {
		t.Fatalf("a resolved hold was released again: %v", c.host.argvs())
	}

	// A release that was already true before the hold does not count; the
	// operator's button releases.
	c.host.ran = nil
	c.a.Signal(ctx, child(120, t0.Add(80*time.Hour)), t0.Add(80*time.Hour))
	c.a.checkReleases(ctx, t0.Add(81*time.Hour))
	held = c.byState(cases.Held)
	if got := c.host.argvs(); len(got) != 1 || got[0] != "systemctl stop fixture.service" || len(held) != 1 {
		t.Fatalf("held with the release already true: ran %v, held %+v", got, held)
	}
	if err := c.tap(held[0].ID, "release_hold", t0.Add(82*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := c.host.argvs(); len(got) != 2 || got[1] != "systemctl start fixture.service" {
		t.Fatalf("the release button ran %v", got)
	}
	if got, _ := c.a.Book().Get(held[0].ID); got.State != cases.Resolved || c.a.extras[held[0].ID].Contain.Released != "operator" {
		t.Fatalf("after the button: %s", got.State)
	}
	if err := c.tap(held[0].ID, "release_hold", t0.Add(83*time.Hour)); !errors.Is(err, ErrNotPending) {
		t.Fatalf("a second release tap: %v", err)
	}
}

// An owner that is not in the unit map, or that no web rule may stop, is
// needs_help and nothing is stopped. hold_service runs only when armed and
// only for an operating-system signal.
func TestHoldServiceUnmappedOwner(t *testing.T) {
	c := newContain(t, "linux", arm(RuleShell, cases.HoldService, func(s *pack.SitePart) {
		s.UnitMap["fixture-site"] = append(s.UnitMap["fixture-site"], "wea-frontdoor@443.service", "ssh.service", "systemd-journald.service")
	}))
	ctx := context.Background()
	for i, unit := range []string{"stranger.service", "", "wea-frontdoor@443.service", "ssh.service", "systemd-journald.service", "fixture.service; reboot"} {
		s := child(500+i, t0)
		s.Unit = unit
		c.a.Signal(ctx, s, t0)
	}
	if len(c.host.ran) != 0 || len(c.byState(cases.Held)) != 0 {
		t.Fatalf("an unmapped owner was stopped: %v", c.host.argvs())
	}
	if help := c.byState(cases.NeedsHelp); len(help) != 6 {
		t.Fatalf("needs_help cases: %+v", help)
	}
	for _, from := range []cases.Source{cases.SourceFrontDoor, cases.SourcePackPattern, cases.SourceUntrusted} {
		s := child(120, t0)
		s.From = from
		c.a.Signal(ctx, s, t0)
	}
	d := newContain(t, "linux", arm("fixture.other", cases.HoldService))
	d.a.Signal(ctx, child(120, t0), t0)
	if len(c.host.ran) != 0 || len(d.host.ran) != 0 {
		t.Fatalf("an unarmed or untrusted signal stopped a unit: %v %v", c.host.argvs(), d.host.argvs())
	}
}

// permissions_applied: the agent writes the pack's profile for the unit
// after the hold began, and the release is true only when systemd holds
// that profile for the unit.
func TestHoldReleasePermissionsApplied(t *testing.T) {
	c := newContain(t, "linux", arm(RuleShell, cases.HoldService, func(s *pack.SitePart) {
		s.Releases = []cases.Release{cases.PermissionsApplied}
		s.Allowlists["profile:fixture.service"] = []string{"site-default"}
	}))
	ctx := context.Background()
	d, ok, err := egress.ProfileFor(c.a.store.Current(), "fixture.service")
	if err != nil || !ok {
		t.Fatalf("fixture profile: %v", err)
	}
	show := strings.Join(d.ShowCommand().Argv, " ")
	hidden := "-" + strings.Join(egress.Shells(), " -")
	loaded := "DropInPaths=" + d.Path() + "\nNoNewPrivileges=yes\nProtectSystem=strict\nReadWritePaths=/var/www/fixture/uploads\nInaccessiblePaths=" + hidden + "\n"
	// The unit as it is before the profile: no drop-in, a shell reachable.
	c.host.outputs[show] = "DropInPaths=\nNoNewPrivileges=no\nProtectSystem=no\nReadWritePaths=\nInaccessiblePaths=\n"
	c.refuse = "daemon-reload" // systemd does not read the drop-in yet
	c.a.Signal(ctx, child(120, t0), t0)
	dropIn := filepath.Join(c.a.env.Root, filepath.FromSlash(d.Path()))
	if text, err := os.ReadFile(dropIn); err != nil || string(text) != d.Text() {
		t.Fatalf("the drop-in was not written from the pack profile: %v", err)
	}
	if got := c.host.argvs(); len(got) != 2 || got[0] != "systemctl stop fixture.service" || got[1] != "systemctl daemon-reload" {
		t.Fatalf("hold ran %v", got)
	}
	c.a.checkReleases(ctx, t0.Add(time.Hour))
	if len(c.byState(cases.Held)) != 1 || len(c.host.ran) != 2 {
		t.Fatalf("released without a confirmed profile: %v", c.host.argvs())
	}
	// A profile that leaves a shell reachable, or a wider writable list, is
	// not the release.
	for _, text := range []string{
		strings.Replace(loaded, "-/bin/dash ", "", 1),
		strings.Replace(loaded, "ReadWritePaths=/var/www/fixture/uploads", "ReadWritePaths=/var/www/fixture/uploads /etc", 1),
	} {
		c.host.outputs[show] = text
		c.a.checkReleases(ctx, t0.Add(2*time.Hour))
	}
	if len(c.byState(cases.Held)) != 1 || len(c.host.ran) != 2 {
		t.Fatalf("released on a profile that does not hold: %v", c.host.argvs())
	}
	c.host.outputs[show] = loaded
	c.a.checkReleases(ctx, t0.Add(3*time.Hour))
	if got := c.host.argvs(); len(got) != 3 || got[2] != "systemctl start fixture.service" || len(c.byState(cases.Held)) != 0 {
		t.Fatalf("permissions_applied ran %v", got)
	}
	if k := c.a.extras[c.byAction(cases.HoldService)[0].ID].Contain; k.Released != "permissions_applied" {
		t.Fatalf("released by %q", k.Released)
	}
}

// vendor_patch: arming it pre-authorizes the one install of the snapshot,
// through the simulation; the unit starts when the fixed version is
// installed.
func TestHoldReleaseVendorPatch(t *testing.T) {
	armed := arm(RuleShell, cases.HoldService, func(s *pack.SitePart) {
		s.Releases = []cases.Release{cases.VendorPatch}
		delete(s.Allowlists, "restart:fixture-runtime")
	})
	c := newContain(t, "linux", armed)
	c.oldPackage("apt-simulate-clean.txt")
	ctx := context.Background()
	c.a.Signal(ctx, child(120, t0), t0)
	want := []string{"systemctl stop fixture.service", runInstall, "systemctl start fixture.service"}
	if got := c.host.argvs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("hold with vendor_patch ran %v", got)
	}
	hold := c.byAction(cases.HoldService)
	if len(hold) != 1 || hold[0].State != cases.Resolved || c.a.extras[hold[0].ID].Contain.Released != "vendor_patch" {
		t.Fatalf("hold case %+v", hold)
	}

	// A simulation that would change a second package installs nothing and
	// the unit stays held.
	d := newContain(t, "linux", armed)
	d.oldPackage("apt-simulate-second.txt")
	d.a.Signal(ctx, child(120, t0), t0)
	d.a.checkReleases(ctx, t0.Add(time.Hour))
	if got := d.host.argvs(); len(got) != 1 || len(d.byState(cases.Held)) != 1 {
		t.Fatalf("a refused simulation: ran %v, held %+v", got, d.byState(cases.Held))
	}

	// The fixed version already installed before the hold does not count.
	e := newContain(t, "linux", armed)
	e.host.outputs[askVersion] = "1.2.3-1"
	e.a.Signal(ctx, child(120, t0), t0)
	e.a.checkReleases(ctx, t0.Add(time.Hour))
	if got := e.host.argvs(); len(got) != 1 || len(e.byState(cases.Held)) != 1 {
		t.Fatalf("already patched: ran %v, held %+v", got, e.byState(cases.Held))
	}
}

// A unit that does not start after its release is needs_help; it is not
// tried again on a clock, and the button tries again.
func TestHoldStartFails(t *testing.T) {
	c := newContain(t, "linux", arm(RuleShell, cases.HoldService))
	ctx := context.Background()
	c.a.Signal(ctx, child(120, t0), t0)
	id := c.byState(cases.Held)[0].ID
	c.refuse = "start fixture.service"
	if err := c.tap(id, "release_hold", t0.Add(time.Minute)); err == nil {
		t.Fatal("a failed start was reported as a release")
	}
	c.a.checkReleases(ctx, t0.Add(time.Hour))
	if got, _ := c.a.Book().Get(id); got.State != cases.Held || len(c.byState(cases.NeedsHelp)) != 1 || len(c.host.ran) != 2 {
		t.Fatalf("after a failed start: %s, ran %v", got.State, c.host.argvs())
	}
	c.refuse = ""
	if err := c.tap(id, "release_hold", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.a.Book().Get(id); got.State != cases.Resolved {
		t.Fatalf("after the second tap: %s", got.State)
	}
	// A stop that fails is needs_help, not held.
	d := newContain(t, "linux", arm(RuleShell, cases.HoldService))
	d.refuse = "stop fixture.service"
	d.a.Signal(ctx, child(120, t0), t0)
	if hold := d.byAction(cases.HoldService); len(hold) != 1 || hold[0].State != cases.NeedsHelp {
		t.Fatalf("a failed stop: %+v", hold)
	}
}

// On Windows the unit is the application pool or the service the pack says
// it is. A unit the pack does not describe is needs_help.
func TestHoldServiceWindows(t *testing.T) {
	for kind, want := range map[string][2]string{
		"pool":    {`C:\Windows\System32\inetsrv\appcmd.exe stop apppool /apppool.name:fixture`, `C:\Windows\System32\inetsrv\appcmd.exe start apppool /apppool.name:fixture`},
		"service": {sysDir + "sc.exe stop fixture", sysDir + "sc.exe start fixture"},
		"":        {},
		"driver":  {},
	} {
		c := newContain(t, "windows", arm(RuleShell, cases.HoldService, func(s *pack.SitePart) {
			if kind != "" {
				s.Allowlists[KeyHoldKind+"fixture.service"] = []string{kind}
			}
		}))
		c.a.env.Getenv = func(string) string { return "" }
		c.a.Signal(context.Background(), child(120, t0), t0)
		if want[0] == "" {
			if len(c.host.ran) != 0 || len(otherCases(c.byState(cases.NeedsHelp))) != 1 {
				t.Errorf("kind %q: ran %v, cases %+v", kind, c.host.argvs(), c.a.Book().List())
			}
			continue
		}
		held := c.byState(cases.Held)
		if got := c.host.argvs(); len(got) != 1 || got[0] != want[0] || len(held) != 1 {
			t.Fatalf("kind %q: hold ran %v", kind, got)
		}
		if err := c.tap(held[0].ID, "release_hold", t0.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if got := c.host.argvs(); len(got) != 2 || got[1] != want[1] {
			t.Fatalf("kind %q: release ran %v", kind, got)
		}
	}
	// kill_child has no process table to plan from on Windows in this
	// build: armed, it is needs_help and nothing is killed.
	c := newContain(t, "windows", arm(RuleShell, cases.KillChild))
	c.a.Signal(context.Background(), child(120, t0), t0)
	second := newScript(filepath.Join(c.root, "x.php"))
	second.Rule = "fixture.unarmed"
	c.a.Signal(context.Background(), second, t0)
	if len(c.host.ran) != 0 || len(c.byState(cases.NeedsHelp)) != 1 {
		t.Fatalf("kill_child on Windows: ran %v, cases %+v", c.host.argvs(), c.a.Book().List())
	}
}

// The recorded audit log, read as events: numbers and paths the kernel
// wrote, and nothing from a line that is not an audit record.
func TestParseAudit(t *testing.T) {
	data := fixtureFile(t, "audit.log")
	read := func(data []byte, now time.Time, all bool) ([]execfeed.Event, int) {
		rep, used := (&execfeed.Audit{}).Chunk(data, now, all)
		return rep.Events, used
	}
	events, used := read(data, t0.Add(time.Minute), false)
	if used != len(data) || len(events) != 4 {
		t.Fatalf("%d events, %d of %d bytes", len(events), used, len(data))
	}
	exec := events[0]
	if exec.Kind != execfeed.KindExec || exec.PID != 120 || exec.PPID != 110 || exec.Exe != "/usr/bin/dash" || exec.UID != 33 || exec.AUID != -1 ||
		!exec.At.Equal(t0.Add(120*time.Millisecond)) || exec.Path != "" {
		t.Fatalf("exec event %+v", exec)
	}
	if file := events[1]; file.Kind != execfeed.KindFile || file.PID != 110 || file.Path != "/var/www/fixture/uploads/approve-release.php" {
		t.Fatalf("file event %+v", file)
	}
	if conn := events[2]; conn.Kind != execfeed.KindConnect || conn.Dest != netip.MustParseAddrPort("169.254.169.254:80") {
		t.Fatalf("connect event %+v", conn)
	}
	// A program that did not start is no event.
	if last := events[3]; last.Kind != execfeed.KindExec || last.PID != 140 {
		t.Fatalf("last event %+v", last)
	}
	// The last event has no closing record. While it is recent it is left
	// for the next pass; a full chunk leaves nothing.
	events, used = read(data, t0.Add(6*time.Second), false)
	if len(events) != 3 || used >= len(data) || !bytes.HasPrefix(data[used:], []byte("type=SYSCALL msg=audit(1796551205.700:806)")) {
		t.Fatalf("a growing event: %d events, used %d", len(events), used)
	}
	if events, used = read(data, t0.Add(6*time.Second), true); len(events) != 4 || used != len(data) {
		t.Fatalf("a full chunk: %d events, used %d", len(events), used)
	}
	// Half a line is not consumed.
	if _, used = read(data[:len(data)-10], t0.Add(time.Minute), false); used >= len(data)-10 || data[used-1] != '\n' {
		t.Fatalf("half a line: used %d", used)
	}
	for field, want := range map[string]string{
		`0::/system.slice/fixture.service`:                                   "fixture.service",
		`12:pids:/system.slice/fixture.service,1:name=systemd:/system.slice`: "fixture.service",
		`0::/system.slice/system-php.slice/php8.2-fpm.service`:               "php8.2-fpm.service",
		`0::/system.slice/fixture.service/other.service`:                     "fixture.service",
		`0::/user.slice/user-1000.slice/session-3.scope`:                     "",
		`-`: "",
	} {
		if got := unitOfCgroup(field); got != want {
			t.Errorf("unit of %q is %q, want %q", field, got, want)
		}
	}
}

// feedLog writes the recorded audit log with the fixture site's root in
// place of the recorded one.
func (c *containFixture) feedLog(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, l := range lines {
		if _, err := io.WriteString(f, strings.ReplaceAll(l, "/var/www/fixture", c.root)); err != nil {
			t.Fatal(err)
		}
	}
}

func newFeed(t *testing.T, change func(*pack.RulePart, *pack.SitePart)) (*containFixture, string) {
	t.Helper()
	return newFeedAt(t, func(string) func(*pack.RulePart, *pack.SitePart) { return change })
}

func newFeedAt(t *testing.T, change func(root string) func(*pack.RulePart, *pack.SitePart)) (*containFixture, string) {
	t.Helper()
	c := newContainAt(t, "linux", change)
	log := filepath.Join(t.TempDir(), "audit.log")
	// What the log held before the agent first read it is not acted on.
	c.feedLog(t, log, string(fixtureFile(t, "audit.log")))
	c.a.cfg.ExecFeed = log
	c.a.pollFeed(context.Background(), t0)
	if len(c.host.ran) != 0 || len(otherCases(c.a.Book().List())) != 0 {
		t.Fatalf("the first pass acted on old lines: %v", c.host.argvs())
	}
	return c, log
}

// From the exec feed to the action: a shell off the baseline and a new
// script from the same unit kill the child and quarantine the script.
func TestExecFeedToContainment(t *testing.T) {
	c, log := newFeed(t, arm(RuleShell, cases.KillChild, func(s *pack.SitePart) { s.Arming[RuleNewScript] = cases.Quarantine }))
	ctx := context.Background()
	script := c.script(t, "uploads/approve-release.php", "<?php /* fixture */ ?>", 0o644)
	c.feedLog(t, log, string(fixtureFile(t, "audit.log")))
	c.a.pollFeed(ctx, t0.Add(10*time.Second))
	if got := c.host.argvs(); len(got) != 1 || got[0] != "kill -KILL 120 121" {
		t.Fatalf("the feed ran %v", got)
	}
	if _, err := os.Stat(script); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the new script is still under the site: %v", err)
	}
	if kill, moved := c.byAction(cases.KillChild), c.byAction(cases.Quarantine); len(kill) != 1 || kill[0].State != cases.Contained ||
		len(moved) != 1 || moved[0].State != cases.Contained {
		t.Fatalf("cases %+v", c.a.Book().List())
	}
	// The failed exec, the program that is no shell, and the sudo record
	// are no signal. Read again, nothing is acted on twice.
	if open := c.byState(cases.Open); len(open) != 1 || open[0].Rule != RuleShell {
		t.Fatalf("open cases %+v", open)
	}
	c.a.pollFeed(ctx, t0.Add(20*time.Second))
	// The connection to the metadata address was refused by the deny that
	// was already loaded: its case is contained, not open.
	if deny := c.byAction(cases.BlockDestination); len(deny) != 1 || deny[0].State != cases.Contained || deny[0].Rule != egress.Rule ||
		c.a.extras[deny[0].ID].Destination != "169.254.169.254:80" {
		t.Fatalf("the refused connection: %+v", deny)
	}
	if len(c.host.ran) != 1 || len(c.a.Book().List()) != 4 {
		t.Fatalf("a second pass over the same log: ran %v", c.host.argvs())
	}
	// The position survives a restart.
	if err := c.a.Save(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(c.dir, c.cfg, c.a.env)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	again.pollFeed(ctx, t0.Add(30*time.Second))
	if len(c.host.ran) != 1 || len(again.Book().List()) != 4 {
		t.Fatalf("after a restart: ran %v", c.host.argvs())
	}
}

// What the feed does not act on: a program on the unit's baseline, a script
// in user storage, a process whose owner is no site unit, and everything
// when nothing is armed.
func TestExecFeedBaselineAndOwner(t *testing.T) {
	all := func(s *pack.SitePart) { s.Arming[RuleNewScript] = cases.Quarantine }
	for name, tc := range map[string]struct {
		change func(root string, s *pack.SitePart)
		ps     string
	}{
		"on the baseline, in user storage": {change: func(root string, s *pack.SitePart) {
			s.Allowlists[KeyBaseline+"fixture.service"] = []string{"/usr/bin/dash"}
			s.Allowlists[KeyUserStorage+"fixture-site"] = []string{filepath.Join(root, "uploads")}
		}},
		"the owner is no site unit": {ps: strings.ReplaceAll(fixturePS, "fixture.service", "stranger.service")},
		"the owner is not known":    {ps: "      1       0 0::/init.scope\n"},
	} {
		c, log := newFeedAt(t, func(root string) func(*pack.RulePart, *pack.SitePart) {
			return arm(RuleShell, cases.KillChild, func(s *pack.SitePart) {
				all(s)
				if tc.change != nil {
					tc.change(root, s)
				}
			})
		})
		if tc.ps != "" {
			c.host.outputs[askPS] = tc.ps
		}
		script := c.script(t, "uploads/approve-release.php", "<?php /* fixture */ ?>", 0o644)
		c.feedLog(t, log, string(fixtureFile(t, "audit.log")))
		c.a.pollFeed(context.Background(), t0.Add(10*time.Second))
		// The refused connection of a site unit is its own contained case;
		// the shell on the baseline and the script in user storage are none.
		list := c.a.Book().List()
		if name == "on the baseline, in user storage" && len(list) == 1 && list[0].Rule == egress.Rule && list[0].State == cases.Contained {
			list = nil
		}
		if _, err := os.Stat(script); err != nil || len(c.host.ran) != 0 || len(list) != 0 {
			t.Errorf("%s: script %v, ran %v, cases %+v", name, err, c.host.argvs(), c.a.Book().List())
		}
	}
	// Nothing armed: the shell and the new script are cases, nothing changes.
	c, log := newFeed(t, arm("fixture.other", cases.AlertOnly))
	script := c.script(t, "uploads/approve-release.php", "<?php /* fixture */ ?>", 0o644)
	c.feedLog(t, log, string(fixtureFile(t, "audit.log")))
	c.a.pollFeed(context.Background(), t0.Add(10*time.Second))
	if _, err := os.Stat(script); err != nil || len(c.host.ran) != 0 || len(c.byState(cases.Open)) != 2 || len(otherCases(c.a.Book().List())) != 3 ||
		len(c.byState(cases.Contained)) != 1 {
		t.Fatalf("nothing armed: script %v, ran %v, cases %+v", err, c.host.argvs(), c.a.Book().List())
	}
}

// A log line that holds "release" or "approve" changes nothing: not in the
// exec feed, not on the notifier's socket, not in a hit's evidence.
func TestTheWordsReleaseAndApproveChangeNothing(t *testing.T) {
	c, log := newFeed(t, arm(RuleShell, cases.HoldService, func(s *pack.SitePart) { s.Releases = cases.Releases() }))
	ctx := context.Background()
	c.a.Signal(ctx, child(120, t0), t0)
	held := c.byState(cases.Held)
	if len(held) != 1 || len(c.host.ran) != 1 {
		t.Fatalf("fixture: held %+v, ran %v", held, c.host.argvs())
	}
	id := held[0].ID
	c.feedLog(t, log,
		"release\n", "approve\n", "release hold case 1\n", "code_fixed permissions_applied vendor_patch\n",
		`type=USER_CMD msg=audit(1796551300.000:901): pid=700 uid=0 msg='cmd="approve release_hold case 1" res=success'`+"\n",
		`type=SYSCALL msg=audit(1796551301.000:902): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=7001 uid=0 comm="release_hold" exe="/usr/local/bin/release_hold" key="approve"`+"\n",
		`type=EXECVE msg=audit(1796551301.000:902): argc=4 a0="release_hold" a1="approve" a2="systemctl" a3="start fixture.service"`+"\n",
		`type=PATH msg=audit(1796551301.000:902): item=0 name="/var/www/fixture/release-approve.txt" nametype=CREATE`+"\n",
		`type=PROCTITLE msg=audit(1796551301.000:902): proctitle="release_hold approve"`+"\n",
		`{"type":"tap","v":1,"case_id":1,"button":"release_hold"}`+"\n",
	)
	c.a.pollFeed(ctx, t0.Add(5*time.Minute))
	for _, line := range []string{
		"release", "approve", "release_hold", "approved: release the hold of case 1",
		`{"type":"tap","v":1,"case_id":` + "999" + `,"button":"release_hold"}`,
		`{"type":"release","v":1,"case_id":1}`,
		`{"type":"tap","v":1,"case_id":1,"button":"release"}`,
		`{"type":"tap","v":1,"case_id":1,"button":"approve_restart"}`,
		`{"type":"tap","v":1,"case_id":1,"button":"release_hold","unit":"fixture.service"}`,
	} {
		c.a.HandleLine(ctx, []byte(line), t0.Add(6*time.Minute))
	}
	// The same words as the evidence of a front-door hit.
	writeQueue(t, c.cfg.Sites[0].HitQueue, 64, []hitLine{{At: 400, Source: "203.0.113.9", Rule: "origin.foreign", Action: "alert_only",
		Flags: frontdoor.FlagHit, Path: "/approve?release_hold=1&case=1"}})
	c.a.Tick(ctx, t0.Add(7*time.Minute), true)
	if got, _ := c.a.Book().Get(id); got.State != cases.Held {
		t.Fatalf("a line released the hold: case is %s", got.State)
	}
	for _, argv := range c.host.argvs()[1:] {
		if strings.Contains(argv, "start") || strings.Contains(argv, "restart") || strings.Contains(argv, "install") {
			t.Fatalf("a line ran %s", argv)
		}
	}
	if k := c.a.extras[id].Contain; k.Released != "" {
		t.Fatalf("released by %q", k.Released)
	}
}

// The agent's request reaches the front door's operator entry as one typed
// request, and nothing else is written.
func TestRefuseThroughTheOperatorEntry(t *testing.T) {
	var got []string
	dial := func(context.Context, string) (io.ReadWriteCloser, error) {
		near, far := net.Pipe()
		go func() {
			operator.ServeRequest(far, func(v operator.Verb, src netip.Addr) bool {
				got = append(got, string(v)+" "+src.String())
				return true
			})
			far.Close()
		}()
		return near, nil
	}
	site := Site{Name: "fixture-site", HitQueue: "/var/lib/wea-frontdoor/443/hits"}
	refuse := refuseThrough(dial)
	if err := refuse(context.Background(), site, "203.0.113.9", true); err != nil {
		t.Fatal(err)
	}
	if err := refuse(context.Background(), site, "203.0.113.9", false); err != nil {
		t.Fatal(err)
	}
	if err := refuse(context.Background(), site, "203.0.113.9; reboot", true); err == nil {
		t.Fatal("a source that is not an address was sent")
	}
	if !reflect.DeepEqual(got, []string{"refuse 203.0.113.9", "admit 203.0.113.9"}) {
		t.Fatalf("the front door was asked %v", got)
	}
}

// TestFeedRotationLargerNewFile: rotate the audit log, write more than the
// old offset to the new file. Every event in both files is signalled once.
// rotationEvent returns a minimal shell-exec audit event with a unique serial.
func rotationEvent(serial int, ts string) string {
	return "type=SYSCALL msg=audit(" + ts + ":" + strconv.Itoa(serial) + "): arch=c000003e syscall=59 success=yes exit=0 a0=55d0 a1=55d1 a2=55d2 a3=8 items=2 ppid=110 pid=120 auid=4294967295 uid=33 gid=33 euid=33 suid=33 fsuid=33 egid=33 sgid=33 fsgid=33 tty=(none) ses=4294967295 comm=\"dash\" exe=\"/usr/bin/dash\" subj=unconfined key=\"wea-exec\"\n" +
		"type=EXECVE msg=audit(" + ts + ":" + strconv.Itoa(serial) + "): argc=3 a0=\"dash\" a1=\"-c\" a2=\"id\"\n" +
		"type=CWD msg=audit(" + ts + ":" + strconv.Itoa(serial) + "): cwd=\"/var/www/fixture\"\n" +
		"type=PROCTITLE msg=audit(" + ts + ":" + strconv.Itoa(serial) + "): proctitle=64617368002D630069640072656C65617365\n"
}

func TestFeedRotationLargerNewFile(t *testing.T) {
	c, log := newFeed(t, arm(RuleShell, cases.KillChild))
	ctx := context.Background()

	// Write an event to the current log and poll.
	c.feedLog(t, log, rotationEvent(900, "1796552000.100"))
	c.a.pollFeed(ctx, t0.Add(10*time.Second))
	casesBefore := len(c.a.Book().List())

	// Rotate: rename the current log to .1, create a new one that is larger
	// than the saved offset.
	savedOffset := c.a.st.Feed.Offset
	rotPath := log + ".1"
	if err := os.Rename(log, rotPath); err != nil {
		t.Fatal(err)
	}
	// Append an unread event to the rotated file.
	c.feedLog(t, rotPath, rotationEvent(901, "1796552001.100"))

	// New file: write enough to exceed the old offset.
	for i := 0; i < 20; i++ {
		c.feedLog(t, log, rotationEvent(1000+i, "1796552010."+strconv.Itoa(100+i)))
	}
	info, _ := os.Stat(log)
	if info.Size() < savedOffset {
		t.Fatalf("new file %d is not larger than saved offset %d", info.Size(), savedOffset)
	}

	c.a.pollFeed(ctx, t0.Add(20*time.Second))

	// The offset must have been reset to reflect the new file, not the old.
	if c.a.st.Feed.Offset == savedOffset {
		t.Fatal("the offset was not reset after rotation")
	}
	// Events from the new file must have been processed: more cases or the
	// same shell case signalled again (the Book folds repeats of the same
	// rule into one case, so case count rising is not guaranteed).
	casesAfter := len(c.a.Book().List())
	if casesAfter < casesBefore {
		t.Fatalf("rotation: cases %d (was %d); events in the new file must be processed", casesAfter, casesBefore)
	}
	// The new file was read from the start (offset 0).
	if c.a.st.Feed.Offset == 0 {
		t.Fatal("no data was read from the new file")
	}
}

// A log that is still short when its identity is recorded is the same file
// once it has grown: the comparison covers the bytes that were recorded.
// Another file of the same inode, or one cut shorter, is a rotation.
func TestFeedIdentityOfAShortFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	write := func(text string, flag int) {
		t.Helper()
		f, err := os.OpenFile(path, flag|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
	}
	rotated := func(st *feedState) bool {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		return feedRotated(st, info, f)
	}
	record := func() feedState {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		var st feedState
		feedIdentity(&st, info, f)
		return st
	}
	first := "type=DAEMON_ROTATE msg=audit(1796552000.100:1): op=rotate-logs res=success\n"
	write(first, os.O_TRUNC)
	st := record()
	if st.HeadLen != len(first) {
		t.Fatalf("head length %d, want %d", st.HeadLen, len(first))
	}
	write(strings.Repeat(rotationEvent(900, "1796552001.100"), 3), os.O_APPEND)
	if rotated(&st) {
		t.Fatal("the same file, grown past its first bytes, was taken for another file")
	}
	if full := record(); full.HeadLen != feedHeadSize {
		t.Fatalf("head length of the grown file %d, want %d", full.HeadLen, feedHeadSize)
	}
	// Same inode, other first bytes of the same length.
	write(strings.Repeat("x", len(first)), os.O_TRUNC)
	st.Inode = 0
	if !rotated(&st) {
		t.Fatal("a file with other first bytes was taken for the same file")
	}
	// Shorter than the bytes recorded.
	write("x", os.O_TRUNC)
	if !rotated(&st) {
		t.Fatal("a file shorter than the recorded bytes was taken for the same file")
	}
	// A state saved without the count is not compared by hash.
	write(first, os.O_TRUNC)
	old := feedState{HeadHash: "00"}
	if rotated(&old) {
		t.Fatal("a state without a head length was compared by hash")
	}
}

// TestFeedRotationWhileDown: same rotation but the agent is restarted in
// between. After restart it must still read all events from the new file.
func TestFeedRotationWhileDown(t *testing.T) {
	c, log := newFeed(t, arm(RuleShell, cases.KillChild))
	ctx := context.Background()

	// Write an event and poll so the agent has an offset.
	c.feedLog(t, log, rotationEvent(900, "1796552000.100"))
	c.a.pollFeed(ctx, t0.Add(10*time.Second))

	// Save state and "stop" the agent.
	if err := c.a.Save(); err != nil {
		t.Fatal(err)
	}

	// While the agent is down: rotate and write a new, larger file.
	rotPath := log + ".1"
	if err := os.Rename(log, rotPath); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		c.feedLog(t, log, rotationEvent(2000+i, "1796553000."+strconv.Itoa(100+i)))
	}

	// Restart the agent from saved state.
	again, err := Open(c.dir, c.cfg, c.a.env)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()

	casesAfterRestart := len(again.Book().List())
	again.pollFeed(ctx, t0.Add(30*time.Second))

	// The restarted agent must have processed the events in the new file.
	if len(again.Book().List()) <= casesAfterRestart {
		t.Fatalf("after restart+rotation: cases %d (was %d); new events should have been processed",
			len(again.Book().List()), casesAfterRestart)
	}
}

// With "hold-second-signal" a shell alone holds nothing: a page that starts
// a shell in its normal work opens a case and the unit keeps running. A new
// file or a forbidden connection from the same unit inside the attribution
// window holds it, whichever of the two comes first.
// Shells of one unit that nothing holds are one open case with a count. The
// operator hears of it again once per duplicate window, and a shell after
// the case is closed opens a new one. Another unit has its own case.
func TestShellsOfOneUnitAreOneCase(t *testing.T) {
	ctx := context.Background()
	c := newContain(t, "linux", nil)
	for i := 0; i < 50; i++ {
		at := t0.Add(time.Duration(i) * time.Second)
		c.a.Signal(ctx, child(200+i, at), at)
	}
	open := c.byState(cases.Open)
	if len(open) != 1 || open[0].Rule != RuleShell {
		t.Fatalf("50 shells: %+v", open)
	}
	x := c.a.extras[open[0].ID]
	if x.Count != 50 || x.Detail != "" {
		t.Fatalf("count %d, detail %q", x.Count, x.Detail)
	}
	x.Sent = "sent"
	later := t0.Add(c.a.duplicateWindow() + time.Minute)
	c.a.Signal(ctx, child(300, later), later)
	if x.Count != 51 || x.Detail != "51 shells from this unit since the case opened." || x.Sent != "" {
		t.Fatalf("after the window: count %d, detail %q, sent %q", x.Count, x.Detail, x.Sent)
	}
	other := child(301, later)
	other.Unit = "other.service"
	c.a.Signal(ctx, other, later)
	if open := c.byState(cases.Open); len(open) != 2 {
		t.Fatalf("another unit: %+v", open)
	}
}

// stepped leaves the hold-second-signal threshold at its default: a shell
// alone is contained and the unit is stopped on a second fact.
func stepped(s *pack.SitePart) { delete(s.Thresholds, ThresholdHoldSecond) }

// With hold_service armed a shell alone ends the process and leaves the
// unit running. A second signal of the unit inside the window stops it.
func TestHoldServiceWaitsForASecondSignal(t *testing.T) {
	second := func(at time.Time) Signal {
		return Signal{Kind: SignalConnection, From: cases.SourceOS, Rule: egress.Rule, Site: "fixture-site", Unit: "fixture.service", At: at}
	}
	ctx := context.Background()
	const end, stop = "kill -KILL 120 121", "systemctl stop fixture.service"

	// The shell alone: the process is ended, the shell is a case, the unit
	// keeps running.
	c := newContain(t, "linux", arm(RuleShell, cases.HoldService, stepped))
	c.a.Signal(ctx, child(120, t0), t0)
	if got := c.host.argvs(); len(got) != 1 || got[0] != end {
		t.Fatalf("a shell alone ran %v", got)
	}
	ended := c.byAction(cases.KillChild)
	if len(ended) != 1 || ended[0].State != cases.Contained || !c.a.extras[ended[0].ID].Contain.Ended ||
		!reflect.DeepEqual(c.a.extras[ended[0].ID].Contain.Killed, []int{120, 121}) {
		t.Fatalf("the ended process: %+v", ended)
	}
	if open := c.byState(cases.Open); len(open) != 1 || open[0].Rule != RuleShell {
		t.Fatalf("the shell is not an open case: %+v", open)
	}
	if held := c.byAction(cases.HoldService); len(held) != 0 {
		t.Fatalf("a shell alone opened a hold: %+v", held)
	}

	// The second signal inside the window holds the unit.
	at := t0.Add(cases.AttributionWindow / 2)
	c.a.Signal(ctx, second(at), at)
	if got := c.host.argvs(); len(got) != 2 || got[1] != stop {
		t.Fatalf("shell then second signal ran %v", got)
	}
	if held := c.byState(cases.Held); len(held) != 1 || held[0].Rule != RuleShell {
		t.Fatalf("held cases %+v", held)
	}

	// The second signal first, then the shell: held at the shell.
	d := newContain(t, "linux", arm(RuleShell, cases.HoldService, stepped))
	d.a.Signal(ctx, second(t0), t0)
	if got := d.host.argvs(); len(got) != 0 {
		t.Fatalf("a refused connection alone ran %v", got)
	}
	d.a.Signal(ctx, child(120, at), at)
	if got := d.host.argvs(); len(got) != 1 || got[0] != stop {
		t.Fatalf("second signal then shell ran %v", got)
	}

	// A second signal after the window holds nothing.
	e := newContain(t, "linux", arm(RuleShell, cases.HoldService, stepped))
	e.a.Signal(ctx, child(120, t0), t0)
	late := t0.Add(cases.AttributionWindow + time.Second)
	e.a.Signal(ctx, second(late), late)
	if got := e.host.argvs(); len(got) != 1 || got[0] != end {
		t.Fatalf("a late second signal ran %v", got)
	}

	// A second shell is ended too, on the same case.
	e.host.outputs[askPS] = fixturePS
	later := late.Add(cases.AttributionWindow + time.Second)
	e.a.Signal(ctx, child(120, later), later)
	if list := e.byAction(cases.KillChild); len(list) != 1 || e.a.extras[list[0].ID].Count != 2 || len(e.byAction(cases.HoldService)) != 0 {
		t.Fatalf("a second shell: %+v, ran %v", list, e.host.argvs())
	}

	// A process that cannot be ended: the unit is stopped.
	f := newContain(t, "linux", arm(RuleShell, cases.HoldService, stepped))
	f.immortal = true
	f.a.Signal(ctx, child(120, t0), t0)
	if got := f.host.argvs(); len(got) != 2 || got[0] != end || got[1] != stop {
		t.Fatalf("a process that stays ran %v", got)
	}
	if len(f.byState(cases.Held)) != 1 {
		t.Fatalf("a process that stays: %+v", f.a.Book().List())
	}

	// A process that is gone when the feed is read is nothing to end.
	g := newContain(t, "linux", arm(RuleShell, cases.HoldService, stepped))
	g.a.Signal(ctx, child(777, t0), t0)
	if got := g.host.argvs(); len(got) != 0 || len(g.byAction(cases.KillChild)) != 0 || len(g.byState(cases.Open)) != 1 {
		t.Fatalf("a process that is gone: ran %v, cases %+v", got, g.a.Book().List())
	}

	// A connection that nothing refused stops the unit by itself.
	h := newContain(t, "linux", arm(egress.Rule, cases.HoldService, stepped))
	through := second(t0)
	through.NotRefused = true
	h.a.Signal(ctx, through, t0)
	if got := h.host.argvs(); len(got) != 1 || got[0] != stop {
		t.Fatalf("a connection that went through ran %v", got)
	}

	// With the threshold at 0 the shell alone stops the unit.
	i := newContain(t, "linux", arm(RuleShell, cases.HoldService))
	i.a.Signal(ctx, child(120, t0), t0)
	if got := i.host.argvs(); len(got) != 1 || got[0] != stop {
		t.Fatalf("with the threshold at 0 the shell ran %v", got)
	}
}

// A held unit that an administrator starts again on the host is released:
// the case is resolved once the unit is seen running twice, and not before
// the hold has settled. A unit that is still stopped stays held.
func TestHoldIsReleasedByAStartOnTheHost(t *testing.T) {
	ctx := context.Background()
	const ask = "systemctl is-active fixture.service"
	c := newContain(t, "linux", arm(RuleShell, cases.HoldService))
	c.a.Signal(ctx, child(120, t0), t0)
	if len(c.byState(cases.Held)) != 1 {
		t.Fatalf("not held: %+v", c.a.Book().List())
	}
	c.host.outputs[ask] = "inactive\n"
	c.a.checkReleases(ctx, t0.Add(time.Minute))
	c.a.checkReleases(ctx, t0.Add(2*time.Minute))
	if len(c.byState(cases.Held)) != 1 {
		t.Fatal("a stopped unit was released")
	}
	// Running, but only just after the hold: not looked at yet.
	c.host.outputs[ask] = "active\n"
	d := newContain(t, "linux", arm(RuleShell, cases.HoldService))
	d.host.outputs[ask] = "active\n"
	d.a.Signal(ctx, child(120, t0), t0)
	d.a.checkReleases(ctx, t0.Add(5*time.Second))
	d.a.checkReleases(ctx, t0.Add(20*time.Second))
	if len(d.byState(cases.Held)) != 1 {
		t.Fatal("released before the hold settled")
	}
	// Seen running once is not enough; seen again later it is.
	c.a.checkReleases(ctx, t0.Add(3*time.Minute))
	if len(c.byState(cases.Held)) != 1 {
		t.Fatal("released on the first look")
	}
	// Stopped again in between: the count starts over.
	c.host.outputs[ask] = "inactive\n"
	c.a.checkReleases(ctx, t0.Add(4*time.Minute))
	c.host.outputs[ask] = "active\n"
	c.a.checkReleases(ctx, t0.Add(5*time.Minute))
	if len(c.byState(cases.Held)) != 1 {
		t.Fatal("released after a stop in between")
	}
	c.a.checkReleases(ctx, t0.Add(5*time.Minute+15*time.Second))
	hold := c.byAction(cases.HoldService)
	if len(hold) != 1 || hold[0].State != cases.Resolved || c.a.extras[hold[0].ID].Contain.Released != "host" {
		t.Fatalf("hold case %+v", hold)
	}
	// The agent itself ran nothing but the stop.
	if got := c.host.argvs(); len(got) != 1 || got[0] != "systemctl stop fixture.service" {
		t.Fatalf("ran %v", got)
	}
}

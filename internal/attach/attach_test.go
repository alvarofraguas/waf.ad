package attach

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
)

// These tests run on every platform. They compare generated text and
// generated commands with fixtures, and drive the bypass rule with a fake
// clock. No command is executed and no host is contacted.

const wantRuleset = `table inet wea_attach_bypass
delete table inet wea_attach_bypass
table inet wea_attach
delete table inet wea_attach
table inet wea_attach {
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		meta l4proto tcp socket transparent 1 meta mark set 0x57454101 accept
		iifname != "lo" meta nfproto ipv4 tcp dport 80 tproxy ip to 127.0.0.1:18080 meta mark set 0x57454101 accept
	}
}
`

const wantRulesetClosed6 = `table inet wea_attach_bypass
delete table inet wea_attach_bypass
table inet wea_attach
delete table inet wea_attach
table inet wea_attach {
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		meta l4proto tcp socket transparent 1 meta mark set 0x57454101 accept
		iifname != "lo" meta nfproto ipv4 tcp dport 80 tproxy ip to 127.0.0.1:18080 meta mark set 0x57454101 accept
		iifname != "lo" meta nfproto ipv6 tcp dport 80 tproxy ip6 to [::1]:18080 meta mark set 0x57454101 accept
		iifname != "lo" meta nfproto ipv4 tcp dport 443 tproxy ip to 127.0.0.1:18443 meta mark set 0x57454101 accept
		iifname != "lo" meta nfproto ipv6 tcp dport 443 tproxy ip6 to [::1]:18443 meta mark set 0x57454101 accept
		iifname != "lo" tcp dport 443 drop
	}
}
`

func TestRulesetFixture(t *testing.T) {
	got, err := LinuxPlan{Sites: []LinuxSite{{Port: 80, FrontDoorPort: 18080}}}.Ruleset()
	if err != nil || got != wantRuleset {
		t.Fatalf("ruleset:\n%s\nerr %v", got, err)
	}
	got, err = LinuxPlan{IPv6: true, Sites: []LinuxSite{
		{Port: 443, FrontDoorPort: 18443, FailClosed: true}, {Port: 80, FrontDoorPort: 18080},
	}}.Ruleset()
	if err != nil || got != wantRulesetClosed6 {
		t.Fatalf("ruleset:\n%s\nerr %v", got, err)
	}
}

const wantBypass = `table inet wea_attach
delete table inet wea_attach
table inet wea_attach_bypass
delete table inet wea_attach_bypass
table inet wea_attach_bypass {
	set sources4 {
		type ipv4_addr
		size 65536
		flags dynamic,timeout
		timeout 1m
	}
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname != "lo" meta nfproto ipv4 tcp dport { 80 } tcp flags & (fin | syn | rst | ack) == syn add @sources4 { ip saddr limit rate over 50/second burst 100 packets } drop
		iifname != "lo" meta nfproto ipv4 tcp dport { 80 } tcp flags & (fin | syn | rst | ack) == syn ip saddr != @sources4 limit rate over 3200/second burst 6400 packets drop
	}
}
`

const wantBypass6 = `table inet wea_attach
delete table inet wea_attach
table inet wea_attach_bypass
delete table inet wea_attach_bypass
table inet wea_attach_bypass {
	set sources4 {
		type ipv4_addr
		size 65536
		flags dynamic,timeout
		timeout 1m
	}
	set sources6 {
		type ipv6_addr
		size 65536
		flags dynamic,timeout
		timeout 1m
	}
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname != "lo" meta nfproto ipv4 tcp dport { 80, 443 } tcp flags & (fin | syn | rst | ack) == syn add @sources4 { ip saddr limit rate over 20/second burst 30 packets } drop
		iifname != "lo" meta nfproto ipv4 tcp dport { 80, 443 } tcp flags & (fin | syn | rst | ack) == syn ip saddr != @sources4 limit rate over 1280/second burst 1920 packets drop
		iifname != "lo" meta nfproto ipv6 tcp dport { 80, 443 } tcp flags & (fin | syn | rst | ack) == syn add @sources6 { ip6 saddr limit rate over 20/second burst 30 packets } drop
		iifname != "lo" meta nfproto ipv6 tcp dport { 80, 443 } tcp flags & (fin | syn | rst | ack) == syn ip6 saddr != @sources6 limit rate over 1280/second burst 1920 packets drop
	}
}
`

// The bypass is one transaction: the redirect table goes and the table with
// the per-source meter comes. The meter counts new connections only (a SYN),
// per source address, from outside the host, on the web ports.
//
// S-52: a source the meter's full set cannot take is not let through
// unlimited. The rule behind each meter drops a new connection from a
// source that is not in the set (the add failed: the set is full) over one
// shared overflow rate, so filling the set with many addresses does not
// turn the limit off.
func TestBypassRulesetFixture(t *testing.T) {
	got, err := LinuxPlan{Sites: []LinuxSite{{Port: 80, FrontDoorPort: 18080}}}.BypassRuleset()
	if err != nil || got != wantBypass {
		t.Fatalf("bypass ruleset:\n%s\nerr %v", got, err)
	}
	got, err = LinuxPlan{IPv6: true, Limit: BypassLimit{Rate: 20, Burst: 30}, Sites: []LinuxSite{
		{Port: 443, FrontDoorPort: 18443}, {Port: 80, FrontDoorPort: 18080},
	}}.BypassRuleset()
	if err != nil || got != wantBypass6 {
		t.Fatalf("bypass ruleset:\n%s\nerr %v", got, err)
	}

	// The supervisor's two commands carry the two texts.
	l := LinuxPlan{Sites: []LinuxSite{{Port: 80, FrontDoorPort: 18080}}}
	if c, err := l.BypassCommand(); err != nil || c.String() != "nft -f -" || c.Stdin != wantBypass || c.MayFail {
		t.Fatalf("bypass command %+v, %v", c, err)
	}
	if c, err := l.RedirectCommand(); err != nil || c.Stdin != wantRuleset || !strings.Contains(c.Stdin, "delete table inet wea_attach_bypass\n") {
		t.Fatalf("redirect command %+v, %v", c, err)
	}

	// A limit that is not a limit is refused, for every text of the plan.
	for _, limit := range []BypassLimit{{Rate: -1}, {Rate: MaxBypassRate + 1}, {Rate: 10, Burst: -5}, {Rate: 10, Burst: MaxBypassRate + 1}} {
		p := LinuxPlan{Limit: limit, Sites: []LinuxSite{{Port: 80, FrontDoorPort: 18080}}}
		if _, err := p.BypassRuleset(); !errors.Is(err, ErrNotAttachable) {
			t.Errorf("limit %+v: bypass ruleset err %v", limit, err)
		}
		if _, err := p.AttachCommands(); !errors.Is(err, ErrNotAttachable) {
			t.Errorf("limit %+v: attach err %v", limit, err)
		}
	}
	// A fail-closed port has no bypass.
	if _, err := (LinuxPlan{Sites: []LinuxSite{{Port: 80, FrontDoorPort: 18080, FailClosed: true}}}).BypassRuleset(); !errors.Is(err, ErrNotAttachable) {
		t.Fatalf("fail-closed bypass: %v", err)
	}
}

// The rule names the port and never a program, a path, or a user.
func TestRuleNamesThePortNotTheProgram(t *testing.T) {
	text, _ := LinuxPlan{IPv6: true, Sites: []LinuxSite{{Port: 80, FrontDoorPort: 18080, FailClosed: true}}}.Ruleset()
	for _, word := range []string{"nginx", "apache", "httpd", "skuid", "skgid", "cgroup", "/etc", "/usr"} {
		if strings.Contains(text, word) {
			t.Errorf("ruleset names %q", word)
		}
	}
	if n := strings.Count(text, "tproxy ip to"); n != 1 {
		t.Errorf("%d IPv4 transparent-proxy rules for one port, want one", n)
	}
	if strings.Count(text, "table inet") != strings.Count(text, "table inet "+Table) {
		t.Error("ruleset touches a table the agent does not own")
	}
}

func TestLinuxPlanRefused(t *testing.T) {
	for name, p := range map[string]LinuxPlan{
		"empty":      {},
		"port zero":  {Sites: []LinuxSite{{Port: 0, FrontDoorPort: 1}}},
		"door zero":  {Sites: []LinuxSite{{Port: 80}}},
		"same port":  {Sites: []LinuxSite{{Port: 80, FrontDoorPort: 80}}},
		"port twice": {Sites: []LinuxSite{{Port: 80, FrontDoorPort: 1}, {Port: 80, FrontDoorPort: 2}}},
		"door twice": {Sites: []LinuxSite{{Port: 80, FrontDoorPort: 9}, {Port: 81, FrontDoorPort: 9}}},
	} {
		if _, err := p.AttachCommands(); !errors.Is(err, ErrNotAttachable) {
			t.Errorf("%s: err %v", name, err)
		}
		if _, err := p.DetachCommands(); !errors.Is(err, ErrNotAttachable) {
			t.Errorf("%s: detach err %v", name, err)
		}
	}
}

type recorder struct {
	lines []string
	fail  map[string]error
}

func (r *recorder) Run(_ context.Context, c Command) error {
	line := c.String()
	if c.MayFail {
		line += "  (may fail)"
	}
	r.lines = append(r.lines, line)
	if c.Stdin != "" && c.Argv[0] != "nft" {
		return fmt.Errorf("stdin for %s", c.Argv[0])
	}
	return r.fail[c.String()]
}

func TestLinuxCommands(t *testing.T) {
	rec := &recorder{fail: map[string]error{
		// Deleting a rule that is not there fails; that is expected.
		"ip -4 rule del fwmark 0x57454101 lookup 5745 priority 5745": errors.New("no such rule"),
	}}
	l := &Linux{Plan: LinuxPlan{Sites: []LinuxSite{{Port: 80, FrontDoorPort: 18080}}}, Runner: rec}
	ctx := context.Background()
	for _, step := range []func(context.Context) error{l.Attach, l.Remove, l.Restore, l.Detach} {
		if err := step(ctx); err != nil {
			t.Fatal(err)
		}
		rec.lines = append(rec.lines, "--")
	}
	want := `ip -4 rule del fwmark 0x57454101 lookup 5745 priority 5745  (may fail)
ip -4 rule add fwmark 0x57454101 lookup 5745 priority 5745
ip -4 rule del from 127.0.0.0/8 ipproto tcp sport 80 lookup 5745 priority 5746  (may fail)
ip -4 rule add from 127.0.0.0/8 ipproto tcp sport 80 lookup 5745 priority 5746
ip -4 route replace local 0.0.0.0/0 dev lo table 5745
nft -f -
--
nft -f -
--
nft -f -
--
nft delete table inet wea_attach  (may fail)
nft delete table inet wea_attach_bypass  (may fail)
ip -4 rule del fwmark 0x57454101 lookup 5745 priority 5745  (may fail)
ip -4 rule del from 127.0.0.0/8 ipproto tcp sport 80 lookup 5745 priority 5746  (may fail)
ip -4 route flush table 5745  (may fail)
--`
	if got := strings.Join(rec.lines, "\n"); got != want {
		t.Fatalf("commands:\n%s", got)
	}
	for _, line := range rec.lines {
		if prog, _, _ := strings.Cut(line, " "); prog != "ip" && prog != "nft" && prog != "--" {
			t.Errorf("command %q starts a program other than ip and nft", line)
		}
		if strings.ContainsAny(line, "|;&$`<>") {
			t.Errorf("command %q carries shell syntax", line)
		}
	}

	// A command that must succeed and does not stops the attachment.
	bad := &recorder{fail: map[string]error{"nft -f -": errors.New("denied")}}
	l.Runner = bad
	if err := l.Attach(ctx); err == nil {
		t.Fatal("a failed table load was reported as attached")
	}
}

func TestUpstream(t *testing.T) {
	up := Upstream{V4: netip.MustParseAddrPort("127.0.0.1:80")}
	if to, err := up.For(netip.MustParseAddr("::ffff:203.0.113.9")); err != nil || to != up.V4 {
		t.Fatalf("mapped client: %v %v", to, err)
	}
	if _, err := up.For(netip.MustParseAddr("2001:db8::9")); !errors.Is(err, ErrNotAttachable) {
		t.Fatalf("an IPv6 client was given an IPv4 upstream: %v", err)
	}
	for _, bad := range []Upstream{
		{},
		{V4: netip.MustParseAddrPort("10.0.0.5:80")},
		{V4: netip.MustParseAddrPort("127.0.0.1:0")},
		{V6: netip.MustParseAddrPort("[2001:db8::1]:80")},
		{V4: netip.MustParseAddrPort("[::1]:80")},
	} {
		if err := bad.Check(); !errors.Is(err, ErrNotAttachable) {
			t.Errorf("%+v accepted", bad)
		}
	}
}

// fakeRedirect counts what the supervisor did.
type fakeRedirect struct {
	in               bool
	removes, returns int
	failRemove       int
	failRestore      bool
}

func (f *fakeRedirect) Remove(context.Context) error {
	if f.failRemove > 0 {
		f.failRemove--
		return errors.New("busy")
	}
	f.in = false
	f.removes++
	return nil
}

func (f *fakeRedirect) Restore(context.Context) error {
	if f.failRestore {
		return errors.New("busy")
	}
	f.in = true
	f.returns++
	return nil
}

type bench struct {
	t      *testing.T
	red    *fakeRedirect
	sup    *Supervisor
	now    time.Time
	book   *cases.Book
	first  int
	errs   int
	states []HostState
}

func newBench(t *testing.T, failClosed bool) *bench {
	b := &bench{t: t, red: &fakeRedirect{in: true}, now: time.Unix(1_800_000_000, 0).UTC(), book: cases.NewBook()}
	b.sup = &Supervisor{Redirect: b.red, FailClosed: failClosed, Notify: func(n Notice) {
		if n.Err != nil {
			b.errs++
			return
		}
		b.states = append(b.states, n.State)
		if n.FirstBypass {
			b.first++
			if _, _, err := b.book.OpenOnce(cases.Spec{Key: "front-door-bypassed", Rule: "attach.bypass", Unit: "frontdoor",
				Action: cases.AlertOnly, State: cases.NeedsHelp, Reason: "front door stopped"}, n.At); err != nil {
				t.Errorf("open case: %v", err)
			}
		}
	}}
	return b
}

// run observes once a second for the given seconds.
func (b *bench) run(up bool, secs int) {
	for i := 0; i < secs; i++ {
		b.sup.Observe(context.Background(), up, b.now)
		b.now = b.now.Add(time.Second)
	}
}

func (b *bench) want(state HostState, in bool) {
	b.t.Helper()
	if b.sup.State() != state || b.red.in != in {
		b.t.Fatalf("state %q redirect in=%v, want %q in=%v", b.sup.State(), b.red.in, state, in)
	}
}

// checkedRedirect also reports whether the redirect is in place, as the
// host's table listing does.
type checkedRedirect struct {
	*fakeRedirect
	checks int
}

func (c *checkedRedirect) RedirectInPlace(context.Context) (bool, error) {
	c.checks++
	return c.in, nil
}

// S-55: a redirect taken out by something else while the host is filtering
// (a flushed nftables ruleset) is noticed within CheckEvery probes and put
// back, with a notice; fail closed included, where the missing rule would
// otherwise leave the port open and unfiltered.
func TestSupervisorPutsBackAFlushedRedirect(t *testing.T) {
	for _, failClosed := range []bool{false, true} {
		b := newBench(t, failClosed)
		red := &checkedRedirect{fakeRedirect: b.red}
		b.sup.Redirect = red
		b.run(true, 2*CheckEvery)
		if red.checks == 0 || b.red.returns != 0 || b.errs != 0 {
			t.Fatalf("fail closed %v: checks %d, returns %d, notices %d", failClosed, red.checks, b.red.returns, b.errs)
		}
		b.red.in = false // flushed by something else
		b.run(true, CheckEvery)
		b.want(Filtering, true)
		if b.red.returns != 1 || b.errs != 1 {
			t.Fatalf("fail closed %v: the flushed redirect was put back %d times with %d notices", failClosed, b.red.returns, b.errs)
		}
		// Put back once; nothing more while it stays.
		b.run(true, 3*CheckEvery)
		if b.red.returns != 1 || b.errs != 1 {
			t.Fatalf("fail closed %v: %d returns, %d notices after it stayed", failClosed, b.red.returns, b.errs)
		}
	}
	// A fail-open host that is bypassed is not checked: the redirect is out
	// on purpose.
	b := newBench(t, false)
	red := &checkedRedirect{fakeRedirect: b.red}
	b.sup.Redirect = red
	b.run(true, 2)
	b.run(false, MissLimit)
	b.want(Bypassed, false)
	checks := red.checks
	b.run(false, 3*CheckEvery)
	if red.checks != checks || b.red.returns != 0 {
		t.Fatalf("bypassed: checks %d -> %d, returns %d", checks, red.checks, b.red.returns)
	}
}

// Down means three consecutive missed probes at one per second. One or two
// misses, the review finding's "one missed accept", change nothing.
func TestBypassNeedsThreeMisses(t *testing.T) {
	b := newBench(t, false)
	b.run(true, 30)
	for i := 0; i < 20; i++ {
		b.run(false, 2)
		b.run(true, 1)
	}
	b.want(Filtering, true)
	if b.red.removes != 0 || b.first != 0 || len(b.states) != 0 {
		t.Fatalf("two misses in a row moved the site: removes %d, notices %v", b.red.removes, b.states)
	}

	b.run(false, 2)
	b.want(Filtering, true)
	b.run(false, 1) // the third miss
	b.want(Bypassed, false)
	if b.red.removes != 1 || b.first != 1 || len(b.book.List()) != 1 || b.book.List()[0].State != cases.NeedsHelp {
		t.Fatalf("removes %d, first-bypass notices %d, cases %d", b.red.removes, b.first, len(b.book.List()))
	}

	// A supervisor that starts with the front door down waits for three
	// misses too.
	c := newBench(t, false)
	c.run(false, 2)
	c.want(Filtering, true)
	c.run(false, 1)
	c.want(Bypassed, false)
}

func TestBypassFailOpen(t *testing.T) {
	b := newBench(t, false)
	b.run(true, 30)
	b.run(false, 3)
	b.want(Bypassed, false)
	b.run(false, 20)
	b.want(Bypassed, false)

	// Back up: nothing returns before the bypass time of steady running.
	b.run(true, 5) // answered at +0..+4 seconds
	b.want(Bypassed, false)
	b.run(true, 1) // +5 seconds
	b.want(Filtering, true)
	if b.red.returns != 1 || b.red.removes != 1 || len(b.book.List()) != 1 {
		t.Fatalf("returns %d removes %d cases %d", b.red.returns, b.red.removes, len(b.book.List()))
	}
	if got := fmt.Sprint(b.states); got != "[bypassed ok]" {
		t.Fatalf("notices %s", got)
	}

	// One missed probe during the wait does not return the redirect at
	// that probe, and is not a failure either.
	c := newBench(t, false)
	c.run(false, 3)
	c.run(true, 5)
	c.run(false, 1) // +5 seconds, but this probe was missed
	c.want(Bypassed, false)
	c.run(true, 1)
	c.want(Filtering, true)
	if c.sup.ReturnAfter() != BypassTime {
		t.Fatalf("one miss doubled the wait: %v", c.sup.ReturnAfter())
	}
}

// upFor answers probes until the state changes or the limit passes, and
// returns the seconds from the first answered probe to the change.
func (b *bench) upFor(limit time.Duration) time.Duration {
	start, state := b.now, b.sup.State()
	for b.now.Sub(start) <= limit {
		b.sup.Observe(context.Background(), true, b.now)
		if b.sup.State() != state {
			return b.now.Sub(start)
		}
		b.now = b.now.Add(time.Second)
	}
	b.t.Fatalf("no change within %v", limit)
	return 0
}

// A front door that fails again while bypassed is retried with a wait that
// doubles, up to ten minutes. Nothing waits for an operator.
func TestBypassBackoffDoublesAndCaps(t *testing.T) {
	b := newBench(t, false)
	b.run(true, 10)
	b.run(false, 3)
	b.want(Bypassed, false)

	// It comes up, but fails again before the wait has passed, over and
	// over. Each failure doubles the wait.
	want := BypassTime
	for i := 0; i < 12; i++ {
		if got := b.sup.ReturnAfter(); got != want {
			t.Fatalf("after %d further failures the wait is %v, want %v", i, got, want)
		}
		b.run(true, 2)
		b.run(false, 3)
		b.want(Bypassed, false)
		if want *= 2; want > MaxBackoff {
			want = MaxBackoff
		}
	}
	if b.sup.ReturnAfter() != MaxBackoff || MaxBackoff != 10*time.Minute {
		t.Fatalf("the wait is %v, want the cap of ten minutes", b.sup.ReturnAfter())
	}
	if b.red.returns != 0 || b.red.removes != 1 || b.first != 1 || len(b.book.List()) != 1 {
		t.Fatalf("crash loop moved the site: returns %d removes %d cases %d", b.red.returns, b.red.removes, len(b.book.List()))
	}

	// It then stays up: the redirect returns by itself after the capped
	// wait, not sooner and without a button.
	if took := b.upFor(MaxBackoff + time.Minute); took != MaxBackoff {
		t.Fatalf("returned after %v, want %v", took, MaxBackoff)
	}
	b.want(Filtering, true)
}

// A failure soon after the redirect returned is a further failure: the
// redirect still returns by itself, after twice the wait.
func TestBypassFailureAfterReturnBacksOff(t *testing.T) {
	b := newBench(t, false)
	b.run(true, 10)
	b.run(false, 3)
	if took := b.upFor(time.Minute); took != 5*time.Second {
		t.Fatalf("first return after %v", took)
	}
	for _, want := range []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second} {
		b.run(true, 2)
		b.run(false, 3) // down again inside the probation
		b.want(Bypassed, false)
		if took := b.upFor(time.Hour); took != want {
			t.Fatalf("return after %v, want %v", took, want)
		}
		b.want(Filtering, true)
	}
	if b.red.returns != 4 || b.red.removes != 4 || b.first != 4 || len(b.book.List()) != 1 {
		t.Fatalf("returns %d removes %d first %d cases %d", b.red.returns, b.red.removes, b.first, len(b.book.List()))
	}

	// After steady running past the probation, a failure is a first
	// failure again.
	b.run(true, 60)
	b.run(false, 3)
	if took := b.upFor(time.Minute); took != 5*time.Second {
		t.Fatalf("return after steady running took %v, want the bypass time", took)
	}
}

// The operator's Return forces the redirect back without the wait, and is
// refused only while the front door does not answer.
func TestBypassOperatorReturn(t *testing.T) {
	b := newBench(t, false)
	ctx := context.Background()
	b.run(true, 10)
	if err := b.sup.OperatorReturn(ctx, b.now); !errors.Is(err, ErrNoReturn) {
		t.Fatalf("button on a host that is not bypassed: %v", err)
	}
	b.run(false, 3)
	for i := 0; i < 8; i++ {
		b.run(true, 2)
		b.run(false, 3)
	}
	if b.sup.ReturnAfter() != MaxBackoff {
		t.Fatalf("wait %v", b.sup.ReturnAfter())
	}
	if err := b.sup.OperatorReturn(ctx, b.now); !errors.Is(err, ErrNoReturn) {
		t.Fatalf("button with the front door down: %v", err)
	}
	b.want(Bypassed, false)

	b.run(true, 1)
	if err := b.sup.OperatorReturn(ctx, b.now); err != nil {
		t.Fatal(err)
	}
	b.want(Filtering, true)
	if b.states[len(b.states)-1] != Filtering {
		t.Fatalf("the forced return was not reported: %v", b.states)
	}
	// The button is a fresh start.
	b.run(false, 3)
	b.want(Bypassed, false)
	if b.sup.ReturnAfter() != BypassTime {
		t.Fatalf("wait after the button %v, want %v", b.sup.ReturnAfter(), BypassTime)
	}
}

// Every change is reported: each bypass, each further failure with the new
// wait, each return.
func TestBypassNotices(t *testing.T) {
	var got []string
	red := &fakeRedirect{in: true}
	sup := &Supervisor{Redirect: red, Notify: func(n Notice) {
		got = append(got, fmt.Sprintf("%s first=%v down=%v after=%v", n.State, n.FirstBypass, n.Down, n.ReturnAfter))
	}}
	now := time.Unix(1_800_000_000, 0)
	feed := func(up bool, secs int) {
		for i := 0; i < secs; i++ {
			sup.Observe(context.Background(), up, now)
			now = now.Add(time.Second)
		}
	}
	feed(true, 5)
	feed(false, 3) // bypass
	feed(true, 2)
	feed(false, 3) // further failure
	feed(true, 11) // return after 10 s
	want := []string{
		"bypassed first=true down=true after=5s",
		"bypassed first=false down=true after=10s",
		"ok first=false down=false after=0s",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("notices:\n%s", strings.Join(got, "\n"))
	}
}

func TestBypassFailClosed(t *testing.T) {
	b := newBench(t, true)
	b.run(true, 10)
	b.run(false, 2)
	if len(b.states) != 0 {
		t.Fatal("two misses were reported as down")
	}
	b.run(false, 60)
	b.want(Filtering, true)
	if b.red.removes != 0 || b.first != 0 || len(b.book.List()) != 0 {
		t.Fatalf("fail closed removed the rule or marked the host bypassed")
	}
	b.run(true, 10)
	b.want(Filtering, true)
	// One notice down, one notice up.
	if len(b.states) != 2 {
		t.Fatalf("notices %v", b.states)
	}
}

func TestBypassRemoveRetried(t *testing.T) {
	b := newBench(t, false)
	b.red.failRemove = 2
	b.run(true, 3)
	b.run(false, 4)
	b.want(Filtering, true) // not claimed as bypassed while the rule is still in
	if b.errs != 2 || b.first != 0 {
		t.Fatalf("errors %d, first %d", b.errs, b.first)
	}
	b.run(false, 1)
	b.want(Bypassed, false)

	b.red.failRestore = true
	b.run(true, 8)
	b.want(Bypassed, false)
	b.red.failRestore = false
	b.run(true, 1)
	b.want(Filtering, true)
}

// tickRedirect is a Redirect with a bypass limit that needs regular work.
type tickRedirect struct {
	fakeRedirect
	ticks int
	err   error
}

func (r *tickRedirect) BypassTick(context.Context, time.Time) error {
	r.ticks++
	return r.err
}

// The bypass limit is worked at every probe while the host is bypassed and
// at no other time. A fault is one notice, not one per second.
func TestBypassTick(t *testing.T) {
	red := &tickRedirect{fakeRedirect: fakeRedirect{in: true}}
	var errs []string
	sup := &Supervisor{Redirect: red, Notify: func(n Notice) {
		if n.Err != nil {
			errs = append(errs, n.Err.Error())
		}
	}}
	now := time.Unix(1_800_000_000, 0)
	feed := func(up bool, secs int) {
		for i := 0; i < secs; i++ {
			sup.Observe(context.Background(), up, now)
			now = now.Add(time.Second)
		}
	}
	feed(true, 10)
	feed(false, 2)
	if red.ticks != 0 {
		t.Fatal("the limit was worked while filtering")
	}
	feed(false, 1)
	if red.ticks != 1 {
		t.Fatalf("ticks at the bypass: %d", red.ticks)
	}
	red.err = errors.New("no table")
	feed(false, 10)
	if red.ticks != 11 || len(errs) != 1 || !strings.Contains(errs[0], "bypass limit: no table") {
		t.Fatalf("ticks %d, errors %v", red.ticks, errs)
	}
	red.err = nil
	feed(true, 6)
	if sup.State() != Filtering {
		t.Fatalf("state %q", sup.State())
	}
	before := red.ticks
	feed(true, 10)
	if red.ticks != before {
		t.Fatal("the limit was worked after the return")
	}
}

// --- Windows: generated configuration only ---------------------------------

// Fixture Windows IIS record (Default Web Site on :80 and :443).
func spikeRecord() WindowsRecord {
	return WindowsRecord{
		Site: "Default Web Site",
		Bindings: []SiteBinding{
			{Protocol: "http", Info: "*:80:"},
			{Protocol: "https", Info: "*:443:"},
		},
		SSLCerts: []SSLCert{{
			IPPort: "0.0.0.0:443", CertHash: "18a2fb489dade69890687b4a2643a91a05a7a7fc",
			AppID: "{4dc3e181-e14b-4a21-b022-59fc669b0914}", Store: "MY",
		}},
	}
}

func spikeMove() WindowsMove {
	return WindowsMove{Record: spikeRecord(), Ports: map[uint16]uint16{80: 8080, 443: 8443}}
}

// iis is generated configuration: a site's bindings and the HTTP.sys
// certificate table, changed only by the commands the plan produced. It
// fails the way the real programs do: adding a certificate binding that
// exists and deleting one that does not are errors.
type iis struct {
	rec   WindowsRecord
	lines []string
}

func (m *iis) Run(_ context.Context, c Command) error {
	line := c.String()
	if c.MayFail {
		line += "  (may fail)"
	}
	m.lines = append(m.lines, line)
	a := c.Argv
	switch {
	case len(a) == 5 && a[0] == AppCmd && a[1] == "set" && a[2] == "site" && a[3] == "/site.name:"+m.rec.Site && strings.HasPrefix(a[4], "/bindings:"):
		m.rec.Bindings = nil
		for _, part := range strings.Split(strings.TrimPrefix(a[4], "/bindings:"), ",") {
			proto, info, ok := strings.Cut(part, "/")
			if !ok {
				return fmt.Errorf("bad binding %q", part)
			}
			m.rec.Bindings = append(m.rec.Bindings, SiteBinding{Protocol: proto, Info: info})
		}
		return nil
	case len(a) == 5 && a[0] == Netsh && a[1] == "http" && a[2] == "delete" && a[3] == "sslcert" && strings.HasPrefix(a[4], "ipport="):
		for i, c := range m.rec.SSLCerts {
			if c.IPPort == strings.TrimPrefix(a[4], "ipport=") {
				m.rec.SSLCerts = append(m.rec.SSLCerts[:i:i], m.rec.SSLCerts[i+1:]...)
				return nil
			}
		}
		return errors.New("The system cannot find the file specified.")
	case len(a) == 8 && a[0] == Netsh && a[1] == "http" && a[2] == "add" && a[3] == "sslcert":
		c := SSLCert{
			IPPort: strings.TrimPrefix(a[4], "ipport="), CertHash: strings.TrimPrefix(a[5], "certhash="),
			AppID: strings.TrimPrefix(a[6], "appid="), Store: strings.TrimPrefix(a[7], "certstorename="),
		}
		for _, have := range m.rec.SSLCerts {
			if have.IPPort == c.IPPort {
				return errors.New("Cannot create a file when that file already exists.")
			}
		}
		m.rec.SSLCerts = append(m.rec.SSLCerts, c)
		return nil
	}
	return fmt.Errorf("unknown command %q", line)
}

// publicPorts are the ports HTTP.sys holds on a non-loopback address.
func (m *iis) publicPorts() []uint16 {
	var out []uint16
	for _, b := range m.rec.Bindings {
		if info, err := parseInfo(b.Info); err == nil && !info.loopback() {
			out = append(out, info.port)
		}
	}
	return out
}

func sum(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func TestWindowsMoveFixture(t *testing.T) {
	m := spikeMove()
	host := &iis{rec: spikeRecord()}
	w := &Windows{Move: m, Runner: host}
	ctx := context.Background()
	before := sum(host.rec.Snapshot())

	if err := w.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	wantMove := `appcmd.exe set site /site.name:Default Web Site /bindings:http/127.0.0.1:8080:,https/127.0.0.1:8443:
netsh.exe http delete sslcert ipport=0.0.0.0:443  (may fail)
netsh.exe http delete sslcert ipport=127.0.0.1:8443  (may fail)
netsh.exe http add sslcert ipport=127.0.0.1:8443 certhash=18a2fb489dade69890687b4a2643a91a05a7a7fc appid={4dc3e181-e14b-4a21-b022-59fc669b0914} certstorename=MY`
	if got := strings.Join(host.lines, "\n"); got != wantMove {
		t.Fatalf("move commands:\n%s", got)
	}
	if ports := host.publicPorts(); len(ports) != 0 {
		t.Fatalf("HTTP.sys still holds public ports %v; the front door cannot take them", ports)
	}
	moved, _ := m.Moved()
	if d := Drift(moved, host.rec); len(d) != 0 {
		t.Fatalf("drift right after the move: %v", d)
	}
	wantSnap := "site Default Web Site\nbinding https|127.0.0.1:8443:|0\nbinding http|127.0.0.1:8080:|0\n" +
		"sslcert 127.0.0.1:8443|18a2fb489dade69890687b4a2643a91a05a7a7fc|{4dc3e181-e14b-4a21-b022-59fc669b0914}|MY\n"
	if host.rec.Snapshot() != wantSnap {
		t.Fatalf("moved configuration:\n%s", host.rec.Snapshot())
	}

	// Removal restores both the site binding and the certificate binding,
	// from the record alone, to the same bytes.
	host.lines = nil
	if err := (&Windows{Move: spikeMove(), Runner: host}).Detach(ctx); err != nil {
		t.Fatal(err)
	}
	wantRestore := `netsh.exe http delete sslcert ipport=127.0.0.1:8443  (may fail)
appcmd.exe set site /site.name:Default Web Site /bindings:http/*:80:,https/*:443:
netsh.exe http delete sslcert ipport=0.0.0.0:443  (may fail)
netsh.exe http add sslcert ipport=0.0.0.0:443 certhash=18a2fb489dade69890687b4a2643a91a05a7a7fc appid={4dc3e181-e14b-4a21-b022-59fc669b0914} certstorename=MY`
	if got := strings.Join(host.lines, "\n"); got != wantRestore {
		t.Fatalf("restore commands:\n%s", got)
	}
	if sum(host.rec.Snapshot()) != before || len(Drift(spikeRecord(), host.rec)) != 0 {
		t.Fatalf("configuration after removal differs from the record:\n%s", host.rec.Snapshot())
	}
}

func TestWindowsMoveAndRestoreRepeat(t *testing.T) {
	host := &iis{rec: spikeRecord()}
	w := &Windows{Move: spikeMove(), Runner: host}
	ctx := context.Background()
	want := host.rec.Snapshot()
	moved, _ := w.Move.Moved()

	// Moving twice, restoring twice, and restoring a host that was never
	// moved all end on the expected configuration.
	if err := w.Detach(ctx); err != nil || host.rec.Snapshot() != want {
		t.Fatalf("restore of an unmoved host: %v\n%s", err, host.rec.Snapshot())
	}
	for i := 0; i < 2; i++ {
		if err := w.Attach(ctx); err != nil || host.rec.Snapshot() != moved.Snapshot() {
			t.Fatalf("move %d: %v\n%s", i, err, host.rec.Snapshot())
		}
	}
	for i := 0; i < 2; i++ {
		if err := w.Detach(ctx); err != nil || host.rec.Snapshot() != want {
			t.Fatalf("restore %d: %v\n%s", i, err, host.rec.Snapshot())
		}
	}

	// A host found half moved: bindings moved, certificate not yet.
	cmds, _ := w.Move.MoveCommands()
	if err := host.Run(ctx, cmds[0]); err != nil {
		t.Fatal(err)
	}
	if err := w.Detach(ctx); err != nil || host.rec.Snapshot() != want {
		t.Fatalf("restore of a half-moved host: %v\n%s", err, host.rec.Snapshot())
	}
}

// The supervisor's bypass on Windows is the restore of the bindings.
func TestWindowsBypassRestoresBindings(t *testing.T) {
	host := &iis{rec: spikeRecord()}
	w := &Windows{Move: spikeMove(), Runner: host}
	ctx := context.Background()
	recorded := host.rec.Snapshot()
	if err := w.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	sup := &Supervisor{Redirect: w}
	now := time.Unix(1_800_000_000, 0)
	sup.Observe(ctx, true, now)
	// One missed probe moves nothing; the third in a row is the bypass.
	sup.Observe(ctx, false, now.Add(time.Second))
	moved, _ := w.Move.Moved()
	if sup.State() != Filtering || host.rec.Snapshot() != moved.Snapshot() {
		t.Fatalf("one missed probe: state %q:\n%s", sup.State(), host.rec.Snapshot())
	}
	sup.Observe(ctx, false, now.Add(2*time.Second))
	sup.Observe(ctx, false, now.Add(3*time.Second))
	if sup.State() != Bypassed || host.rec.Snapshot() != recorded {
		t.Fatalf("state %q:\n%s", sup.State(), host.rec.Snapshot())
	}
	for i := 4; i <= 9; i++ {
		sup.Observe(ctx, true, now.Add(time.Duration(i)*time.Second))
	}
	if sup.State() != Filtering || host.rec.Snapshot() != moved.Snapshot() {
		t.Fatalf("state %q:\n%s", sup.State(), host.rec.Snapshot())
	}
}

func TestWindowsMixedBindings(t *testing.T) {
	rec := WindowsRecord{
		Site: "Shop",
		Bindings: []SiteBinding{
			{Protocol: "http", Info: "*:80:shop.example"},
			{Protocol: "http", Info: "[2001:db8::5]:80:"},
			{Protocol: "https", Info: "192.0.2.10:443:"},
			{Protocol: "http", Info: "127.0.0.1:9000:"}, // already loopback, not on a moved port
			{Protocol: "net.tcp", Info: "808:*"},        // not a web binding: kept as written
		},
		SSLCerts: []SSLCert{
			{IPPort: "192.0.2.10:443", CertHash: strings.Repeat("AB", 20), AppID: "{4dc3e181-e14b-4a21-b022-59fc669b0914}", Store: "WebHosting"},
			{IPPort: "0.0.0.0:8172", CertHash: strings.Repeat("cd", 20), AppID: "{00000000-0000-0000-0000-000000000000}", Store: "MY"},
		},
	}
	m := WindowsMove{Record: rec, Ports: map[uint16]uint16{80: 8080, 443: 8443}}
	host := &iis{rec: rec}
	before := rec.Snapshot()
	w := &Windows{Move: m, Runner: host}
	if err := w.Attach(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := "site Shop\n" +
		"binding https|127.0.0.1:8443:|0\n" +
		"binding http|127.0.0.1:8080:shop.example|0\n" +
		"binding http|127.0.0.1:9000:|0\n" +
		"binding http|[::1]:8080:|0\n" +
		"binding net.tcp|808:*|0\n" +
		"sslcert 0.0.0.0:8172|" + strings.Repeat("cd", 20) + "|{00000000-0000-0000-0000-000000000000}|MY\n" +
		"sslcert 127.0.0.1:8443|" + strings.Repeat("ab", 20) + "|{4dc3e181-e14b-4a21-b022-59fc669b0914}|WebHosting\n"
	if host.rec.Snapshot() != want {
		t.Fatalf("moved:\n%s", host.rec.Snapshot())
	}
	if err := w.Detach(context.Background()); err != nil || host.rec.Snapshot() != before {
		t.Fatalf("restored: %v\n%s", err, host.rec.Snapshot())
	}
}

func TestWindowsDrift(t *testing.T) {
	found := spikeRecord()
	if d := Drift(spikeRecord(), found); len(d) != 0 {
		t.Fatalf("no change reported as drift: %v", d)
	}
	found.SSLCerts[0].CertHash = strings.Repeat("0", 40)
	found.Bindings = append(found.Bindings, SiteBinding{Protocol: "http", Info: "*:8088:"})
	d := strings.Join(Drift(spikeRecord(), found), "\n")
	want := "added: binding http|*:8088:|0\n" +
		"added: sslcert 0.0.0.0:443|" + strings.Repeat("0", 40) + "|{4dc3e181-e14b-4a21-b022-59fc669b0914}|MY\n" +
		"missing: sslcert 0.0.0.0:443|18a2fb489dade69890687b4a2643a91a05a7a7fc|{4dc3e181-e14b-4a21-b022-59fc669b0914}|MY"
	if d != want {
		t.Fatalf("drift:\n%s", d)
	}
}

// Every recorded value becomes a command argument, so a record that does not
// have the expected shape is refused before any command is built.
func TestWindowsRecordRefused(t *testing.T) {
	edit := func(f func(*WindowsMove)) WindowsMove {
		m := spikeMove()
		f(&m)
		return m
	}
	for name, m := range map[string]WindowsMove{
		"no site":            edit(func(m *WindowsMove) { m.Record.Site = "" }),
		"site with quote":    edit(func(m *WindowsMove) { m.Record.Site = `a" /bindings:x` }),
		"site with newline":  edit(func(m *WindowsMove) { m.Record.Site = "a\nb" }),
		"binding with comma": edit(func(m *WindowsMove) { m.Record.Bindings[0].Info = "*:80:a,http/*:81:" }),
		"binding with space": edit(func(m *WindowsMove) { m.Record.Bindings[0].Info = "*:80:a b" }),
		"binding port":       edit(func(m *WindowsMove) { m.Record.Bindings[0].Info = "*:080:" }),
		"binding address":    edit(func(m *WindowsMove) { m.Record.Bindings[0].Info = "host:80:" }),
		"protocol":           edit(func(m *WindowsMove) { m.Record.Bindings[0].Protocol = "http/x" }),
		"sni binding":        edit(func(m *WindowsMove) { m.Record.Bindings[1].SSLFlags = 1 }),
		"hash":               edit(func(m *WindowsMove) { m.Record.SSLCerts[0].CertHash = "18a2 appid=x" }),
		"appid":              edit(func(m *WindowsMove) { m.Record.SSLCerts[0].AppID = "{x}" }),
		"store":              edit(func(m *WindowsMove) { m.Record.SSLCerts[0].Store = "MY certhash=0" }),
		"ipport":             edit(func(m *WindowsMove) { m.Record.SSLCerts[0].IPPort = "0.0.0.0:443 x" }),
		"cert twice":         edit(func(m *WindowsMove) { m.Record.SSLCerts = append(m.Record.SSLCerts, m.Record.SSLCerts[0]) }),
		"no ports":           edit(func(m *WindowsMove) { m.Ports = nil }),
		"port not bound":     edit(func(m *WindowsMove) { m.Ports[8000] = 8001 }),
		"target in use":      edit(func(m *WindowsMove) { m.Ports = map[uint16]uint16{80: 443} }),
		"target twice":       edit(func(m *WindowsMove) { m.Ports = map[uint16]uint16{80: 8080, 443: 8080} }),
		"target zero":        edit(func(m *WindowsMove) { m.Ports[80] = 0 }),
	} {
		if cmds, err := m.MoveCommands(); !errors.Is(err, ErrNotAttachable) {
			t.Errorf("%s: move built %v, err %v", name, cmds, err)
		}
		if cmds, err := m.RestoreCommands(); !errors.Is(err, ErrNotAttachable) {
			t.Errorf("%s: restore built %v, err %v", name, cmds, err)
		}
	}
}

func TestOtherWindowsListener(t *testing.T) {
	_, err := PlanOther(OtherListener{Process: "httpd.exe", Port: 80}, 8080)
	if !errors.Is(err, ErrNotAttachable) || !strings.Contains(err.Error(), `"httpd.exe"`) || !strings.Contains(err.Error(), "port 80") {
		t.Fatalf("no listen address in the pack: %v", err)
	}
	mv, err := PlanOther(OtherListener{Process: "httpd.exe", Port: 80, Listen: netip.MustParseAddrPort("0.0.0.0:80")}, 8080)
	if err != nil || mv.Loopback.String() != "127.0.0.1:8080" || mv.Recorded.String() != "0.0.0.0:80" {
		t.Fatalf("%+v %v", mv, err)
	}
	mv, err = PlanOther(OtherListener{Process: "httpd.exe", Port: 80, Listen: netip.MustParseAddrPort("[::]:80")}, 8080)
	if err != nil || mv.Loopback.String() != "[::1]:8080" {
		t.Fatalf("%+v %v", mv, err)
	}
	if _, err := PlanOther(OtherListener{Process: "httpd.exe", Port: 80, Listen: netip.MustParseAddrPort("0.0.0.0:81")}, 8080); !errors.Is(err, ErrNotAttachable) {
		t.Fatalf("mismatched port accepted: %v", err)
	}
}

// --- Windows: the per-source limit while bypassed --------------------------

// netstatText is the layout "netstat -n" prints on Windows. It was written
// by hand from that layout, not captured from a host; the addresses are
// documentation ranges.
const netstatText = `
Active Connections

  Proto  Local Address          Foreign Address        State
  TCP    127.0.0.1:8080         127.0.0.1:50211        ESTABLISHED
  TCP    192.0.2.10:80          198.51.100.7:50001     ESTABLISHED
  TCP    192.0.2.10:80          198.51.100.7:50002     TIME_WAIT
  TCP    192.0.2.10:443         203.0.113.9:41000      ESTABLISHED
  TCP    192.0.2.10:3389        203.0.113.9:41001      ESTABLISHED
  TCP    192.0.2.10:50900       198.51.100.7:80        ESTABLISHED
  TCP    127.0.0.1:80           127.0.0.1:50300        ESTABLISHED
  TCP    [2001:db8::10]:443     [2001:db8:1::5]:50123  ESTABLISHED
  TCP    [fe80::1%4]:80         [fe80::2%4]:50124      ESTABLISHED
  TCP    [::1]:80               [::1]:50125            ESTABLISHED
  TCP    192.0.2.10:80          not-an-address         ESTABLISHED
  UDP    0.0.0.0:80             *:*
`

func TestParseNetstat(t *testing.T) {
	got := ParseNetstat(strings.ReplaceAll(netstatText, "\n", "\r\n"), []uint16{80, 443})
	var lines []string
	for _, c := range got {
		lines = append(lines, c.Local.String()+" <- "+c.Remote.String())
	}
	want := []string{
		"192.0.2.10:80 <- 198.51.100.7:50001",
		"192.0.2.10:80 <- 198.51.100.7:50002",
		"192.0.2.10:443 <- 203.0.113.9:41000",
		"[2001:db8::10]:443 <- [2001:db8:1::5]:50123",
		"[fe80::1%4]:80 <- [fe80::2]:50124",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("connections:\n%s", strings.Join(lines, "\n"))
	}
	if got := NetstatCommand(); strings.Join(got, " ") != "netstat.exe -n" {
		t.Fatalf("command %v", got)
	}
}

func conns(src string, from, n int) []Conn {
	out := make([]Conn, n)
	for i := range out {
		out[i] = Conn{Local: netip.MustParseAddrPort("192.0.2.10:80"), Remote: netip.AddrPortFrom(netip.MustParseAddr(src), uint16(from+i))}
	}
	return out
}

func TestWindowsLimiter(t *testing.T) {
	l := &WindowsLimiter{Limit: BypassLimit{Rate: 5, Burst: 10}, Ports: []uint16{80, 443}}
	now := time.Unix(1_800_000_000, 0)
	loud, quiet := "198.51.100.7", "203.0.113.9"

	// The first reading is the baseline: what was already open is charged
	// to no one.
	if block, release := l.Sample(conns(loud, 1000, 500), now); len(block)+len(release) != 0 {
		t.Fatalf("baseline blocked %v released %v", block, release)
	}

	// Inside the limit: five new connections a second from each source.
	next := 2000
	for i := 0; i < 30; i++ {
		now = now.Add(time.Second)
		sample := append(conns(loud, next, 5), conns(quiet, next, 5)...)
		next += 5
		if block, _ := l.Sample(sample, now); len(block) != 0 {
			t.Fatalf("second %d: blocked %v inside the limit", i, block)
		}
	}

	// One source goes over: it is blocked, the other is not.
	now = now.Add(time.Second)
	block, _ := l.Sample(append(conns(loud, 5000, 40), conns(quiet, next, 5)...), now)
	if len(block) != 1 || block[0].String() != loud || l.Blocked() != 1 {
		t.Fatalf("blocked %v", block)
	}
	// While blocked it is not blocked again; the block ends after
	// BlockTime.
	now = now.Add(time.Second)
	if block, release := l.Sample(conns(loud, 6000, 40), now); len(block)+len(release) != 0 {
		t.Fatalf("blocked %v released %v", block, release)
	}
	now = now.Add(BlockTime)
	if _, release := l.Sample(nil, now); len(release) != 1 || release[0].String() != loud || l.Blocked() != 0 {
		t.Fatalf("released %v", release)
	}

	// A connection that stays open is counted once.
	held := conns(quiet, 9000, 10)
	for i := 0; i < 20; i++ {
		now = now.Add(time.Second)
		if block, _ := l.Sample(held, now); len(block) != 0 {
			t.Fatalf("held connections were counted again: %v", block)
		}
	}

	// Reset: a new bypass starts with a new baseline and no blocks.
	l.Sample(conns(loud, 100, 100), now.Add(time.Second))
	l.Reset()
	if block, _ := l.Sample(conns(loud, 300, 100), now.Add(2*time.Second)); len(block) != 0 || l.Blocked() != 0 {
		t.Fatalf("after reset: %v", block)
	}
}

// manySources is n connections, one from each of n addresses from base on.
func manySources(base string, n, port int) []Conn {
	a := netip.MustParseAddr(base).As4()
	start := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	out := make([]Conn, n)
	for i := range out {
		v := start + uint32(i)
		src := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		out[i] = Conn{Local: netip.MustParseAddrPort("192.0.2.10:80"), Remote: netip.AddrPortFrom(src, uint16(port))}
	}
	return out
}

// S-52: when the limiter tracks as many sources as it may, a new source is
// still limited: the sources quiet the longest are forgotten to make room.
// When as many sources are blocked as there may be rules, a new one going
// over the limit is still blocked: the block that ends first is ended now.
func TestWindowsLimiterKeepsLimitingWhenFull(t *testing.T) {
	l := &WindowsLimiter{Limit: BypassLimit{Rate: 5, Burst: 10}, Ports: []uint16{80, 443}}
	now := time.Unix(1_800_000_000, 0)
	l.Sample(nil, now)

	// Every slot of the source table taken, each source inside its limit.
	now = now.Add(time.Second)
	if block, _ := l.Sample(manySources("10.0.0.0", maxSources, 40000), now); len(block) != 0 {
		t.Fatalf("sources inside the limit were blocked: %d", len(block))
	}
	loud := "198.51.100.7"
	now = now.Add(time.Second)
	block, _ := l.Sample(conns(loud, 2000, 40), now)
	if len(block) != 1 || block[0].String() != loud {
		t.Fatalf("a source over the limit was not blocked while the source table was full: %v", block)
	}

	// Every block rule taken.
	l = &WindowsLimiter{Limit: BypassLimit{Rate: 5, Burst: 10}, Ports: []uint16{80, 443}}
	l.Sample(nil, now)
	var flood []Conn
	for i, c := range manySources("10.1.0.0", maxBlocked, 0) {
		flood = append(flood, conns(c.Remote.Addr().String(), 1000+i%1000, 20)...)
	}
	now = now.Add(time.Second)
	if block, _ := l.Sample(flood, now); len(block) != maxBlocked || l.Blocked() != maxBlocked {
		t.Fatalf("blocked %d of %d sources over the limit", len(block), maxBlocked)
	}
	now = now.Add(time.Second)
	block, release := l.Sample(append(flood, conns(loud, 3000, 40)...), now)
	if len(block) != 1 || block[0].String() != loud || len(release) != 1 || l.Blocked() != maxBlocked {
		t.Fatalf("with every block rule taken: blocked %v, released %v, %d blocked", block, release, l.Blocked())
	}
}

func TestWindowsFirewallCommands(t *testing.T) {
	l := &WindowsLimiter{Ports: []uint16{80, 443}}
	c, err := l.BlockCommand(netip.MustParseAddr("198.51.100.7"))
	if err != nil || c.MayFail || c.String() != "netsh.exe advfirewall firewall add rule name=wea-bypass-limit dir=in action=block protocol=TCP localport=80,443 remoteip=198.51.100.7" {
		t.Fatalf("block: %q, %v", c, err)
	}
	c, err = l.BlockCommand(netip.MustParseAddr("fe80::2%4"))
	if err != nil || !strings.HasSuffix(c.String(), " remoteip=fe80::2") {
		t.Fatalf("block of a scoped address: %q, %v", c, err)
	}
	if c := ReleaseCommand(netip.MustParseAddr("198.51.100.7")); !c.MayFail || c.String() != "netsh.exe advfirewall firewall delete rule name=wea-bypass-limit remoteip=198.51.100.7" {
		t.Fatalf("release: %q", c)
	}
	if c := ClearCommand(); !c.MayFail || c.String() != "netsh.exe advfirewall firewall delete rule name=wea-bypass-limit" {
		t.Fatalf("clear: %q", c)
	}
	// The host itself is never blocked, and a rule always names a source
	// and the ports.
	for _, src := range []netip.Addr{{}, netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1"), netip.MustParseAddr("0.0.0.0")} {
		if c, err := l.BlockCommand(src); !errors.Is(err, ErrNotAttachable) {
			t.Errorf("source %v: %q, %v", src, c, err)
		}
	}
	if _, err := (&WindowsLimiter{}).BlockCommand(netip.MustParseAddr("198.51.100.7")); !errors.Is(err, ErrNotAttachable) {
		t.Fatalf("a rule without ports: %v", err)
	}
	// Every argument is one word; nothing is shell syntax.
	for _, a := range c.Argv {
		if strings.ContainsAny(a, " |;&$`<>\"") {
			t.Errorf("argument %q", a)
		}
	}
}

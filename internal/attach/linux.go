// Package attach puts the front door in front of the site's web port and
// takes it out again (SPEC.md sections 6.2 to 6.4).
//
// Linux: one transparent-proxy rule in an nftables table the agent owns. The
// rule names the port and not the program. No web server file is edited.
// Windows: the site's public binding moves to a loopback port, and the record
// taken before the move is what removal restores.
//
// Everything here is built as separate arguments from typed values. Nothing
// goes through a shell.
package attach

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	// Table is the nftables table the agent owns, in the inet family.
	// Removing the table removes the redirect.
	Table = "wea_attach"
	// BypassTable is the second table the agent owns. It is loaded only
	// while the host is bypassed and holds the per-source limit on new
	// connections (SPEC.md section 6.4). It is a table of its own so the
	// redirect table is still either the recorded text or gone, which is
	// what the agent's drift check compares.
	BypassTable = "wea_attach_bypass"
	// Mark is set on packets that belong to a front-door socket.
	Mark = 0x57454101
	// RouteTable is the routing table that delivers those packets locally.
	RouteTable = 5745
	// RulePriority is the priority of the agent's first routing rule. The
	// per-port rules follow it.
	RulePriority = 5745
)

// ErrNotAttachable is returned when a site cannot be attached as described.
// The caller opens one needs_help case and leaves the port where it is.
var ErrNotAttachable = errors.New("attach: not attachable")

// LinuxSite is one web port to attach.
type LinuxSite struct {
	// Port is the site's public web port. It is the only thing the rule
	// names about the site.
	Port uint16
	// FrontDoorPort is the front door's loopback listener for that port.
	FrontDoorPort uint16
	// FailClosed keeps the port closed while the front door is down. The
	// default, fail open, lets the supervisor remove the redirect.
	FailClosed bool
}

// BypassLimit is the limit on new connections per source address that
// stays in force while the host is bypassed. The zero value is the default.
type BypassLimit struct {
	// Rate is new connections per second from one source. Zero means
	// DefaultBypassRate.
	Rate int
	// Burst is how many new connections one source may open at once
	// before the rate applies. Zero means twice the rate.
	Burst int
}

const (
	// DefaultBypassRate is the front door's own default for new
	// connections per source (SPEC.md section 16).
	DefaultBypassRate = 50
	// MaxBypassRate bounds both numbers. A larger value is not a limit.
	MaxBypassRate = 10000
	// bypassSources bounds the sources one meter tracks; an entry is
	// forgotten a minute after its last new connection.
	bypassSources = 65536
	// bypassOverflow is the share of the rate that the sources a full
	// meter cannot take have together: that many times one source's rate
	// and burst (S-52).
	bypassOverflow = 64
)

// Norm fills in the defaults and refuses a value that is not a limit.
func (b BypassLimit) Norm() (BypassLimit, error) {
	if b.Rate == 0 {
		b.Rate = DefaultBypassRate
	}
	if b.Burst == 0 {
		b.Burst = 2 * b.Rate
	}
	if b.Rate < 1 || b.Rate > MaxBypassRate || b.Burst < 1 || b.Burst > MaxBypassRate {
		return b, fmt.Errorf("%w: the bypass limit is a rate and a burst from 1 to %d", ErrNotAttachable, MaxBypassRate)
	}
	return b, nil
}

// LinuxPlan is the attachment of one host.
type LinuxPlan struct {
	Sites []LinuxSite
	// IPv6 adds the same rule for IPv6. The web server must then also
	// answer on ::1.
	IPv6 bool
	// Limit is the per-source limit while bypassed.
	Limit BypassLimit
}

func (p LinuxPlan) check() error {
	if len(p.Sites) == 0 {
		return fmt.Errorf("%w: no web port", ErrNotAttachable)
	}
	seen := map[uint16]bool{}
	for _, s := range p.Sites {
		if s.Port == 0 || s.FrontDoorPort == 0 {
			return fmt.Errorf("%w: port 0", ErrNotAttachable)
		}
		if s.Port == s.FrontDoorPort || seen[s.Port] || seen[s.FrontDoorPort] {
			return fmt.Errorf("%w: port %d or %d is named twice", ErrNotAttachable, s.Port, s.FrontDoorPort)
		}
		seen[s.Port], seen[s.FrontDoorPort] = true, true
	}
	_, err := p.Limit.Norm()
	return err
}

func (p LinuxPlan) sorted() []LinuxSite {
	sites := append([]LinuxSite(nil), p.Sites...)
	sort.Slice(sites, func(i, j int) bool { return sites[i].Port < sites[j].Port })
	return sites
}

// dropTable is the nft text that removes a table whether or not it is
// loaded: it is declared, so the delete cannot fail, then deleted.
func dropTable(b *strings.Builder, name string) {
	fmt.Fprintf(b, "table inet %s\n", name)
	fmt.Fprintf(b, "delete table inet %s\n", name)
}

// Ruleset is the text loaded with "nft -f -". Loading it replaces the
// agent's redirect table and removes the bypass table in one transaction,
// and touches no other table.
//
// The first rule delivers packets that already belong to a front-door
// socket. Then, for each web port, one transparent-proxy rule hands inbound
// connections to the front door's loopback listener. Packets that arrive on
// loopback are not redirected: that covers connections that start on the
// host itself, and the front door's own connection to the web server.
//
// When the front door is not listening the transparent-proxy rule does not
// match and the packet goes on to the web server. Fail closed adds a drop
// behind that rule so the port stays closed instead.
func (p LinuxPlan) Ruleset() (string, error) {
	if err := p.check(); err != nil {
		return "", err
	}
	mark := fmt.Sprintf("0x%08x", Mark)
	var b strings.Builder
	dropTable(&b, BypassTable)
	dropTable(&b, Table)
	fmt.Fprintf(&b, "table inet %s {\n", Table)
	b.WriteString("\tchain prerouting {\n")
	b.WriteString("\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	fmt.Fprintf(&b, "\t\tmeta l4proto tcp socket transparent 1 meta mark set %s accept\n", mark)
	for _, s := range p.sorted() {
		fmt.Fprintf(&b, "\t\tiifname != \"lo\" meta nfproto ipv4 tcp dport %d tproxy ip to 127.0.0.1:%d meta mark set %s accept\n",
			s.Port, s.FrontDoorPort, mark)
		if p.IPv6 {
			fmt.Fprintf(&b, "\t\tiifname != \"lo\" meta nfproto ipv6 tcp dport %d tproxy ip6 to [::1]:%d meta mark set %s accept\n",
				s.Port, s.FrontDoorPort, mark)
		}
		if s.FailClosed {
			fmt.Fprintf(&b, "\t\tiifname != \"lo\" tcp dport %d drop\n", s.Port)
		}
	}
	b.WriteString("\t}\n}\n")
	return b.String(), nil
}

// BypassRuleset is the text the supervisor loads when the front door is
// down on a fail-open host. In one transaction it removes the redirect table
// and loads the bypass table, so there is no moment with neither. Traffic
// then reaches the web server on its own port, and the kernel drops a new
// connection (a SYN) from a source that opens them faster than the limit.
// Each source address has its own meter entry; established connections and
// connections from the host itself are not counted.
//
// A full meter does not fail open (S-52): when its set holds bypassSources
// addresses, the add of a new one fails and the per-source rule does not
// match. The rule behind it takes every new connection from a source that
// is not in the set and drops it over one shared overflow rate, so sources
// that fill the set stay limited together until their entries time out.
func (p LinuxPlan) BypassRuleset() (string, error) {
	if err := p.check(); err != nil {
		return "", err
	}
	limit, _ := p.Limit.Norm()
	var ports []string
	for _, s := range p.sorted() {
		if !s.FailClosed {
			ports = append(ports, strconv.Itoa(int(s.Port)))
		}
	}
	if len(ports) == 0 {
		return "", fmt.Errorf("%w: every port is fail closed, so there is no bypass", ErrNotAttachable)
	}
	type family struct{ set, addr, proto, field string }
	fams := []family{{"sources4", "ipv4_addr", "ipv4", "ip saddr"}}
	if p.IPv6 {
		fams = append(fams, family{"sources6", "ipv6_addr", "ipv6", "ip6 saddr"})
	}
	var b strings.Builder
	dropTable(&b, Table)
	dropTable(&b, BypassTable)
	fmt.Fprintf(&b, "table inet %s {\n", BypassTable)
	for _, f := range fams {
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype %s\n\t\tsize %d\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}\n", f.set, f.addr, bypassSources)
	}
	b.WriteString("\tchain prerouting {\n")
	b.WriteString("\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	for _, f := range fams {
		match := fmt.Sprintf("iifname != \"lo\" meta nfproto %s tcp dport { %s } tcp flags & (fin | syn | rst | ack) == syn", f.proto, strings.Join(ports, ", "))
		fmt.Fprintf(&b, "\t\t%s add @%s { %s limit rate over %d/second burst %d packets } drop\n",
			match, f.set, f.field, limit.Rate, limit.Burst)
		fmt.Fprintf(&b, "\t\t%s %s != @%s limit rate over %d/second burst %d packets drop\n",
			match, f.field, f.set, bypassOverflow*limit.Rate, bypassOverflow*limit.Burst)
	}
	b.WriteString("\t}\n}\n")
	return b.String(), nil
}

// Command is one program to run: separate arguments, optional standard
// input, never a shell line.
type Command struct {
	Argv  []string
	Stdin string
	// MayFail marks a command whose failure is expected and ignored, such
	// as deleting a rule that is not there.
	MayFail bool
}

func (c Command) String() string { return strings.Join(c.Argv, " ") }

// Runner runs one command. The agent's runner executes it; tests record it.
type Runner interface {
	Run(ctx context.Context, c Command) error
}

func families(v6 bool) []string {
	if v6 {
		return []string{"-4", "-6"}
	}
	return []string{"-4"}
}

func loopbackNet(family string) string {
	if family == "-6" {
		return "::1/128"
	}
	return "127.0.0.0/8"
}

func anyNet(family string) string {
	if family == "-6" {
		return "::/0"
	}
	return "0.0.0.0/0"
}

// ruleArgs are the routing rules. The first sends marked packets to the
// agent's routing table. Then one per web port: a reply the web server sends
// from loopback, from that port, to an address that is not this host. Only a
// front-door connection opened with the client's address as its source
// produces such a reply, so the rules do nothing once the table is gone.
func (p LinuxPlan) ruleArgs(family string) [][]string {
	table := strconv.Itoa(RouteTable)
	rules := [][]string{{"fwmark", fmt.Sprintf("0x%08x", Mark), "lookup", table, "priority", strconv.Itoa(RulePriority)}}
	for i, s := range p.sorted() {
		rules = append(rules, []string{"from", loopbackNet(family), "ipproto", "tcp", "sport", strconv.Itoa(int(s.Port)),
			"lookup", table, "priority", strconv.Itoa(RulePriority + 1 + i)})
	}
	return rules
}

func (p LinuxPlan) routing(del bool) []Command {
	var out []Command
	for _, fam := range families(p.IPv6) {
		for _, r := range p.ruleArgs(fam) {
			// A rule is deleted before it is added, so attaching twice
			// leaves one rule and not two.
			out = append(out, Command{Argv: append([]string{"ip", fam, "rule", "del"}, r...), MayFail: true})
			if !del {
				out = append(out, Command{Argv: append([]string{"ip", fam, "rule", "add"}, r...)})
			}
		}
		table := strconv.Itoa(RouteTable)
		if del {
			out = append(out, Command{Argv: []string{"ip", fam, "route", "flush", "table", table}, MayFail: true})
		} else {
			out = append(out, Command{Argv: []string{"ip", fam, "route", "replace", "local", anyNet(fam), "dev", "lo", "table", table}})
		}
	}
	return out
}

// AttachCommands are the commands that attach the host: the routing rules,
// then the table.
func (p LinuxPlan) AttachCommands() ([]Command, error) {
	text, err := p.Ruleset()
	if err != nil {
		return nil, err
	}
	return append(p.routing(false), Command{Argv: []string{"nft", "-f", "-"}, Stdin: text}), nil
}

// RedirectCommand puts the redirect table back and removes the bypass table.
// It is what the supervisor runs when the front door has stayed up.
func (p LinuxPlan) RedirectCommand() (Command, error) {
	text, err := p.Ruleset()
	if err != nil {
		return Command{}, err
	}
	return Command{Argv: []string{"nft", "-f", "-"}, Stdin: text}, nil
}

// BypassCommand takes the redirect out and puts the per-source limit in. It
// is a single command, one nft transaction, so the supervisor can run it
// inside the bypass time.
func (p LinuxPlan) BypassCommand() (Command, error) {
	text, err := p.BypassRuleset()
	if err != nil {
		return Command{}, err
	}
	return Command{Argv: []string{"nft", "-f", "-"}, Stdin: text}, nil
}

// DetachCommands remove everything the agent added: both tables first, then
// the routing rules and the routing table.
func (p LinuxPlan) DetachCommands() ([]Command, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	out := []Command{
		{Argv: []string{"nft", "delete", "table", "inet", Table}, MayFail: true},       // already bypassed
		{Argv: []string{"nft", "delete", "table", "inet", BypassTable}, MayFail: true}, // not bypassed
	}
	return append(out, p.routing(true)...), nil
}

func runAll(ctx context.Context, r Runner, cmds []Command) error {
	for _, c := range cmds {
		if err := r.Run(ctx, c); err != nil && !c.MayFail {
			return fmt.Errorf("attach: %s: %w", c, err)
		}
	}
	return nil
}

// Linux attaches, bypasses, and detaches one host through a Runner. It is
// the Redirect the supervisor drives on Linux.
type Linux struct {
	Plan   LinuxPlan
	Runner Runner
}

// Attach adds the routing rules and loads the table.
func (l *Linux) Attach(ctx context.Context) error {
	cmds, err := l.Plan.AttachCommands()
	if err != nil {
		return err
	}
	return runAll(ctx, l.Runner, cmds)
}

// Detach removes everything Attach added.
func (l *Linux) Detach(ctx context.Context) error {
	cmds, err := l.Plan.DetachCommands()
	if err != nil {
		return err
	}
	return runAll(ctx, l.Runner, cmds)
}

// Remove takes the redirect out, puts the per-source limit in, and leaves
// the inert routing rules.
func (l *Linux) Remove(ctx context.Context) error {
	c, err := l.Plan.BypassCommand()
	if err != nil {
		return err
	}
	return runAll(ctx, l.Runner, []Command{c})
}

// Restore puts the redirect back and takes the bypass table out.
func (l *Linux) Restore(ctx context.Context) error {
	c, err := l.Plan.RedirectCommand()
	if err != nil {
		return err
	}
	return runAll(ctx, l.Runner, []Command{c})
}

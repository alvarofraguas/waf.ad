// Package egress builds the two controls that are installed in advance, when
// the pack is applied and before any request (SPEC.md sections 7 and 9):
//
//   - block_destination: an egress deny for the site's units. Linux: one
//     nftables table the agent owns, with rules matched on each unit's
//     cgroup. Windows: an outbound firewall rule for the pool identity.
//   - the permission profile: a systemd drop-in after which the unit's
//     account cannot start a shell and can write only in the unit's
//     directories.
//
// It also decides when an observed outbound connection opens a case.
//
// Everything is generated from typed values: unit names from the unit map,
// addresses and ports parsed into netip values, and a fixed list of shells
// inside the agent. Commands are separate arguments, never a shell line. The
// pack supplies no rule text and no command.
package egress

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

const (
	// Rule is the rule id of the egress deny in the arming map and on a case.
	Rule = "egress.deny"
	// RuleNewDestination is the rule id of a case for a destination that is
	// not on the unit's allowlist.
	RuleNewDestination = "egress.new-destination"

	// KeyAllow is the allowlist key prefix for a unit's known destinations:
	// "egress:<unit>" lists "address:port" values.
	KeyAllow = "egress:"
	// KeyAdminPorts is the allowlist key that names loopback admin ports the
	// site's units must not reach.
	KeyAdminPorts = "egress-admin-ports"
	// KeyMetadata is the allowlist key that names metadata addresses in
	// addition to the ones the agent always denies.
	KeyMetadata = "egress-metadata"
	// KeyProfile is the allowlist key prefix that names the permission
	// profile of a unit: "profile:<unit>" holds one profile id.
	KeyProfile = "profile:"
)

var (
	// ErrInvalid is returned for a value that cannot be turned into a rule.
	// Nothing is generated; the caller opens one needs_help case.
	ErrInvalid = errors.New("egress: invalid")
	// ErrConflict is returned when the pack both allows and denies one
	// destination for a unit.
	ErrConflict = errors.New("egress: destination is both allowed and denied")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// metadata is the fixed list of cloud metadata addresses. A site unit has no
// reason to reach any of them.
var metadata = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"), // instance metadata on the large clouds
	netip.MustParseAddr("169.254.170.2"),   // container task credentials
	netip.MustParseAddr("100.100.100.200"), // instance metadata, Alibaba Cloud
	netip.MustParseAddr("fd00:ec2::254"),   // instance metadata over IPv6
}

// Metadata returns the addresses the agent always denies.
func Metadata() []netip.Addr { return append([]netip.Addr(nil), metadata...) }

// unitRE is a systemd service unit name. It has no slash, no space, and
// cannot start with a dash or a dot.
var unitRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9:_.\\-]{0,200}(@[A-Za-z0-9:_.\\-]{1,200})?\.service$`)

func checkUnit(unit string) error {
	if !unitRE.MatchString(unit) {
		return invalid("unit %q is not a service unit name", unit)
	}
	return nil
}

// windowsUnitRE is an application pool or Windows service name, with or
// without ".service". The Windows generator checks each kind again.
var windowsUnitRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._$-]{0,62}[A-Za-z0-9._$-]$`)

// checkPlanUnit accepts a unit of either platform: a systemd service unit
// on Linux, an application pool or service on Windows. The pack does not say
// which platform the host is; the Linux ruleset checks its units again as
// systemd units, and the Windows rules as pools or services.
func checkPlanUnit(unit string) error {
	if unitRE.MatchString(unit) || windowsUnitRE.MatchString(unit) {
		return nil
	}
	return invalid("unit %q is neither a service unit name nor an application pool or service name", unit)
}

// Plan is the egress deny of one host.
type Plan struct {
	// Armed is false when the operator chose alert_only for the rule. The
	// table is then removed and connections are only observed.
	Armed bool
	// Units are the site's service units, from the unit map.
	Units []string
	// Deny are addresses no site unit may reach, on any port. The fixed
	// metadata list is always part of it.
	Deny []netip.Addr
	// AdminPorts are loopback TCP ports no site unit may reach.
	AdminPorts []uint16
	// Allow lists each unit's known destinations. An allowed destination
	// does not open a case. It does not lift a deny.
	Allow map[string][]netip.AddrPort
}

// FromPack reads the plan from a verified pack. The deny is installed unless
// the operator chose alert_only for it in the arming map.
func FromPack(p *pack.Pack) (Plan, error) {
	plan := Plan{Armed: true, Allow: map[string][]netip.AddrPort{}}
	switch action, chosen := p.Site.Arming[Rule]; {
	case !chosen, action == cases.BlockDestination:
	case action == cases.AlertOnly:
		plan.Armed = false
	default:
		return Plan{}, invalid("arming: %s cannot be %q", Rule, action)
	}
	known := map[string]bool{}
	for _, units := range p.Site.UnitMap {
		for _, u := range units {
			if !known[u] {
				known[u] = true
				plan.Units = append(plan.Units, u)
			}
		}
	}
	for _, v := range p.Site.Allowlists[KeyMetadata] {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return Plan{}, invalid("%s: %q is not an address", KeyMetadata, v)
		}
		plan.Deny = append(plan.Deny, a)
	}
	for _, v := range p.Site.Allowlists[KeyAdminPorts] {
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != v {
			return Plan{}, invalid("%s: %q is not a port", KeyAdminPorts, v)
		}
		plan.AdminPorts = append(plan.AdminPorts, uint16(n))
	}
	for key, list := range p.Site.Allowlists {
		unit, ok := strings.CutPrefix(key, KeyAllow)
		if !ok {
			continue
		}
		if !known[unit] {
			return Plan{}, invalid("%s: unit is not in the unit map", key)
		}
		for _, v := range list {
			ap, err := netip.ParseAddrPort(v)
			if err != nil || ap.Port() == 0 {
				return Plan{}, invalid("%s: %q is not address:port", key, v)
			}
			plan.Allow[unit] = append(plan.Allow[unit], ap)
		}
	}
	return plan.normal()
}

// normal validates the plan and returns it in one fixed order, with the
// fixed metadata list included, so equal packs give equal rule text.
func (p Plan) normal() (Plan, error) {
	out := Plan{Armed: p.Armed, Allow: map[string][]netip.AddrPort{}}
	units := map[string]bool{}
	for _, u := range p.Units {
		if err := checkPlanUnit(u); err != nil {
			return Plan{}, err
		}
		if !units[u] {
			units[u] = true
			out.Units = append(out.Units, u)
		}
	}
	sort.Strings(out.Units)

	deny := map[netip.Addr]bool{}
	for _, a := range append(Metadata(), p.Deny...) {
		a = a.Unmap().WithZone("")
		if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() {
			return Plan{}, invalid("deny address %s cannot be denied as a whole", a)
		}
		if !deny[a] {
			deny[a] = true
			out.Deny = append(out.Deny, a)
		}
	}
	sort.Slice(out.Deny, func(i, j int) bool { return out.Deny[i].Less(out.Deny[j]) })

	ports := map[uint16]bool{}
	for _, port := range p.AdminPorts {
		if port == 0 {
			return Plan{}, invalid("admin port 0")
		}
		if !ports[port] {
			ports[port] = true
			out.AdminPorts = append(out.AdminPorts, port)
		}
	}
	sort.Slice(out.AdminPorts, func(i, j int) bool { return out.AdminPorts[i] < out.AdminPorts[j] })

	for unit, list := range p.Allow {
		if !units[unit] {
			return Plan{}, invalid("allowlist names unit %q, which is not a site unit", unit)
		}
		seen := map[netip.AddrPort]bool{}
		for _, ap := range list {
			ap = netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
			if !ap.IsValid() || ap.Port() == 0 {
				return Plan{}, invalid("allowlist of %s holds an invalid destination", unit)
			}
			if deny[ap.Addr()] || (ap.Addr().IsLoopback() && ports[ap.Port()]) {
				return Plan{}, fmt.Errorf("%w: %s for %s", ErrConflict, ap, unit)
			}
			if !seen[ap] {
				seen[ap] = true
				out.Allow[unit] = append(out.Allow[unit], ap)
			}
		}
		l := out.Allow[unit]
		sort.Slice(l, func(i, j int) bool { return l[i].Compare(l[j]) < 0 })
	}
	return out, nil
}

// Denied reports whether the plan denies that destination for a site unit.
func (p Plan) Denied(dst netip.AddrPort) bool {
	a := dst.Addr().Unmap().WithZone("")
	for _, d := range append(Metadata(), p.Deny...) {
		if d.Unmap() == a {
			return true
		}
	}
	if a.IsLoopback() {
		for _, port := range p.AdminPorts {
			if port == dst.Port() {
				return true
			}
		}
	}
	return false
}

func split(addrs []netip.Addr) (v4, v6 []string) {
	for _, a := range addrs {
		if a.Is4() {
			v4 = append(v4, a.String())
		} else {
			v6 = append(v6, a.String())
		}
	}
	return v4, v6
}

func portList(ports []uint16) []string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = strconv.Itoa(int(p))
	}
	return out
}

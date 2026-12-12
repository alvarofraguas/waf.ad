package egress

import (
	"net/netip"
	"time"

	cases "web-edge-agent/internal/case"
)

// Observer turns outbound connections of site units into cases. A
// destination on the unit's allowlist opens nothing. Any other destination
// opens one case for that unit and destination, however many connections
// follow. Nothing on the host changes: the deny was installed in advance,
// and a destination it does not cover is alert_only.
type Observer struct {
	plan  Plan
	book  *cases.Book
	allow map[string]map[netip.AddrPort]bool
	units map[string]bool
}

// NewObserver checks the plan and returns an observer that writes to book.
func NewObserver(plan Plan, book *cases.Book) (*Observer, error) {
	plan, err := plan.normal()
	if err != nil {
		return nil, err
	}
	o := &Observer{plan: plan, book: book, allow: map[string]map[netip.AddrPort]bool{}, units: map[string]bool{}}
	for _, u := range plan.Units {
		o.units[u] = true
		o.allow[u] = map[netip.AddrPort]bool{}
		for _, ap := range plan.Allow[u] {
			o.allow[u][ap] = true
		}
	}
	return o, nil
}

// Connection records one outbound connection of a unit. It returns the case
// and true when this call opened it. A unit that is not a site unit, and a
// destination on the allowlist, open nothing.
func (o *Observer) Connection(unit string, dst netip.AddrPort, now time.Time) (cases.Case, bool, error) {
	dst = netip.AddrPortFrom(dst.Addr().Unmap().WithZone(""), dst.Port())
	if !o.units[unit] || !dst.IsValid() || o.allow[unit][dst] {
		return cases.Case{}, false, nil
	}
	spec := cases.Spec{
		Key:    RuleNewDestination + "|" + unit + "|" + dst.String(),
		Rule:   RuleNewDestination,
		Unit:   unit,
		Action: cases.AlertOnly,
		State:  cases.Open,
		Reason: "destination is not on the unit's allowlist",
	}
	if o.plan.Denied(dst) {
		// The unit tried a destination the deny covers. With the deny in
		// force the attempt already failed; the case says it happened.
		spec.Rule = Rule
		spec.Key = Rule + "|" + unit + "|" + dst.String()
		spec.Reason = "denied destination was attempted"
		if o.plan.Armed {
			spec.Action = cases.BlockDestination
		}
	}
	return o.book.OpenOnce(spec, now)
}

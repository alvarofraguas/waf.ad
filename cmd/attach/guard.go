package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"web-edge-agent/internal/attach"
)

// The boot guard of a fail-closed host.
//
// The redirect table does not survive a reboot, and the web server is a unit
// that starts on its own. Until "attach attach" has loaded the table the
// public port would reach the web server directly, whatever the fail mode
// says. So a fail-closed install loads one more table, before the network
// comes up (wea-attach-guard.service, written by install.sh), that drops
// what arrives for the public ports from outside. Nothing else is in it.
//
// "attach attach" removes the guard in the transaction that loads the
// redirect table, so there is no moment with neither. When attach fails on
// a fail-closed host the guard is loaded (or stays loaded) and the port
// stays closed. "attach detach" removes it with the rest.

// guardTable is the nftables table of the boot guard.
const guardTable = "wea_attach_guard"

// guardRemoval is the nft text that removes the guard table whether or not
// it is loaded: it is declared, so the delete cannot fail, then deleted.
func guardRemoval() string {
	return fmt.Sprintf("table inet %s\ndelete table inet %s\n", guardTable, guardTable)
}

// guardRuleset is the text "nft -f" loads for the guard: connections from
// outside to the public ports are dropped before any other table sees them.
// Packets that arrive on loopback pass, as in the redirect table. One rule
// covers IPv4 and IPv6.
func guardRuleset(pairs []portPair) (string, error) {
	if len(pairs) == 0 {
		return "", errors.New("the guard needs at least one public port")
	}
	ports := make([]int, len(pairs))
	for i, p := range pairs {
		ports[i] = int(p.Public)
	}
	sort.Ints(ports)
	list := make([]string, len(ports))
	for i, p := range ports {
		list[i] = fmt.Sprint(p)
	}
	var b strings.Builder
	b.WriteString(guardRemoval())
	fmt.Fprintf(&b, "table inet %s {\n", guardTable)
	b.WriteString("\tchain prerouting {\n")
	b.WriteString("\t\ttype filter hook prerouting priority raw; policy accept;\n")
	fmt.Fprintf(&b, "\t\tiifname != \"lo\" tcp dport { %s } drop\n", strings.Join(list, ", "))
	b.WriteString("\t}\n}\n")
	return b.String(), nil
}

// isLoad reports a command that loads nft text from standard input.
func isLoad(c attach.Command) bool {
	return len(c.Argv) == 3 && c.Argv[0] == "nft" && c.Argv[1] == "-f" && c.Argv[2] == "-" && c.Stdin != ""
}

// unguarded returns the attach commands with the removal of the guard table
// put in front of the redirect table's text: one transaction loads the
// redirect and removes the guard.
func unguarded(cmds []attach.Command) ([]attach.Command, error) {
	out := append([]attach.Command(nil), cmds...)
	for i := len(out) - 1; i >= 0; i-- {
		if isLoad(out[i]) {
			out[i].Stdin = guardRemoval() + out[i].Stdin
			return out, nil
		}
	}
	return nil, errors.New("the attach plan loads no table")
}

// guardDetach is the detach command for the guard table. The table is
// absent on a fail-open host and after any successful attach.
func guardDetach() attach.Command {
	return attach.Command{Argv: []string{"nft", "delete", "table", "inet", guardTable}, MayFail: true}
}

// runCommands runs the commands in order and stops at the first that fails
// and may not.
func runCommands(ctx context.Context, r attach.Runner, cmds []attach.Command) error {
	for _, c := range cmds {
		if err := r.Run(ctx, c); err != nil && !c.MayFail {
			return fmt.Errorf("attach: %s: %w", c, err)
		}
	}
	return nil
}

// attachGuarded attaches the host. On a fail-closed host a failure loads the
// guard table, so a host that could not be attached is closed and not open.
func attachGuarded(ctx context.Context, r attach.Runner, cmds []attach.Command, pairs []portPair, failClosed bool) error {
	err := runCommands(ctx, r, cmds)
	if err == nil || !failClosed {
		return err
	}
	text, gerr := guardRuleset(pairs)
	if gerr == nil {
		gerr = r.Run(ctx, attach.Command{Argv: []string{"nft", "-f", "-"}, Stdin: text})
	}
	if gerr != nil {
		return fmt.Errorf("%w; fail closed, but the guard table %s could not be loaded either: %v. THE PUBLIC PORT MAY BE OPEN AND UNFILTERED", err, guardTable, gerr)
	}
	return fmt.Errorf("%w; fail closed: the public port is closed by the table %s until an attach succeeds", err, guardTable)
}

// guardCommand is "attach guard": it prints the guard table's nft text for
// the map and starts nothing. install.sh writes it to the file the boot
// unit loads. It takes the flags of the other Linux commands, so the
// installer passes one argument list, and refuses a map that is not fail
// closed: a fail-open host has no guard.
func guardCommand(e *env, args []string) error {
	fs := newFlags(e, "guard")
	mapText := fs.String("map", "", "PUBLIC:FRONTDOOR[,..]: each public web port and the front door's loopback port for it")
	failClosed := fs.Bool("fail-closed", false, "the host is fail closed; required")
	fs.Bool("ipv6", false, "accepted; the guard covers IPv4 and IPv6 in one rule")
	var limit attach.BypassLimit
	limitFlags(fs, &limit)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	pairs, err := parseMap(*mapText)
	if err != nil {
		return err
	}
	if !*failClosed {
		return errors.New("guard is for a fail-closed host (-fail-closed); a fail-open host has no boot guard")
	}
	text, err := guardRuleset(pairs)
	if err != nil {
		return err
	}
	fmt.Fprint(e.stdout, text)
	return nil
}

// siteUnitRE is a systemd service unit name as the pack validates it.
var siteUnitRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._-]{0,200}\.service$`)

// neverOrdered are prefixes of units the redirect is never ordered before:
// remote access, systemd's own units and the agent's. The pack validator
// keeps the same list for the units no web rule stops.
var neverOrdered = []string{"ssh", "wea-", "systemd-", "dbus", "init"}

// siteUnits are the service units of the pack's unit_map that the redirect
// is ordered before on a fail-closed host, sorted, each once.
func siteUnits(unitMap map[string][]string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, units := range unitMap {
	next:
		for _, u := range units {
			if seen[u] || !siteUnitRE.MatchString(u) {
				continue
			}
			for _, p := range neverOrdered {
				if strings.HasPrefix(u, p) {
					continue next
				}
			}
			seen[u] = true
			out = append(out, u)
		}
	}
	sort.Strings(out)
	return out
}

// siteUnitsCommand is "attach site-units": the units of the signed pack's
// unit_map, one per line. install.sh orders wea-attach.service before them
// on a fail-closed host. It verifies the pack and changes nothing.
func siteUnitsCommand(e *env, args []string) error {
	fs := newFlags(e, "site-units")
	packPath := fs.String("pack", "", "signed pack for this host")
	pubPath := fs.String("pub", "", "operator public key the pack is verified with")
	host := fs.String("host", "", "host name the pack's site part is for")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *packPath == "" || *pubPath == "" || *host == "" {
		return errors.New("-pack, -pub and -host are required")
	}
	p, err := openPack(*packPath, *pubPath, *host)
	if err != nil {
		return err
	}
	for _, u := range siteUnits(p.Site.UnitMap) {
		fmt.Fprintln(e.stdout, u)
	}
	return nil
}

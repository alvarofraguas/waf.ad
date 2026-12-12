package egress

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"

	"web-edge-agent/internal/attach"
)

const (
	// PowerShell runs the firewall cmdlets. Each call is one cmdlet with
	// generated arguments; no pack text reaches it.
	PowerShell = "powershell.exe"
	// FirewallGroup is the group every rule of the agent carries. Removal
	// deletes that group and nothing else.
	FirewallGroup = "web_agent_v1.0 egress"
)

// poolRE is an IIS application pool name the agent will write a rule for.
var poolRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)

// PoolSID returns the security identifier of an application pool identity,
// "IIS AppPool\<name>". Windows derives it from the SHA-1 of the lowercase
// name in UTF-16.
func PoolSID(pool string) (string, error) {
	if !poolRE.MatchString(pool) || strings.HasSuffix(pool, " ") {
		return "", invalid("application pool name %q", pool)
	}
	return sidOf("S-1-5-82", strings.ToLower(pool)), nil
}

// serviceRE is a Windows service name the agent will write a rule for. A
// dollar sign is allowed: named instances are called "MSSQL$NAME".
var serviceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._$-]{0,62}[A-Za-z0-9._$-]$`)

// ServiceSID returns the service security identifier of a Windows service,
// "NT SERVICE\<name>". Windows derives it from the SHA-1 of the uppercase
// name in UTF-16. The service's processes carry it only when the service's
// SID type is unrestricted or restricted.
func ServiceSID(service string) (string, error) {
	if !serviceRE.MatchString(service) {
		return "", invalid("service name %q", service)
	}
	return sidOf("S-1-5-80", strings.ToUpper(service)), nil
}

func sidOf(prefix, name string) string {
	units := utf16.Encode([]rune(name))
	raw := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(raw[2*i:], u)
	}
	sum := sha1.Sum(raw)
	var b strings.Builder
	b.WriteString(prefix)
	for i := 0; i < len(sum); i += 4 {
		fmt.Fprintf(&b, "-%d", binary.LittleEndian.Uint32(sum[i:]))
	}
	return b.String()
}

// What a Windows unit is, as the pack's "hold-kind:<unit>" says.
const (
	KindPool    = "pool"
	KindService = "service"
)

// WindowsUnit is one unit of the plan as Windows knows it: its name without
// ".service", and what the pack says it is. A unit the pack does not
// describe (Kind "") gets the rule of each kind its name can be.
type WindowsUnit struct {
	Name string
	Kind string
}

// WindowsRules is the egress deny of one Windows host.
type WindowsRules struct {
	// Commands replace the agent's firewall group with one outbound block
	// rule per pool identity and per service.
	Commands []attach.Command
	// Unenforced are loopback admin ports the plan names. Windows Firewall
	// does not filter loopback traffic, so no rule is written for them and
	// the caller opens one needs_help case instead of claiming a deny.
	Unenforced []uint16
	// Services are the services a rule was written for. A service rule
	// matches only while the service's SID type is unrestricted or
	// restricted, which the caller checks on the host.
	Services []string
}

func psCommand(args ...string) attach.Command {
	argv := append([]string{PowerShell, "-NoProfile", "-NonInteractive", "-Command"}, args...)
	return attach.Command{Argv: argv}
}

func removeGroup() attach.Command {
	c := psCommand("Remove-NetFirewallRule", "-Group", "'"+FirewallGroup+"'")
	c.MayFail = true // no rule in the group yet
	return c
}

// Windows returns the firewall commands for the plan. Every value in a
// command is generated here: a rule name from a SID made of digits, a
// display and service name checked against a fixed pattern and quoted, and
// addresses printed from parsed values.
func (p Plan) Windows(units []WindowsUnit) (WindowsRules, error) {
	p, err := p.normal()
	if err != nil {
		return WindowsRules{}, err
	}
	out := WindowsRules{Commands: []attach.Command{removeGroup()}}
	if !p.Armed {
		return out, nil
	}
	out.Unenforced = p.AdminPorts
	addrs := make([]string, len(p.Deny))
	for i, a := range p.Deny {
		addrs[i] = a.String()
	}
	rule := func(sid, display string, scope ...string) attach.Command {
		args := []string{
			"New-NetFirewallRule",
			"-Name", "'wea-egress-" + sid + "'",
			"-DisplayName", "'web_agent_v1.0 egress deny " + display + "'",
			"-Group", "'" + FirewallGroup + "'",
			"-Direction", "Outbound",
			"-Action", "Block",
			"-Enabled", "True",
			"-Profile", "Any",
			"-RemoteAddress", strings.Join(addrs, ","),
		}
		return psCommand(append(args, scope...)...)
	}
	seen := map[string]bool{}
	for _, u := range units {
		var wrote bool
		if u.Kind == KindPool || u.Kind == "" {
			sid, err := PoolSID(u.Name)
			switch {
			case err == nil:
				wrote = true
				if !seen[sid] {
					seen[sid] = true
					out.Commands = append(out.Commands, rule(sid, u.Name, "-LocalUser", "'D:(A;;CC;;;"+sid+")'"))
				}
			case u.Kind == KindPool:
				return WindowsRules{}, err
			}
		}
		if u.Kind == KindService || u.Kind == "" {
			sid, err := ServiceSID(u.Name)
			switch {
			case err == nil:
				wrote = true
				if !seen[sid] {
					seen[sid] = true
					out.Commands = append(out.Commands, rule(sid, "service "+u.Name, "-Service", "'"+u.Name+"'"))
					out.Services = append(out.Services, u.Name)
				}
			case u.Kind == KindService:
				return WindowsRules{}, err
			}
		}
		if !wrote {
			if u.Kind != "" && u.Kind != KindPool && u.Kind != KindService {
				return WindowsRules{}, invalid("unit %q is a %q, not a pool or a service", u.Name, u.Kind)
			}
			return WindowsRules{}, invalid("unit %q is neither an application pool nor a service name", u.Name)
		}
	}
	return out, nil
}

// WindowsRemoveCommands removes the agent's firewall group.
func WindowsRemoveCommands() []attach.Command {
	return []attach.Command{removeGroup()}
}

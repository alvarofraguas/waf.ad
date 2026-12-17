package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/build"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/egress"
)

// The agent's own integrity (SPEC.md sections 12 and 13.1). The scheduled
// pass looks at what the product itself is made of on this host:
//
//	binary:   the agent's program and the front door and attach programs
//	          installed beside it
//	unit:     Linux, every wea-* unit file and drop-in under
//	          /etc/systemd/system
//	service:  Windows, the configuration and the recovery actions of each
//	          service of the product
//	key:      the operator public key, signing.pub
//	audit:    Linux, the audit rules file the installer wrote
//	sysmon:   Windows, the hash of the configuration Sysmon has loaded, when
//	          the host wiring does not already name it
//	table:    the egress table (Linux) or firewall rules (Windows) the agent
//	          loaded, compared with how the host listed them right after
//
// Each item is one SHA-256 in FileIntegrity, recorded on the first pass. An
// item that changed, went away or is new since then is drift. Drift is one
// needs_help case that names the items, and the heartbeat says "failed". The
// agent repairs nothing here. The attach table has its own scheduled check
// and case (attachment.go); the loaded audit rules and a named Sysmon
// configuration have theirs (feedcheck.go). Those three also turn the
// heartbeat's integrity to "failed" or its feed fields to "missing".
//
// After a change the operator made (a unit file from a new release, the
// front door installed later, the audit rules written again),
// "agent integrity -dir DIR -accept" records the items again. "agent
// upgrade" records the new program's hash itself.
const (
	FileIntegrity = "integrity.json"
	RuleIntegrity = "agent_integrity"

	itemAgentBinary = "binary:agent"
	itemEgress      = "table:egress"
	maxIntegrity    = 512
)

// integrityRecord is the integrity file.
type integrityRecord struct {
	Version    int       `json:"version"`
	RecordedAt time.Time `json:"recorded_at"`
	// Items holds one lower-case hex SHA-256 per item.
	Items map[string]string `json:"items"`
}

func (e *Env) executable() string {
	if e.Executable != "" {
		return e.Executable
	}
	path, err := os.Executable()
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	return path
}

// siblingBinaries are the product's other programs, by the names the
// installers give them beside the agent's.
func siblingBinaries(goos string) map[string]string {
	if goos == "windows" {
		return map[string]string{"frontdoor": "frontdoor.exe", "attach": "attach.exe"}
	}
	return map[string]string{"frontdoor": "wea-frontdoor", "attach": "wea-attach"}
}

// ownServices are the services of the product on a Windows host.
func ownServices(cfg *Config) []string {
	services := []string{agentService, notifyService, supervisorService}
	for _, s := range cfg.Sites {
		services = append(services, "wea-frontdoor-"+strconv.Itoa(int(s.Port)))
	}
	return services
}

// selfItems hashes what is on the host now. goos, root, dir and exe say
// where to look; output runs a command that only reads.
func selfItems(ctx context.Context, env *Env, cfg *Config, dir string) map[string]string {
	items := map[string]string{}
	add := func(name, path string) {
		if sum, err := build.HashFile(path); err == nil && len(items) < maxIntegrity {
			items[name] = sum
		}
	}
	if exe := env.executable(); exe != "" {
		add(itemAgentBinary, exe)
		for name, file := range siblingBinaries(env.GOOS) {
			add("binary:"+name, filepath.Join(filepath.Dir(exe), file))
		}
	}
	add("key:"+FilePublicKey, filepath.Join(dir, FilePublicKey))
	add("key:"+FileRulesKey, filepath.Join(dir, FileRulesKey))
	add("key:"+FileTelemetryKey, filepath.Join(dir, FileTelemetryKey))
	add("key:"+FileAutoRulesKey, filepath.Join(dir, FileAutoRulesKey))
	switch env.GOOS {
	case "linux":
		units := filepath.Join(env.root(), filepath.FromSlash(strings.TrimPrefix(egress.SystemdDir, "/")))
		entries, _ := os.ReadDir(units)
		for _, e := range entries {
			name := e.Name()
			switch {
			case !strings.HasPrefix(name, "wea-"):
			case !e.IsDir():
				add("unit:"+name, filepath.Join(units, name))
			case strings.HasSuffix(name, ".d"):
				inner, _ := os.ReadDir(filepath.Join(units, name))
				for _, f := range inner {
					if !f.IsDir() {
						add("unit:"+name+"/"+f.Name(), filepath.Join(units, name, f.Name()))
					}
				}
			}
		}
		add("audit:wea.rules", filepath.Join(env.root(), "etc", "audit", "rules.d", "wea.rules"))
	case "windows":
		if env.Output == nil {
			break
		}
		for _, name := range ownServices(cfg) {
			// The configuration (program and arguments, account, start
			// type, what it depends on) and the recovery actions, as the
			// service manager prints them. The number is the size of the
			// buffer sc.exe reads into: its default is too small for a
			// front door's command line.
			config, err := env.Output(ctx, []string{"sc.exe", "qc", name, "8192"})
			if err != nil || strings.TrimSpace(config) == "" {
				continue
			}
			recovery, _ := env.Output(ctx, []string{"sc.exe", "qfailure", name, "8192"})
			items["service:"+name] = build.HashText(config + "\n" + recovery)
		}
		if cfg.SysmonConfigSHA256 == "" {
			// A hash the wiring names is the exec-feed check's to compare.
			if out, err := env.Output(ctx, sysmonHashCommand()); err == nil {
				if sum := SysmonConfigHash(out); sum != "" {
					items["sysmon:config"] = sum
				}
			}
		}
	}
	return items
}

// itemDrift names every item that differs between the record and the host.
func itemDrift(recorded, found map[string]string) []string {
	var out []string
	for name, sum := range recorded {
		switch got, ok := found[name]; {
		case !ok:
			out = append(out, name+" is gone")
		case got != sum:
			out = append(out, name+" changed")
		}
	}
	for name := range found {
		if _, ok := recorded[name]; !ok {
			out = append(out, name+" is new")
		}
	}
	sort.Strings(out)
	return out
}

func loadIntegrity(dir string) (rec integrityRecord, ok bool, err error) {
	ok, err = readJSON(filepath.Join(dir, FileIntegrity), &rec)
	if err == nil && ok && (rec.Version != 1 || rec.Items == nil) {
		err = errors.New(FileIntegrity + ": unknown version")
	}
	return rec, ok && err == nil, err
}

func saveIntegrity(dir string, items map[string]string, now time.Time) error {
	return writeJSON(filepath.Join(dir, FileIntegrity), integrityRecord{Version: 1, RecordedAt: now.UTC(), Items: items})
}

var nftCounterRE = regexp.MustCompile(`packets [0-9]+ bytes [0-9]+`)

// egressNames returns the display names of the Windows firewall rules a
// list of egress commands creates.
func egressNames(cmds []attach.Command) []string {
	var names []string
	for _, c := range cmds {
		for i, arg := range c.Argv {
			if arg == "-DisplayName" && i+1 < len(c.Argv) {
				names = append(names, strings.Trim(c.Argv[i+1], "'"))
			}
		}
	}
	return names
}

// egressListing is the agent's egress table as the host lists it now,
// without the packet counters. Both commands only read.
func (a *Agent) egressListing(ctx context.Context) (string, bool) {
	switch a.env.GOOS {
	case "linux":
		out, err := a.env.Output(ctx, []string{egress.Nft, "list", "table", "inet", egress.Table})
		if err != nil {
			return "", false
		}
		return nftCounterRE.ReplaceAllString(out, ""), true
	case "windows":
		var b strings.Builder
		for _, name := range a.egressRules {
			out, err := a.env.Output(ctx, []string{"netsh.exe", "advfirewall", "firewall", "show", "rule", "name=" + name, "verbose"})
			if err != nil {
				return "", false
			}
			b.WriteString(out)
		}
		return b.String(), len(a.egressRules) > 0
	}
	return "", false
}

// noteEgress remembers how the host lists the egress table right after the
// agent loaded it. A later listing that differs is drift. The listing is
// kept in memory only: the table does not survive a reboot, and the agent
// loads it again at start.
func (a *Agent) noteEgress(ctx context.Context, cmds []attach.Command, loaded bool) {
	a.egressSeen, a.egressTracked = "", false
	if !loaded {
		return
	}
	a.egressRules = egressNames(cmds)
	if text, ok := a.egressListing(ctx); ok && strings.TrimSpace(text) != "" {
		a.egressSeen, a.egressTracked = text, true
	}
}

// AcceptIntegrity is "agent integrity -accept": the operator says the host
// as it is now is the product as installed. It writes the record and
// returns what it holds. The running agent sees the new record on its next
// tick (recheckIntegrity).
func AcceptIntegrity(ctx context.Context, dir string, cfg *Config, env *Env) (map[string]string, error) {
	items := selfItems(ctx, env, cfg, dir)
	if len(items) == 0 {
		return nil, errors.New("nothing of the product was found on this host")
	}
	return items, saveIntegrity(dir, items, env.Now())
}

// itemKinds are the prefixes of the item names selfItems makes.
var itemKinds = []string{"binary:", "unit:", "service:", "key:", "audit:", "sysmon:"}

// AcceptIntegrityItems is "agent integrity -accept -only NAMES": the named
// items are recorded as they are on the host now, and every other item of
// the record is kept as it was. An upgrade script that replaced the front
// door's programs records those two and nothing else, so a change nobody
// made on purpose stays drift. A named item that is not on the host leaves
// the record. A name that is neither recorded nor on the host is refused:
// it is a typo. With no record there is nothing to keep; the agent writes
// the first one on its first pass, or run -accept.
func AcceptIntegrityItems(ctx context.Context, dir string, cfg *Config, env *Env, names []string) (map[string]string, error) {
	if len(names) == 0 {
		return nil, errors.New("-only names no item")
	}
	for _, name := range names {
		known := false
		for _, kind := range itemKinds {
			known = known || (strings.HasPrefix(name, kind) && len(name) > len(kind))
		}
		if !known {
			return nil, fmt.Errorf("%q is not an item name (binary:frontdoor, unit:wea-agent.service, ...)", name)
		}
	}
	rec, ok, err := loadIntegrity(dir)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("no integrity record in " + dir + " to update: the agent writes it on its first pass, or run -accept")
	}
	found := selfItems(ctx, env, cfg, dir)
	out := map[string]string{}
	for _, name := range names {
		sum, onHost := found[name]
		_, recorded := rec.Items[name]
		switch {
		case onHost:
			rec.Items[name], out[name] = sum, sum
		case recorded:
			delete(rec.Items, name)
		default:
			return nil, fmt.Errorf("%s is neither recorded nor on this host", name)
		}
	}
	return out, saveIntegrity(dir, rec.Items, env.Now())
}

// PrintIntegrity is "agent integrity": each recorded item, and what differs
// on the host now. It changes nothing. drift is true when something differs.
func PrintIntegrity(ctx context.Context, dir string, cfg *Config, env *Env, w io.Writer) (drift bool, err error) {
	rec, ok, err := loadIntegrity(dir)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, errors.New("no integrity record in " + dir + ": the agent writes it on its first pass, or run with -accept")
	}
	names := make([]string, 0, len(rec.Items))
	for name := range rec.Items {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Fprintf(w, "recorded %s\n", rec.RecordedAt.UTC().Format(time.RFC3339))
	for _, name := range names {
		fmt.Fprintf(w, "%s  %s\n", rec.Items[name], name)
	}
	found := itemDrift(rec.Items, selfItems(ctx, env, cfg, dir))
	for _, d := range found {
		fmt.Fprintf(w, "drift: %s\n", d)
	}
	if len(found) == 0 {
		fmt.Fprintln(w, "no drift")
	}
	return len(found) > 0, nil
}

func driftText(drift []string) string {
	const hint = ". If you changed it: agent integrity -accept"
	text := strings.Join(drift, "; ")
	if room := 253 - len(hint); len(text) > room {
		text = text[:room-4] + " ..."
	}
	return text + hint
}

// recordStamp names the state of the integrity record on disk: its size and
// modification time, or "" when it is not there.
func (a *Agent) recordStamp() string {
	info, err := os.Stat(filepath.Join(a.dir, FileIntegrity))
	if err != nil {
		return ""
	}
	return strconv.FormatInt(info.Size(), 10) + "@" + strconv.FormatInt(info.ModTime().UnixNano(), 10)
}

// recheckIntegrity runs the integrity check now when the record changed
// since the last check read it. The operator's "integrity -accept" and the
// upgrade scripts write the record while the agent runs; without this the
// heartbeat would say "failed" until the next scheduled pass.
func (a *Agent) recheckIntegrity(ctx context.Context, now time.Time) {
	if a.lastPass.IsZero() || a.recordStamp() == a.recordSeen {
		return
	}
	a.logf("integrity record changed; checking again")
	a.checkIntegrity(ctx, now)
}

// checkIntegrity is the scheduled check of the agent's own state. It runs
// before the pass loads the egress table again, so a table someone changed
// since the last load is seen.
func (a *Agent) checkIntegrity(ctx context.Context, now time.Time) {
	// A stopping agent cannot ask the host anything: every command it
	// would run is cancelled, and a listing that fails for that reason
	// says nothing about the table. The next start checks.
	if ctx.Err() != nil {
		return
	}
	found := selfItems(ctx, a.env, a.cfg, a.dir)
	rec, ok, err := loadIntegrity(a.dir)
	defer func() { a.recordSeen = a.recordStamp() }()
	var drift []string
	switch {
	case err != nil:
		a.logf("integrity record not read: %v", err)
		drift = []string{FileIntegrity + " cannot be read"}
	case !ok:
		if err := saveIntegrity(a.dir, found, now); err != nil {
			a.logf("integrity record not written: %v", err)
			drift = []string{FileIntegrity + " cannot be written"}
		} else {
			a.logf("integrity record written: %d items", len(found))
		}
	default:
		drift = itemDrift(rec.Items, found)
	}
	if a.egressTracked {
		if text, ok := a.egressListing(ctx); !ok {
			drift = append(drift, itemEgress+" is gone")
		} else if text != a.egressSeen {
			drift = append(drift, itemEgress+" changed")
		}
	}
	a.drift = drift
	if len(drift) == 0 {
		a.integrity = wire.IntegrityOK
		a.settle(RuleIntegrity, nil, now)
		return
	}
	a.integrity = wire.IntegrityFailed
	c, created, err := a.book.OpenOnce(cases.Spec{Key: a.condKey(RuleIntegrity), Rule: RuleIntegrity,
		Action: cases.AlertOnly, State: cases.NeedsHelp,
		Reason: "A program, unit file, task, key, rule file or table of the agent itself is not what was recorded. The agent does not repair it on its own."}, now)
	if err != nil {
		a.logf("integrity case not opened: %v", err)
		return
	}
	if created {
		a.logf("integrity drift: %s", strings.Join(drift, "; "))
	}
	// The case names what differs now, also when the list grew.
	if detail := driftText(drift); c.State == cases.NeedsHelp && a.extra(c.ID).Detail != detail {
		a.extra(c.ID).Detail = detail
	}
	a.dirty = true
}

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/egress"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// readPublicKeys reads the operator public keys installed with the agent:
// one or more PEM "PUBLIC KEY" blocks, as "packsign keygen" writes them. A
// missing file gives no keys.
func readPublicKeys(dir string) ([]ed25519.PublicKey, error) {
	return readKeyFile(filepath.Join(dir, FilePublicKey))
}

// readKeyFile reads the PEM public keys of one file. A missing file gives
// no keys.
func readKeyFile(path string) ([]ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []ed25519.PublicKey
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("%s: not a PEM public key", path)
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%s: not an ed25519 public key", path)
		}
		out = append(out, pub)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no public key", path)
	}
	return out, nil
}

// openStore opens the pack state in dir. The state file is the authority
// once it exists; before that the keyring is the installed public key.
func openStore(dir, host string, book *cases.Book) (*pack.Store, error) {
	path := filepath.Join(dir, FilePackState)
	pubs, err := readPublicKeys(dir)
	if err != nil {
		return nil, err
	}
	if _, serr := os.Stat(path); serr != nil && len(pubs) == 0 {
		return nil, fmt.Errorf("%s holds no %s and no %s: install the operator public key first", dir, FilePublicKey, FilePackState)
	}
	return pack.NewStore(host, path, book, pubs...)
}

// RulePackSignatures is the rule of the needs_help case that says the
// configuration requires more signatures on a new pack than there are
// accepted operator keys.
const RulePackSignatures = "pack.signatures"

// RequirePackSignatures sets, from the host's configuration, how many
// different accepted operator keys must sign both parts of a new pack, and
// saves it in the pack state. "agent run" calls it each time it loads the
// pack state, and "agent addpack -config" before it offers a pack. It
// reports how many keys are accepted.
func RequirePackSignatures(dir, host string, n int) (accepted int, err error) {
	unlock, err := lockDir(dir)
	if err != nil {
		return 0, err
	}
	defer unlock()
	store, err := openStore(dir, host, cases.NewBook())
	if err != nil {
		return 0, err
	}
	return store.RequireSignatures(max(n, 1))
}

// lockWait is how long a writer waits for the pack lock.
var lockWait = 10 * time.Second

// lockDir serializes the writers of the pack state: "agent addpack" and an
// operator's signing-key button in "agent run". Each writer takes the lock,
// loads the state from disk, changes it, and saves it.
//
// The lock is the operating system's lock on the file pack.lock, not the
// file's existence: it is held while the holder keeps the file open and is
// let go when the holder ends, however it ends. The file stays in place, and
// no writer removes a lock another may hold, so two writers never both hold
// it however long one of them takes.
func lockDir(dir string) (unlock func(), err error) {
	path := filepath.Join(dir, fileLock)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(lockWait)
	for {
		busy, err := tryLock(f)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("pack lock: %w", err)
		}
		if !busy {
			return func() { unlockFile(f); f.Close() }, nil
		}
		if time.Now().After(deadline) {
			f.Close()
			return nil, errors.New("another agent command holds the pack lock")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// ErrFrontDoorRefuses is a correctly signed pack the front door of this
// build cannot load.
var ErrFrontDoorRefuses = errors.New("the front door on this host cannot load this pack")

// AddPack is "agent addpack": it offers a pack file to the store in dir.
// internal/pack verifies the signatures before it parses the content, and
// refuses a sequence number that is not higher than the one in force. On any
// refusal the state file is not written and the pack in force stays.
// host may be empty when the agent has already run in dir.
func AddPack(dir, host, file string, now time.Time) (*pack.Pack, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, pack.MaxSize+1))
	f.Close()
	if err != nil {
		return nil, err
	}
	if host == "" {
		var rec HostRecord
		if _, err := readJSON(filepath.Join(dir, FileHost), &rec); err != nil {
			return nil, err
		}
		if host = rec.Host; host == "" {
			return nil, errors.New("the host name is not known yet: pass -host NAME")
		}
	}
	unlock, err := lockDir(dir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// The cases a pack can open (a new signing key, an expiry) are opened by
	// "agent run" from the keyring and the pack it loads, in its own book.
	store, err := openStore(dir, host, cases.NewBook())
	if err != nil {
		return nil, err
	}
	// A pack that verifies and that the front door of this build cannot
	// load is refused here, before it takes force: the signature says who
	// wrote it, not that this host can run it (a newer packsign may know an
	// entry this build does not). A pack that does not verify goes on to
	// the store, which refuses it and keeps its record of a new key.
	if offered, oerr := pack.Open(raw, store.Keys(), host); oerr == nil {
		if _, ferr := frontdoor.FromPack(offered); ferr != nil {
			return nil, fmt.Errorf("%w: %v. The pack in force stays", ErrFrontDoorRefuses, ferr)
		}
	}
	p, err := store.Apply(raw, now)
	if errors.Is(err, pack.ErrSequence) {
		// The same pack again is not an error: it repairs the copy below.
		same, oerr := pack.Open(raw, store.Keys(), host)
		if cur := store.Current(); oerr != nil || cur == nil || !reflect.DeepEqual(same, cur) {
			return nil, err
		}
		p, err = same, nil
	}
	if err != nil {
		return nil, err
	}
	if err := writeFile(filepath.Join(dir, FilePack), raw, 0o600); err != nil {
		return nil, fmt.Errorf("pack %d is in force but its copy was not written: %w", p.Sequence, err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileHost)); errors.Is(err, os.ErrNotExist) {
		// Before the agent first ran: record whose directory this is.
		if err := writeJSON(filepath.Join(dir, FileHost), &HostRecord{Host: host, State: HostOK, PackSequence: p.Sequence, UpdatedAt: now.UTC()}); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// RulePackProblems is the rule of the needs_help case that names the
// entries of the pack in force a reader on this host cannot use.
const RulePackProblems = "pack.problems"

// PackProblems checks a verified pack with internal/pack.Validate, the check
// packsign runs before it signs.
func PackProblems(p *pack.Pack) []pack.Problem {
	if p == nil {
		return nil
	}
	return pack.Validate(p.Site, p.Rule)
}

const (
	maxProblemsNamed = 12
	maxProblemText   = 240
)

// problemText is the reason of the pack-problems case: each problem by the
// key the operator wrote and what is wrong with it. The keys are the
// operator's own, from the signed site part.
func problemText(problems []pack.Problem) string {
	if len(problems) == 0 {
		return ""
	}
	clean := cleanText
	var b strings.Builder
	fmt.Fprintf(&b, "The pack in force has %d entries a reader on this host refuses, clamps or ignores. The pack stays in force; those entries do not do what was meant.", len(problems))
	for i, p := range problems {
		if i == maxProblemsNamed {
			fmt.Fprintf(&b, " And %d more: \"packsign verify\" lists them all.", len(problems)-i)
			break
		}
		b.WriteString(" [" + clean(p.Key) + ": " + clean(p.Reason) + "]")
	}
	return b.String()
}

// cleanText keeps one line of bounded length of a text that names entries
// of the signed pack.
func cleanText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
	if len(s) > maxProblemText {
		s = s[:maxProblemText]
	}
	return s
}

func fileStamp(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return strconv.FormatInt(info.Size(), 10) + "@" + strconv.FormatInt(info.ModTime().UnixNano(), 10)
}

// stableFileStamp returns fileStamp(path) and whether the file's mtime is old
// enough that coarse filesystem clocks cannot mask a same-size overwrite.
func stableFileStamp(path string) (string, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return "", true
	}
	stamp := strconv.FormatInt(info.Size(), 10) + "@" + strconv.FormatInt(info.ModTime().UnixNano(), 10)
	age := time.Since(info.ModTime())
	return stamp, age > 100*time.Millisecond || age < -100*time.Millisecond
}

// loadPack reads the pack state from disk into the agent's own book and
// rebuilds everything that depends on the pack.
func (a *Agent) loadPack() error {
	// The configuration's number of signatures is put in the pack state
	// first, so "agent addpack" applies it to the next pack offered.
	want := a.cfg.packSignatures()
	if _, err := RequirePackSignatures(a.dir, a.cfg.Host, want); err != nil {
		a.logf("pack_signatures %d not applied to the pack state: %v", want, err)
	}
	path := filepath.Join(a.dir, FilePackState)
	stamp := fileStamp(path)
	store, err := openStore(a.dir, a.cfg.Host, a.book)
	if err != nil {
		return err
	}
	a.store, a.packStamp, a.door, a.doorErr = store, stamp, nil, nil
	now := a.env.Now()
	a.noteSignatures(now)
	for _, id := range store.Keys().Pending() {
		c, created, err := a.book.OpenOnce(cases.Spec{
			Key: "pack-key:" + id, Rule: pack.RuleNewKey, Action: cases.AlertOnly, State: cases.NeedsHelp,
			Reason: "a pack arrived signed by new key " + id + "; it was refused and waits for an operator",
		}, now)
		if err == nil && created {
			a.extra(c.ID).Item = id
		}
	}
	store.CheckExpiry(now)
	a.host.PackSequence, a.host.UnitMap = 0, nil
	holding := map[string]bool{}
	if p := store.Current(); p != nil {
		a.host.PackSequence, a.host.UnitMap = p.Sequence, p.Site.UnitMap
		door, err := frontdoor.FromPack(p)
		if err != nil {
			// "agent addpack" refuses such a pack; this one took force
			// under an earlier build. It is not handed to the front door,
			// which would refuse it on reload and could not start on it.
			a.doorErr = err
			a.logf("pack %d: the front door cannot load it and it is not handed over: %v", p.Sequence, err)
			a.needsHelp(keyPackRefused+strconv.FormatUint(p.Sequence, 10), RulePackCopy, "",
				"The front door of this build cannot load the pack in force ("+cleanText(err.Error())+"). The pack was not handed to the front door, which keeps enforcing its previous pack. Sign a pack this build can load.", now)
		}
		a.door = door
		a.endOtherHandoffCases(p.Sequence, now)
		// What "agent addpack" put in force is checked the way packsign
		// checks it before signing. The pack stays in force; each entry a
		// reader on this host refuses, clamps or ignores is named in one
		// needs_help case.
		if reason := problemText(PackProblems(p)); reason != "" {
			key := "pack-problems:" + strconv.FormatUint(p.Sequence, 10)
			holding[key] = true
			a.needsHelp(key, RulePackProblems, "", reason, now)
		}
	}
	// A pack without those problems took force: the case of the earlier
	// pack ends by itself.
	a.settle(RulePackProblems, holding, now)
	a.settleBlockNotRun(now)
	a.buildChecks(now)
	a.dirty = true
	return nil
}

// noteSignatures holds one needs_help case while the keyring requires more
// signatures on a new pack than it has accepted keys, and ends it when the
// number can be met again.
func (a *Agent) noteSignatures(now time.Time) {
	holding := map[string]bool{}
	need, have := a.store.Keys().RuleThreshold(), len(a.store.Keys().Accepted())
	if have < need {
		key := a.condKey("pack-signatures")
		holding[key] = true
		a.needsHelp(key, RulePackSignatures, "", fmt.Sprintf(
			"This host requires %d operator signatures on a new pack (pack_signatures) and only %d operator key(s) are accepted. "+
				"No new pack takes force until another key is accepted; the pack in force keeps enforcing.", need, have), now)
	}
	a.settle(RulePackSignatures, holding, now)
}

// acceptKey is the operator button that accepts a waiting signing key.
func (a *Agent) acceptKey(id string, now time.Time) error {
	unlock, err := lockDir(a.dir)
	if err != nil {
		return err
	}
	defer unlock()
	store, err := openStore(a.dir, a.cfg.Host, a.book)
	if err != nil {
		return err
	}
	if err := store.AcceptKey(id, now); err != nil {
		return err
	}
	a.store, a.packStamp = store, fileStamp(filepath.Join(a.dir, FilePackState))
	a.noteSignatures(now)
	return nil
}

func (a *Agent) retireKey(id string, now time.Time) error {
	unlock, err := lockDir(a.dir)
	if err != nil {
		return err
	}
	defer unlock()
	store, err := openStore(a.dir, a.cfg.Host, a.book)
	if err != nil {
		return err
	}
	if err := store.RetireKey(id, now); err != nil {
		return err
	}
	a.store, a.packStamp = store, fileStamp(filepath.Join(a.dir, FilePackState))
	a.noteSignatures(now)
	return nil
}

func (a *Agent) run(ctx context.Context, cmds []attach.Command) error {
	for _, c := range cmds {
		if err := a.env.Runner.Run(ctx, c); err != nil && !c.MayFail {
			return fmt.Errorf("%s: %w", c.Argv[0], err)
		}
	}
	return nil
}

// needsHelp opens the one needs_help case of a keyed condition.
func (a *Agent) needsHelp(key, rule, unit, reason string, now time.Time) {
	if _, created, err := a.book.OpenOnce(cases.Spec{Key: key, Rule: rule, Unit: unit,
		Action: cases.AlertOnly, State: cases.NeedsHelp, Reason: reason}, now); err == nil && created {
		a.dirty = true
	}
}

// ReloadCommands signal one front door to read the pack again. Linux: the
// unit's reload. Windows: the "paramchange" control of the front door's
// service, which the front door takes as SIGHUP is taken on Linux: the new
// pack is verified and put in force, and no connection is dropped.
func ReloadCommands(goos string, port uint16) []attach.Command {
	p := strconv.Itoa(int(port))
	switch goos {
	case "linux":
		return []attach.Command{{Argv: []string{"systemctl", "reload", "wea-frontdoor@" + p + ".service"}}}
	case "windows":
		return []attach.Command{{Argv: []string{"sc.exe", "control", "wea-frontdoor-" + p, "paramchange"}}}
	}
	return nil
}

// EgressSet is the egress plan of the pack in force as commands for one
// platform.
type EgressSet struct {
	Commands []attach.Command
	// Unenforced lists loopback admin ports Windows Firewall cannot filter.
	Unenforced []uint16
	// Services are the Windows services a rule was written for. Each rule
	// matches only while its service has a service SID.
	Services []string
}

// EgressCommands returns the commands that put the pack's egress plan in
// force on this platform: on Linux the one nftables table the agent owns,
// with the metadata deny for every site unit; on Windows one firewall rule
// per application pool identity and per service.
func EgressCommands(goos string, p *pack.Pack) (EgressSet, error) {
	set, _, err := egressCommands(goos, p, "")
	return set, err
}

// cgroupView is what the agent saw of the site units' cgroups when it last
// loaded the egress table (Linux).
type cgroupView struct {
	// ok is false when the cgroup hierarchy could not be read: every unit
	// was loaded, as before.
	ok    bool
	units []string
	live  map[string]os.FileInfo
}

// egressCommands is EgressCommands. On Linux with mount set (the cgroup
// mount), a unit whose cgroup does not exist is left out of the table: nft
// would refuse the whole table for it, and the unit is not running, so it
// sends nothing to deny. The view says what was seen.
func egressCommands(goos string, p *pack.Pack, mount string) (EgressSet, cgroupView, error) {
	plan, err := egress.FromPack(p)
	if err != nil {
		return EgressSet{}, cgroupView{}, err
	}
	switch goos {
	case "linux":
		var view cgroupView
		if mount != "" {
			if live, absent, ok := egress.UnitCgroups(mount, plan.Units); ok {
				view = cgroupView{ok: true, units: plan.Units, live: live}
				if len(absent) > 0 {
					keep := plan.Units[:0:0]
					for _, u := range plan.Units {
						if _, up := live[u]; up {
							keep = append(keep, u)
						}
					}
					plan.Units = keep
					// The allowlist of a unit left out goes with it: the
					// plan refuses an allowlist for a unit it does not hold.
					allow := map[string][]netip.AddrPort{}
					for u, list := range plan.Allow {
						if _, up := live[u]; up {
							allow[u] = list
						}
					}
					plan.Allow = allow
				}
			}
		}
		cmds, err := plan.Commands()
		return EgressSet{Commands: cmds}, view, err
	case "windows":
		// A unit's name is the unit name without ".service", the name
		// hold_service stops. The pack's "hold-kind:<unit>" says whether
		// it is an application pool or a service; a unit it does not
		// describe gets the rule of each kind its name can be.
		var units []egress.WindowsUnit
		for _, unit := range plan.Units {
			u := egress.WindowsUnit{Name: strings.TrimSuffix(unit, ".service")}
			if kinds := p.Site.Allowlists[KeyHoldKind+unit]; len(kinds) == 1 {
				u.Kind = kinds[0]
			}
			units = append(units, u)
		}
		rules, err := plan.Windows(units)
		if err != nil {
			return EgressSet{}, cgroupView{}, err
		}
		return EgressSet{Commands: rules.Commands, Unenforced: rules.Unenforced, Services: rules.Services}, cgroupView{}, nil
	}
	return EgressSet{}, cgroupView{}, nil
}

// EgressRemoveCommands remove the agent's egress table (Linux) or firewall
// group (Windows) and nothing else. Uninstall runs them.
func EgressRemoveCommands(goos string) []attach.Command {
	switch goos {
	case "linux":
		return egress.RemoveCommands()
	case "windows":
		return egress.WindowsRemoveCommands()
	}
	return nil
}

// watchCgroups loads the egress table again, on the agent's next pass, when
// a site unit's cgroup appeared, went, or was made again since the last
// load (Linux): nft matched the cgroup that was there when it loaded, so a
// unit that restarted would otherwise send to the denied destinations until
// the next scheduled pass.
func (a *Agent) watchCgroups(ctx context.Context, now time.Time) {
	v := a.egressView
	if !v.ok || a.env.GOOS != "linux" {
		return
	}
	live, _, ok := egress.UnitCgroups(a.env.Cgroups, v.units)
	if !ok {
		return
	}
	changed := len(live) != len(v.live)
	for unit, info := range live {
		if old, had := v.live[unit]; !had || !os.SameFile(old, info) {
			changed = true
		}
	}
	if changed {
		a.logf("a site unit's cgroup changed; the egress table is loaded again")
		a.applyEgress(ctx, now)
	}
}

// applyEgress loads the egress plan of the pack in force. It runs when a
// pack takes force, at start, on each scheduled pass, because the table
// does not survive a reboot, and when a site unit's cgroup changes
// (watchCgroups), because nft resolves a unit's cgroup when it loads.
func (a *Agent) applyEgress(ctx context.Context, now time.Time) {
	p := a.store.Current()
	if p == nil {
		return
	}
	set, view, err := egressCommands(a.env.GOOS, p, a.env.Cgroups)
	a.egressView = view
	cmds, unenforced := set.Commands, set.Unenforced
	if err == nil {
		err = a.run(ctx, cmds)
	}
	a.noteEgress(ctx, cmds, err == nil)
	a.egressServices = map[string]bool{}
	a.egressSIDWait = map[string]string{}
	seq := strconv.FormatUint(p.Sequence, 10)
	if err != nil {
		a.logf("egress plan not applied: %v", err)
		a.needsHelp("egress-failed:"+seq, egress.Rule, "",
			"The egress deny of the pack in force could not be loaded. Site units are not kept from the denied destinations.", now)
	} else {
		// A failure is often a restart that cut nft short; the plan
		// loaded now, so the case that said it did not ends.
		a.endCasesKeyed("egress-failed:", now)
	}
	if len(unenforced) > 0 {
		a.needsHelp("egress-loopback:"+seq, egress.Rule, "",
			"The pack names loopback admin ports. Windows Firewall does not filter loopback traffic, so no deny is in place for them.", now)
	}
	if err != nil {
		return
	}
	// A service rule matches the service's SID, which its processes carry
	// only when the service's SID type is unrestricted or restricted. The
	// agent does not change the service on its own: that takes a restart
	// of the web server. A name the service manager does not know is not a
	// service (a pool the pack does not describe) and is not reported.
	inPlan := map[string]bool{}
	for _, name := range set.Services {
		inPlan[strings.ToLower(name)] = true
		sidType, err := a.serviceSIDType(ctx, name)
		switch {
		case err != nil:
		case sidType == "NONE":
			a.egressSIDWait[strings.ToLower(name)] = name
			a.needsHelp(egressSIDKey+seq+":"+name, egress.Rule, name,
				"The egress deny for service "+name+" is written but cannot match: the service has no service SID. "+
					"Run: sc.exe sidtype \""+name+"\" unrestricted, then restart the service.", now)
		default:
			a.egressServices[strings.ToLower(name)] = true
		}
	}
	// A case, of this pack or an earlier one, ends by itself when its
	// service has a SID now or the plan no longer writes a rule for it.
	a.endEgressSIDCases(func(service string) bool {
		return a.egressServices[service] || !inPlan[service]
	}, now)
}

// egressSIDKey starts the key of the case that says a service's egress rule
// cannot match; the pack sequence and the service name follow.
const egressSIDKey = "egress-service-sid:"

// recheckEgressSIDs asks again for the SID type of each service whose rule
// is waiting for one. The operator's sc.exe sidtype takes effect without a
// new pack, so the slow pass is where the rule comes into force.
func (a *Agent) recheckEgressSIDs(ctx context.Context, now time.Time) {
	if len(a.egressSIDWait) == 0 {
		return
	}
	for key, name := range a.egressSIDWait {
		sidType, err := a.serviceSIDType(ctx, name)
		if err != nil || sidType == "NONE" {
			continue
		}
		delete(a.egressSIDWait, key)
		a.egressServices[key] = true
		a.logf("egress deny for service %s can match now (SID type %s)", name, sidType)
	}
	a.endEgressSIDCases(func(service string) bool { return a.egressServices[service] }, now)
}

// endCasesKeyed resolves each open egress case whose key starts with prefix
// as condition cleared.
func (a *Agent) endCasesKeyed(prefix string, now time.Time) {
	for _, c := range a.book.List() {
		if c.State != cases.NeedsHelp || c.Rule != egress.Rule || !strings.HasPrefix(c.Key, prefix) {
			continue
		}
		if _, err := a.book.Move(c.ID, cases.Resolved, cases.CauseConditionCleared, now); err == nil {
			a.dirty = true
		}
	}
}

// endEgressSIDCases resolves each open egress-service-sid case whose
// service (lowercase) cleared reports true for.
func (a *Agent) endEgressSIDCases(cleared func(service string) bool, now time.Time) {
	for _, c := range a.book.List() {
		if c.State != cases.NeedsHelp || c.Rule != egress.Rule || !strings.HasPrefix(c.Key, egressSIDKey) {
			continue
		}
		rest := strings.TrimPrefix(c.Key, egressSIDKey)
		i := strings.IndexByte(rest, ':')
		if i < 0 || !cleared(strings.ToLower(rest[i+1:])) {
			continue
		}
		if _, err := a.book.Move(c.ID, cases.Resolved, cases.CauseConditionCleared, now); err == nil {
			a.dirty = true
		}
	}
}

// chgrp gives a file to a named group. Linux only.
func chgrp(path, group string) error {
	g, err := user.LookupGroup(group)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return err
	}
	return os.Chown(path, -1, gid)
}

// copyToFrontDoor writes the pack in force where the front door reads it
// and signals each front door. The front door verifies the file itself; a
// file it refuses leaves its own pack in force. That the signal was sent
// says nothing of what the front door did with the file: frontDoorsConfirm
// reads that from the front door's own record.
func (a *Agent) copyToFrontDoor(ctx context.Context, p *pack.Pack) error {
	if a.cfg.FrontDoorPack == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(a.dir, FilePack))
	if err != nil {
		return err
	}
	if same, err := pack.Open(raw, a.store.Keys(), a.cfg.Host); err != nil || same.Sequence != p.Sequence {
		return fmt.Errorf("%s is not the pack in force (sequence %d); run addpack with that pack again", FilePack, p.Sequence)
	}
	if err := writeFile(a.cfg.FrontDoorPack, raw, 0o640); err != nil {
		return err
	}
	if a.cfg.FrontDoorGroup != "" && a.env.GOOS == "linux" {
		if err := chgrp(a.cfg.FrontDoorPack, a.cfg.FrontDoorGroup); err != nil {
			return err
		}
	}
	for _, s := range a.cfg.Sites {
		if err := a.run(ctx, ReloadCommands(a.env.GOOS, s.Port)); err != nil {
			return err
		}
	}
	return nil
}

const (
	// keyPackRefused is the case of a pack in force the front door of this
	// build cannot load; keyPackUnconfirmed the case of a pack that was
	// handed over and that a front door did not confirm.
	keyPackRefused     = "pack-refused:"
	keyPackUnconfirmed = "pack-unconfirmed:"
	// confirmWait is how long a front door has to confirm a pack after the
	// reload signal before the agent opens a case: one slow pass.
	confirmWait = slowEvery
	// handAgainAfter is how long after an unconfirmed hand-over the pack is
	// handed over again.
	handAgainAfter = 10 * time.Minute
)

// frontDoorsConfirm reads the pack-in-force record of every front door of
// this host, in the state directory that holds its hit queue. ok is true
// when each of them names the pack in force by sequence number and by the
// hash of the agent's own copy. lowest is the lowest sequence number a
// front door reports, zero when one reports none. detail says, in fixed
// words and numbers, which front door differs.
func (a *Agent) frontDoorsConfirm(p *pack.Pack) (ok bool, lowest uint64, detail string) {
	raw, err := os.ReadFile(filepath.Join(a.dir, FilePack))
	if err != nil {
		return false, 0, "The agent's own copy of the pack could not be read."
	}
	want := frontdoor.PackHash(raw)
	ok, lowest = len(a.cfg.Sites) > 0, 1<<64-1
	var notes []string
	for _, s := range a.cfg.Sites {
		rec, found, err := frontdoor.ReadInForce(filepath.Dir(s.HitQueue))
		port := strconv.Itoa(int(s.Port))
		switch {
		case err != nil:
			ok, lowest = false, 0
			a.logf("front door on port %s: %v", port, err)
			notes = append(notes, "the record of the front door on port "+port+" could not be read")
		case !found:
			ok, lowest = false, 0
			notes = append(notes, "the front door on port "+port+" wrote no "+frontdoor.FileInForce+" (it is not running, or it is a build from before that record)")
		case rec.Sequence != p.Sequence:
			ok, lowest = false, min(lowest, rec.Sequence)
			notes = append(notes, "the front door on port "+port+" reports pack "+strconv.FormatUint(rec.Sequence, 10)+" in force")
		case rec.PackSHA256 != want:
			// The number alone is not the pack.
			ok, lowest = false, 0
			notes = append(notes, "the front door on port "+port+" reports another pack with the same sequence number")
		default:
			lowest = min(lowest, rec.Sequence)
		}
	}
	if len(a.cfg.Sites) == 0 {
		lowest = 0
	}
	if len(notes) > 4 {
		notes = append(notes[:4], "and more")
	}
	return ok, lowest, strings.Join(notes, "; ")
}

// holdCond opens the needs_help case of a condition that may come and go.
func (a *Agent) holdCond(base, rule, reason string, now time.Time) (created bool) {
	key := a.condKey(base)
	if _, ok := a.book.ByKey(key); ok {
		return false
	}
	a.needsHelp(key, rule, "", reason, now)
	_, ok := a.book.ByKey(key)
	return ok
}

// clearCond ends the case of such a condition once: the next time the
// condition holds, a new case opens.
func (a *Agent) clearCond(base string, now time.Time) {
	c, ok := a.book.ByKey(a.condKey(base))
	if !ok {
		return
	}
	switch c.State {
	case cases.NeedsHelp:
		if _, err := a.book.Move(c.ID, cases.Resolved, cases.CauseConditionCleared, now); err != nil {
			a.logf("case %d: %v", c.ID, err)
			return
		}
	case cases.Resolved:
		// An operator acknowledged it while the condition held.
	default:
		return
	}
	if a.st.Cleared == nil {
		a.st.Cleared = map[string]int{}
	}
	a.st.Cleared[base]++
	a.dirty = true
}

// endOtherHandoffCases ends the hand-over cases of packs that are no longer
// the pack in force: a newer pack took their place.
func (a *Agent) endOtherHandoffCases(sequence uint64, now time.Time) {
	seq := strconv.FormatUint(sequence, 10)
	for _, c := range a.book.List() {
		if c.Rule != RulePackCopy || c.State != cases.NeedsHelp {
			continue
		}
		base := condBase(c.Key)
		for _, prefix := range []string{keyPackRefused, keyPackUnconfirmed} {
			if rest, ok := strings.CutPrefix(base, prefix); ok && rest != seq {
				if _, err := a.book.Move(c.ID, cases.Resolved, cases.CauseConditionCleared, now); err == nil {
					a.dirty = true
				}
			}
		}
	}
}

// SyncPack notices a pack that "agent addpack" put in force, copies it to
// the front door, signals the reload, and applies its egress plan again.
// force applies the egress plan even when the pack did not change.
//
// The host record's front_door_sequence is what the front doors confirm, not
// what was handed to them. After the reload signal the agent reads each
// front door's pack-in-force record: when all name the pack, the number is
// recorded. When they do not within confirmWait, one needs_help case opens
// and the number stays what the front doors report; the pack is handed over
// again every handAgainAfter. On a scheduled pass (force) a confirmed pack
// is read again, so a front door that restarted on its previous pack is
// noticed.
func (a *Agent) SyncPack(ctx context.Context, now time.Time, force bool) {
	if fileStamp(filepath.Join(a.dir, FilePackState)) != a.packStamp {
		if err := a.loadPack(); err != nil {
			a.logf("pack state not loaded, the pack in memory stays in force: %v", err)
			return
		}
	}
	if !force && a.doorErr == nil {
		seq := a.store.Sequence()
		if seq == 0 {
			return
		}
		if a.cfg.FrontDoorPack != "" && a.host.FrontDoorSequence == seq {
			return
		}
	}
	p := a.store.Current()
	if p == nil {
		return
	}
	seq := strconv.FormatUint(p.Sequence, 10)
	fresh := false
	switch {
	case a.doorErr != nil:
		// Not handed over; loadPack opened the case.
	case a.cfg.FrontDoorPack == "":
		// No front door on this host: the number is the pack whose egress
		// plan is applied.
		if fresh = a.host.FrontDoorSequence != p.Sequence; fresh {
			a.host.FrontDoorSequence = p.Sequence
			a.dirty = true
		}
	case a.host.FrontDoorSequence != p.Sequence:
		if a.handed != p.Sequence && !now.Before(a.retryCopy) {
			fresh = true
			if err := a.copyToFrontDoor(ctx, p); err != nil {
				a.logf("pack %d not handed to the front door: %v", p.Sequence, err)
				a.needsHelp("pack-copy:"+seq, RulePackCopy, "",
					"The pack in force could not be handed to the front door. The front door keeps enforcing its previous pack.", now)
				a.retryCopy = now.Add(time.Minute)
			} else {
				a.handed, a.handedAt = p.Sequence, now
			}
		}
		ok, lowest, detail := a.frontDoorsConfirm(p)
		switch {
		case ok:
			a.host.FrontDoorSequence, a.handed = p.Sequence, 0
			a.dirty = true
			a.clearCond(keyPackUnconfirmed+seq, now)
		case a.handed == p.Sequence && now.Sub(a.handedAt) >= confirmWait:
			if a.host.FrontDoorSequence != lowest {
				a.host.FrontDoorSequence = lowest
				a.dirty = true
			}
			if a.holdCond(keyPackUnconfirmed+seq, RulePackCopy,
				"Pack "+seq+" was handed to the front door and the reload was signalled, but it is not confirmed in force: "+detail+
					". A front door that refuses a pack keeps enforcing its previous one and writes the reason to its own log. Until the record names pack "+seq+", front_door_sequence stays what the front door reports.", now) {
				a.logf("pack %d not confirmed by the front door: %s", p.Sequence, detail)
			}
			a.handed, a.retryCopy = 0, now.Add(handAgainAfter)
		}
	case force:
		// Confirmed earlier. A front door that restarted may have fallen
		// back to its previous pack.
		if ok, lowest, detail := a.frontDoorsConfirm(p); !ok {
			a.logf("the front door no longer confirms pack %d: %s", p.Sequence, detail)
			a.host.FrontDoorSequence = lowest
			if lowest == p.Sequence {
				// The same number with another hash, or a record that
				// cannot be read: no number is confirmed.
				a.host.FrontDoorSequence = 0
			}
			a.handed, a.handedAt = p.Sequence, now.Add(-confirmWait)
			a.dirty = true
		}
	}
	if fresh || force {
		a.applyEgress(ctx, now)
		a.applyProfiles(ctx, now)
		a.dropWinProfiles(ctx, now)
	}
}

// applyProfiles writes, in advance, the shell-deny permission profile of
// every site unit the pack gives one, when the pack arms hold_service or
// kill_child for the shell rule (Linux). The armed action answers a shell
// only after the feed reports it, one pass of the agent later; the profile
// is what keeps the unit from starting the shell at all.
//
// The drop-in is written and systemd reads it. The agent does not restart
// the unit: the profile is in force from the unit's next start, which is the
// operator's to choose, and from then on a shell the unit tries to start is
// refused by the kernel with no delay. It runs when a pack takes force, at
// start, and on each scheduled pass, and writes nothing when the file
// already holds the profile.
func (a *Agent) applyProfiles(ctx context.Context, now time.Time) {
	p := a.store.Current()
	if p == nil || a.env.GOOS != "linux" {
		return
	}
	if action := p.Site.Arming[RuleShell]; action != cases.HoldService && action != cases.KillChild {
		return
	}
	var units []string
	for unit := range siteUnits(p) {
		units = append(units, unit)
	}
	sort.Strings(units)
	written := false
	for _, unit := range units {
		d, ok, err := egress.ProfileFor(p, unit)
		if err == nil && !ok {
			continue
		}
		if err == nil {
			target := filepath.Join(a.env.root(), filepath.FromSlash(d.Path()))
			if have, rerr := os.ReadFile(target); rerr == nil && string(have) == d.Text() {
				continue
			}
			err = d.Install(a.env.root())
		}
		if err != nil {
			a.logf("unit %s: permission profile not written in advance: %v", unit, err)
			a.needsHelp("profile-failed:"+strconv.FormatUint(p.Sequence, 10)+":"+unit, RuleShell, unit,
				"The pack gives this unit a shell-deny profile and arms an action for the shell rule, but the profile could not be written in advance. The armed action still runs after the feed reports a shell.", now)
			continue
		}
		written = true
		a.logf("unit %s: permission profile %s written in advance; it is in force from the unit's next start", unit, d.Profile)
	}
	if written {
		if err := a.run(ctx, []attach.Command{egress.ReloadCommand()}); err != nil {
			a.logf("permission profiles not loaded by systemd: %v", err)
		}
	}
}

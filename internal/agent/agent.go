package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/build"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
	"web-edge-agent/internal/codefix"
	"web-edge-agent/internal/dbaudit"
	"web-edge-agent/internal/egress"
	"web-edge-agent/internal/eventlog"
	"web-edge-agent/internal/execfeed"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/telegram"
	"web-edge-agent/telemetry/batch"
)

// Env is the host as the agent sees it. Tests replace every part of it.
type Env struct {
	GOOS string
	Now  func() time.Time
	// Runner runs a command that changes the host: separate arguments, no
	// shell.
	Runner attach.Runner
	// Output runs a command that only reads the host and returns what it
	// printed.
	Output func(ctx context.Context, argv []string) (string, error)
	Log    io.Writer
	// Unblock lifts one reject_auth at the front door of site. It is nil
	// when the platform has no channel for it; the button is then not
	// offered. On a real host it is the front door's operator entry.
	Unblock func(ctx context.Context, site Site, source string) error
	// Refuse starts (on) or ends the front door's part of a block_ip for
	// one source at the front door of site, through the same entry. Nil
	// means the firewall rule is the whole block.
	Refuse func(ctx context.Context, site Site, source string, on bool) error
	// EdgeFix hands one edge-fix request (deny-path, strip-header,
	// add-header or the removal of one) to the front door of site through
	// the same entry. Nil means posture plans for the front door are not
	// applied on this platform.
	EdgeFix func(ctx context.Context, site Site, verb operator.Verb, kind, arg, value string) error
	// MissPath asks the front door of site, through the same entry, to
	// record the shapes of what it forwarded to a path in the minutes
	// before as proven misses of a rule family (SPEC.md section 6.11). Nil
	// means no proven miss is recorded on this platform.
	MissPath func(ctx context.Context, site Site, family, template string) error
	// WriteAs replaces the content of a site file as the account that owns
	// it, never as root (SPEC.md section 11.1). Nil means code fixes are
	// not written on this platform. The file is reached through root, the
	// site root it is under, never by its whole name.
	WriteAs func(ctx context.Context, root, path string, uid, gid int, data []byte) error
	// CheckAs runs a syntax checker (argv) as the account uid:gid, never as
	// root, within a time limit. Nil means the check runs through Runner
	// (Windows, where the agent holds no other account's credential).
	CheckAs func(ctx context.Context, argv []string, uid, gid int) error
	// LookupUser returns the ids of a local account. Nil means the web
	// account is not known and the checks that need it are left out.
	LookupUser func(name string) (uid uint32, gids []uint32, err error)
	// Getenv reads the environment. Nil means os.Getenv.
	Getenv func(string) string
	// Root is the file-system root systemd drop-ins are written below. Empty
	// means "/".
	Root string
	// Cgroups is the cgroup2 mount the egress load reads the site units'
	// cgroups from (Linux): a unit with none is left out of the table, and
	// the table is loaded again when one appears or is made again. Empty
	// means the cgroups are not read and every unit is loaded.
	Cgroups string
	// PID is the agent's own process id. Zero means os.Getpid.
	PID int
	// Executable is the path of the agent's own program. Empty means
	// os.Executable.
	Executable string
	// Sleep waits between the steps of "agent upgrade". Nil means time.Sleep.
	Sleep func(time.Duration)
	// Background starts a Windows install, or a scan or an install of
	// security updates, off the agent's pass. Nil means its own goroutine;
	// tests run it in place.
	Background func(func())
	// Local is the host's time zone, for the hours of the restart window.
	// Nil means time.Local.
	Local *time.Location
	// Scan starts a pass of the checks that read site and home files off
	// the agent's pass. Nil means its own goroutine; tests run it in place.
	Scan func(func())
	// OpenACL opens a directory for its access list, with the right to
	// write it when write is set. The directory is opened without
	// following a link and the open fails when the path is, or passes
	// through, a junction, a link or a mount point. Nil means the Windows
	// permission profile cannot be applied on this platform.
	OpenACL func(path string, write bool) (ACLHandle, error)
	// Signed checks the signature of an update package file. Nil means
	// update packages are not installed on this platform.
	Signed func(path string) error
	// Watchdog is called after each pass of the agent loop. On Linux it
	// sends WATCHDOG=1 to the sd_notify socket. Nil means no watchdog.
	Watchdog func()
	// Rand is the source of the times telemetry is sent at and of the ids
	// of its takes. Nil means crypto/rand.
	Rand io.Reader

	// boot is what Windows answered for the boot the agent runs in
	// (winBootID). It is read from the agent's own goroutine only.
	boot string
}

func (e *Env) root() string {
	if e.Root != "" {
		return e.Root
	}
	return "/"
}

func (e *Env) pid() int {
	if e.PID != 0 {
		return e.PID
	}
	return os.Getpid()
}

func (e *Env) getenv(name string) string {
	if e.Getenv != nil {
		return e.Getenv(name)
	}
	return os.Getenv(name)
}

// commandTime bounds one command the agent starts. longCommandTime bounds a
// command of a Windows install, which runs off the agent's pass.
const (
	commandTime     = 5 * time.Minute
	longCommandTime = 2 * time.Hour
)

type longKey struct{}

// longCommands marks ctx as that of a Windows install.
func longCommands(ctx context.Context) context.Context {
	return context.WithValue(ctx, longKey{}, true)
}

func bound(ctx context.Context, usual time.Duration) time.Duration {
	if ctx.Value(longKey{}) != nil {
		return longCommandTime
	}
	return usual
}

type timedRunner struct{ next attach.Runner }

func (t timedRunner) Run(ctx context.Context, c attach.Command) error {
	ctx, cancel := context.WithTimeout(ctx, bound(ctx, commandTime))
	defer cancel()
	return t.next.Run(ctx, c)
}

// HostEnv returns the real host.
func HostEnv() *Env {
	return &Env{
		GOOS:   runtime.GOOS,
		Now:    time.Now,
		Runner: timedRunner{attach.Exec{}},
		Output: func(ctx context.Context, argv []string) (string, error) {
			if len(argv) == 0 {
				return "", errors.New("empty command")
			}
			ctx, cancel := context.WithTimeout(ctx, bound(ctx, time.Minute))
			defer cancel()
			out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).Output()
			return string(out), err
		},
		OpenACL:    hostOpenACL,
		Signed:     hostSigned,
		Log:        os.Stderr,
		Unblock:    hostUnblock,
		Refuse:     hostRefuse,
		EdgeFix:    hostEdgeFix,
		MissPath:   hostMissPath,
		WriteAs:    hostWriteAs,
		CheckAs:    hostCheckAs,
		LookupUser: hostLookupUser,
		Cgroups:    "/" + egress.CgroupRoot,
	}
}

// Agent is the state of "agent run". It is driven from one goroutine.
type Agent struct {
	// events is the event file, opened at the first line (eventlog.go).
	events *eventlog.Log

	dir string
	cfg *Config
	env *Env
	// settingsBad is true while settings.json cannot be read or holds an
	// entry that is ignored, so the log says so once.
	settingsBad bool

	book   *cases.Book
	extras map[uint64]*extra
	st     *savedState
	host   HostRecord
	dirty  bool
	// counted is true when only counters changed since the last save: the
	// count of a case, a queue position, the dropped hits. Such a change is
	// written at most every countersEvery, with the next change of a case,
	// or at Close.
	counted  bool
	lastSave time.Time
	// saves and savedBytes count the writes of the cases file and the size
	// of the last one.
	saves      int
	savedBytes int
	// retention is how long a finished case is kept, hitCap the number of
	// cases at which hits open no new case.
	retention time.Duration
	hitCap    int
	// armedRules holds the rules the pack of armedFor arms an action for.
	armedFor   *pack.Store
	armedRules map[string]bool

	store     *pack.Store
	packStamp string
	door      *frontdoor.Config
	// doorErr is why the front door cannot load the pack in force
	// (frontdoor.FromPack refuses it). Such a pack is not handed over.
	doorErr error
	// handed is the sequence number of the pack handed to the front door
	// and not yet confirmed by its pack-in-force record, and handedAt when.
	handed   uint64
	handedAt time.Time

	schedule *checks.Schedule
	// scan is the pass of the file checks that is running, if one is.
	// scanAccepted says the next one reads a baseline the operator
	// recorded again. cursors holds where each file check stopped, and
	// checkErrs the checks that could not run, by where they ran.
	scan         *scanJob
	scanAccepted bool
	cursors      map[string]*checks.Cursor
	checkErrs    map[string][]string
	watchers     []*dbaudit.Watcher
	// runs holds, per unit, the passes in a row that had a forbidden
	// statement, and auditAt the time of the audit pass before this one.
	runs     map[string]*statementRun
	auditAt  time.Time
	baseline *baseline
	// rulesPlaced is true once the rules update in force was handed to the
	// front doors after this start.
	rulesPlaced bool
	// autoRulesPlaced is the same for the automated rules update, and
	// autoRules what the front doors last said of its patterns
	// (rulesauto.go).
	autoRulesPlaced bool
	// autoRulesGone is true while this host has no automated update that
	// verifies with its automation key.
	autoRulesGone   bool
	autoRules       *AutoRulesStatus
	autoKeyStamp    string
	autoUpdateStamp string
	autoTendOK      bool
	ruleKeyCache    map[string]cachedRuleKeys
	settingsStamp   string
	settingsChecked bool
	// routes remembers, per site and request path, the file that declares
	// the route, or "" for none. Memory only.
	routes map[string]string
	// baselineStamp is the size and time of baseline.json when it was
	// last read or written; another stamp means "agent baseline -accept".
	baselineStamp string
	lastPass      time.Time
	retryCopy     time.Time
	// seconds holds, per unit, when its last second signal (a new file or a
	// forbidden connection) was seen. It is rebuilt from the feed.
	seconds map[string]time.Time
	// holds are, per unit, the shells that wait for a second signal before
	// the unit is held (the "hold-second-signal" threshold).
	holds map[string]Signal
	// suspects are, per site, the pages that were sent a command pattern
	// (pagehold.go).
	suspects map[string][]suspectPage
	// expected counts the program starts the pack names for a unit
	// ("shells:<unit>"), for the log.
	expected map[string]*expectedCount
	feed     feedReader
	// audit is the Linux exec feed reader, built on its first pass.
	audit *execfeed.Audit
	// sysmon is the Windows exec feed reader, built on its first pass.
	sysmon *winFeed
	// badAudit holds the keys of the database audit entries of the pack in
	// force that cannot be used.
	badAudit map[string]bool

	link  io.Writer
	linkN uint64
	// sending is true once the connected notifier said it has a bot token.
	sending  bool
	out      *outbox
	outDirty bool
	// Dropped counts messages from the notifier that were not accepted.
	Dropped int
	// handled holds the ids of the last taps that were handled, oldest
	// first. The notifier sends a tap again until it hears "tapped"; an id
	// in this list is answered again and not applied again.
	handled []uint64

	// What the heartbeat reports (heartbeat.go). integrity is the result of
	// the last check of the agent's own state and drift names what differed.
	integrity string
	drift     []string
	// recordSeen is how the integrity record looked (size and time) when the
	// last check read or wrote it. A record that changed since, after
	// "integrity -accept" or an upgrade script, is checked again on the next
	// tick instead of at the next scheduled pass.
	recordSeen string
	// attachDrift, feedDown, rulesDown and auditDown are the findings of the
	// last scheduled pass and the last audit pass.
	attachDrift, feedDown, rulesDown, auditDown bool
	// binaryHash is the SHA-256 of the program this process was started from.
	binaryHash string
	// greeted is true once the connected notifier said hello: nothing is
	// written to it before that.
	greeted  bool
	lastBeat time.Time
	beatLink uint64
	// watchSources buffers attacker IP signals observed since the last
	// heartbeat sent to the notifier, independent of Telegram summaries.
	watchSources map[string]wire.SourceSignal
	watchUrgent  bool
	// egressSeen is the egress table as the host listed it right after the
	// agent loaded it; egressRules are its Windows rule names.
	egressSeen    string
	egressTracked bool
	egressRules   []string
	// egressServices are the Windows services (lowercase) whose egress
	// rule is written and can match.
	egressServices map[string]bool
	// egressSIDWait are the services (lowercase key, name as written)
	// whose rule is written but cannot match yet: no service SID. The
	// slow pass asks again, and the case ends when one is given.
	egressSIDWait map[string]string
	// egressView is what the last egress load saw of the site units'
	// cgroups (Linux); watchCgroups loads again when it changes.
	egressView cgroupView
	// rates holds, per site, what the ring last showed (ringsize.go).
	rates map[string]RingRate
	// installs collects the Windows installs that finished off the pass.
	installs installResults
	// hotfix is the list of installed Windows updates as last read.
	hotfix hotfixes
	// upd collects the scans and installs of security updates that
	// finished off the pass (secupdates.go). updNext is when the next scan
	// is due, updScanning is true while one runs, and updJob is the case
	// whose install or rollback runs.
	upd     updateResults
	updNext time.Time
	// updRelisted is when a set that had moved was last listed again.
	updRelisted time.Time
	updScanning bool
	updJob      uint64
	// cve is what cvematch.go keeps in memory.
	cve cveMemory
	// What misses.go keeps in memory: the store of the last days' records
	// (read at its first use), how each front door's file looked when it
	// was last read, the level each front door was told or could not be
	// told, and when the front doors of a unit were last asked for the
	// shapes of what passed.
	misses          *missStore
	pubNames        *batch.Published
	pubKey          string
	missSeen        map[string]string
	wrongWaits      bool
	telemetryTold   map[string]int
	telemetryFailed map[string]int
	provenAt        map[string]time.Time
	// What sending.go keeps in memory: the schedule and the spool (read at
	// their first use), the id of the message the notifier has and when it
	// was handed over, and whether the log already said the key file
	// cannot be used.
	send         *sendingState
	sendFlight   uint64
	sendFlightAt time.Time
	sendKeyBad   bool
	// sendLinked says the notifier was connected at the last pass over
	// sending, and noticeBad that the case of the notice was not opened.
	sendLinked bool
	noticeBad  bool
	// said holds what logOnce wrote and has not been taken back, and
	// autoLeft the front doors whose automated update or key could not be
	// taken away, after they were told to read again.
	said     map[string]bool
	autoLeft map[string]bool
}

// Open loads the agent's directory: the cases, the host record and the pack
// in force. Nothing on the host is changed.
func Open(dir string, cfg *Config, env *Env) (*Agent, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	a := &Agent{dir: dir, cfg: cfg, env: env, integrity: wire.IntegrityUnknown, rates: map[string]RingRate{}}
	if exe := env.executable(); exe != "" {
		// Hashed once, at start: it names the program that is running.
		a.binaryHash, _ = build.HashFile(exe)
	}
	// A state file that cannot be read is moved aside and the agent starts
	// without it: an agent that does not start protects nothing, and the
	// service manager would only start it again on the same file. Each such
	// file opens one needs_help case that names it. A file with a higher
	// schema number is not damaged; it is refused by name.
	now := env.Now()
	var lost []lostState
	moveAside := func(name string, err error) (bool, error) {
		var bad *unreadableError
		if !errors.As(err, &bad) {
			return false, err
		}
		path := filepath.Join(dir, name)
		top := highestID(path)
		aside, merr := setAside(path, now)
		if merr != nil {
			return false, fmt.Errorf("%v; it could not be moved aside: %w", err, merr)
		}
		lost = append(lost, lostState{name: name, aside: filepath.Base(aside), why: err, top: top})
		return true, nil
	}
	var err error
	casesPath := filepath.Join(dir, FileCases)
	if a.book, a.extras, a.st, err = loadCases(casesPath); err != nil {
		if _, err = moveAside(FileCases, err); err != nil {
			return nil, err
		}
		if a.book, a.extras, a.st, err = loadCases(casesPath); err != nil {
			return nil, err
		}
		// No id the lost file shows is handed out again.
		a.st.Next = lost[len(lost)-1].top
		a.book.SetNext(a.st.Next)
	}
	a.retention, a.hitCap = caseRetention, maxHitCases
	a.book.SetLimit(maxHitCases + caseReserve)
	if _, err := readJSON(filepath.Join(dir, FileHost), &a.host); err != nil {
		if _, err = moveAside(FileHost, err); err != nil {
			return nil, err
		}
		a.host = HostRecord{}
	}
	if err := checkSchema(filepath.Join(dir, FileHost), a.host.Schema); err != nil {
		return nil, err
	}
	if a.host.Host != "" && a.host.Host != cfg.Host {
		return nil, fmt.Errorf("%s is the record of host %q, the configuration names %q", FileHost, a.host.Host, cfg.Host)
	}
	a.host.Host, a.host.OS = cfg.Host, env.GOOS
	if a.host.State == "" {
		a.host.State = HostOK
	}
	outPath := filepath.Join(dir, FileOutbox)
	if a.out, err = loadOutbox(outPath); err != nil {
		if _, err = moveAside(FileOutbox, err); err != nil {
			return nil, err
		}
		if a.out, err = loadOutbox(outPath); err != nil {
			return nil, err
		}
		a.out.Next = lost[len(lost)-1].top
		a.outDirty = true
		a.retell()
	}
	if a.out.skipped > 0 {
		a.logf("%s: %d entries of a kind this program does not know were left out", FileOutbox, a.out.skipped)
		a.outDirty = true
		a.retell()
	}
	if err := a.loadPack(); err != nil {
		return nil, err
	}
	for _, l := range lost {
		a.logf("%s was unreadable (%v); it was moved aside as %s and the agent started without it", l.name, l.why, l.aside)
		a.needsHelp("state-unreadable:"+l.aside, RuleStateFile, "", l.reason(), now)
	}
	a.dirty = true
	return a, nil
}

// RuleStateFile is the needs_help case of a state file the agent could not
// read at start and moved aside.
const RuleStateFile = "agent_state_unreadable"

// lostState is one state file moved aside at start.
type lostState struct {
	name, aside string
	why         error
	// top is the highest id the file still showed.
	top uint64
}

// reason is the text of the case: fixed words and the two file names, none
// of the file's content.
func (l lostState) reason() string {
	what := map[string]string{
		FileCases:  "The agent started with no cases, and reads each hit queue again from its start. An action an earlier case put in force (a held unit, a blocked source, a quarantined file, an applied fix) is still in force and no case names it now",
		FileHost:   "The agent started with a new host record; the pack is handed to the front door again",
		FileOutbox: "The agent started with an empty notice queue; cases that wait for the operator are told again",
	}[l.name]
	return fmt.Sprintf("The agent's state file %s could not be read at start. It was moved aside as %s in the agent's directory. %s.", l.name, l.aside, what)
}

// retell has the cases that wait for someone told again, after the notice
// queue that may have held their notices was lost.
func (a *Agent) retell() {
	for _, c := range a.book.List() {
		switch c.State {
		case cases.Resolved, cases.Contained, cases.Watching:
			continue
		}
		if x := a.extras[c.ID]; x != nil && x.Sent != "" {
			x.Sent = ""
			a.dirty = true
		}
	}
}

// logOnce writes a line about a condition that lasts, once: not again on
// every pass that finds it the same. unsay takes it back when the condition
// ended, so the next time is written again.
func (a *Agent) logOnce(what, format string, args ...any) {
	if a.said[what] {
		return
	}
	if a.said == nil {
		a.said = map[string]bool{}
	}
	a.said[what] = true
	a.logf(format, args...)
}

func (a *Agent) unsay(what string) { delete(a.said, what) }

func (a *Agent) logf(format string, args ...any) {
	if a.env.Log != nil {
		fmt.Fprintf(a.env.Log, "agent: "+format+"\n", args...)
	}
}

func (a *Agent) extra(id uint64) *extra {
	x := a.extras[id]
	if x == nil {
		x = &extra{}
		a.extras[id] = x
	}
	a.dirty = true
	return x
}

// site returns the configured site of that name.
func (a *Agent) site(name string) (Site, bool) {
	for _, s := range a.cfg.Sites {
		if s.Name == name {
			return s, true
		}
	}
	return Site{}, false
}

// Book returns the case book.
func (a *Agent) Book() *cases.Book { return a.book }

// Host returns a copy of the host record.
func (a *Agent) Host() HostRecord { return a.host }

// Save writes the notice queue, the cases file and the host record. A file
// with nothing new to hold is not written.
func (a *Agent) Save() error { return a.save(a.env.Now(), true) }

// save is Save at a given time. Unless counters is set, a change of counters
// alone is written only when the last save is countersEvery old: a stream of
// repeated hits does not rewrite the cases file on every pass.
func (a *Agent) save(now time.Time, counters bool) error {
	if err := a.saveOutbox(); err != nil {
		return err
	}
	if a.counted && !a.dirty && !counters && !now.Before(a.lastSave) && now.Sub(a.lastSave) < countersEvery {
		return nil
	}
	if !a.dirty && !a.counted {
		return nil
	}
	a.st = snapshot(a.book, a.extras, a.st)
	n, err := writeCases(filepath.Join(a.dir, FileCases), a.st)
	if err != nil {
		return err
	}
	a.host.UpdatedAt = a.env.Now().UTC()
	if err := writeJSON(filepath.Join(a.dir, FileHost), &a.host); err != nil {
		return err
	}
	a.dirty, a.counted, a.lastSave = false, false, now
	a.saves++
	a.savedBytes = n
	return nil
}

// Close saves the agent's state.
func (a *Agent) Close() error {
	a.events.Close()
	a.events = nil
	return a.Save()
}

var ruleRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

const (
	defaultDuplicateWindow = 60 * time.Second
	defaultRejectAuthFor   = time.Hour
	// caseRetention is how long a finished case is kept after its last
	// step or its last hit (SPEC.md section 16).
	caseRetention = 7 * 24 * time.Hour
	// maxHitCases is the number of cases in the book at which a hit that has
	// no case yet is counted and not filed. caseReserve is the room above
	// it that hits cannot take: cases of the exec feed, the checks and the
	// agent's own conditions still open there.
	maxHitCases = 8192
	caseReserve = 2048
	// countersEvery is how often a change of counters alone is written.
	countersEvery = 30 * time.Second
)

// RuleCaseLimit is the needs_help case that says the book is at its limit.
const RuleCaseLimit = "case_limit_reached"

func hitKey(site, rule string, action cases.Action, source string) string {
	return site + "|" + rule + "|" + string(action) + "|" + source
}

// droppable reports whether a finished case may leave the book: nothing of
// it is in force on the host, nothing of it is still watched, and the
// operator was told of it.
func (a *Agent) droppable(c cases.Case) bool {
	if !cases.Finished(c) {
		return false
	}
	x := a.extras[c.ID]
	if x == nil {
		return true
	}
	if x.Fix != nil && x.Fix.Stage == fixApplied {
		return false // the rollback window still watches it
	}
	if c.State == cases.Contained && (x.Contain != nil || x.Fix != nil || x.Posture != "" || x.Sent == "") {
		return false
	}
	return true
}

// forget drops one finished case and what the agent keeps beside it.
func (a *Agent) forget(c cases.Case) {
	if err := a.book.Forget(c.ID); err != nil {
		a.logf("case %d not dropped: %v", c.ID, err)
		return
	}
	if x := a.extras[c.ID]; x != nil {
		key := hitKey(x.Site, c.Rule, c.Action, x.Source)
		if w, ok := a.st.Windows[key]; ok && w.CaseID == c.ID {
			delete(a.st.Windows, key)
		}
		if w, ok := a.st.Windows[x.Fold]; ok && x.Fold != "" && w.CaseID == c.ID {
			delete(a.st.Windows, x.Fold)
		}
	}
	delete(a.extras, c.ID)
	a.dirty = true
}

// retain keeps the case book inside its bounds (SPEC.md section 15). A
// finished case (resolved, or the contained record of a refused request)
// leaves once its last step and its last hit are the retention time old.
// When the book is at the hit limit all the same, the oldest resolved cases
// that stand for no keyed condition leave early. A case that waits for the operator, a release, an install or
// a condition never leaves here.
func (a *Agent) retain(now time.Time) {
	var resolved []cases.Case
	for _, c := range a.book.List() {
		if !a.droppable(c) {
			continue
		}
		last := c.UpdatedAt
		if x := a.extras[c.ID]; x != nil && x.LastAt.After(last) {
			last = x.LastAt
		}
		switch {
		case now.Sub(last) >= a.retention:
			a.forget(c)
		case c.State == cases.Resolved && c.Key == "":
			// A keyed case is the memory of a condition that opens one
			// case; it leaves only by age.
			resolved = append(resolved, c)
		}
	}
	if a.book.Len() >= a.hitCap {
		sort.Slice(resolved, func(i, j int) bool {
			if !resolved[i].UpdatedAt.Equal(resolved[j].UpdatedAt) {
				return resolved[i].UpdatedAt.Before(resolved[j].UpdatedAt)
			}
			return resolved[i].ID < resolved[j].ID
		})
		for _, c := range resolved {
			if a.book.Len() <= a.lowWater() {
				break
			}
			a.forget(c)
		}
	}
	a.caseLimit(now)
}

// lowWater is the number of cases at which the limit case ends.
func (a *Agent) lowWater() int { return a.hitCap - a.hitCap/8 }

// caseLimit opens the one needs_help case that says the book is at the hit
// limit, and ends it when the book is back under the low-water mark.
func (a *Agent) caseLimit(now time.Time) {
	key := a.condKey(RuleCaseLimit)
	switch n := a.book.Len(); {
	case n >= a.hitCap:
		if _, ok := a.book.ByKey(key); ok {
			return
		}
		c, _, err := a.book.OpenOnce(cases.Spec{Key: key, Rule: RuleCaseLimit, Action: cases.AlertOnly, State: cases.NeedsHelp,
			Reason: fmt.Sprintf("The case book holds its limit of %d cases. A hit from a source and rule that have no case yet is counted in \"agent status\" and not filed until cases are acknowledged or age out. The front door still refuses what its rules refuse.", a.hitCap)}, now)
		if err != nil {
			a.logf("case limit case not opened: %v", err)
			return
		}
		a.extra(c.ID)
		a.logf("the case book is at its limit of %d cases: new hits are counted, not filed", a.hitCap)
	case n <= a.lowWater():
		if _, ok := a.book.ByKey(key); ok {
			a.settle(RuleCaseLimit, nil, now)
		}
	}
}

func (a *Agent) duplicateWindow() time.Duration {
	if a.door != nil && a.door.DuplicateWindow > 0 {
		return a.door.DuplicateWindow
	}
	return defaultDuplicateWindow
}

// PollHits reads every site's hit queue from where the last pass stopped and
// files each hit in the case book.
func (a *Agent) PollHits(now time.Time) {
	for _, site := range a.cfg.Sites {
		q, err := openShared(site.HitQueue, 1<<30)
		if err != nil {
			continue // the front door has not written it yet
		}
		recs, next, lost, err := readQueue(q.f, q.size, a.st.Cursors[site.HitQueue], maxHitsPerPoll)
		q.Close()
		if err != nil {
			continue
		}
		if lost > 0 {
			a.logf("site %s: %d hits were overwritten before they were read", site.Name, lost)
		}
		for i := range recs {
			a.fileHit(site, &recs[i])
		}
		if next != a.st.Cursors[site.HitQueue] {
			// A position alone is a counter: read again after a crash, the
			// same hits raise the counts of the same cases.
			a.st.Cursors[site.HitQueue] = next
			a.counted = true
		}
	}
	// A window lives as long as its case can take hits.
	for key, w := range a.st.Windows {
		if c, ok := a.book.Get(w.CaseID); !ok || c.State == cases.Resolved {
			delete(a.st.Windows, key)
			a.dirty = true
		}
	}
}

// ruleArmed reports whether the pack in force arms an action for the rule. A
// signal for a rule with nothing armed changes nothing, so a hit of such a
// rule does not have the pack opened and its signature checked again. The
// list is read once per pack: a new pack is a new store.
func (a *Agent) ruleArmed(rule string) bool {
	if a.armedRules == nil || a.armedFor != a.store {
		a.armedFor, a.armedRules = a.store, map[string]bool{}
		if a.store != nil {
			if p := a.store.Current(); p != nil {
				for r := range p.Site.Arming {
					a.armedRules[r] = true
				}
			}
		}
	}
	return a.armedRules[rule]
}

// fileHit turns one hit record into a case, or adds it to the case that
// already stands for identical hits and is not resolved (SPEC.md section
// 6.6). The first such hit after the duplicate window has the operator told
// again; no second case opens. The record's rule and action are typed values the front door
// chose. Its path, account and detail are evidence and are not copied.
func (a *Agent) fileHit(site Site, rec *frontdoor.Record) {
	if rec.Flags&frontdoor.FlagHit == 0 || rec.Flags&frontdoor.FlagObserved != 0 {
		// An observed rule did nothing; the front door reports the count
		// in its one daily record.
		return
	}
	if !ruleRE.MatchString(rec.Rule) {
		return
	}
	a.noteSuspect(site, rec)
	a.noteRefused(site, rec)
	// A source is dropped at the firewall only when the pack arms block_ip
	// for this rule and the trust table lets this source of signal trigger
	// it (SPEC.md section 5). The hit is filed as its own case either way.
	reason := "The front door reported this rule for the site."
	if rec.Source.IsValid() && a.ruleArmed(rec.Rule) {
		s := Signal{Kind: SignalSource, From: cases.SourceFrontDoor, Rule: rec.Rule,
			Site: site.Name, Addr: rec.Source, At: rec.Time}
		if a.blockNotRun(s) {
			reason += " The pack arms block_ip for this rule, but a front-door hit may not trigger it (SPEC.md section 5): the source was not blocked."
		}
		a.Signal(context.Background(), s, rec.Time)
	}
	action := cases.Action(rec.Action)
	if !cases.Usable(action) || !cases.MayTrigger(cases.SourceFrontDoor, action) && !cases.MayTrigger(cases.SourcePackPattern, action) {
		action = cases.AlertOnly
	}
	source := ""
	if rec.Source.IsValid() {
		source = rec.Source.String()
	}
	count := uint64(max(rec.Count, 1))
	if rec.Source.IsValid() && (action == cases.Reject || action == cases.RejectAuth) {
		a.noteWatchSource(rec.Source, rec.Rule, count, false)
	}
	key := hitKey(site.Name, rec.Rule, action, source)
	if w, ok := a.st.Windows[key]; ok {
		if c, found := a.book.Get(w.CaseID); found && c.State != cases.Resolved {
			x := a.extras[c.ID]
			if x == nil {
				x = &extra{}
				a.extras[c.ID] = x
			}
			x.Count += count
			if rec.Time.After(x.LastAt) {
				x.LastAt = rec.Time
			}
			if rec.Time.Before(w.Until) {
				a.counted = true
				return
			}
			// The window passed: the operator hears of the case again, as
			// of a new one, and the page is looked at again.
			a.st.Windows[key] = window{CaseID: c.ID, Until: rec.Time.Add(a.duplicateWindow())}
			x.Sent, a.dirty = "", true
			if action == cases.Reject {
				if want, fixable := codefix.FixFor(rec.Rule); fixable {
					if at, path, ok := a.pageFor(site, rec.Path); ok {
						a.fixCandidate(at, path, rec.Rule, at.Name, "", want, rec.Time)
					}
				}
			}
			return
		}
	}
	if a.book.Len() >= a.hitCap {
		a.st.DroppedHits += count
		a.counted = true
		a.caseLimit(rec.Time)
		return
	}
	spec := cases.Spec{Rule: rec.Rule, Unit: site.Name, Action: action, State: cases.Open,
		Reason: reason}
	entry, _ := cases.Lookup(action)
	done := action == cases.Reject || action == cases.RejectAuth
	switch {
	case done:
		// The front door already refused the request or the source.
		spec.State = cases.Containing
	case entry.Acts:
		spec.State = cases.NeedsHelp
		spec.Reason = "The front door reported a rule whose action this agent build does not carry out. Nothing was changed on the host."
	}
	c, err := a.book.Open(spec, rec.Time)
	if err == nil && done {
		_, err = a.book.Move(c.ID, cases.Contained, cases.CauseActionSucceeded, rec.Time)
	}
	if err != nil {
		a.logf("hit not filed: %v", err)
		return
	}
	x := a.extra(c.ID)
	x.Site, x.Source, x.Count, x.LastAt = site.Name, source, count, rec.Time
	if action == cases.Reject {
		// The place of the refused value, and the name its shape is kept
		// under when the front door kept one (misses.go). The detail is
		// copied only when it is one of the places a pattern has.
		if where, id := frontdoor.RefusedRef(rec.Detail); slices.Contains(refusedPlaces, where) {
			x.RefusedWhere, x.Refused = where, id
		}
	}
	a.st.Windows[key] = window{CaseID: c.ID, Until: rec.Time.Add(a.duplicateWindow())}
	// The page a signed pattern matched is a candidate for a code fix. The
	// request path only selects one of the site's own files: the file is
	// sent only when its hash is the baseline's or an approved deploy's,
	// and only for a rule whose family names a mistake a fix answers.
	if want, fixable := codefix.FixFor(rec.Rule); fixable && action == cases.Reject {
		if at, path, ok := a.pageFor(site, rec.Path); ok {
			a.fixCandidate(at, path, rec.Rule, at.Name, "", want, rec.Time)
		}
	}
}

// endTimed resolves contained cases whose timed action ran out on its own
// clock (SPEC.md section 15).
func (a *Agent) endTimed(now time.Time) {
	for _, c := range a.book.List() {
		entry, _ := cases.Lookup(c.Action)
		if c.State != cases.Contained || !entry.Timed {
			continue
		}
		length := entry.Duration
		if c.Action == cases.RejectAuth {
			length = defaultRejectAuthFor
			if a.door != nil && a.door.RejectAuthFor > 0 {
				length = a.door.RejectAuthFor
			}
		}
		if length > 0 && !now.Before(c.UpdatedAt.Add(length)) {
			if _, err := a.book.Move(c.ID, cases.Resolved, cases.CauseTimedActionEnded, now); err == nil {
				a.dirty = true
			}
		}
	}
}

// pending returns the buttons a case offers now: its exact pending action.
// A tap is applied only when its button id is in this list.
func (a *Agent) pending(c cases.Case) []telegram.Kind {
	return a.pendingWith(c, a.telemetry() != frontdoor.TelemetryOff)
}

func (a *Agent) pendingWith(c cases.Case, telemetryOn bool) []telegram.Kind {
	x := a.extras[c.ID]
	if x == nil {
		x = &extra{}
	}
	// A posture plan or a code fix the case holds decides its buttons.
	if offer, ok := a.pendingFix(c, x); ok {
		return offer
	}
	switch c.State {
	case cases.Open:
		return []telegram.Kind{telegram.Acknowledge}
	case cases.Contained:
		if c.Action == cases.RejectAuth && a.env.Unblock != nil && x.Source != "" {
			return []telegram.Kind{telegram.RemoveRejectAuth, telegram.Acknowledge}
		}
		// An action the agent ran by itself offers its undo.
		switch k := x.Contain; {
		case k == nil:
		case c.Action == cases.BlockIP && !k.Removed:
			return []telegram.Kind{telegram.RemoveBlockIP, telegram.Acknowledge}
		case c.Action == cases.Quarantine && k.Stored != "" && !k.Restored:
			return []telegram.Kind{telegram.RestoreFile, telegram.Acknowledge}
		}
		// A refused request whose shape the host kept can be marked as
		// refused wrongly, once.
		if _, ok := a.refusedRecordWith(c, x, telemetryOn); ok {
			return []telegram.Kind{telegram.RefusedWrongly, telegram.Acknowledge}
		}
		return []telegram.Kind{telegram.Acknowledge}
	case cases.Held:
		return []telegram.Kind{telegram.ReleaseHold}
	case cases.NeedsHelp:
		switch {
		case c.Rule == RuleBypassed && x.Held:
			return []telegram.Kind{telegram.ReturnHost}
		case c.Rule == pack.RuleNewKey && x.Item != "":
			return []telegram.Kind{telegram.AcceptSigningKey, telegram.RetireSigningKey}
		}
		return []telegram.Kind{telegram.Acknowledge}
	case cases.Patching:
		if x.Updates != nil {
			return a.pendingUpdates(x)
		}
		switch {
		case !x.Installed && x.Item != "" && (x.Running || x.Reboot):
			return nil
		case !x.Installed && x.Item != "":
			if x.AutoInstalled {
				return nil
			}
			return []telegram.Kind{telegram.ApproveInstall}
		case x.Installed && x.Restart != "":
			return []telegram.Kind{telegram.ApproveRestart}
		case x.Installed && x.PrevVersion != "":
			return []telegram.Kind{telegram.UndoInstall, telegram.Acknowledge}
		}
	}
	return nil
}

// SetLink makes w the notifier connection notices are written to. Nil means
// the notifier is not connected. Nothing is written until the notifier's
// hello says it is sending; what it has not acknowledged is written again.
func (a *Agent) SetLink(w io.Writer) {
	a.link = w
	a.linkN++
	a.sending, a.greeted = false, false
}

// resendAfter is how old a notice with buttons must be before a new notifier
// connection is sent it again. A notifier that restarted has forgotten the
// buttons it issued.
const resendAfter = 5 * time.Minute

// Flush queues one notice for each case that is new or changed state since
// the operator was last told, closes the digests whose window ended, and
// writes what waits to a notifier that is sending. Nothing leaves the queue
// here: a message stays on disk until the notifier acknowledges it.
func (a *Agent) Flush(now time.Time) {
	a.flushDigests(now)
	a.enqueue(now)
	a.flushSummary(now)
	a.bound()
	a.transmit()
	a.sendDrafts(now)
}

// HandleLine takes one line the notifier sent: a tap, the acknowledgement of
// a delivered message, the notifier's hello, or the answer to a draft, a
// probe, an advise or a cvelookup request the agent asked for. Anything else is dropped. A tap that carries an
// id is answered with "tapped" once it was handled, applied or not.
func (a *Agent) HandleLine(ctx context.Context, line []byte, now time.Time) {
	m, err := wire.DecodeFromNotifier(line)
	if err != nil {
		a.Dropped++
		return
	}
	var tap wire.Tap
	switch m := m.(type) {
	case wire.Hello:
		a.hello(m, now)
		return
	case wire.Ack:
		a.ack(m.ID, now)
		return
	case wire.Drafted:
		a.handleDrafted(ctx, m, now)
		return
	case wire.Advised:
		a.handleAdvised(ctx, m, now)
		return
	case wire.CVELooked:
		a.handleCVELooked(ctx, m, now)
		return
	case wire.RulesGot:
		a.handleRulesGot(ctx, m, now)
		return
	case wire.TelemetryResult:
		a.handleTelemetrySent(m, now)
		return
	case wire.Probed:
		if a.handleUpdateProbed(ctx, m, now) || a.handleInstallProbed(ctx, m, now) {
			return
		}
		a.handleProbed(ctx, m, now)
		return
	case wire.Tap:
		tap = m
	}
	for _, id := range a.handled {
		if tap.ID != 0 && id == tap.ID {
			// The answer to this tap was lost; the tap itself was not.
			a.tapped(tap)
			return
		}
	}
	if err := a.HandleTap(ctx, tap, now); err != nil {
		a.Dropped++
		a.logf("tap for case %d not applied: %v", tap.CaseID, err)
	}
	if tap.ID != 0 {
		if a.handled = append(a.handled, tap.ID); len(a.handled) > handledTaps {
			a.handled = a.handled[1:]
		}
		a.tapped(tap)
	}
}

// handledTaps is how many tap ids are remembered.
const handledTaps = 64

// tapped tells the notifier that a tap reached the agent and was handled, so
// the notifier stops sending it again and ends the reminders of the case.
func (a *Agent) tapped(tap wire.Tap) {
	if a.link == nil {
		return
	}
	line, err := wire.EncodeTapped(tap.ID, tap.CaseID)
	if err != nil {
		return
	}
	if _, err := a.link.Write(line); err != nil {
		a.logf("the notifier went away: %v", err)
		a.link, a.sending = nil, false
	}
}

// ErrNotPending is returned for a tap whose button is not the pending action
// of its case.
var ErrNotPending = errors.New("the button is not the pending action of that case")

// HandleTap applies a tap the notifier verified. The agent checks the button
// id against the pending action of the case again before it acts, and acts
// only on what the case already names: the tap carries no item, no unit and
// no command.
func (a *Agent) HandleTap(ctx context.Context, tap wire.Tap, now time.Time) error {
	c, ok := a.book.Get(tap.CaseID)
	if !ok {
		return cases.ErrUnknownCase
	}
	kind := telegram.Kind(tap.Button)
	offered := false
	for _, k := range a.pending(c) {
		offered = offered || k == kind
	}
	if !offered {
		return ErrNotPending
	}
	x := a.extra(c.ID)
	var err error
	switch kind {
	case telegram.Acknowledge:
		_, err = telegram.Apply(a.book, telegram.Decision{
			Pending: telegram.Pending{Host: a.cfg.Host, CaseID: c.ID, Kind: kind}, At: now})
	case telegram.RemoveRejectAuth:
		site, ok := a.site(x.Site)
		if !ok {
			err = fmt.Errorf("site %q of the case is not in the configuration", x.Site)
			break
		}
		if err = a.doorAnswered(site, a.env.Unblock(ctx, site, x.Source)); err == nil {
			_, err = a.book.Move(c.ID, cases.Resolved, cases.CauseOperatorAcknowledged, now)
		}
	case telegram.RemoveBlockIP:
		err = a.unblock(ctx, c, now)
	case telegram.RestoreFile:
		err = a.restore(c, now)
	case telegram.ReleaseHold:
		err = a.release(ctx, c, "", now)
	case telegram.ReturnHost:
		err = a.returnHost(ctx, c, now)
	case telegram.AcceptSigningKey:
		err = a.acceptKey(x.Item, now)
	case telegram.RetireSigningKey:
		err = a.retireKey(x.Item, now)
	case telegram.ApproveInstall:
		err = a.install(ctx, c, now)
	case telegram.ApproveRestart:
		err = a.restart(ctx, c, now)
	case telegram.ApplyPlan:
		err = a.applyPlanTap(ctx, c, now)
	case telegram.UndoPlan:
		err = a.undoPlanTap(ctx, c, now)
	case telegram.ApplyFix:
		err = a.applyFixTap(ctx, c, now)
	case telegram.DiscardFix:
		err = a.discardFix(c, now)
	case telegram.UndoFix:
		err = a.undoFix(ctx, c, now)
	case telegram.QuarantineFile:
		err = a.quarantineRefused(c, now)
	case telegram.UndoInstall:
		err = a.undoInstall(ctx, c, now)
	case telegram.RebootHost:
		err = a.rebootTapped(c, now)
	case telegram.PreapproveReboot:
		err = a.preapproveTapped(c, now)
	case telegram.RefusedWrongly:
		err = a.refusedWrongly(c, now)
	default:
		err = ErrNotPending
	}
	a.dirty = true
	return err
}

// refusedPlaces are the places a pattern refuses a request at.
var refusedPlaces = []string{"method", "host", "path", "query", "body", "header"}

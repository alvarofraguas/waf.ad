// Package execfeed reads the exec feed the shell, new-process and connection
// rules need (SPEC.md sections 6.7 and 9): auditd records on Linux and Sysmon
// events on Windows. It turns them into typed events and classifies them
// against the unit map and the per-product baseline of expected children.
//
// The package only reads. It opens the audit log through io/fs, and it reads
// Sysmon through a runner the agent supplies. It starts no program itself,
// loads no audit rule and installs no feed: AuditRulesText and SysmonConfig
// are text for the installer the operator runs.
//
// Command lines are evidence, never instructions. Argv stays on the host; the
// Signal detail meant for a notice does not carry it.
package execfeed

import (
	"net/netip"
	"time"
)

// Kind is the kind of one event from the feed.
type Kind string

const (
	// KindExec is a process that started a program.
	KindExec Kind = "exec"
	// KindConnect is an outbound connection attempt.
	KindConnect Kind = "connect"
	// KindFile is a file a process created (Sysmon event 11).
	KindFile Kind = "file"
	// KindRead is a file a process opened that a read rule watches.
	KindRead Kind = "read"
)

// Limits on one reader. A reader never holds more than these, whatever the
// log holds.
const (
	// MaxLine is the longest audit line read. A longer line is skipped and
	// counted.
	MaxLine = 16 << 10
	// MaxPollBytes is the most log read in one pass.
	MaxPollBytes = 4 << 20
	// MaxPending is the number of audit events that may wait for their
	// remaining records at one time.
	MaxPending = 256
	// MaxArgs and MaxArgBytes bound the command line kept for one event.
	MaxArgs     = 64
	MaxArgBytes = 8 << 10
	// MaxTracked is the number of processes whose unit is remembered.
	MaxTracked = 4096
	// DefaultPerSecond is the event rate a reader yields when its
	// MaxPerSecond is zero. Events over the rate are delayed to the next
	// pass, not dropped: the cursor stops before them.
	DefaultPerSecond = 200
	// maxBurstSeconds bounds the allowance one pass may build up.
	maxBurstSeconds = 10
	// DefaultBatch is the number of Sysmon events asked for in one query.
	DefaultBatch = 200
)

// Event is one exec, connect or file creation from the feed.
type Event struct {
	Kind Kind
	At   time.Time
	// ID is the audit serial on Linux and the event record id on Windows.
	ID   uint64
	PID  int
	PPID int
	// Exe is the program image.
	Exe string
	// ParentExe is the parent's image, or its short name when only that is
	// known. It is empty when the parent is gone and was never seen.
	ParentExe string
	// Argv is the command line. It stays on the host and is never sent.
	Argv []string
	// ArgvCut is true when Argv was cut at MaxArgs or MaxArgBytes.
	ArgvCut bool
	Cwd     string
	// UID is the numeric user on Linux, -1 when unknown. AUID is the user
	// that logged in to the session the process belongs to, -1 for a process
	// no login started, such as a service. User is the account name on
	// Windows.
	UID  int
	AUID int
	User string
	// OriginalName is the file name the program was built with (Sysmon's
	// OriginalFileName). It does not change when the file is renamed.
	OriginalName string
	// Unit is the systemd unit, the IIS application pool identity
	// ("IIS AppPool\name"), or the Windows service that owns the process. It
	// is empty when the owner is not known.
	Unit string
	// Claim is the unit a Windows process could be placed in only by a file
	// name or a command line that it, or the process that started it,
	// chose. Unit is then empty: a claim names no unit to act on.
	Claim string
	// Dest is the destination of a connect.
	Dest netip.AddrPort
	// Path is the file a KindFile event created, or a KindRead event
	// opened. Failed is true for a read the system refused.
	Path   string
	Failed bool
	// Key is the audit rule key the event was logged under.
	Key string
}

// Report is the result of one pass over the feed.
type Report struct {
	At time.Time
	// Blind is true when the feed could not be read. No rule ran in this
	// pass and the caller must not claim one did.
	Blind  bool
	Events []Event
	// Lines counts complete audit lines, or Sysmon events, read.
	Lines int
	// Malformed counts lines or events that could not be parsed and were
	// skipped. Oversize counts audit lines longer than MaxLine. Incomplete
	// counts audit events that ended without a SYSCALL record.
	Malformed  int
	Oversize   int
	Incomplete int
	// More is true when the pass stopped before the end of the feed.
	More bool
	// Restarted is true when the log was rotated or cleared since the last
	// pass. Lost is true when the unread end of the rotated log could not be
	// found, so events between the two passes may be missing.
	Restarted bool
	Lost      bool
}

// pace is the per-second cap shared by both readers.
type pace struct {
	last time.Time
}

// budget returns how many events this pass may yield.
func (p *pace) budget(now time.Time, perSecond int) int {
	if perSecond <= 0 {
		perSecond = DefaultPerSecond
	}
	secs := 1
	if !p.last.IsZero() {
		d := int(now.Sub(p.last) / time.Second)
		if d > secs {
			secs = d
		}
		if secs > maxBurstSeconds {
			secs = maxBurstSeconds
		}
	}
	p.last = now
	return perSecond * secs
}

// tracker remembers a bounded number of processes. The oldest entry leaves
// first.
type tracker[K comparable] struct {
	m     map[K]tracked
	order []K
}

type tracked struct {
	unit  string
	exe   string
	claim string
}

func (t *tracker[K]) get(k K) (tracked, bool) {
	v, ok := t.m[k]
	return v, ok
}

func (t *tracker[K]) put(k K, v tracked) {
	if t.m == nil {
		t.m = map[K]tracked{}
	}
	if _, ok := t.m[k]; !ok {
		for len(t.order) >= MaxTracked {
			delete(t.m, t.order[0])
			t.order = t.order[1:]
		}
		t.order = append(t.order, k)
	}
	t.m[k] = v
}

func (t *tracker[K]) drop(k K) {
	if _, ok := t.m[k]; !ok {
		return
	}
	delete(t.m, k)
	for i, o := range t.order {
		if o == k {
			t.order = append(t.order[:i], t.order[i+1:]...)
			break
		}
	}
}

// Package checks holds the scheduled checks from SPEC.md section 12 that
// ticket 8 builds: script and page hashes, a secret file under the site, a
// missing exec feed, attachment drift, and a new persistence location.
//
// Every check here only reads. The package imports no process, network or
// file-writing API: it cannot install auditd or Sysmon, repair a redirect
// rule, or delete a persistence item. A check reports findings; the schedule
// files each one as a case, and anything further waits for an armed action or
// an operator button elsewhere.
package checks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"time"

	cases "web-edge-agent/internal/case"
)

// Rule names carried by the cases these checks open.
const (
	RuleScriptHash = "script_hash_changed"
	// RuleScriptUnread is a script or page file the hash check did not read.
	RuleScriptUnread = "script_not_read"
	RuleSecretFile   = "secret_file"
	RuleKeyHeader    = "private_key_header"
	RuleExecFeed     = "exec_feed_missing"
	RuleAttachDrift  = "attachment_drift"
	RulePersistence  = "new_persistence"
)

// Rule groups a finding can stop. A stopped group does not pretend to run.
const (
	GroupShell      = "shell"
	GroupConnection = "connection"
	GroupFrontDoor  = "front_door"
)

// DefaultEvery is how often the schedule runs when no interval is set.
const DefaultEvery = 15 * time.Minute

// Finding is one condition a check found. Reason is fixed text chosen by the
// agent. Path and Detail are evidence: they name a location or a difference
// and never carry file contents.
type Finding struct {
	// Key identifies the condition. The same condition found again does not
	// open a second case.
	Key    string
	Rule   string
	Unit   string
	State  cases.State
	Action cases.Action
	Reason string
	Path   string
	Detail []string
	// Stops lists the rule groups that cannot run while this finding holds.
	Stops []string
}

// Check is one scheduled check.
type Check interface {
	Name() string
	Run() ([]Finding, error)
}

// CheckError is a check that could not run. It is reported, never counted as
// a clean pass.
type CheckError struct {
	Check string
	Err   error
}

// Report is the result of one pass over the checks.
type Report struct {
	At       time.Time
	Findings []Finding
	// Opened holds the cases this pass created. A finding whose key already
	// has a case is in Findings and not here.
	Opened []cases.Case
	// Stopped is the sorted set of rule groups that must not claim to run.
	Stopped []string
	Errors  []CheckError
}

// Runs reports whether a rule group may claim to run after this pass.
func (r Report) Runs(group string) bool {
	for _, g := range r.Stopped {
		if g == group {
			return false
		}
	}
	return true
}

// Schedule runs the checks and files findings in the case book.
type Schedule struct {
	Book   *cases.Book
	Checks []Check
	// Every is the interval between passes. Zero means DefaultEvery.
	Every time.Duration
	// OnReport, when set, receives each pass.
	OnReport func(Report)
}

// RunOnce runs every check once.
func (s *Schedule) RunOnce(now time.Time) Report {
	rep := Report{At: now}
	stopped := map[string]bool{}
	for _, c := range s.Checks {
		found, err := c.Run()
		if err != nil {
			rep.Errors = append(rep.Errors, CheckError{Check: c.Name(), Err: err})
		}
		for _, f := range found {
			rep.Findings = append(rep.Findings, f)
			for _, g := range f.Stops {
				stopped[g] = true
			}
			if s.Book == nil {
				continue
			}
			opened, created, err := s.Book.OpenOnce(cases.Spec{
				Key: f.Key, Rule: f.Rule, Unit: f.Unit,
				Action: f.Action, State: f.State, Reason: f.Reason,
			}, now)
			if err != nil {
				rep.Errors = append(rep.Errors, CheckError{Check: c.Name(), Err: err})
				continue
			}
			if created {
				rep.Opened = append(rep.Opened, opened)
			}
		}
	}
	for g := range stopped {
		rep.Stopped = append(rep.Stopped, g)
	}
	sort.Strings(rep.Stopped)
	return rep
}

// Run runs a pass at once and then one every interval until ctx ends.
func (s *Schedule) Run(ctx context.Context) {
	every := s.Every
	if every <= 0 {
		every = DefaultEvery
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		rep := s.RunOnce(time.Now())
		if s.OnReport != nil {
			s.OnReport(rep)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// key builds a case key from a rule and the parts that identify the
// condition. The parts are hashed so that a file name cannot shape the key.
func key(rule string, parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return rule + ":" + hex.EncodeToString(h.Sum(nil))[:24]
}

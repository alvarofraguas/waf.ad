package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/codefix"
)

// extra is what the agent keeps on the host beside a case. None of it drives
// a transition. Source, Destination and Item are typed values the agent
// chose; they are the only parts that travel in a notice.
type extra struct {
	// Logged is what the event file last said of the case (eventlog.go).
	Logged      string `json:"logged,omitempty"`
	Site        string `json:"site,omitempty"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	// Item is the one thing the case's pending action names: the package or
	// the signing key id.
	Item string `json:"item,omitempty"`
	// Version is the fixed version of the package a patch case names.
	Version string `json:"version,omitempty"`
	// Installer is the installer kind of that package.
	Installer string `json:"installer,omitempty"`
	// Restart is the unit a patch case names for a restart after the
	// install. Empty means no restart is pending for it.
	Restart string `json:"restart,omitempty"`
	// Installed is true once the named install ran and the version matched.
	Installed bool `json:"installed,omitempty"`
	// Running is true while a Windows install of the package runs off the
	// agent's pass. It is not kept across a restart of the agent.
	Running bool `json:"-"`
	// Reboot is true when the named update was installed and Windows asks
	// for a restart to finish it. The agent never restarts Windows. It is
	// not kept across a restart of the agent, which a restart of Windows is.
	Reboot bool `json:"-"`
	// Held is true for a bypass case that ends only by an operator button.
	Held bool `json:"held,omitempty"`
	// Count is how many hits the case stands for. Told is the count the
	// operator was last told with, and LastAt the time of the newest hit.
	Count  uint64    `json:"count,omitempty"`
	Told   uint64    `json:"told,omitempty"`
	LastAt time.Time `json:"last_at,omitzero"`
	// Fold is the window key of a case that stands for repeats of one
	// database statement rule.
	Fold string `json:"fold,omitempty"`
	// Sent is the state last queued for the operator, and when it was queued
	// or delivered.
	Sent   string    `json:"sent,omitempty"`
	SentAt time.Time `json:"sent_at,omitzero"`
	// Quiet is true when the operator was told of that state in a digest or
	// a backlog summary, or the notice was dropped from a full queue: no
	// button was issued for it.
	Quiet bool `json:"quiet,omitempty"`
	// Contain is the record of an action the agent ran by itself: what it
	// changed and what puts it back.
	Contain *containment `json:"contain,omitempty"`
	// Path is the file or directory a posture or code-fix case names, and
	// Detail says in fixed words what was or would be changed there.
	Path   string `json:"path,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Posture is the key of the posture record the case stands for.
	Posture string `json:"posture,omitempty"`
	// RefusedWhere is the place of the value a pattern rule refused, and
	// Refused the name the shape of that value is kept under (misses.go).
	// The value itself is not kept anywhere.
	RefusedWhere string `json:"refused_where,omitempty"`
	Refused      string `json:"refused,omitempty"`
	// Wrong is set when the operator marked the refusal as wrong, so the
	// case offers that once.
	Wrong bool `json:"wrong,omitempty"`
	// Fix is the code fix the case holds.
	Fix *fixRecord `json:"fix,omitempty"`
	// PrevVersion is the version that was installed before an auto or
	// approved install. Used by UndoInstall to roll back.
	PrevVersion string `json:"prev_version,omitempty"`
	// AutoInstalled is true when the install was applied automatically in
	// auto mode.
	AutoInstalled bool `json:"auto_installed,omitempty"`
	// InstallProbeID is the id of the health probe sent after an auto
	// install. When the probe answer arrives and fails, the agent rolls
	// back to PrevVersion.
	InstallProbeID uint64    `json:"install_probe_id,omitempty"`
	InstallProbeAt time.Time `json:"install_probe_at,omitzero"`
	// Updates is the pending set of the security-updates case
	// (secupdates.go).
	Updates *updateRecord `json:"updates,omitempty"`
	// Link numbers the notifier connection that acknowledged the notice.
	Link uint64 `json:"-"`
}

type savedStep struct {
	From  cases.State `json:"from"`
	To    cases.State `json:"to"`
	Cause cases.Cause `json:"cause"`
	At    time.Time   `json:"at"`
}

type savedCase struct {
	ID        uint64       `json:"id"`
	Key       string       `json:"key,omitempty"`
	Rule      string       `json:"rule"`
	Unit      string       `json:"unit,omitempty"`
	Action    cases.Action `json:"action"`
	State     cases.State  `json:"state"`
	Reason    string       `json:"reason,omitempty"`
	OpenedAt  time.Time    `json:"opened_at"`
	UpdatedAt time.Time    `json:"updated_at"`
	History   []savedStep  `json:"history,omitempty"`
	Extra     extra        `json:"extra"`
}

// window names the case that stands for one kind of hit (site, rule, action
// and source) for as long as that case is not resolved. A hit before Until
// only raises the count; the first hit after it also has the operator told
// again and starts the next window.
type window struct {
	CaseID uint64    `json:"case_id"`
	Until  time.Time `json:"until"`
}

// savedState is the cases file.
type savedState struct {
	Version int `json:"version"`
	// Next is the highest case id handed out so far.
	Next  uint64      `json:"next"`
	Cases []savedCase `json:"cases"`
	// Cursors holds, per hit queue file, the number of the next record to
	// read (SPEC.md section 16: the agent resumes where it stopped).
	Cursors map[string]uint64 `json:"cursors,omitempty"`
	Windows map[string]window `json:"windows,omitempty"`
	// SupervisorAt is the time of the last supervisor notice acted on.
	SupervisorAt time.Time `json:"supervisor_at,omitzero"`
	// Blocks are the block_ip entries in force, by "site|address".
	Blocks map[string]block `json:"blocks,omitempty"`
	// BlockTimes are the times of the block_ip actions of the last hour.
	BlockTimes []time.Time `json:"block_times,omitempty"`
	// Feed is where the exec feed reader stopped.
	Feed feedState `json:"feed,omitzero"`
	// Settings are the host settings last taken from settings.json.
	Settings map[string]uint64 `json:"settings,omitempty"`
	// Cleared counts, per condition, how often its needs_help case ended
	// because the condition cleared. The count is part of the key of the
	// next case of that condition.
	Cleared map[string]int `json:"cleared,omitempty"`
	// Posture holds, per finding and tier, the plans of the posture scan
	// and which of them are applied.
	Posture map[string]*postureRecord `json:"posture,omitempty"`
	// Drafts are the code fixes asked of the notifier and not answered yet.
	Drafts map[string]*fixRecord `json:"drafts,omitempty"`
	// FixSeen holds, per file, the hash of the content last drafted for, so
	// the same content is not sent twice.
	FixSeen map[string]string `json:"fix_seen,omitempty"`
	// FixWrites are the code fixes whose write has begun and not finished,
	// by fix key. Each is recorded and saved before the first byte of the
	// site's file is written; one left here (a failed write whose original
	// could not be put back, or an agent that stopped mid-write) has its
	// kept original put back by the rollback watch.
	FixWrites map[string]codefix.Applied `json:"fix_writes,omitempty"`
	// Request is the last id of a draft or a probe asked of the notifier.
	Request uint64 `json:"request,omitempty"`
	// Updates is what is kept about security updates for the host as a
	// whole.
	Updates updateHost `json:"updates,omitzero"`
	// CVE is what is kept of the refused attacks and of the known
	// vulnerabilities asked about them (cvematch.go).
	CVE cveState `json:"cve,omitzero"`
	// Rules is the state of the rules updates (rules.go).
	Rules rulesState `json:"rules,omitzero"`
	// RulesAuto is the state of the automated rules updates.
	RulesAuto rulesState `json:"rules_auto,omitzero"`
	// DroppedHits counts the hits that were not filed because the book held
	// its limit of cases.
	DroppedHits uint64 `json:"dropped_hits,omitempty"`
}

// restoreBook rebuilds the case book from the cases file. Each saved case is
// opened under its id and moved again with the times it had: the same
// transition table that admitted every step the first time admits it now.
// Ids are kept, because a button already sent names a case by id. Only the
// saved cases are replayed. An id with no saved case (a case that closed
// silently or was dropped) costs nothing: the file's "next" alone keeps it
// from being handed out again, however high it is.
func restoreBook(st *savedState) (*cases.Book, map[uint64]*extra, error) {
	book := cases.NewBook()
	extras := make(map[uint64]*extra, len(st.Cases))
	for i := range st.Cases {
		c := &st.Cases[i]
		first := c.State
		if len(c.History) > 0 {
			first = c.History[0].From
		}
		if _, err := book.Restore(c.ID, cases.Spec{Key: c.Key, Rule: c.Rule, Unit: c.Unit, Action: c.Action, State: first, Reason: c.Reason}, c.OpenedAt); err != nil {
			return nil, nil, fmt.Errorf("case %d: %w", c.ID, err)
		}
		for _, s := range c.History {
			if _, err := book.Move(c.ID, s.To, s.Cause, s.At); err != nil {
				return nil, nil, fmt.Errorf("case %d: %w", c.ID, err)
			}
		}
		if got, _ := book.Get(c.ID); got.State != c.State {
			return nil, nil, fmt.Errorf("case %d: history ends in %s, the file says %s", c.ID, got.State, c.State)
		}
		x := c.Extra
		extras[c.ID] = &x
	}
	book.SetNext(st.Next)
	return book, extras, nil
}

// snapshot returns the cases file for the book as it is now.
func snapshot(book *cases.Book, extras map[uint64]*extra, st *savedState) *savedState {
	keep := *st
	out := &keep
	list := book.List() // ordered by id
	out.Version, out.Cases = 1, make([]savedCase, 0, len(list))
	for _, c := range list {
		sc := savedCase{ID: c.ID, Key: c.Key, Rule: c.Rule, Unit: c.Unit, Action: c.Action, State: c.State,
			Reason: c.Reason, OpenedAt: c.OpenedAt, UpdatedAt: c.UpdatedAt}
		for _, s := range c.History {
			sc.History = append(sc.History, savedStep{From: s.From, To: s.To, Cause: s.Cause, At: s.At})
		}
		if x := extras[c.ID]; x != nil {
			sc.Extra = *x
		}
		out.Cases = append(out.Cases, sc)
	}
	out.Next = max(out.Next, book.Next())
	return out
}

// writeCases writes the cases file and returns its size. It is written
// without indentation: the file is rewritten whole, so its size is the cost
// of a save.
func writeCases(path string, st *savedState) (int, error) {
	data, err := json.Marshal(st)
	if err != nil {
		return 0, err
	}
	data = append(data, '\n')
	return len(data), writeFile(path, data, 0o600)
}

// loadCases reads the cases file. A missing file is an empty book. A file
// with a higher schema number is refused (*newerSchemaError). A file that is
// not the expected JSON, or whose cases cannot be replayed, is an
// *unreadableError: Open moves it aside and starts with an empty book.
func loadCases(path string) (*cases.Book, map[uint64]*extra, *savedState, error) {
	st := &savedState{}
	if _, err := readJSON(path, st); err != nil {
		return nil, nil, nil, err
	}
	if err := checkSchema(path, st.Version); err != nil {
		return nil, nil, nil, err
	}
	book, extras, err := restoreBook(st)
	if err != nil {
		return nil, nil, nil, &unreadableError{path: path, err: err}
	}
	if st.Cursors == nil {
		st.Cursors = map[string]uint64{}
	}
	if st.Windows == nil {
		st.Windows = map[string]window{}
	}
	if st.Blocks == nil {
		st.Blocks = map[string]block{}
	}
	if st.Posture == nil {
		st.Posture = map[string]*postureRecord{}
	}
	if st.Drafts == nil {
		st.Drafts = map[string]*fixRecord{}
	}
	if st.FixSeen == nil {
		st.FixSeen = map[string]string{}
	}
	if st.FixWrites == nil {
		st.FixWrites = map[string]codefix.Applied{}
	}
	return book, extras, st, nil
}

// HostRecord is what the agent keeps about its own host (SPEC.md section 4):
// the OS, the service list, the unit map, the pack sequence number, and
// whether the front door is out of the request path.
type HostRecord struct {
	// Schema is the schema number of the file (stateSchema). It is not
	// written while it is 1.
	Schema       int                 `json:"schema,omitempty"`
	Host         string              `json:"host"`
	OS           string              `json:"os"`
	Services     []string            `json:"services,omitempty"`
	UnitMap      map[string][]string `json:"unit_map,omitempty"`
	PackSequence uint64              `json:"pack_sequence"`
	// FrontDoorSequence is the sequence number of the pack every front door
	// of this host last confirmed it loaded (its pack-in-force.json), not of
	// the pack last handed to it. On a host with no front door it is the
	// pack applied to the egress table.
	FrontDoorSequence uint64 `json:"front_door_sequence"`
	// State is ok or bypassed (SPEC.md section 15).
	State       string    `json:"state"`
	BypassCount int       `json:"bypass_count,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Host states.
const (
	HostOK       = "ok"
	HostBypassed = "bypassed"
)

// ParseHostRecord reads a host record file. A field a newer agent added is
// ignored.
func ParseHostRecord(data []byte) (HostRecord, error) {
	var rec HostRecord
	if err := decodeState(data, &rec); err != nil {
		return HostRecord{}, fmt.Errorf("%s: %v", FileHost, err)
	}
	if err := checkSchema(FileHost, rec.Schema); err != nil {
		return HostRecord{}, err
	}
	if !hostRE.MatchString(rec.Host) {
		return HostRecord{}, errors.New(FileHost + ": no host name")
	}
	return rec, nil
}

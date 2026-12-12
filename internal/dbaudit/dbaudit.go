// Package dbaudit reads the audit log a database engine already writes on
// this host (SPEC.md section 9, ticket 10). The pack names the log and the
// statements the database role must not run. A matching new line opens one
// case. A missing log opens one needs_help case that says the host is blind
// to statements, and the statement rule does not pretend to run.
//
// The package only reads, through io/fs. It imports no process, network or
// file-writing API and holds no engine client, so it cannot turn an audit log
// on and cannot install an engine.
//
// The statement text stays on the host. It is in Match, for the local case
// record, and never in a case field: case fields are what Telegram and the
// model are given.
package dbaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	cases "web-edge-agent/internal/case"
)

// Engine names a database engine whose audit lines this package reads.
type Engine string

const (
	PostgreSQL Engine = "postgresql"
	MySQL      Engine = "mysql"
	MariaDB    Engine = "mariadb"
	SQLServer  Engine = "sqlserver"
	SQLite     Engine = "sqlite"
	Oracle     Engine = "oracle"
)

// Engines returns every engine with a reader.
func Engines() []Engine {
	return []Engine{PostgreSQL, MySQL, MariaDB, SQLServer, SQLite, Oracle}
}

// ValidEngine reports whether e has a reader.
func ValidEngine(e Engine) bool {
	for _, k := range Engines() {
		if k == e {
			return true
		}
	}
	return false
}

// Rule names carried by the cases this package opens.
const (
	RuleMissing   = "db_audit_missing"
	RuleStatement = "db_forbidden_statement"
)

// GroupStatement is the rule group that cannot run while the log is missing.
const GroupStatement = "statement"

// Limits on one pass. A line longer than MaxLine is cut there and matched as
// raw text, so a long line is never a way past the reader.
const (
	MaxLine      = 64 << 10
	MaxPollBytes = 4 << 20
	// MaxCasesPerPoll bounds the cases one pass opens. When it is reached the
	// pass stops before the next line and the next pass resumes there: lines
	// are delayed, never dropped.
	MaxCasesPerPoll = 16
)

var ErrBadSource = errors.New("dbaudit: invalid source")

// Source is one audit log named by the site part of the pack.
type Source struct {
	Engine Engine
	// Path is the log, relative to the root of the Watcher's file system.
	Path string
	// Unit is the site unit the database serves. It is copied to the case.
	Unit string
	// Forbid lists the statements the database role must not run.
	Forbid []Forbid
}

// Match is one audit line with a forbidden statement. Record holds the
// statement text and must stay on the host.
type Match struct {
	Rule   string
	Record Record
	// CaseID is the case this line opened.
	CaseID uint64
	// InCode is true when the rule's phrase is in the statement's code,
	// outside every quoted string, under each reading of the engine's
	// quoting. A phrase only inside a string is text the application stored,
	// which a visitor may have written: it opens the alert and may not
	// trigger an armed action (SPEC.md section 5).
	InCode bool
}

// Report is the result of one pass over the log.
type Report struct {
	At time.Time
	// Blind is true when the log could not be read. The statement rule did
	// not run in this pass.
	Blind bool
	// Lines counts complete lines read; Records counts those that carried a
	// statement; Oversize counts lines cut at MaxLine.
	Lines    int
	Records  int
	Oversize int
	Matches  []Match
	Opened   []cases.Case
	// More is true when the pass stopped before the end of the log.
	More bool
	// Restarted is true when the log was shorter than the last position, as
	// after rotation, and reading began again at its start.
	Restarted bool
}

// Runs reports whether a rule group may claim to have run in this pass.
func (r Report) Runs(group string) bool {
	return !(r.Blind && group == GroupStatement)
}

// Watcher follows one audit log. It is not safe for concurrent use.
type Watcher struct {
	// FS is the read-only view the log is opened from.
	FS     fs.FS
	Book   *cases.Book
	Source Source
	// ReadExisting makes the first pass read the lines already in the log.
	// By default the first pass only notes where the log ends: a line written
	// before the agent watched is not a new line.
	ReadExisting bool

	started  bool
	offset   int64
	compiled []compiled
}

func (w *Watcher) check() error {
	if w.FS == nil || w.Book == nil {
		return fmt.Errorf("%w: file system and case book are required", ErrBadSource)
	}
	if !ValidEngine(w.Source.Engine) {
		return fmt.Errorf("%w: engine %q has no reader", ErrBadSource, w.Source.Engine)
	}
	if !fs.ValidPath(w.Source.Path) || w.Source.Path == "." {
		return fmt.Errorf("%w: the pack names no usable log path", ErrBadSource)
	}
	if w.compiled == nil {
		c, err := compile(w.Source.Forbid)
		if err != nil {
			return err
		}
		w.compiled = c
	}
	return nil
}

func sourceKey(rule string, s Source) string {
	h := sha256.Sum256([]byte(string(s.Engine) + "\x00" + s.Path))
	return rule + ":" + hex.EncodeToString(h[:])[:24]
}

// Poll reads the lines added to the log since the last pass.
func (w *Watcher) Poll(now time.Time) (Report, error) {
	rep := Report{At: now}
	if err := w.check(); err != nil {
		return rep, err
	}
	data, size, err := w.read(&rep)
	if err != nil {
		// Missing, unreadable, or not a file: the host is blind either way.
		rep.Blind = true
		opened, created, oerr := w.Book.OpenOnce(cases.Spec{
			Key:    sourceKey(RuleMissing, w.Source),
			Rule:   RuleMissing,
			Unit:   w.Source.Unit,
			Action: cases.AlertOnly,
			State:  cases.NeedsHelp,
			Reason: "The " + string(w.Source.Engine) + " audit log named by the pack is missing. The host is blind to statements. Statement rules are not running. The agent does not turn the audit log on and does not install the engine.",
		}, now)
		if oerr != nil {
			return rep, oerr
		}
		if created {
			rep.Opened = append(rep.Opened, opened)
		}
		return rep, nil
	}
	used, err := w.scan(data, now, &rep)
	w.offset += int64(used)
	rep.More = w.offset < size
	return rep, err
}

// read returns the unread bytes of the log, at most MaxPollBytes, ending at
// the last complete line, and the log's size.
func (w *Watcher) read(rep *Report) ([]byte, int64, error) {
	f, err := w.FS.Open(w.Source.Path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !st.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("dbaudit: %s is not a regular file", w.Source.Path)
	}
	size := st.Size()
	if !w.started {
		w.started = true
		if !w.ReadExisting {
			w.offset = size
		}
	}
	if size < w.offset {
		w.offset = 0
		rep.Restarted = true
	}
	if size == w.offset {
		return nil, size, nil
	}
	if s, ok := f.(io.Seeker); ok {
		if _, err := s.Seek(w.offset, io.SeekStart); err != nil {
			return nil, 0, err
		}
	} else if _, err := io.CopyN(io.Discard, f, w.offset); err != nil {
		return nil, 0, err
	}
	want := size - w.offset
	if want > MaxPollBytes {
		want = MaxPollBytes
	}
	buf := make([]byte, want)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, 0, err
	}
	buf = buf[:n]
	if i := strings.LastIndexByte(string(buf), '\n'); i >= 0 {
		buf = buf[:i+1]
	} else if n < MaxPollBytes {
		// The writer has not finished the line. Wait for it.
		buf = nil
	}
	return buf, size, nil
}

// scan reads the lines in data and files a case for each forbidden
// statement. It returns how many bytes it consumed.
func (w *Watcher) scan(data []byte, now time.Time, rep *Report) (int, error) {
	var (
		pending    Record
		hasPending bool
		pos        int
	)
	flush := func() error {
		if !hasPending {
			return nil
		}
		hasPending = false
		rep.Records++
		name, code, ok := match(w.compiled, pending)
		if !ok {
			return nil
		}
		reason := "A statement the database role must not run is in the " + string(w.Source.Engine) + " audit log (rule " + name + "). The statement text stays on the host."
		if !code {
			reason += " The phrase is only inside a quoted string, text the application stored: it is evidence, and no armed action runs for it."
		}
		c, err := w.Book.Open(cases.Spec{
			Rule:   RuleStatement,
			Unit:   w.Source.Unit,
			Action: cases.AlertOnly,
			State:  cases.Open,
			Reason: reason,
		}, now)
		if err != nil {
			return err
		}
		rep.Opened = append(rep.Opened, c)
		rep.Matches = append(rep.Matches, Match{Rule: name, Record: pending, CaseID: c.ID, InCode: code})
		return nil
	}
	for pos < len(data) {
		end := pos
		for end < len(data) && data[end] != '\n' {
			end++
		}
		next := end
		if next < len(data) {
			next++
		}
		line := string(data[pos:end])
		rec, kind := w.parse(line, rep)
		if kind != kindContinuation {
			// The line before this one is complete.
			if err := flush(); err != nil {
				return pos, err
			}
			if len(rep.Matches) >= MaxCasesPerPoll {
				return pos, nil
			}
		}
		rep.Lines++
		switch kind {
		case kindRecord:
			pending, hasPending = rec, true
		case kindContinuation:
			if hasPending {
				pending.Statement = clip(pending.Statement+"\n"+rec.Statement, MaxLine)
			} else {
				pending, hasPending = rec, true
			}
		}
		pos = next
	}
	return pos, flush()
}

func (w *Watcher) parse(line string, rep *Report) (Record, lineKind) {
	if len(line) > MaxLine {
		rep.Oversize++
		return Record{Engine: w.Source.Engine, Statement: line[:MaxLine]}, kindRecord
	}
	return parseLine(w.Source.Engine, line)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

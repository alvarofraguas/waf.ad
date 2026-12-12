package dbaudit

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Record is one statement read from an audit line. Statement is the text the
// engine logged; it stays on the host. The other fields are what the line
// says about who ran it, and may be empty.
type Record struct {
	Engine    Engine
	Time      string
	User      string
	Database  string
	Client    string
	Command   string
	Statement string
}

type lineKind int

const (
	// kindSkip is a line with no statement: a connection, an error, a header.
	kindSkip lineKind = iota
	// kindRecord starts a statement.
	kindRecord
	// kindContinuation is a further line of the statement before it. With no
	// statement before it, it is read as one on its own, so it is still seen.
	kindContinuation
)

// ParseLine reads one audit line. It reports false when the line carries no
// statement. The formats are:
//
//   - PostgreSQL: the server log, with pgaudit ("AUDIT: SESSION,...") or
//     log_statement ("statement: ...", "execute <name>: ...") entries. A
//     user@database token in the line prefix is read when present.
//   - MySQL: the audit log in JSON format, one event per line, or the general
//     query log.
//   - MariaDB: the server_audit plugin file.
//   - SQL Server: audit records as one JSON object per line, with the column
//     names of the audit record (event_time, action_id,
//     server_principal_name, database_name, statement, ...).
//   - SQLite: a statement trace the application writes, one statement per
//     line. SQLite has no roles and writes no log of its own.
//   - Oracle: operating-system audit records, in the audit file or in syslog,
//     with length-prefixed fields ("ACTION :[n] '...'").
func ParseLine(e Engine, line string) (Record, bool) {
	rec, kind := parseLine(e, clip(strings.TrimRight(line, "\r\n"), MaxLine))
	return rec, kind != kindSkip
}

func parseLine(e Engine, line string) (Record, lineKind) {
	line = strings.TrimSuffix(line, "\r")
	var (
		rec  Record
		kind lineKind
	)
	switch e {
	case PostgreSQL:
		rec, kind = parsePostgres(line)
	case MySQL:
		rec, kind = parseMySQL(line)
	case MariaDB:
		rec, kind = parseMariaDB(line)
	case SQLServer:
		rec, kind = parseSQLServer(line)
	case SQLite:
		rec, kind = raw(line, kindRecord)
	case Oracle:
		rec, kind = parseOracle(line)
	}
	if kind == kindSkip {
		return Record{}, kindSkip
	}
	rec.Engine = e
	return rec, kind
}

// raw reads the whole line as statement text.
func raw(line string, kind lineKind) (Record, lineKind) {
	s := strings.TrimSpace(line)
	if s == "" {
		return Record{}, kindSkip
	}
	return Record{Statement: s}, kind
}

// --- PostgreSQL --------------------------------------------------------------

func parsePostgres(line string) (Record, lineKind) {
	if strings.HasPrefix(line, "\t") {
		// The server writes the later lines of one entry with a leading tab.
		return raw(line, kindContinuation)
	}
	i := strings.Index(line, "LOG:")
	if i < 0 {
		// A statement that failed is logged under its error.
		if _, stmt, ok := strings.Cut(line, "STATEMENT:"); ok {
			return raw(stmt, kindRecord)
		}
		return Record{}, kindSkip
	}
	var rec Record
	prefix := line[:i]
	if f := strings.Fields(prefix); len(f) >= 2 {
		rec.Time = f[0] + " " + f[1]
	}
	for _, f := range strings.Fields(prefix) {
		if u, d, ok := strings.Cut(f, "@"); ok && u != "" && !strings.HasPrefix(f, "[") {
			rec.User, rec.Database = u, d
		}
	}
	rest := strings.TrimLeft(line[i+len("LOG:"):], " ")
	if strings.HasPrefix(rest, "duration: ") {
		j := strings.Index(rest, "  ")
		if j < 0 {
			return Record{}, kindSkip
		}
		rest = strings.TrimLeft(rest[j:], " ")
	}
	switch {
	case strings.HasPrefix(rest, "AUDIT: "):
		body := rest[len("AUDIT: "):]
		// audit type, statement id, substatement id, class, command, object
		// type, object name, statement, parameters.
		f := splitCSV(body, '"')
		if len(f) >= 8 {
			rec.Command, rec.Statement = f[4], f[7]
		} else {
			rec.Statement = body
		}
	case strings.HasPrefix(rest, "statement: "):
		rec.Statement = rest[len("statement: "):]
	case strings.HasPrefix(rest, "execute "):
		_, stmt, ok := strings.Cut(rest, ": ")
		if !ok {
			return Record{}, kindSkip
		}
		rec.Statement = stmt
	default:
		return Record{}, kindSkip
	}
	return rec, kindRecord
}

// splitCSV splits on commas outside quotes. A doubled quote inside a quoted
// field is one quote. A quote left open takes the rest of the line.
func splitCSV(s string, quote byte) []string {
	var (
		out []string
		cur strings.Builder
		in  bool
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case in && c == quote && i+1 < len(s) && s[i+1] == quote:
			cur.WriteByte(quote)
			i++
		case c == quote && (in || cur.Len() == 0):
			in = !in
		case c == ',' && !in:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	return append(out, cur.String())
}

// --- MySQL -------------------------------------------------------------------

// The JSON audit log is one array, with one event per line.
func jsonLine(line string) (string, bool) {
	s := strings.TrimSpace(line)
	s = strings.TrimLeft(s, "[, \t")
	s = strings.TrimRight(s, "], \t")
	return s, strings.HasPrefix(s, "{")
}

type mysqlEvent struct {
	Timestamp string `json:"timestamp"`
	Class     string `json:"class"`
	Event     string `json:"event"`
	Account   struct {
		User string `json:"user"`
		Host string `json:"host"`
	} `json:"account"`
	Login struct {
		User string `json:"user"`
		IP   string `json:"ip"`
	} `json:"login"`
	General struct {
		Command    string `json:"command"`
		SQLCommand string `json:"sql_command"`
		Query      string `json:"query"`
	} `json:"general_data"`
	Table struct {
		DB    string `json:"db"`
		Query string `json:"query"`
	} `json:"table_access_data"`
}

func parseMySQL(line string) (Record, lineKind) {
	if s, ok := jsonLine(line); ok {
		var ev mysqlEvent
		if json.Unmarshal([]byte(s), &ev) != nil {
			// A broken event is still matched, as raw text.
			return raw(line, kindRecord)
		}
		rec := Record{
			Time: ev.Timestamp, User: ev.Account.User, Client: ev.Login.IP,
			Database: ev.Table.DB, Command: ev.General.SQLCommand, Statement: ev.General.Query,
		}
		if rec.User == "" {
			rec.User = ev.Login.User
		}
		if rec.Client == "" {
			rec.Client = ev.Account.Host
		}
		if rec.Statement == "" {
			rec.Statement = ev.Table.Query
		}
		if rec.Statement == "" {
			return Record{}, kindSkip
		}
		return rec, kindRecord
	}
	if strings.Trim(line, "[], \t") == "" {
		return Record{}, kindSkip
	}
	// General query log: time, tab, thread id and command, tab, argument.
	p := strings.SplitN(line, "\t", 3)
	if len(p) == 3 && p[0] != "" && p[0][0] >= '0' && p[0][0] <= '9' {
		if f := strings.Fields(p[1]); len(f) == 2 && digits(f[0]) {
			// Every command's argument is read, not only a query's: a line
			// inside a statement can be shaped like any entry.
			if strings.TrimSpace(p[2]) == "" {
				return Record{}, kindSkip
			}
			return Record{Time: p[0], Command: f[1], Statement: p[2]}, kindRecord
		}
	}
	return raw(line, kindContinuation)
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// --- MariaDB -----------------------------------------------------------------

// server_audit: timestamp, server host, user, host, connection id, query id,
// operation, database, object, return code. The object of a QUERY event is
// the statement in single quotes; it may hold commas and further lines. The
// object of every other event is read the same way, because a line inside a
// statement can be shaped like any event.
func parseMariaDB(line string) (Record, lineKind) {
	p := strings.SplitN(line, ",", 9)
	if len(p) < 9 || !digits(p[4]) || !digits(p[5]) {
		return raw(line, kindContinuation)
	}
	stmt := p[8]
	if i := strings.LastIndexByte(stmt, ','); i >= 0 && digits(stmt[i+1:]) {
		stmt = stmt[:i]
	}
	stmt = strings.TrimSuffix(strings.TrimPrefix(stmt, "'"), "'")
	if strings.TrimSpace(stmt) == "" {
		return Record{}, kindSkip
	}
	return Record{Time: p[0], User: p[2], Client: p[3], Database: p[7], Command: p[6], Statement: stmt}, kindRecord
}

// --- SQL Server --------------------------------------------------------------

type sqlServerEvent struct {
	EventTime string `json:"event_time"`
	ActionID  string `json:"action_id"`
	Server    string `json:"server_principal_name"`
	DBUser    string `json:"database_principal_name"`
	Database  string `json:"database_name"`
	ClientIP  string `json:"client_ip"`
	Statement string `json:"statement"`
}

func parseSQLServer(line string) (Record, lineKind) {
	s, ok := jsonLine(line)
	if !ok {
		if s == "" {
			return Record{}, kindSkip
		}
		return raw(line, kindContinuation)
	}
	var ev sqlServerEvent
	if json.Unmarshal([]byte(s), &ev) != nil {
		return raw(line, kindRecord)
	}
	if ev.Statement == "" {
		return Record{}, kindSkip
	}
	rec := Record{
		Time: ev.EventTime, User: ev.Server, Database: ev.Database,
		Client: ev.ClientIP, Command: strings.TrimSpace(ev.ActionID), Statement: ev.Statement,
	}
	if rec.User == "" {
		rec.User = ev.DBUser
	}
	return rec, kindRecord
}

// --- Oracle ------------------------------------------------------------------

// lenField reads a field written as LABEL:[n] 'text', where n is the length
// of text. The length is what ends the field, so a quote inside the text does
// not. A length that does not fit the line takes what the line has.
func lenField(line, label string) (string, bool) {
	i := strings.Index(line, label+":[")
	if i < 0 {
		return "", false
	}
	rest := line[i+len(label)+2:]
	j := strings.IndexByte(rest, ']')
	if j < 1 || j > 9 {
		return "", false
	}
	n, err := strconv.Atoi(rest[:j])
	if err != nil || n < 0 {
		return "", false
	}
	rest = rest[j+1:]
	if !strings.HasPrefix(rest, " '") {
		return "", false
	}
	rest = rest[2:]
	if n > len(rest) {
		return strings.TrimSuffix(rest, "'"), true
	}
	return rest[:n], true
}

func parseOracle(line string) (Record, lineKind) {
	stmt, ok := lenField(line, "ACTION ")
	if !ok {
		// In the audit file the other fields of a record follow on their own
		// lines, and so do the later lines of a statement that spans lines.
		// The two cannot be told apart safely, so all are read with the
		// statement.
		return raw(line, kindContinuation)
	}
	rec := Record{Statement: stmt}
	rec.User, _ = lenField(line, "DATABASE USER")
	rec.Client, _ = lenField(line, "CLIENT TERMINAL")
	return rec, kindRecord
}

package dbaudit

import (
	"errors"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	cases "web-edge-agent/internal/case"
)

var t0 = time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

func watch(t *testing.T, engine Engine, path string, forbid ...Forbid) (*Watcher, *cases.Book) {
	t.Helper()
	book := cases.NewBook()
	return &Watcher{
		FS: os.DirFS("testdata"), Book: book, ReadExisting: true,
		Source: Source{Engine: engine, Path: path, Unit: "fixture.service", Forbid: forbid},
	}, book
}

func poll(t *testing.T, w *Watcher) Report {
	t.Helper()
	rep, err := w.Poll(t0)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// Each engine's recorded lines: the forbidden statements open one case each
// and the ordinary ones open none.
func TestRecordedLines(t *testing.T) {
	type want struct{ rule, user, has string }
	tests := []struct {
		engine  Engine
		file    string
		forbid  []Forbid
		records int
		want    []want
	}{
		{PostgreSQL, "postgresql.log", []Forbid{
			{Name: "password_table", Phrase: "pg_shadow"},
			{Name: "role_table", Phrase: "PG_AUTHID"},
			{Name: "drop_table", Role: "app", Phrase: "drop table"},
		}, 7, []want{
			{"password_table", "app", "FROM pg_shadow"},
			{"role_table", "", "FROM pg_authid"},
			{"drop_table", "app", "DROP\nTABLE orders"},
		}},
		{MySQL, "mysql-audit.log", []Forbid{
			{Name: "file_write", Phrase: "into outfile"},
			{Name: "user_table", Role: "app", Phrase: "mysql.user"},
		}, 3, []want{{"file_write", "app", "INTO OUTFILE"}}},
		{MySQL, "mysql-general.log", []Forbid{{Name: "file_write", Phrase: "into outfile"}}, 4,
			[]want{{"file_write", "", "FROM products\nINTO   OUTFILE"}}},
		{MariaDB, "mariadb.log", []Forbid{{Name: "file_read", Phrase: "load_file"}}, 3,
			[]want{{"file_read", "app", "LOAD_FILE("}}},
		{SQLServer, "sqlserver.jsonl", []Forbid{{Name: "os_command", Phrase: "xp_cmdshell"}}, 3,
			[]want{{"os_command", "shop_app", "xp_cmdshell"}}},
		{SQLite, "sqlite-trace.log", []Forbid{{Name: "attach", Phrase: "attach database"}}, 4,
			[]want{{"attach", "", "ATTACH DATABASE"}}},
		{Oracle, "oracle-syslog.log", []Forbid{{Name: "password_table", Phrase: "user$"}}, 3,
			[]want{{"password_table", "APP", "sys.user$ -- '"}}},
		{Oracle, "oracle.aud", []Forbid{{Name: "user_list", Phrase: "dba_users"}}, 4,
			[]want{{"user_list", "", "select username\nfrom dba_users\nwhere 1=1"}}},
	}
	seen := map[Engine]bool{}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			seen[tc.engine] = true
			w, book := watch(t, tc.engine, tc.file, tc.forbid...)
			rep := poll(t, w)
			if rep.Blind || !rep.Runs(GroupStatement) || rep.More {
				t.Fatalf("report %+v", rep)
			}
			if rep.Records != tc.records {
				t.Errorf("read %d statements, want %d", rep.Records, tc.records)
			}
			if len(rep.Matches) != len(tc.want) || len(rep.Opened) != len(tc.want) || len(book.List()) != len(tc.want) {
				t.Fatalf("%d matches, %d opened, %d in book; want %d: %+v", len(rep.Matches), len(rep.Opened), len(book.List()), len(tc.want), rep.Matches)
			}
			for i, m := range rep.Matches {
				wnt := tc.want[i]
				if m.Rule != wnt.rule || m.Record.User != wnt.user || !strings.Contains(m.Record.Statement, wnt.has) || m.Record.Engine != tc.engine {
					t.Errorf("match %d = %+v, want %+v", i, m, wnt)
				}
				c := rep.Opened[i]
				if c.ID != m.CaseID || c.Rule != RuleStatement || c.State != cases.Open || c.Action != cases.AlertOnly || c.Unit != "fixture.service" {
					t.Errorf("case %+v", c)
				}
				// The statement text is not in any case field.
				wantReason := "A statement the database role must not run is in the " + string(tc.engine) + " audit log (rule " + wnt.rule + "). The statement text stays on the host."
				if c.Reason != wantReason || c.Key != "" {
					t.Errorf("case reason %q key %q", c.Reason, c.Key)
				}
			}
			// Nothing new in the log: nothing new in the book.
			if rep := poll(t, w); rep.Lines != 0 || len(rep.Opened) != 0 {
				t.Errorf("second pass read %d lines and opened %d cases", rep.Lines, len(rep.Opened))
			}
		})
	}
	for _, e := range Engines() {
		if !seen[e] {
			t.Errorf("no recorded lines for %s", e)
		}
	}
}

func TestMissingLogOpensOneNeedsHelpCase(t *testing.T) {
	for _, e := range Engines() {
		w, book := watch(t, e, "absent/audit.log", Forbid{Name: "drop_table", Phrase: "drop table"})
		for i := 0; i < 3; i++ {
			rep := poll(t, w)
			if !rep.Blind || rep.Runs(GroupStatement) || rep.Lines != 0 || len(rep.Matches) != 0 {
				t.Fatalf("%s: report %+v", e, rep)
			}
			if (i == 0) != (len(rep.Opened) == 1) {
				t.Fatalf("%s: pass %d opened %d cases", e, i, len(rep.Opened))
			}
		}
		list := book.List()
		if len(list) != 1 {
			t.Fatalf("%s: %d cases, want 1", e, len(list))
		}
		c := list[0]
		if c.Rule != RuleMissing || c.State != cases.NeedsHelp || c.Action != cases.AlertOnly {
			t.Errorf("%s: case %+v", e, c)
		}
		for _, s := range []string{"blind to statements", "not running", "does not turn the audit log on", "does not install the engine", string(e)} {
			if !strings.Contains(c.Reason, s) {
				t.Errorf("%s: reason %q lacks %q", e, c.Reason, s)
			}
		}
	}
}

func TestDirectoryAtLogPathIsBlind(t *testing.T) {
	book := cases.NewBook()
	w := &Watcher{FS: fstest.MapFS{"log/x": {}}, Book: book, Source: Source{Engine: MySQL, Path: "log"}}
	if rep := poll(t, w); !rep.Blind || len(book.List()) != 1 {
		t.Fatalf("report %+v", rep)
	}
}

// The log returning does not close the needs_help case, and the rule runs.
func TestLogAppearsLater(t *testing.T) {
	fsys := fstest.MapFS{}
	book := cases.NewBook()
	w := &Watcher{FS: fsys, Book: book, Source: Source{Engine: SQLite, Path: "trace.log", Forbid: []Forbid{{Name: "drop_table", Phrase: "drop table"}}}}
	poll(t, w)
	fsys["trace.log"] = &fstest.MapFile{Data: []byte("DROP TABLE a;\n")}
	rep := poll(t, w)
	if rep.Blind || len(rep.Matches) != 0 {
		t.Fatalf("lines from before the first read are not new: %+v", rep)
	}
	fsys["trace.log"].Data = append(fsys["trace.log"].Data, "DROP TABLE b;\n"...)
	if rep := poll(t, w); len(rep.Matches) != 1 {
		t.Fatalf("report %+v", rep)
	}
	list := book.List()
	if len(list) != 2 || list[0].State != cases.NeedsHelp {
		t.Fatalf("cases %+v", list)
	}
}

func TestOnlyNewCompleteLines(t *testing.T) {
	file := &fstest.MapFile{Data: []byte("DROP TABLE old;\n")}
	book := cases.NewBook()
	w := &Watcher{FS: fstest.MapFS{"trace.log": file}, Book: book, Source: Source{Engine: SQLite, Path: "trace.log", Forbid: []Forbid{{Name: "drop_table", Phrase: "drop table"}}}}
	if rep := poll(t, w); rep.Lines != 0 || len(rep.Opened) != 0 {
		t.Fatalf("first pass read old lines: %+v", rep)
	}
	file.Data = append(file.Data, "SELECT 1;\nDROP TAB"...)
	if rep := poll(t, w); rep.Lines != 1 || len(rep.Opened) != 0 || !rep.More {
		t.Fatalf("half a line was read: %+v", rep)
	}
	file.Data = append(file.Data, "LE new;\n"...)
	rep := poll(t, w)
	if rep.Lines != 1 || len(rep.Matches) != 1 || rep.Matches[0].Record.Statement != "DROP TABLE new;" || rep.More {
		t.Fatalf("report %+v", rep)
	}
	// Rotation: the log is shorter than the last position.
	file.Data = []byte("drop table rotated;\n")
	rep = poll(t, w)
	if !rep.Restarted || len(rep.Matches) != 1 {
		t.Fatalf("after rotation: %+v", rep)
	}
	if len(book.List()) != 2 {
		t.Fatalf("%d cases, want 2", len(book.List()))
	}
}

// A burst of matching lines is spread over passes. No line is dropped.
func TestCaseCapDelaysAndDoesNotDrop(t *testing.T) {
	const n = 2*MaxCasesPerPoll + 5
	data := strings.Repeat("SELECT 1;\nDROP TABLE t;\n", n)
	book := cases.NewBook()
	w := &Watcher{FS: fstest.MapFS{"trace.log": {Data: []byte(data)}}, Book: book, ReadExisting: true,
		Source: Source{Engine: SQLite, Path: "trace.log", Forbid: []Forbid{{Name: "drop_table", Phrase: "drop table"}}}}
	var got []int
	lines := 0
	for i := 0; i < 10; i++ {
		rep := poll(t, w)
		got = append(got, len(rep.Opened))
		lines += rep.Lines
		if !rep.More {
			break
		}
	}
	if len(got) != 3 || got[0] != MaxCasesPerPoll || got[1] != MaxCasesPerPoll || got[2] != 5 {
		t.Fatalf("cases per pass %v", got)
	}
	if lines != 2*n || len(book.List()) != n {
		t.Fatalf("%d lines, %d cases; want %d and %d", lines, len(book.List()), 2*n, n)
	}
}

// A line too long to parse is still matched.
func TestOversizeLineIsMatchedRaw(t *testing.T) {
	long := `{"statement":"SELECT 1 /* ` + strings.Repeat("x", MaxLine) + ` */"}` + "\n"
	early := `{"statement":"EXEC xp_cmdshell 'hostname' /* ` + strings.Repeat("x", MaxLine) + ` */"}` + "\n"
	book := cases.NewBook()
	w := &Watcher{FS: fstest.MapFS{"a.jsonl": {Data: []byte(long + early)}}, Book: book, ReadExisting: true,
		Source: Source{Engine: SQLServer, Path: "a.jsonl", Forbid: []Forbid{{Name: "os_command", Phrase: "xp_cmdshell"}}}}
	rep := poll(t, w)
	if rep.Oversize != 2 || len(rep.Matches) != 1 || len(rep.Matches[0].Record.Statement) != MaxLine {
		t.Fatalf("oversize %d, matches %d", rep.Oversize, len(rep.Matches))
	}
}

func TestBadSource(t *testing.T) {
	ok := Forbid{Name: "drop_table", Phrase: "drop table"}
	bad := []Source{
		{Engine: "db2", Path: "a.log"},
		{Engine: MySQL, Path: ""},
		{Engine: MySQL, Path: "/var/log/a.log"},
		{Engine: MySQL, Path: "../a.log"},
		{Engine: MySQL, Path: "a.log", Forbid: []Forbid{{Name: "Drop Table", Phrase: "drop table"}}},
		{Engine: MySQL, Path: "a.log", Forbid: []Forbid{{Name: "empty", Phrase: " ;; "}}},
		{Engine: MySQL, Path: "a.log", Forbid: []Forbid{ok, {Name: "long", Phrase: "a b c d e f g h i"}}},
	}
	for _, s := range bad {
		book := cases.NewBook()
		w := &Watcher{FS: fstest.MapFS{}, Book: book, Source: s}
		if _, err := w.Poll(t0); !errors.Is(err, ErrBadSource) {
			t.Errorf("%+v: err %v", s, err)
		}
		if len(book.List()) != 0 {
			t.Errorf("%+v: a bad source opened a case", s)
		}
	}
	if _, err := (&Watcher{Source: Source{Engine: MySQL, Path: "a.log"}}).Poll(t0); !errors.Is(err, ErrBadSource) {
		t.Errorf("no file system: err %v", err)
	}
}

// What separates the words of a statement does not hide them.
func TestPhraseMatching(t *testing.T) {
	rules, err := compile([]Forbid{{Name: "drop_table", Phrase: "Drop  Table"}, {Name: "admin_only", Role: "App", Phrase: "pg_read_file"}})
	if err != nil {
		t.Fatal(err)
	}
	hit := []Record{
		{Statement: "drop table t"},
		{Statement: "DROP/**/TABLE t"},
		{Statement: "select 1;DrOp\t\n table\"t\""},
		{Statement: "/*!50000 drop table t */"},
		{Statement: "select 'a\\'; drop table t -- '"},
		{Statement: "select pg_catalog.pg_read_file($1)", User: "APP"},
		{Statement: "select pg_read_file($1)"},
	}
	miss := []Record{
		{Statement: "select dropped, tables from t"},
		{Statement: "drop index table_i"},
		{Statement: "table drop"},
		{Statement: "select pg_read_file($1)", User: "dba"},
		{Statement: ""},
	}
	for _, r := range hit {
		if _, _, ok := match(rules, r); !ok {
			t.Errorf("no match for %+v", r)
		}
	}
	for _, r := range miss {
		if name, _, ok := match(rules, r); ok {
			t.Errorf("%+v matched %s", r, name)
		}
	}
}

// S-23: a forbidden phrase that appears only inside a quoted string (text a
// visitor typed and the application stored) is still a match, for the alert,
// but it is not in the statement's code, so it cannot drive hold_service.
// The quoting is read the way each engine reads it; where an engine's
// settings change the reading (MySQL backslashes), the phrase must be in the
// code under every reading.
func TestPhraseInCode(t *testing.T) {
	rules, err := compile([]Forbid{{Name: "drop_table", Phrase: "drop table"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		engine Engine
		stmt   string
		code   bool
	}{
		{PostgreSQL, "select 1; drop table t", true},
		{PostgreSQL, "insert into c values ('please DROP TABLE t')", false},
		{PostgreSQL, "insert into c values ('it''s; drop table t')", false},
		{PostgreSQL, `insert into c values ('a\'); drop table t; --')`, true},
		{PostgreSQL, `insert into c values (E'a\'); drop table t; --')`, false},
		{PostgreSQL, "select $$ drop table t $$", false},
		{PostgreSQL, "select $q$ drop table $q$", false},
		{PostgreSQL, "select 1 -- it's\ndrop table t", true},
		{PostgreSQL, "select 'unterminated drop table t", false},
		{MySQL, `insert into c values ('x\'; drop table t -- ')`, false},
		{MySQL, `insert into c values ("drop table t")`, false},
		{MySQL, "insert into c values ('x'); drop table t; -- ')", true},
		{MySQL, "/*!50000 drop table t */", true},
		{MariaDB, "select 1 # it's\ndrop table t", true},
		{MariaDB, "select 1 /* it's */ drop table t", true},
		{SQLServer, "insert into c values (N'drop table t')", false},
		{SQLServer, "select 1; drop table t", true},
		{Oracle, "insert into c values (q'[it's drop table t]')", false},
		{Oracle, "insert into c values ('x'); drop table t", true},
		{SQLite, `insert into c values ("drop table t")`, false},
	} {
		name, inCode, ok := match(rules, Record{Engine: c.engine, Statement: c.stmt})
		if !ok || name != "drop_table" {
			t.Errorf("%s %q: no match", c.engine, c.stmt)
			continue
		}
		if inCode != c.code {
			t.Errorf("%s %q: in code %v, want %v", c.engine, c.stmt, inCode, c.code)
		}
	}
	// A rule that matches in the code is reported before one that matches
	// only inside a string.
	two, _ := compile([]Forbid{{Name: "a", Phrase: "secret"}, {Name: "b", Phrase: "pg_read_file"}})
	if name, inCode, _ := match(two, Record{Engine: PostgreSQL, Statement: "select pg_read_file('secret')"}); name != "b" || !inCode {
		t.Errorf("got %s in code %v, want b in code", name, inCode)
	}
}

func TestParseLineFields(t *testing.T) {
	tests := []struct {
		engine Engine
		line   string
		ok     bool
		want   Record
	}{
		{PostgreSQL, `2026-12-01 10:00:01.214 UTC [4242] app@shop LOG:  AUDIT: SESSION,1,1,WRITE,INSERT,TABLE,public.t,"INSERT INTO t VALUES ('a,b', ""c"")",<not logged>`, true,
			Record{Time: "2026-12-01 10:00:01.214", User: "app", Database: "shop", Command: "INSERT", Statement: `INSERT INTO t VALUES ('a,b', "c")`}},
		{PostgreSQL, "2026-12-01 10:00:01.214 UTC [4242] app@shop LOG:  checkpoint starting: time", false, Record{}},
		{PostgreSQL, "2026-12-01 10:00:01.214 UTC [4242] FATAL:  password authentication failed", false, Record{}},
		{MySQL, "2026-12-01T10:00:01.000202Z\t   12 Query\tSELECT 1", true, Record{Time: "2026-12-01T10:00:01.000202Z", Command: "Query", Statement: "SELECT 1"}},
		{MySQL, `{ "timestamp": "t", "class": "connection", "event": "connect" },`, false, Record{}},
		{MySQL, `{ "timestamp": "t", "general_data": { "query": "SELECT 1" `, true, Record{Statement: `{ "timestamp": "t", "general_data": { "query": "SELECT 1"`}},
		{MariaDB, "20261201 10:00:01,db1,app,10.0.0.5,7,41,QUERY,shop,'SELECT a, b FROM t',1064", true,
			Record{Time: "20261201 10:00:01", User: "app", Client: "10.0.0.5", Database: "shop", Command: "QUERY", Statement: "SELECT a, b FROM t"}},
		{MariaDB, "20261201 10:00:00,db1,app,localhost,7,0,CONNECT,shop,,0", false, Record{}},
		{SQLServer, `{"event_time":"t","action_id":"SL  ","server_principal_name":"u","database_name":"d","client_ip":"127.0.0.1","statement":"SELECT 1"}`, true,
			Record{Time: "t", User: "u", Database: "d", Client: "127.0.0.1", Command: "SL", Statement: "SELECT 1"}},
		{SQLServer, `{"event_time":"t","action_id":"LGIS","statement":""}`, false, Record{}},
		{SQLite, "  SELECT 1;\r\n", true, Record{Statement: "SELECT 1;"}},
		{SQLite, "   ", false, Record{}},
		{Oracle, "ACTION :[8] 'it''s ok' DATABASE USER:[3] 'APP' CLIENT TERMINAL:[5] 'pts/0'", true, Record{User: "APP", Client: "pts/0", Statement: "it''s ok"}},
		{Oracle, "ACTION :[999] 'select 1 from dual'", true, Record{Statement: "select 1 from dual"}},
		{Oracle, "", false, Record{}},
		{"db2", "SELECT 1", false, Record{}},
	}
	for _, tc := range tests {
		got, ok := ParseLine(tc.engine, tc.line)
		if ok {
			tc.want.Engine = tc.engine
		}
		if ok != tc.ok || got != tc.want {
			t.Errorf("%s %q:\n got %v %+v\nwant %v %+v", tc.engine, tc.line, ok, got, tc.ok, tc.want)
		}
	}
}

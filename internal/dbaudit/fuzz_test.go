package dbaudit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"unicode/utf8"

	cases "web-edge-agent/internal/case"
)

// An audit log holds text a remote client chose: the statement.

func seedLines(f *testing.F, add func(engine uint8, line []byte)) {
	files := map[string]Engine{
		"postgresql.log": PostgreSQL, "mysql-audit.log": MySQL, "mysql-general.log": MySQL, "mariadb.log": MariaDB,
		"sqlserver.jsonl": SQLServer, "sqlite-trace.log": SQLite, "oracle-syslog.log": Oracle, "oracle.aud": Oracle,
	}
	for name, engine := range files {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		for i, e := range Engines() {
			if e == engine {
				add(uint8(i), data)
			}
		}
	}
}

func FuzzParseLine(f *testing.F) {
	seedLines(f, func(engine uint8, data []byte) {
		for _, line := range bytes.Split(data, []byte("\n")) {
			f.Add(engine, string(line))
		}
	})
	f.Add(uint8(5), "ACTION :[99999999] '")
	f.Add(uint8(5), "ACTION :[-1] 'x' DATABASE USER:[] ''")
	f.Add(uint8(0), "LOG:  AUDIT: \"\"\",,,,,,,\"")
	f.Add(uint8(2), ",,,,1,2,QUERY,,',")
	f.Fuzz(func(t *testing.T, engine uint8, line string) {
		all := Engines()
		e := all[int(engine)%len(all)]
		rec, ok := ParseLine(e, line)
		if !ok {
			if rec != (Record{}) {
				t.Fatalf("no statement, but record %+v", rec)
			}
			return
		}
		if rec.Engine != e {
			t.Fatalf("engine %q", rec.Engine)
		}
		if len(rec.Statement) > MaxLine || len(rec.Statement) > len(line) {
			t.Fatalf("statement of %d bytes from a line of %d", len(rec.Statement), len(line))
		}
		for _, w := range Words(rec.Statement) {
			if w == "" || w != strings.ToLower(w) && utf8.ValidString(w) {
				t.Fatalf("word %q", w)
			}
		}
	})
}

func FuzzPoll(f *testing.F) {
	seedLines(f, func(engine uint8, data []byte) {
		f.Add(engine, data, uint16(len(data)/2))
	})
	f.Add(uint8(4), []byte("drop table a\n\ndrop table b"), uint16(3))
	f.Fuzz(func(t *testing.T, engine uint8, data []byte, cut uint16) {
		all := Engines()
		e := all[int(engine)%len(all)]
		file := &fstest.MapFile{}
		book := cases.NewBook()
		w := &Watcher{FS: fstest.MapFS{"audit.log": file}, Book: book, ReadExisting: true, Source: Source{
			Engine: e, Path: "audit.log", Unit: "fixture.service",
			Forbid: []Forbid{{Name: "drop_table", Phrase: "drop table"}, {Name: "app_only", Role: "app", Phrase: "pg_shadow"}},
		}}
		matches, lines := 0, 0
		drain := func() {
			for i := 0; ; i++ {
				rep, err := w.Poll(t0)
				if err != nil || rep.Blind {
					t.Fatalf("poll: %v %+v", err, rep)
				}
				if len(rep.Matches) != len(rep.Opened) || len(rep.Matches) > MaxCasesPerPoll {
					t.Fatalf("%d matches, %d cases", len(rep.Matches), len(rep.Opened))
				}
				for j, m := range rep.Matches {
					c := rep.Opened[j]
					if c.ID != m.CaseID || c.State != cases.Open || c.Rule != RuleStatement {
						t.Fatalf("case %+v", c)
					}
					// The case holds fixed text only.
					if !strings.HasSuffix(c.Reason, "audit log (rule "+m.Rule+"). The statement text stays on the host.") || c.Unit != "fixture.service" {
						t.Fatalf("case text %q", c.Reason)
					}
					if len(m.Record.Statement) > MaxLine {
						t.Fatalf("statement of %d bytes", len(m.Record.Statement))
					}
				}
				matches += len(rep.Matches)
				lines += rep.Lines
				if len(rep.Matches) < MaxCasesPerPoll && rep.Lines == 0 {
					return
				}
				if i > len(data)+2 {
					t.Fatal("the reader does not finish")
				}
			}
		}
		n := int(cut)
		if n > len(data) {
			n = len(data)
		}
		file.Data = data[:n]
		drain()
		file.Data = data
		drain()
		done := bytes.LastIndexByte(data, '\n') + 1
		if w.offset != int64(done) {
			t.Fatalf("read to %d, complete lines end at %d", w.offset, done)
		}
		if want := bytes.Count(data, []byte("\n")); lines != want {
			t.Fatalf("%d lines read, %d in the log", lines, want)
		}
		if len(book.List()) != matches {
			t.Fatalf("%d cases for %d matches", len(book.List()), matches)
		}
	})
}

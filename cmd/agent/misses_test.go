package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent"
	"web-edge-agent/internal/frontdoor"
)

// "agent misses" prints the records kept as the batch that would hold them;
// "agent report" prints a refusal as its issue form takes it, and -wrong
// leaves the record for the running agent.
func TestMissesAndReportCommands(t *testing.T) {
	dir := t.TempDir()
	env := &agent.Env{GOOS: "linux", Now: func() time.Time { return t0 }, Runner: &recorder{}}
	do := func(args ...string) (string, error) {
		var out, errOut bytes.Buffer
		err := run(context.Background(), args, &out, &errOut, func(string) string { return "" }, env)
		return out.String() + errOut.String(), err
	}
	if out, err := do("misses", "-dir", dir); err != nil || out != "no records are kept\n" {
		t.Fatalf("an empty directory: %v\n%s", err, out)
	}
	const rule, shape = "sqli.union-select-query", "W' OR TRUE OR W='W"
	id := frontdoor.RefusedID(rule, "query", shape)
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(agent.FileMisses, `{"schema":1,"days":{"2026-12-06":[{"k":"miss","tier":"near","family":"sqli","where":"query","shape":"W' OR TRUE OR W='W","n":2}]},
		"refused":{"`+id+`":{"rule":"`+rule+`","where":"query","shape":"W' OR TRUE OR W='W","day":"2026-12-06"}}}`)
	write(agent.FileCases, `{"version":1,"next":2,"cases":[
		{"id":1,"rule":"`+rule+`","unit":"fixture-site","action":"reject","state":"contained","opened_at":"2026-12-06T10:00:00Z","updated_at":"2026-12-06T10:00:00Z",
		 "extra":{"site":"fixture-site","source":"203.0.113.9","refused":"`+id+`","refused_where":"query"}},
		{"id":2,"rule":"xss.script-tag-query","unit":"fixture-site","action":"reject","state":"contained","opened_at":"2026-12-06T10:00:00Z","updated_at":"2026-12-06T10:00:00Z",
		 "extra":{"site":"fixture-site","source":"203.0.113.9","refused_where":"body"}}]}`)

	out, err := do("misses", "-dir", dir)
	if err != nil || !strings.HasPrefix(out, "2026-12-06: 1 records\n{\"v\":1,") ||
		!strings.Contains(out, `"records":[{"k":"miss","tier":"near","family":"sqli","where":"query","shape":"W' OR TRUE OR W='W","n":2}]}`) {
		t.Fatalf("misses: %v\n%s", err, out)
	}

	out, err = do("report", "-dir", dir, "1")
	if err != nil || !strings.Contains(out, "rule: "+rule+"\nplace: query\n") || !strings.Contains(out, `shape: "W' OR TRUE OR W='W"`) ||
		!strings.Contains(out, "https://github.com/alvarofraguas/waf.ad/issues/new?") || !strings.Contains(out, "template=wrong-refusal.yml") {
		t.Fatalf("report: %v\n%s", err, out)
	}
	if strings.Contains(out, "203.0.113.9") || strings.Contains(out, "fixture-site") {
		t.Fatalf("the report names the source or the site:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, agent.FileWrongOffered)); !os.IsNotExist(err) {
		t.Fatalf("report without -wrong left a record: %v", err)
	}
	if out, err = do("report", "-dir", dir, "-wrong", "1"); err != nil || !strings.Contains(out, "marked as wrong") {
		t.Fatalf("report -wrong: %v\n%s", err, out)
	}
	offered, err := os.ReadFile(filepath.Join(dir, agent.FileWrongOffered))
	if err != nil || string(offered) != `{"rule":"sqli.union-select-query","where":"query","shape":"W' OR TRUE OR W='W"}`+"\n" {
		t.Fatalf("offered record = %q, %v", offered, err)
	}
	// A refusal with no shape is printed and cannot be marked.
	if out, err = do("report", "-dir", dir, "2"); err != nil || !strings.Contains(out, "place: body\nproduct: ") || !strings.Contains(out, "shape: - (none was kept") {
		t.Fatalf("report of a case with no shape: %v\n%s", err, out)
	}
	if out, err = do("report", "-dir", dir, "-wrong", "2"); err == nil {
		t.Fatalf("a case with no shape was marked:\n%s", out)
	}
	for _, bad := range [][]string{{"report", "-dir", dir}, {"report", "-dir", dir, "one"}, {"report", "-dir", dir, "9"}, {"report", "-dir", dir, "1", "2"}, {"misses", "-dir", dir, "extra"}, {"misses"}} {
		if out, err := do(bad...); err == nil {
			t.Fatalf("%v was taken:\n%s", bad, out)
		}
	}
}

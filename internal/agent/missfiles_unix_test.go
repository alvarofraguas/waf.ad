//go:build unix

package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"web-edge-agent/internal/frontdoor"
)

// The agent writes into a front door's state directory, which the front
// door's account can write. A link or a FIFO that account put where the
// agent reads or writes is not followed and not waited on.
func TestAgentWritesThroughNoLink(t *testing.T) {
	f, a := newMissAgent(t, 1)
	dir := f.stateDir()
	victim := filepath.Join(t.TempDir(), "victim")
	const kept = "not to be touched\n"
	if err := os.WriteFile(victim, []byte(kept), 0o600); err != nil {
		t.Fatal(err)
	}
	plant := func(name string, fifo bool) {
		t.Helper()
		path := filepath.Join(dir, name)
		os.Remove(path)
		var err error
		if fifo {
			err = syscall.Mkfifo(path, 0o666)
		} else {
			err = os.Symlink(victim, path)
		}
		if err != nil {
			t.Skipf("cannot plant %s: %v", name, err)
		}
	}
	within := func(what string, fn func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { fn(); close(done) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the agent waits", what)
		}
	}
	check := func(what, name string, want []byte) {
		t.Helper()
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() {
			t.Fatalf("%s: %s is %v, %v", what, name, info, err)
		}
		if data, _ := os.ReadFile(filepath.Join(dir, name)); !bytes.Equal(data, want) {
			t.Fatalf("%s: %s holds %q", what, name, data)
		}
		if data, _ := os.ReadFile(victim); string(data) != kept {
			t.Fatalf("%s: the file the link named now holds %q", what, data)
		}
	}
	level := frontdoor.TelemetryFile(1)
	for _, c := range []struct {
		what, name string
		fifo       bool
	}{
		{"a link in the place of telemetry.json", frontdoor.FileTelemetry, false},
		{"a link in the place of its temporary file", frontdoor.FileTelemetry + ".tmp", false},
		{"a FIFO in the place of telemetry.json", frontdoor.FileTelemetry, true},
		{"a FIFO in the place of its temporary file", frontdoor.FileTelemetry + ".tmp", true},
	} {
		os.Remove(filepath.Join(dir, frontdoor.FileTelemetry))
		plant(c.name, c.fifo)
		a.telemetryTold, a.telemetryFailed = nil, nil
		within(c.what, func() { a.pollMisses(ctxb, t0, true) })
		check(c.what, frontdoor.FileTelemetry, level)
		os.Remove(filepath.Join(dir, frontdoor.FileTelemetry+".tmp"))
	}
	// The rules files are placed the same way.
	rules := []byte("rules update bytes\n")
	for _, name := range []string{frontdoor.FileRules, frontdoor.FileRulesKey} {
		for _, c := range []struct {
			what, at string
			fifo     bool
		}{
			{"a link in the place of " + name, name, false},
			{"a link in the place of the temporary file of " + name, name + ".tmp", false},
			{"a FIFO in the place of " + name, name, true},
		} {
			os.Remove(filepath.Join(dir, name))
			plant(c.at, c.fifo)
			within(c.what, func() {
				if err := placeFile(filepath.Join(dir, name), rules); err != nil {
					t.Errorf("%s: %v", c.what, err)
				}
			})
			check(c.what, name, rules)
			os.Remove(filepath.Join(dir, name+".tmp"))
		}
	}
	// The front door's file of records is read the same way: a link there
	// gives no record and is not read through.
	os.WriteFile(victim, []byte(`{"schema":2,"day":"2026-12-06","records":[{"tier":"near","family":"sqli","where":"query","shape":"W<>|W","n":1}]}`), 0o600)
	plant(frontdoor.FileMisses, false)
	within("a link in the place of misses.json", func() { a.pollMisses(ctxb, t0.Add(time.Minute), false) })
	if a.misses != nil && len(a.misses.Days) != 0 {
		t.Fatalf("records were read through a link: %+v", a.misses.Days)
	}
}

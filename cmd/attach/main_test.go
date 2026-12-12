package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"web-edge-agent/internal/attach"
)

// host is a recorded host: commands are recorded and not run, and the two
// read-only commands answer from fixture text. No test starts a program or
// opens a connection.
type host struct {
	mu      sync.Mutex
	cmds    []attach.Command
	fail    map[string]error  // by program name
	outputs map[string]string // by the base name of the program
	reads   [][]string
	up      bool
	// listens is a web server that accepts connections but does not answer
	// the front door's health exchange.
	listens bool
	stdout  lockedBuffer
	stderr  lockedBuffer
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (h *host) Run(_ context.Context, c attach.Command) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cmds = append(h.cmds, c)
	return h.fail[c.Argv[0]]
}

func (h *host) setUp(up bool) {
	h.mu.Lock()
	h.up = up
	h.mu.Unlock()
}

func (h *host) lines() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, len(h.cmds))
	for i, c := range h.cmds {
		out[i] = c.String()
	}
	return out
}

func (h *host) env(goos string) *env {
	return &env{
		goos: goos, stdout: &h.stdout, stderr: &h.stderr, runner: h,
		// The product probes once a second; the tests do not wait for it.
		probeEvery: 5 * time.Millisecond,
		output: func(_ context.Context, argv []string) (string, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.reads = append(h.reads, argv)
			name := argv[0][strings.LastIndexAny(argv[0], `\/`)+1:]
			text, ok := h.outputs[name]
			if !ok {
				return "", fmt.Errorf("no recorded output for %s", name)
			}
			return text, nil
		},
		connect: func(context.Context, attach.HealthAddr) bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.up
		},
		accepts: func(context.Context, netip.AddrPort) bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.up || h.listens
		},
		getenv: func(name string) string {
			if name == "SystemRoot" {
				return `C:\Windows`
			}
			return ""
		},
	}
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestParseMap(t *testing.T) {
	got, err := parseMap("80:8080,443:8443")
	if err != nil || !reflect.DeepEqual(got, []portPair{{80, 8080}, {443, 8443}}) {
		t.Fatalf("parseMap: %v, %v", got, err)
	}
	if got, err := parseMap("8081:9000"); err != nil || len(got) != 1 {
		t.Fatalf("one entry: %v, %v", got, err)
	}
	for _, bad := range []string{
		"", "80", "80:", ":8080", "80:8080,", ",80:8080", "80:8080:1", "0:8080", "80:0", "80:65536", "080:8080",
		"+80:8080", "80 :8080", "80:8080;443:8443", "80:80", "80:8080,80:8081", "80:8080,443:8080", "80:8080,8080:9000",
		"http:8080", "80:8080 && true", "-1:8080",
	} {
		if got, err := parseMap(bad); err == nil {
			t.Errorf("map %q was accepted as %v", bad, got)
		}
	}
}

func TestParseProbes(t *testing.T) {
	got, err := parseProbes("127.0.0.1:8080,[::1]:8443,/run/wea-frontdoor/443/health.sock")
	if err != nil || len(got) != 3 || got[0] != "127.0.0.1:8080" || got[1] != "[::1]:8443" || got[2] != "/run/wea-frontdoor/443/health.sock" || !got[2].IsSocket() || got[0].IsSocket() {
		t.Fatalf("parseProbes: %v, %v", got, err)
	}
	// The probe is a loopback address or a socket path: the supervisor
	// never connects off the host.
	for _, bad := range []string{"", "8080", ":8080", "localhost:8080", "0.0.0.0:8080", "192.0.2.1:80", "127.0.0.1:0", "127.0.0.1:8080,", "www.fixture.example:443",
		"run/health.sock", "/run/../tmp/health.sock", "/run//health.sock", "/"} {
		if _, err := parseProbes(bad); err == nil {
			t.Errorf("probe %q was accepted", bad)
		}
	}
}

func TestFlagParsing(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		goos string
		args []string
	}{
		"no command":                {"linux", nil},
		"unknown command":           {"linux", []string{"reattach", "-map", "80:8080"}},
		"no map":                    {"linux", []string{"attach"}},
		"unknown flag":              {"linux", []string{"attach", "-map", "80:8080", "-shell"}},
		"extra argument":            {"linux", []string{"attach", "-map", "80:8080", "443:8443"}},
		"detach has no fail-closed": {"linux", []string{"detach", "-map", "80:8080", "-fail-closed"}},
		"supervise without probe":   {"linux", []string{"supervise", "-map", "80:8080"}},
		"supervise public probe":    {"linux", []string{"supervise", "-map", "80:8080", "-probe", "192.0.2.1:8080"}},
		"record on Linux":           {"linux", []string{"record", "-site", "Default Web Site", "-out", "x"}},
		"attach on another system":  {"darwin", []string{"attach", "-map", "80:8080"}},
		"detach on another system":  {"freebsd", []string{"detach", "-map", "80:8080"}},
		"Windows attach, no record": {"windows", []string{"attach", "-loopback-port", "8080"}},
		"Windows record, no site":   {"windows", []string{"record", "-out", filepath.Join(t.TempDir(), "r.json")}},
		"Windows record, no out":    {"windows", []string{"record", "-site", "Default Web Site"}},
		"print without a plan":      {"darwin", []string{"print"}},
	} {
		h := &host{}
		if err := run(ctx, h.env(tc.goos), tc.args); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(h.cmds) != 0 || len(h.reads) != 0 {
			t.Errorf("%s: a program was started: %v %v", name, h.lines(), h.reads)
		}
	}
	h := &host{}
	if err := run(ctx, h.env("linux"), nil); !errors.Is(err, flag.ErrHelp) || !strings.Contains(h.stderr.String(), "usage:") {
		t.Fatalf("no command: %v, %q", err, h.stderr.String())
	}
}

func TestPrintLinux(t *testing.T) {
	// print runs nothing and works on any platform.
	for _, goos := range []string{"linux", "darwin", "windows"} {
		h := &host{}
		if err := run(context.Background(), h.env(goos), []string{"print", "-map", "80:8080,443:8443"}); err != nil {
			t.Fatal(err)
		}
		if got, want := h.stdout.String(), fixture(t, "print-linux-80-443.txt"); got != want {
			t.Fatalf("%s: print:\n%s\nwant:\n%s", goos, got, want)
		}
		if len(h.cmds) != 0 || len(h.reads) != 0 {
			t.Fatalf("print started a program: %v", h.lines())
		}
	}
	h := &host{}
	if err := run(context.Background(), h.env("linux"), []string{"print", "-map", "443:8443", "-fail-closed", "-ipv6"}); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	for _, want := range []string{
		`iifname != "lo" tcp dport 443 drop`,
		`tproxy ip6 to [::1]:8443`,
		"ip -6 rule add fwmark 0x57454101 lookup 5745 priority 5745",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("print -fail-closed -ipv6 lacks %q", want)
		}
	}
	// A plan the package refuses prints nothing.
	h = &host{}
	if err := run(context.Background(), h.env("linux"), []string{"print", "-map", "80:8080,443:8443,8443:9443"}); err == nil || h.stdout.String() != "" {
		t.Fatalf("a port named twice: %v, %q", err, h.stdout.String())
	}
}

func TestLinuxAttachDetach(t *testing.T) {
	plan := attach.LinuxPlan{Sites: []attach.LinuxSite{{Port: 80, FrontDoorPort: 8080, FailClosed: true}, {Port: 443, FrontDoorPort: 8443, FailClosed: true}}, IPv6: true}
	wantAttach, _ := plan.AttachCommands()
	wantDetach, _ := plan.DetachCommands()
	// The guard table of a fail-closed boot (guard.go): removed in the
	// transaction that loads the redirect, and first by detach.
	wantAttach[len(wantAttach)-1].Stdin = guardRemoval() + wantAttach[len(wantAttach)-1].Stdin
	wantDetach = append([]attach.Command{guardDetach()}, wantDetach...)

	h := &host{}
	if err := run(context.Background(), h.env("linux"), []string{"attach", "-map", "80:8080,443:8443", "-fail-closed", "-ipv6"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(h.cmds, wantAttach) {
		t.Fatalf("attach ran:\n%v\nwant:\n%v", h.cmds, wantAttach)
	}
	// Separate arguments, never a shell.
	for _, c := range h.cmds {
		if c.Argv[0] != "ip" && c.Argv[0] != "nft" {
			t.Fatalf("attach ran %q", c.Argv[0])
		}
		for _, a := range c.Argv {
			if strings.ContainsAny(a, " ;|&$`") {
				t.Fatalf("argument %q of %v", a, c.Argv)
			}
		}
	}
	last := h.cmds[len(h.cmds)-1]
	if last.String() != "nft -f -" || !strings.Contains(last.Stdin, "tcp dport 443 drop") {
		t.Fatalf("the table is loaded last, from standard input: %+v", last)
	}

	h = &host{}
	if err := run(context.Background(), h.env("linux"), []string{"detach", "-map", "80:8080,443:8443", "-ipv6"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(h.cmds, wantDetach) {
		t.Fatalf("detach ran:\n%v\nwant:\n%v", h.cmds, wantDetach)
	}
	// Detach on a host that was never attached: every command may fail.
	h = &host{fail: map[string]error{"ip": errors.New("no such rule"), "nft": errors.New("no such table")}}
	if err := run(context.Background(), h.env("linux"), []string{"detach", "-map", "80:8080"}); err != nil {
		t.Fatalf("detach of an unattached host: %v", err)
	}
	// Attach stops at the first command that fails, and says which.
	h = &host{fail: map[string]error{"nft": errors.New("permission denied")}}
	err := run(context.Background(), h.env("linux"), []string{"attach", "-map", "80:8080"})
	if err == nil || !strings.Contains(err.Error(), "nft -f -") {
		t.Fatalf("attach with a failing nft: %v", err)
	}
}

// superviseUntil runs supervise until the output has n lines, then stops it.
func superviseUntil(t *testing.T, h *host, goos string, args []string, n int) []noticeLine {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, h.env(goos), args) }()
	deadline := time.Now().Add(10 * time.Second)
	for strings.Count(h.stdout.String(), "\n") < n {
		select {
		case err := <-done:
			t.Fatalf("supervise ended: %v (%s)", err, h.stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("supervise wrote %q", h.stdout.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("supervise: %v", err)
	}
	var out []noticeLine
	for _, line := range strings.Split(strings.TrimSpace(h.stdout.String()), "\n") {
		var nl noticeLine
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&nl); err != nil {
			t.Fatalf("line %q is not one JSON notice: %v", line, err)
		}
		if _, err := time.Parse(time.RFC3339Nano, nl.At); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		out = append(out, nl)
	}
	return out
}

func TestSuperviseLinux(t *testing.T) {
	// Fail open: the front door is down, so the redirect is removed with
	// the one command and the notice is one JSON line.
	h := &host{}
	logPath := filepath.Join(t.TempDir(), "notices.jsonl")
	lines := superviseUntil(t, h, "linux", []string{"supervise", "-map", "80:8080,443:8443", "-probe", "127.0.0.1:8080,127.0.0.1:8443", "-start-wait", "0s", "-log", logPath}, 1)
	if lines[0].State != "bypassed" || !lines[0].FirstBypass || !lines[0].Down || lines[0].Error != "" || lines[0].ReturnAfterSeconds != 5 {
		t.Fatalf("notice: %+v", lines[0])
	}
	// One command, one transaction: the redirect table goes and the table
	// with the per-source meter comes.
	wantBypass, _ := linuxPlan([]portPair{{80, 8080}, {443, 8443}}, false, false, attach.BypassLimit{}).BypassCommand()
	if len(h.cmds) != 1 || !reflect.DeepEqual(h.cmds[0], wantBypass) ||
		!strings.Contains(h.cmds[0].Stdin, "tcp dport { 80, 443 }") || !strings.Contains(h.cmds[0].Stdin, "limit rate over 50/second burst 100 packets") {
		t.Fatalf("the supervisor ran %+v", h.cmds)
	}
	if logged, err := os.ReadFile(logPath); err != nil || string(logged) != h.stdout.String() {
		t.Fatalf("-log: %q, %v", logged, err)
	}
	// The limit comes from the flags.
	h = &host{}
	superviseUntil(t, h, "linux", []string{"supervise", "-map", "80:8080", "-probe", "127.0.0.1:8080", "-start-wait", "0s", "-bypass-rate", "7", "-bypass-burst", "9"}, 1)
	if len(h.cmds) != 1 || !strings.Contains(h.cmds[0].Stdin, "limit rate over 7/second burst 9 packets") {
		t.Fatalf("the supervisor ran %+v", h.cmds)
	}
	// It cannot be turned off, and attach takes the same flags as supervise.
	for _, bad := range [][]string{{"-bypass-rate", "0"}, {"-bypass-rate", "-1"}, {"-bypass-burst", "-1"}, {"-bypass-rate", "10001"}} {
		for _, verb := range []string{"supervise", "attach", "print"} {
			h = &host{}
			args := append([]string{verb, "-map", "80:8080"}, bad...)
			if verb == "supervise" {
				args = append(args, "-probe", "127.0.0.1:8080")
			}
			if err := run(context.Background(), h.env("linux"), args); err == nil || len(h.cmds) != 0 {
				t.Fatalf("%v was accepted: %v", args, err)
			}
		}
	}

	// Fail closed: the rule stays, nothing runs, and the notice says down.
	h = &host{}
	lines = superviseUntil(t, h, "linux", []string{"supervise", "-map", "80:8080", "-probe", "127.0.0.1:8080", "-fail-closed", "-start-wait", "0s"}, 1)
	if lines[0].State != "ok" || !lines[0].Down || lines[0].FirstBypass {
		t.Fatalf("fail-closed notice: %+v", lines[0])
	}
	if len(h.cmds) != 0 {
		t.Fatalf("fail closed ran %v", h.lines())
	}

	// A removal that fails is reported with its error and tried again.
	h = &host{fail: map[string]error{"nft": errors.New("permission denied")}}
	lines = superviseUntil(t, h, "linux", []string{"supervise", "-map", "80:8080", "-probe", "127.0.0.1:8080", "-start-wait", "0s"}, 1)
	if lines[0].State != "ok" || !strings.Contains(lines[0].Error, "permission denied") {
		t.Fatalf("failed removal: %+v", lines[0])
	}
}

// A front door that appears inside the start wait is not a failure.
func TestSuperviseStartWait(t *testing.T) {
	h := &host{outputs: map[string]string{"nft": "table inet wea_attach {\n}\n"}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, h.env("linux"), []string{"supervise", "-map", "80:8080", "-probe", "127.0.0.1:8080", "-start-wait", "30s"})
	}()
	time.Sleep(50 * time.Millisecond)
	h.setUp(true)
	time.Sleep(400 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if h.stdout.String() != "" || len(h.cmds) != 0 {
		t.Fatalf("a late start was treated as a failure: %q %v", h.stdout.String(), h.lines())
	}
}

// S-55: while the front door is up, the supervisor lists the redirect table
// and compares it with the record. A table that is gone (a flushed ruleset)
// or changed is loaded again, with a notice; a table that matches the
// record is left alone.
func TestSuperviseLinuxPutsBackAFlushedTable(t *testing.T) {
	record := filepath.Join(t.TempDir(), "attach.rule")
	listed := "table inet wea_attach {\n\tchain prerouting {\n\t}\n}\n"
	if err := os.WriteFile(record, []byte(listed), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"supervise", "-map", "80:8080", "-probe", "127.0.0.1:8080", "-start-wait", "0s", "-record", record}
	want, _ := linuxPlan([]portPair{{80, 8080}}, false, false, attach.BypassLimit{}).RedirectCommand()

	for name, table := range map[string]string{"flushed": "", "changed": "table inet wea_attach {\n}\n"} {
		h := &host{up: true}
		var mu sync.Mutex
		e := h.env("linux")
		e.output = func(_ context.Context, argv []string) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case strings.Join(argv, " ") == "nft list tables":
				return "table inet filter\n", nil
			case table == "":
				return "", errors.New("No such file or directory")
			}
			return table, nil
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- run(ctx, e, args) }()
		deadline := time.Now().Add(10 * time.Second)
		for !strings.Contains(h.stdout.String(), "loaded again") && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(h.stdout.String(), "the redirect was not in place; it was loaded again") {
			t.Fatalf("%s: no notice: %q", name, h.stdout.String())
		}
		h.mu.Lock()
		if len(h.cmds) == 0 || !reflect.DeepEqual(h.cmds[0], want) {
			t.Fatalf("%s: the supervisor ran %v", name, h.cmds)
		}
		h.mu.Unlock()
	}

	// The table as recorded: nothing runs.
	h := &host{up: true, outputs: map[string]string{"nft": listed}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, h.env("linux"), args) }()
	time.Sleep(time.Duration(4*attach.CheckEvery) * 5 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if h.stdout.String() != "" || len(h.lines()) != 0 {
		t.Fatalf("a table in place was loaded again: %q %v", h.stdout.String(), h.lines())
	}
}

func TestEncodeNotice(t *testing.T) {
	at := time.Date(2031, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600))
	got := string(encodeNotice(attach.Notice{State: attach.Filtering, At: at}))
	if got != `{"at":"2031-01-02T02:04:05Z","state":"ok","first_bypass":false,"down":false}`+"\n" {
		t.Fatalf("notice line: %s", got)
	}
	// The agent reads "state" and "first_bypass"; the wait is an added
	// field on bypass notices.
	got = string(encodeNotice(attach.Notice{State: attach.Bypassed, FirstBypass: true, Down: true, ReturnAfter: 10 * time.Second, At: at}))
	if got != `{"at":"2031-01-02T02:04:05Z","state":"bypassed","first_bypass":true,"down":true,"return_after_seconds":10}`+"\n" {
		t.Fatalf("notice line: %s", got)
	}
	got = string(encodeNotice(attach.Notice{State: attach.Filtering, At: at, Err: errors.New("line one\nline two")}))
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, `"error":"line one\nline two"`) {
		t.Fatalf("an error must stay on the one line: %s", got)
	}
}

var _ io.Writer = (*lockedBuffer)(nil)

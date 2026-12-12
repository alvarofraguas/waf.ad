package service

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// dirSize is what the log's directory holds on disk.
func dirSize(t *testing.T, dir string) (total int64, names []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		total += info.Size()
		names = append(names, e.Name())
	}
	return total, names
}

// Writing ten times the cap leaves the directory under the cap, and the
// newest lines are the ones kept (finding P-O17).
func TestLogStaysUnderCap(t *testing.T) {
	const limit = 64 << 10
	dir := t.TempDir()
	path := filepath.Join(dir, "program.log")
	log, err := OpenLog(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	var written int64
	last := 0
	for written < 10*limit {
		line := fmt.Sprintf("line %07d %s\n", last, strings.Repeat("x", 80))
		if n, err := log.Write([]byte(line)); err != nil || n != len(line) {
			t.Fatalf("write %d: n=%d err=%v", last, n, err)
		}
		written += int64(len(line))
		last++
		if total, _ := dirSize(t, dir); total > limit {
			t.Fatalf("after line %d the directory holds %d bytes, over the cap of %d", last, total, limit)
		}
	}
	last-- // the number of the newest line
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	total, names := dirSize(t, dir)
	if total > limit {
		t.Fatalf("the directory holds %d bytes, over the cap of %d", total, limit)
	}
	if len(names) != 2 {
		t.Fatalf("files: %v, want the log and the one before it", names)
	}
	previous, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatal(err)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(previous)+string(current), "\n"), "\n")
	// The kept lines are the newest ones, whole, in order, with no gap.
	first := last - len(lines) + 1
	for i, line := range lines {
		if want := fmt.Sprintf("line %07d ", first+i); !strings.HasPrefix(line, want) {
			t.Fatalf("kept line %d is %q, want it to start with %q", i, line, want)
		}
	}
	if kept := int64(len(previous) + len(current)); kept < limit/2-200 {
		t.Fatalf("only %d bytes are kept; at least half the cap (%d) should be", kept, limit/2)
	}
}

func TestLogRotatesAnOversizedFileAndLongWrite(t *testing.T) {
	const limit = 4 << 10
	dir := t.TempDir()
	path := filepath.Join(dir, "old.log")
	if err := os.WriteFile(path, bytes.Repeat([]byte("old line\n"), 2000), 0o640); err != nil {
		t.Fatal(err)
	}
	// A file left over the cap by a program without one is cut down at
	// the first open: what is over the half is dropped with the file.
	log, err := OpenLog(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if _, err := log.Write([]byte("first\n")); err != nil {
		t.Fatal(err)
	}
	// One write larger than a file keeps its end.
	big := strings.Repeat("a", limit) + "\nthe end\n"
	if n, err := log.Write([]byte(big)); err != nil || n != len(big) {
		t.Fatalf("n=%d err=%v", n, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(data), "the end\n") {
		t.Fatalf("the newest line is not at the end: %q", data[max(0, len(data)-40):])
	}
	// The file that was over the cap is the one thing allowed over it,
	// and only until the next rotation.
	for i := 0; i < 200; i++ {
		log.Write([]byte("more lines to rotate the old file away\n"))
	}
	if total, _ := dirSize(t, dir); total > limit {
		t.Fatalf("the directory holds %d bytes, over the cap of %d", total, limit)
	}
}

// A reader that holds the file cannot stop the cap: when the rename fails
// the file is emptied in place.
func TestLogCapHoldsWhenRenameFails(t *testing.T) {
	const limit = 4 << 10
	dir := t.TempDir()
	path := filepath.Join(dir, "held.log")
	// A directory in the place of PATH.1 that is not empty: it cannot be
	// removed and the rename onto it fails.
	if err := os.MkdirAll(filepath.Join(path+".1", "in-the-way"), 0o750); err != nil {
		t.Fatal(err)
	}
	log, err := OpenLog(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	for i := 0; i < 1000; i++ {
		if _, err := fmt.Fprintf(log, "line %04d\n", i); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > limit/2 {
		t.Fatalf("the file holds %d bytes, over its half of the cap", info.Size())
	}
	data, _ := os.ReadFile(path)
	if !strings.HasSuffix(string(data), "line 0999\n") {
		t.Fatalf("the newest line is not kept: %q", data)
	}
}

func TestStamp(t *testing.T) {
	var out bytes.Buffer
	w := Stamp(&out).(*stamped)
	w.now = func() time.Time { return time.Date(2026, 12, 6, 20, 0, 0, 5e6, time.UTC) }
	fmt.Fprint(w, "frontdoor: pack ")
	if out.Len() != 0 {
		t.Fatalf("half a line was written: %q", out.String())
	}
	fmt.Fprint(w, "refused\r\nsecond\n")
	want := "2026-12-06T20:00:00.005Z frontdoor: pack refused\n2026-12-06T20:00:00.005Z second\n"
	if out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
	// A line that never ends is passed on when it is long enough.
	out.Reset()
	w.Write(bytes.Repeat([]byte("z"), maxLine+10))
	if out.Len() < maxLine {
		t.Fatalf("an endless line was held back (%d bytes written)", out.Len())
	}
}

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, os.ErrInvalid }

func TestTeeWritesTheFileWhenTheConsoleFails(t *testing.T) {
	var file bytes.Buffer
	if _, err := Tee(failing{}, &file).Write([]byte("notice\n")); err == nil {
		t.Fatal("the first writer's error was dropped")
	}
	if file.String() != "notice\n" {
		t.Fatalf("the file got %q", file.String())
	}
}

func TestSplitLog(t *testing.T) {
	for _, c := range []struct {
		args       []string
		path, rest string
		bad        bool
	}{
		{args: nil},
		{args: []string{"run", "-dir", "d"}, rest: "run -dir d"},
		{args: []string{"-log-file", "a.log", "run"}, path: "a.log", rest: "run"},
		{args: []string{"--log-file", "a.log", "-listen", ":80"}, path: "a.log", rest: "-listen :80"},
		{args: []string{"-log-file=b.log", "supervise"}, path: "b.log", rest: "supervise"},
		{args: []string{"-listen", ":80", "-log-file", "late.log"}, rest: "-listen :80 -log-file late.log"},
		{args: []string{"log-file", "x"}, rest: "log-file x"},
		{args: []string{"-log-file"}, bad: true},
		{args: []string{"-log-file="}, bad: true},
	} {
		path, rest, err := SplitLog(c.args)
		if (err != nil) != c.bad {
			t.Errorf("%q: err %v", c.args, err)
			continue
		}
		if err == nil && (path != c.path || strings.Join(rest, " ") != c.rest) {
			t.Errorf("%q: path %q rest %q", c.args, path, rest)
		}
	}
}

// What the program writes to its standard error is in the file, timed, and
// still on the console; the program's own arguments arrive without the
// option.
func TestMainKeepsMessagesInTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "program.log")
	var console bytes.Buffer
	code := Main("program", []string{LogFlag, path, "-pack", "bad.pack"}, &console,
		func(ctx context.Context, args []string, stderr io.Writer, reload <-chan struct{}) int {
			if strings.Join(args, " ") != "-pack bad.pack" || reload != nil || ctx.Err() != nil {
				t.Errorf("args %q reload %v ctx %v", args, reload, ctx.Err())
			}
			fmt.Fprintln(stderr, "program: pack refused: signature does not verify")
			return 1
		})
	if code != 1 {
		t.Fatalf("status %d", code)
	}
	if console.String() != "program: pack refused: signature does not verify\n" {
		t.Fatalf("console: %q", console.String())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(data), "Z program: pack refused: signature does not verify\n") || !strings.HasPrefix(string(data), "20") {
		t.Fatalf("file: %q", data)
	}

	// Without the option nothing is created and the console is the output.
	console.Reset()
	if code := Main("program", []string{"status"}, &console, func(_ context.Context, args []string, stderr io.Writer, _ <-chan struct{}) int {
		fmt.Fprintln(stderr, "plain")
		return 0
	}); code != 0 || console.String() != "plain\n" {
		t.Fatalf("status %d console %q", code, console.String())
	}
	// A log file that cannot be opened is said, and the program does not run.
	console.Reset()
	if code := Main("program", []string{LogFlag, filepath.Join(path, "under-a-file", "x.log")}, &console, func(context.Context, []string, io.Writer, <-chan struct{}) int {
		t.Error("the program ran without its log")
		return 0
	}); code != 1 || !strings.Contains(console.String(), "log file cannot be opened") {
		t.Fatalf("status %d console %q", code, console.String())
	}
	if code := Main("program", []string{LogFlag}, &console, nil); code != 2 {
		t.Fatalf("status %d for an option without its file", code)
	}
}

// TestSuperviseLogIsBounded: 100,000 notices leave the log under its cap.
// The supervisor's log is opened with OpenLog at a 2 MiB cap; this test
// exercises the same path and verifies that many writes never exceed it.
func TestSuperviseLogIsBounded(t *testing.T) {
	const cap = 2 << 20
	dir := t.TempDir()
	path := filepath.Join(dir, "supervisor.log")
	log, err := OpenLog(path, cap)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100_000; i++ {
		line := fmt.Sprintf("2026-12-06T10:00:00Z supervisor: notice %06d: request rejected by rule deny-path at /admin/tools, source 203.0.113.%d\n", i, i%256)
		if _, err := log.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	total, _ := dirSize(t, dir)
	if total > cap {
		t.Fatalf("after 100,000 notices the directory holds %d bytes, over the cap of %d", total, cap)
	}
	if total < cap/4 {
		t.Fatalf("only %d bytes kept, the recent half should be near the cap", total)
	}
}

// Only the end of a file is read, and no more of it than was asked for.
func TestTailOf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "program.log.crash")
	if _, err := tailOf(path, 16); !os.IsNotExist(err) {
		t.Fatalf("a missing file: %v", err)
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := tailOf(path, 16); err != nil || string(data) != "short" {
		t.Fatalf("a short file: %q, %v", data, err)
	}
	// A sparse file far larger than the tail: reading it whole would take
	// its whole size in memory.
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	const size = 64 << 20
	if _, err := f.WriteAt([]byte("the last words\n"), size-15); err != nil {
		t.Fatal(err)
	}
	f.Close()
	allocs := testing.AllocsPerRun(1, func() {
		data, err := tailOf(path, 64<<10)
		if err != nil || len(data) != 64<<10 || !strings.HasSuffix(string(data), "the last words\n") {
			t.Errorf("tail of a large file: %d bytes, %v", len(data), err)
		}
	})
	if allocs > 64 {
		t.Fatalf("%v allocations for one tail", allocs)
	}
	if data, _ := tailOf(path, 15); string(data) != "the last words\n" {
		t.Fatalf("an exact tail: %q", data)
	}
}

// A cap that was asked for and is not in force is logged, the program
// runs, and Faults names it once.
func TestFaultsNameWhatMainRanWithout(t *testing.T) {
	faults.list = nil
	t.Cleanup(func() { faults.list = nil })
	ran := 0
	body := func(context.Context, []string, io.Writer, <-chan struct{}) int { ran++; return 0 }
	var console bytes.Buffer
	if code := Main("program", nil, &console, body); code != 0 || len(Faults()) != 0 {
		t.Fatalf("status %d, faults %v", code, Faults())
	}
	t.Setenv(EnvMemoryMax, "plenty")
	for i := 0; i < 2; i++ {
		if code := Main("program", nil, &console, body); code != 0 {
			t.Fatalf("status %d", code)
		}
	}
	if got := Faults(); len(got) != 1 || got[0] != FaultNoCaps || ran != 3 {
		t.Fatalf("faults %v, the program ran %d times", got, ran)
	}
	if !strings.Contains(console.String(), "resource caps are NOT in force") {
		t.Fatalf("console: %q", console.String())
	}
	got := Faults()
	got[0] = "changed"
	if Faults()[0] != FaultNoCaps {
		t.Fatal("Faults hands out its own list")
	}
}

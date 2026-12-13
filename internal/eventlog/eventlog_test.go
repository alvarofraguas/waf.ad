package eventlog

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type line struct {
	N    int    `json:"n"`
	Text string `json:"text"`
}

func read(t *testing.T, path string) []line {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []line
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var l line
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatalf("%s: a line is not JSON: %q", path, sc.Text())
		}
		out = append(out, l)
	}
	return out
}

func TestEventsAreJSONLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	l := Open(path)
	for i := 0; i < 100; i++ {
		l.Write(line{N: i, Text: "one \"quoted\"\nline"})
	}
	l.Close()
	got := read(t, path)
	if len(got) != 100 || got[99].N != 99 || l.Dropped() != 0 {
		t.Fatalf("%d lines, %d dropped", len(got), l.Dropped())
	}
	// A log opened again goes on at the end of the file.
	l = Open(path)
	l.Write(line{N: 100})
	l.Close()
	if got := read(t, path); len(got) != 101 {
		t.Fatalf("after a second open: %d lines", len(got))
	}
	// On Windows the file takes the access list of its directory, and the
	// mode bits say nothing of it.
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(path); err != nil || st.Mode().Perm()&0o007 != 0 {
			t.Fatalf("the file is open to every account: %v", st.Mode())
		}
	}
}

func TestRotationKeepsWholeLinesAndABoundedNumberOfFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	l := Open(path)
	l.SetMax(2000)
	text := strings.Repeat("x", 80)
	const total = 400
	for i := 0; i < total; i++ {
		l.Write(line{N: i, Text: text})
	}
	l.Close()
	names, _ := filepath.Glob(path + "*")
	if len(names) != Keep+1 {
		t.Fatalf("files: %v", names)
	}
	last := -1
	for i := Keep; i >= 0; i-- {
		name := path
		if i > 0 {
			name = path + "." + string(rune('0'+i))
		}
		st, err := os.Stat(name)
		if err != nil || st.Size() > 2000 {
			t.Fatalf("%s: %v, %d bytes", name, err, st.Size())
		}
		for _, got := range read(t, name) {
			if last >= 0 && got.N != last+1 {
				t.Fatalf("%s: line %d follows %d", name, got.N, last)
			}
			last = got.N
		}
	}
	if last != total-1 {
		t.Fatalf("the newest line is %d", last)
	}
}

func TestANilLogAndAnUnwritableFileNeverBlock(t *testing.T) {
	var none *Log
	none.Write(line{})
	none.SetMax(1)
	none.Close()
	if none.Dropped() != 0 {
		t.Fatal("a nil log counted")
	}
	l := Open(filepath.Join(t.TempDir(), "no-such-dir", "events.jsonl"))
	for i := 0; i < 3*buffered; i++ {
		l.Write(line{N: i})
	}
	l.Close()
	if l.Dropped() == 0 {
		t.Fatal("events for a file that cannot be opened were not counted")
	}
}

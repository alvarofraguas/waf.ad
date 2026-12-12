// Package service is what the long-running programs share on a host that has
// no journal: a log file with a size cap, and on Windows the entry point of
// a service (run_windows.go).
//
// Retention. A Log holds two files: PATH, which is written, and PATH.1, the
// file before it. Each is at most half the cap, so the two together never
// pass the cap, and the newest half-cap of lines is always on disk. Older
// lines are dropped; nothing is compressed and nothing is kept by age.
package service

import (
	"bytes"
	"io"
	"os"
	"sync"
	"time"
)

const (
	// DefaultLogCap is the cap of one program's log: 20 MiB on disk.
	DefaultLogCap = 20 << 20
	// minLogCap keeps a cap from being so small that one line fills it.
	minLogCap = 1 << 10
)

// tailOf reads the end of a file: at most max bytes of it. The rest of the
// file is not read, whatever its size.
func tailOf(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	from := int64(0)
	if info.Size() > max {
		from = info.Size() - max
	}
	return io.ReadAll(io.NewSectionReader(f, from, max))
}

// Log is a log file with a size cap. Writes are whole: a Write is never
// split between the two files.
type Log struct {
	mu   sync.Mutex
	path string
	half int64
	f    *os.File
	size int64
}

// OpenLog opens the log at path for appending. limit is the most the log may
// hold on disk, in bytes, over both of its files; zero means DefaultLogCap.
func OpenLog(path string, limit int64) (*Log, error) {
	if limit <= 0 {
		limit = DefaultLogCap
	}
	if limit < minLogCap {
		limit = minLogCap
	}
	l := &Log{path: path, half: limit / 2}
	if err := l.open(false); err != nil {
		return nil, err
	}
	// A file left over the limit by an older program is rotated now.
	if l.size > l.half {
		if err := l.rotate(); err != nil {
			return nil, err
		}
	}
	return l, nil
}

func (l *Log) open(truncate bool) error {
	flags := os.O_APPEND | os.O_CREATE | os.O_WRONLY
	if truncate {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(l.path, flags, 0o640)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, info.Size()
	return nil
}

// rotate makes the written file the previous one and starts a new file. When
// the file cannot be renamed (on Windows a reader may hold it open) it is
// emptied in place: the cap holds either way.
func (l *Log) rotate() error {
	if l.f != nil {
		l.f.Close()
		l.f = nil
	}
	previous := l.path + ".1"
	os.Remove(previous)
	if err := os.Rename(l.path, previous); err != nil && !os.IsNotExist(err) {
		return l.open(true)
	}
	return l.open(false)
}

// Write appends p. It returns len(p) unless the file could not be written.
func (l *Log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(p)
	if int64(len(p)) > l.half {
		// One write larger than a whole file: its end is kept, from the
		// start of a line where there is one.
		p = p[int64(len(p))-l.half:]
		if i := bytes.IndexByte(p, '\n'); i >= 0 && i+1 < len(p) {
			p = p[i+1:]
		}
	}
	if l.f == nil {
		if err := l.open(false); err != nil {
			return 0, err
		}
	}
	if l.size+int64(len(p)) > l.half {
		if err := l.rotate(); err != nil {
			return 0, err
		}
	}
	written, err := l.f.Write(p)
	l.size += int64(written)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// Close closes the file. A later Write opens it again.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// stamped puts the time in front of every line it passes on. The programs
// write their messages as whole lines with no time: on Linux the journal
// adds it.
type stamped struct {
	mu      sync.Mutex
	w       io.Writer
	now     func() time.Time
	partial []byte
}

// maxLine bounds a line that never ends.
const maxLine = 64 << 10

// Stamp returns a writer that passes each complete line to w as one Write,
// with the UTC time in front.
func Stamp(w io.Writer) io.Writer { return &stamped{w: w, now: time.Now} }

func (s *stamped) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			s.partial = append(s.partial, p...)
			if len(s.partial) < maxLine {
				return n, nil
			}
			p = nil
		} else {
			s.partial = append(s.partial, p[:i]...)
			p = p[i+1:]
		}
		line := append([]byte(s.now().UTC().Format("2006-01-02T15:04:05.000Z")+" "), bytes.TrimRight(s.partial, "\r")...)
		s.partial = s.partial[:0]
		if _, err := s.w.Write(append(line, '\n')); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// Tee returns a writer that writes to both. A failure of one does not keep
// the write from the other: a program started with no console still writes
// its file. The error returned is the first writer's.
func Tee(first, second io.Writer) io.Writer { return tee{first, second} }

type tee struct{ first, second io.Writer }

func (t tee) Write(p []byte) (int, error) {
	n, err := t.first.Write(p)
	t.second.Write(p)
	return n, err
}

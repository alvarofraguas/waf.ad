// Package eventlog writes the product's events as JSON lines to a file a
// log forwarder reads (SPEC.md section 13.2). One line is one event.
//
// A writer never waits for the disk: Write hands the event to a buffer and
// returns, and an event that finds the buffer full is counted and dropped.
// The front door calls it on the request path.
//
// The file is rotated by size: NAME becomes NAME.1, NAME.1 becomes NAME.2,
// up to Keep files, and the oldest is removed. A forwarder that follows the
// file by its identity reads the renamed file to its end.
package eventlog

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Keep is how many rotated files stay beside the one being written.
	Keep = 3
	// DefaultMax is the size at which the file is rotated when none is set.
	DefaultMax = 64 << 20
	// buffered is how many events may wait for the writer.
	buffered = 4096
	// flushEvery bounds how long a written event may stay in memory.
	flushEvery = time.Second
	// retryOpen is how long the writer waits before it tries a file that
	// could not be opened again.
	retryOpen = 10 * time.Second
)

// Log is one event file. The zero value is not usable; a nil *Log accepts
// every call and writes nothing.
type Log struct {
	path    string
	max     atomic.Int64
	ch      chan any
	done    chan struct{}
	dropped atomic.Uint64
	closing sync.Once

	// The writer's own state.
	f      *os.File
	w      *bufio.Writer
	size   int64
	failed time.Time
}

// Open returns the log that writes to path. The file is created at the
// first event, mode 0640, so the group of its directory can read it.
func Open(path string) *Log {
	l := &Log{path: path, ch: make(chan any, buffered), done: make(chan struct{})}
	l.max.Store(DefaultMax)
	go l.run()
	return l
}

// SetMax sets the size in bytes at which the file is rotated.
func (l *Log) SetMax(n int64) {
	if l != nil && n > 0 {
		l.max.Store(n)
	}
}

// Write queues one event, a value encoding/json can encode and that the
// caller does not change afterwards. It does not block.
func (l *Log) Write(event any) {
	if l == nil {
		return
	}
	select {
	case l.ch <- event:
	default:
		l.dropped.Add(1)
	}
}

// Dropped returns how many events found the buffer full or the file
// unwritable.
func (l *Log) Dropped() uint64 {
	if l == nil {
		return 0
	}
	return l.dropped.Load()
}

// Close writes what is queued and closes the file.
func (l *Log) Close() {
	if l == nil {
		return
	}
	l.closing.Do(func() { close(l.ch) })
	<-l.done
}

func (l *Log) run() {
	defer close(l.done)
	tick := time.NewTicker(flushEvery)
	defer tick.Stop()
	for {
		select {
		case ev, ok := <-l.ch:
			if !ok {
				l.shut()
				return
			}
			l.put(ev)
		case <-tick.C:
			if l.w != nil {
				l.w.Flush()
			}
		}
	}
}

func (l *Log) put(ev any) {
	line, err := json.Marshal(ev)
	if err != nil {
		l.dropped.Add(1)
		return
	}
	line = append(line, '\n')
	if l.f != nil && l.size+int64(len(line)) > l.max.Load() && l.size > 0 {
		l.shut()
		l.rotate()
	}
	if l.f == nil && !l.open() {
		l.dropped.Add(1)
		return
	}
	n, err := l.w.Write(line)
	l.size += int64(n)
	if err != nil {
		l.dropped.Add(1)
		l.shut()
	}
}

func (l *Log) open() bool {
	if !l.failed.IsZero() && time.Since(l.failed) < retryOpen {
		return false
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		l.failed = time.Now()
		return false
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		l.failed = time.Now()
		return false
	}
	l.f, l.w, l.size, l.failed = f, bufio.NewWriterSize(f, 64<<10), st.Size(), time.Time{}
	return true
}

func (l *Log) shut() {
	if l.f == nil {
		return
	}
	l.w.Flush()
	l.f.Close()
	l.f, l.w = nil, nil
}

// rotate renames the closed file and the kept ones up by one.
func (l *Log) rotate() {
	os.Remove(fmt.Sprintf("%s.%d", l.path, Keep))
	for i := Keep - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", l.path, i), fmt.Sprintf("%s.%d", l.path, i+1))
	}
	os.Rename(l.path, l.path+".1")
}

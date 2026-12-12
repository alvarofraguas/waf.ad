package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// heldEntry is a listener that waits in Accept until it is closed.
type heldEntry struct {
	closed chan struct{}
	once   sync.Once
}

func (h *heldEntry) Accept() (io.ReadWriteCloser, error) {
	<-h.closed
	return nil, errors.New("closed")
}
func (h *heldEntry) Close() error                       { h.once.Do(func() { close(h.closed) }); return nil }
func (h *heldEntry) Authorized(io.ReadWriteCloser) bool { return true }

type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// An entry that cannot be opened, because another process holds its name,
// is not given up: the front door says so once, tries again, and serves the
// entry as soon as the name is free. Stopping closes it.
func TestOperatorEntryIsTriedAgain(t *testing.T) {
	var mu sync.Mutex
	attempts := 0
	entry := &heldEntry{closed: make(chan struct{})}
	listen := func() (operatorListener, error) {
		mu.Lock()
		defer mu.Unlock()
		if attempts++; attempts <= 3 {
			return nil, errors.New("another process already holds the pipe")
		}
		return entry, nil
	}
	serving := make(chan operatorListener, 1)
	serve := func(l operatorListener) {
		serving <- l
		l.Accept()
	}
	var log lockedLog
	stop, tried, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		keepOperatorEntry(listen, serve, 5*time.Millisecond, stop, tried, &log)
		close(ended)
	}()
	select {
	case <-tried:
	case <-time.After(5 * time.Second):
		t.Fatal("the first attempt was not reported")
	}
	select {
	case l := <-serving:
		if l != operatorListener(entry) {
			t.Fatal("another listener is served")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the entry was not opened after the name was free")
	}
	text := log.String()
	if strings.Count(text, "operator entry NOT open") != 1 || !strings.Contains(text, "another process already holds the pipe") {
		t.Fatalf("the failure is logged %d times:\n%s", strings.Count(text, "operator entry NOT open"), text)
	}
	if !strings.Contains(text, "operator entry open\n") {
		t.Fatalf("the recovery is not logged:\n%s", text)
	}
	close(stop)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the entry was not closed at the stop")
	}
	select {
	case <-entry.closed:
	default:
		t.Fatal("the listener is still open")
	}
}

// An entry that opens at once is served without a word.
func TestOperatorEntryOpensAtOnce(t *testing.T) {
	entry := &heldEntry{closed: make(chan struct{})}
	var log lockedLog
	stop, tried, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		keepOperatorEntry(func() (operatorListener, error) { return entry, nil },
			func(l operatorListener) { l.Accept() }, time.Hour, stop, tried, &log)
		close(ended)
	}()
	<-tried
	close(stop)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the entry was not closed at the stop")
	}
	if log.String() != "" {
		t.Fatalf("logged: %s", log.String())
	}
}

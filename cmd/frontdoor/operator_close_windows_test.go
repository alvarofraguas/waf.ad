//go:build windows

package main

import (
	"testing"
	"time"
)

// Live finding (2026-12-07): the front door did not stop when the
// service manager asked, because closing the operator pipe waited on the
// pending ConnectNamedPipe. Close must end a pending Accept.
func TestOperatorCloseEndsAPendingAccept(t *testing.T) {
	l, err := listenOperator(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan error, 1)
	go func() {
		_, err := l.Accept()
		accepted <- err
	}()
	time.Sleep(200 * time.Millisecond)
	closed := make(chan struct{})
	go func() { l.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close blocked while an Accept was waiting")
	}
	select {
	case err := <-accepted:
		if err == nil {
			t.Fatal("Accept returned a connection after Close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Accept still waits after Close")
	}
}

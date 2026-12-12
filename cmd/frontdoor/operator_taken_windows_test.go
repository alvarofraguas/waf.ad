//go:build windows

package main

import (
	"strings"
	"testing"
)

// A pipe name that is already held is never joined: the second creation
// fails and says that another process holds the name. Once the name is
// free the pipe is created again.
func TestOperatorPipeNameAlreadyHeld(t *testing.T) {
	dir := t.TempDir()
	first, err := listenOperator(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := listenOperator(dir)
	if err == nil {
		second.Close()
		first.Close()
		t.Fatal("a second server was made on a pipe that is already held")
	}
	if !strings.Contains(err.Error(), "another process already holds the pipe") {
		t.Fatalf("the failure does not say why: %v", err)
	}
	first.Close()
	again, err := listenOperator(dir)
	if err != nil {
		t.Fatalf("the name is free and the pipe was not created: %v", err)
	}
	again.Close()
}

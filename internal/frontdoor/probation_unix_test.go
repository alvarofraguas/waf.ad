//go:build !windows

package frontdoor

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A pipe in the place of the record is not read, and reading does not wait
// for a writer.
func TestReadProbationDoesNotWaitOnAPipe(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, FileProbation), 0o600); err != nil {
		t.Skip("no pipe here:", err)
	}
	done := make(chan error, 1)
	go func() {
		rec, err := ReadProbation(dir)
		if rec != nil {
			err = nil
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a pipe was read as the record")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading the record waits on a pipe")
	}
}

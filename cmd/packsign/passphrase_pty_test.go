//go:build linux || darwin

package main

import (
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// openPTY opens a pseudo-terminal pair: the side a program reads its
// terminal from, and the side that types into it.
func openPTY(t *testing.T) (term, typist *os.File) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}
	master := os.NewFile(uintptr(fd), "ptmx")
	name, err := ptyName(fd)
	if err != nil {
		master.Close()
		t.Skipf("pseudo-terminal: %v", err)
	}
	slave, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		t.Skipf("pseudo-terminal %s: %v", name, err)
	}
	t.Cleanup(func() { slave.Close(); master.Close() })
	return slave, master
}

func echoOn(t *testing.T, f *os.File) bool {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), ioctlGetTermios)
	if err != nil {
		t.Fatal(err)
	}
	return tio.Lflag&unix.ECHO != 0
}

// S-36: a passphrase typed at a terminal is not echoed, and the terminal is
// put back as it was afterwards.
func TestPassphraseIsNotEchoed(t *testing.T) {
	term, typist := openPTY(t)
	if !echoOn(t, term) {
		t.Skip("the pseudo-terminal starts without echo")
	}
	stdin, stderr := os.Stdin, os.Stderr
	os.Stdin = term
	devnull, _ := os.Open(os.DevNull)
	os.Stderr = devnull
	defer func() { os.Stdin, os.Stderr = stdin, stderr; devnull.Close() }()

	type answer struct {
		pp  []byte
		err error
	}
	done := make(chan answer, 1)
	ask := defaultAskPassphrase
	go func() {
		pp, err := ask("passphrase: ")
		done <- answer{pp, err}
	}()
	// Wait until the reader has the terminal, then look at its echo flag.
	deadline := time.Now().Add(2 * time.Second)
	for echoOn(t, term) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if echoOn(t, term) {
		typist.Write([]byte("hunter2\n"))
		<-done
		t.Fatal("the terminal echoes the passphrase while it is typed")
	}
	typist.Write([]byte("hunter2\n"))
	got := <-done
	if got.err != nil || string(got.pp) != "hunter2" {
		t.Fatalf("passphrase %q, %v", got.pp, got.err)
	}
	if !echoOn(t, term) {
		t.Fatal("the terminal's echo was not put back")
	}
}

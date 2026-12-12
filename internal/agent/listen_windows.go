//go:build windows

package agent

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// On Windows the local socket is a pair of named pipes, one per direction:
// NAME-notices (the agent writes) and NAME-taps (the agent reads). Two pipes
// are used because a synchronous pipe handle serializes its reads and
// writes, and the agent must be able to write a notice while it waits for a
// tap. Both carry the same DACL: SYSTEM and the notifier account, nobody
// else, and remote clients are rejected.
var (
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	advapi32                = syscall.NewLazyDLL("advapi32.dll")
	procCreateNamedPipe     = kernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe    = kernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe = kernel32.NewProc("DisconnectNamedPipe")
	procCancelIoEx          = kernel32.NewProc("CancelIoEx")
	procSDDLToDescriptor    = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
)

const (
	pipeAccessInbound         = 0x1
	pipeAccessOutbound        = 0x2
	fileFlagFirstPipeInstance = 0x00080000
	pipeRejectRemoteClients   = 0x8
	errorPipeConnected        = syscall.Errno(535)
	sddlRevision1             = 1
)

// PipeNames returns the two pipe names behind one configured name.
func PipeNames(name string) (notices, taps string) {
	if name == "" {
		name = DefaultPipe
	}
	return name + "-notices", name + "-taps"
}

func createPipe(name string, access uint32, sddl string) (syscall.Handle, error) {
	sddl16, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return 0, err
	}
	var descriptor uintptr
	if r, _, e := procSDDLToDescriptor.Call(uintptr(unsafe.Pointer(sddl16)), sddlRevision1, uintptr(unsafe.Pointer(&descriptor)), 0); r == 0 {
		return 0, e
	}
	defer syscall.LocalFree(syscall.Handle(descriptor))
	sa := syscall.SecurityAttributes{SecurityDescriptor: descriptor}
	sa.Length = uint32(unsafe.Sizeof(sa))
	name16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	h, _, e := procCreateNamedPipe.Call(uintptr(unsafe.Pointer(name16)),
		uintptr(access|fileFlagFirstPipeInstance), pipeRejectRemoteClients,
		1, 64<<10, 64<<10, 0, uintptr(unsafe.Pointer(&sa)))
	if syscall.Handle(h) == syscall.InvalidHandle {
		return 0, e
	}
	return syscall.Handle(h), nil
}

func connectPipe(h syscall.Handle) error {
	if r, _, e := procConnectNamedPipe.Call(uintptr(h), 0); r == 0 && e != errorPipeConnected {
		return e
	}
	return nil
}

// pairTimeout bounds the wait for a notifier's second pipe (taps) after it
// opened the first (notices). A notifier that gave up between the two must
// not leave the notices pipe connected to nobody: with one instance, every
// later notifier would then be told "all pipe instances are busy" for ever
// (live finding, 2026-12-07).
var pairTimeout = 5 * time.Second

type pipeListener struct {
	out, in syscall.Handle
	// tapsName is the taps pipe's name, opened by the agent itself to end
	// a wait for a notifier that never came.
	tapsName string
	// idle holds one token while no notifier is connected. The pipes have
	// one instance each, so the next client is accepted only after the
	// last one was disconnected.
	idle chan struct{}
	once sync.Once
}

// pipeConn is one connected notifier: both pipes. It reads and writes the
// listener's handles directly and never owns them.
type pipeConn struct {
	l    *pipeListener
	once sync.Once
}

func (c *pipeConn) Read(p []byte) (int, error) {
	n, err := syscall.Read(c.l.in, p)
	if err == nil && n == 0 && len(p) > 0 {
		return 0, io.EOF // the client closed its end
	}
	return n, err
}

func (c *pipeConn) Write(p []byte) (int, error) { return syscall.Write(c.l.out, p) }

// Close disconnects the client and leaves the pipe instances for the next
// one.
func (c *pipeConn) Close() error {
	c.once.Do(func() {
		procDisconnectNamedPipe.Call(uintptr(c.l.out))
		procDisconnectNamedPipe.Call(uintptr(c.l.in))
		c.l.idle <- struct{}{}
	})
	return nil
}

func (l *pipeListener) Accept() (io.ReadWriteCloser, error) {
	<-l.idle
	if err := connectPipe(l.out); err != nil {
		// A client that opened and closed the pipe before this call leaves
		// it "being closed" (ERROR_NO_DATA). Until it is disconnected every
		// retry gets the same error and every client "all pipe instances
		// are busy" (live finding, 2026-12-07).
		procDisconnectNamedPipe.Call(uintptr(l.out))
		l.idle <- struct{}{}
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- connectPipe(l.in) }()
	select {
	case err := <-done:
		if err != nil {
			procDisconnectNamedPipe.Call(uintptr(l.out))
			procDisconnectNamedPipe.Call(uintptr(l.in))
			l.idle <- struct{}{}
			return nil, err
		}
		return &pipeConn{l: l}, nil
	case <-time.After(pairTimeout):
	}
	// The notifier opened notices and not taps. End the wait on taps by
	// opening it from here, then free both instances for the next notifier.
	name16, err := syscall.UTF16PtrFromString(l.tapsName)
	if err == nil {
		var h syscall.Handle
		h, err = syscall.CreateFile(name16, syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, 0, 0)
		if err == nil {
			<-done
			syscall.CloseHandle(h)
		}
	}
	if err != nil {
		// The wait on taps could not be ended; it ends when a notifier
		// opens taps. Keep the pair state as it is.
		go func() {
			<-done
			procDisconnectNamedPipe.Call(uintptr(l.out))
			procDisconnectNamedPipe.Call(uintptr(l.in))
			l.idle <- struct{}{}
		}()
		return nil, fmt.Errorf("notifier opened the notices pipe but not the taps pipe, and opening taps here failed: %w", err)
	}
	procDisconnectNamedPipe.Call(uintptr(l.out))
	procDisconnectNamedPipe.Call(uintptr(l.in))
	l.idle <- struct{}{}
	return nil, errors.New("notifier opened the notices pipe but not the taps pipe in time; both freed")
}

// Close ends a pending Accept first: CloseHandle on a pipe handle another
// thread waits on in ConnectNamedPipe blocks, and the agent would not stop.
func (l *pipeListener) Close() error {
	l.once.Do(func() {
		procCancelIoEx.Call(uintptr(l.out), 0)
		procCancelIoEx.Call(uintptr(l.in), 0)
		syscall.CloseHandle(l.out)
		syscall.CloseHandle(l.in)
	})
	return nil
}

// listenNotifier creates the two pipes. The DACL is protected (no
// inheritance) and names SYSTEM, Administrators for inspection by an
// operator, and the notifier account with read and write only.
func listenNotifier(dir string, cfg *Config) (notifierListener, error) {
	sid := cfg.NotifierSID
	if sid == "" {
		// No default account (it was LOCAL SERVICE, which every service
		// that runs as it shares): the pipes are for the notifier's own
		// account only, and agent.json must name it (S-43).
		return nil, errors.New("notifier_sid is not set in agent.json: the notifier pipes are not opened; set it to the SID of the notifier's service account (install-agent.ps1 writes it)")
	}
	if !sidRE.MatchString(sid) {
		return nil, errors.New("notifier_sid is not a SID")
	}
	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;" + sid + ")"
	notices, taps := PipeNames(cfg.Pipe)
	out, err := createPipe(notices, pipeAccessOutbound, sddl)
	if err != nil {
		return nil, err
	}
	in, err := createPipe(taps, pipeAccessInbound, sddl)
	if err != nil {
		syscall.CloseHandle(out)
		return nil, err
	}
	l := &pipeListener{out: out, in: in, tapsName: taps, idle: make(chan struct{}, 1)}
	l.idle <- struct{}{}
	return l, nil
}

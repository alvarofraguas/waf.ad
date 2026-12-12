package main

import (
	"fmt"
	"io"
	"sync"
	"syscall"
	"unsafe"

	"web-edge-agent/cmd/frontdoor/operator"
)

// On Windows the operator entry is one named pipe, read and write, with one
// instance. Its DACL is protected (no inheritance) and names SYSTEM and
// nobody else: the agent runs as SYSTEM, and the account the front door runs
// as is not on the list. Remote clients are rejected.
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
	pipeAccessDuplex          = 0x3
	fileFlagFirstPipeInstance = 0x00080000
	pipeRejectRemoteClients   = 0x8
	errorPipeConnected        = syscall.Errno(535)
	errorAccessDenied         = syscall.Errno(5)
	errorPipeBusy             = syscall.Errno(231)
	sddlRevision1             = 1
	// operatorSDDL: a protected DACL with one entry, all access for SYSTEM.
	operatorSDDL = "D:P(A;;GA;;;SY)"
)

type pipeOperator struct {
	h    syscall.Handle
	once sync.Once
}

// pipeConn is the connected client. It uses the listener's handle and never
// owns it.
type pipeConn struct {
	h    syscall.Handle
	once sync.Once
}

func (c *pipeConn) Read(p []byte) (int, error) {
	n, err := syscall.Read(c.h, p)
	if err == nil && n == 0 && len(p) > 0 {
		return 0, io.EOF // the client closed its end
	}
	return n, err
}

func (c *pipeConn) Write(p []byte) (int, error) { return syscall.Write(c.h, p) }

// Close lets the client read the answer, disconnects it, and leaves the
// pipe instance for the next one.
func (c *pipeConn) Close() error {
	c.once.Do(func() {
		syscall.FlushFileBuffers(c.h)
		procDisconnectNamedPipe.Call(uintptr(c.h))
	})
	return nil
}

func (l *pipeOperator) Accept() (io.ReadWriteCloser, error) {
	if r, _, e := procConnectNamedPipe.Call(uintptr(l.h), 0); r == 0 && e != errorPipeConnected {
		return nil, e
	}
	return &pipeConn{h: l.h}, nil
}

// Close ends a pending Accept first: CloseHandle on a pipe handle another
// thread waits on in ConnectNamedPipe blocks, and the front door then never
// stops when the service manager asks (live finding, 2026-12-07:
// "the program did not end in time after the stop request").
func (l *pipeOperator) Close() error {
	l.once.Do(func() {
		procCancelIoEx.Call(uintptr(l.h), 0)
		syscall.CloseHandle(l.h)
	})
	return nil
}

// Authorized is always true: the DACL already refused every account but
// SYSTEM when the pipe was opened.
func (l *pipeOperator) Authorized(io.ReadWriteCloser) bool { return true }

// listenOperator creates the pipe of this front door. The name comes from
// the state directory, so each front door has its own. FIRST_PIPE_INSTANCE
// makes the call fail when another process already holds the name: the
// front door never becomes a second server of a pipe somebody else made.
func listenOperator(stateDir string) (operatorListener, error) {
	sddl16, err := syscall.UTF16PtrFromString(operatorSDDL)
	if err != nil {
		return nil, err
	}
	var descriptor uintptr
	if r, _, e := procSDDLToDescriptor.Call(uintptr(unsafe.Pointer(sddl16)), sddlRevision1, uintptr(unsafe.Pointer(&descriptor)), 0); r == 0 {
		return nil, e
	}
	defer syscall.LocalFree(syscall.Handle(descriptor))
	sa := syscall.SecurityAttributes{SecurityDescriptor: descriptor}
	sa.Length = uint32(unsafe.Sizeof(sa))
	name16, err := syscall.UTF16PtrFromString(operator.PipeName(stateDir))
	if err != nil {
		return nil, err
	}
	h, _, e := procCreateNamedPipe.Call(uintptr(unsafe.Pointer(name16)),
		uintptr(pipeAccessDuplex|fileFlagFirstPipeInstance), pipeRejectRemoteClients,
		1, operator.MaxRequest, operator.MaxRequest, 0, uintptr(unsafe.Pointer(&sa)))
	if syscall.Handle(h) == syscall.InvalidHandle {
		return nil, pipeTaken(operator.PipeName(stateDir), e)
	}
	return &pipeOperator{h: syscall.Handle(h)}, nil
}

// pipeTaken says what a failed creation of the pipe means. With
// FIRST_PIPE_INSTANCE the system answers "access denied" or "busy" when the
// name exists already: another process holds it.
func pipeTaken(name string, err error) error {
	if err == errorAccessDenied || err == errorPipeBusy {
		return fmt.Errorf("another process already holds the pipe %s (%w); it is not this front door, and the agent will not talk to it", name, err)
	}
	return err
}

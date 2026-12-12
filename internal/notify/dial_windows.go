//go:build windows

package notify

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// pipes is the agent's pair of named pipes: notices come in on one, taps go
// out on the other.
type pipes struct{ notices, taps *os.File }

func (p pipes) Read(b []byte) (int, error)  { return p.notices.Read(b) }
func (p pipes) Write(b []byte) (int, error) { return p.taps.Write(b) }
func (p pipes) Close() error {
	p.notices.Close()
	return p.taps.Close()
}

// agentAccount reports whether the account a pipe's server runs as is the
// agent's: LocalSystem, the account install-agent.ps1 gives the agent's
// service. Tests replace it.
var agentAccount = func(sid *windows.SID) bool { return sid.IsWellKnown(windows.WinLocalSystemSid) }

// openPipe opens one of the agent's pipes (S-39). The open carries a
// security quality of service at the identification level: whatever process
// holds the pipe name can learn who the notifier is, and cannot act as its
// account. The pipe's server must then be a process of the agent's account;
// a pipe another account created first (a squatter) is closed unread.
func openPipe(name string, access uint32) (*os.File, error) {
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name16, access, 0, nil, windows.OPEN_EXISTING,
		windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	if err := checkServer(h); err != nil {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return os.NewFile(uintptr(h), name), nil
}

// errNotTheAgent means a pipe of the agent's name is served by a process of
// another account.
var errNotTheAgent = errors.New("the pipe is not served by the agent's account; it is not used")

// checkServer reads the account of the process that serves the pipe.
func checkServer(h windows.Handle) error {
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil {
		return fmt.Errorf("the pipe's server cannot be identified: %w", err)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("the pipe's server cannot be identified: %w", err)
	}
	defer windows.CloseHandle(proc)
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token); err != nil {
		return fmt.Errorf("the pipe's server cannot be identified: %w", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("the pipe's server cannot be identified: %w", err)
	}
	if !agentAccount(user.User.Sid) {
		return fmt.Errorf("%w (served by %s)", errNotTheAgent, user.User.Sid)
	}
	return nil
}

// dial opens NAME-notices for reading and NAME-taps for writing, in the
// order the agent accepts them.
func dial(socket string) (io.ReadWriteCloser, error) {
	notices, err := openPipe(socket+"-notices", windows.GENERIC_READ)
	if err != nil {
		return nil, err
	}
	// The agent arms the taps pipe right after it accepts notices; give it
	// a moment instead of dropping the half-made pair at the first "busy".
	var taps *os.File
	for i := 0; ; i++ {
		taps, err = openPipe(socket+"-taps", windows.GENERIC_WRITE)
		if err == nil || i == 20 || !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		notices.Close()
		return nil, err
	}
	return pipes{notices, taps}, nil
}

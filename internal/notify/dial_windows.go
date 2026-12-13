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

// agentOwner reports whether the owner of a pipe is the one a pipe of the
// agent has. The agent's service runs as LocalSystem, and what LocalSystem
// creates is owned by the Administrators group or by LocalSystem itself. No
// other account can make a pipe with either owner. Tests replace it.
var agentOwner = func(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

// serverAccount reads the account of the process that serves the pipe.
// Tests replace it.
var serverAccount = func(h windows.Handle) (*windows.SID, error) {
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil {
		return nil, err
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(proc)
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token); err != nil {
		return nil, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid.Copy()
}

// pipeOwner reads the owner of the pipe. Every instance of a pipe name has
// the security descriptor its first creator gave it, so the owner names the
// account that created the pipe, and the right to read it comes with the
// right to open the pipe.
func pipeOwner(h windows.Handle) (*windows.SID, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, err
	}
	if owner == nil {
		return nil, errors.New("the pipe has no owner")
	}
	return owner.Copy()
}

// checkServer makes sure the pipe is the agent's. The account of the
// serving process is read when the notifier may read it. The notifier's
// own service account may not open a process of LocalSystem: the pipe's
// owner then says who created it.
func checkServer(h windows.Handle) error {
	sid, err := serverAccount(h)
	if err == nil {
		if !agentAccount(sid) {
			return fmt.Errorf("%w (served by %s)", errNotTheAgent, sid)
		}
		return nil
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("the pipe's server cannot be identified: %w", err)
	}
	owner, err := pipeOwner(h)
	if err != nil {
		return fmt.Errorf("the pipe's server cannot be identified: %w", err)
	}
	if !agentOwner(owner) {
		return fmt.Errorf("%w (owned by %s)", errNotTheAgent, owner)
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

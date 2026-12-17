//go:build windows

package agent

import (
	"context"
	"io"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"web-edge-agent/cmd/frontdoor/operator"
)

// On Windows the request goes to a named pipe, and the agent first asks
// who serves it (doorServer): each site's front door runs as the account
// of its own service.
var (
	hostUnblock = func(ctx context.Context, site Site, source string) error {
		return unblockThrough(doorDialer(site))(ctx, site, source)
	}
	hostRefuse = func(ctx context.Context, site Site, source string, on bool) error {
		return refuseThrough(doorDialer(site))(ctx, site, source, on)
	}
	hostEdgeFix = func(ctx context.Context, site Site, verb operator.Verb, kind, arg, value string) error {
		return fixThrough(doorDialer(site))(ctx, site, verb, kind, arg, value)
	}
	hostMissPath = func(ctx context.Context, site Site, family, template string) error {
		return missPathThrough(doorDialer(site))(ctx, site, family, template)
	}
)

const (
	errorPipeBusy = syscall.Errno(231)
	// securitySQOSPresent with the anonymous level (0): whatever process
	// holds the pipe name cannot act as the agent's account.
	securitySQOSPresent = 0x00100000
)

// doorDialer dials the operator pipe of one site's front door and accepts
// it only when that front door serves it.
func doorDialer(site Site) func(ctx context.Context, stateDir string) (io.ReadWriteCloser, error) {
	return func(ctx context.Context, stateDir string) (io.ReadWriteCloser, error) {
		return dialDoor(ctx, operator.PipeName(stateDir), func(serverSID string) error {
			return doorServer(serverSID, site.Port)
		})
	}
}

// dialDoor opens the named pipe of a front door's operator entry. The
// pipe has one instance; while the front door is answering another request
// the open is tried again until ctx ends. accept is given the SID of the
// account that serves the pipe before anything is written to it; when it
// refuses, the pipe is closed and nothing was sent.
func dialDoor(ctx context.Context, name string, accept func(serverSID string) error) (io.ReadWriteCloser, error) {
	name16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	for {
		h, err := syscall.CreateFile(name16, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
			syscall.OPEN_EXISTING, securitySQOSPresent, 0)
		if err == nil {
			// An account that cannot be read is an empty SID, which no
			// front door has.
			sid, _ := pipeServerSID(windows.Handle(h))
			if err := accept(sid); err != nil {
				syscall.CloseHandle(h)
				return nil, err
			}
			return os.NewFile(uintptr(h), name), nil
		}
		if err != errorPipeBusy {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// pipeServerSID is the SID of the account of the process that serves the
// pipe behind a client handle.
func pipeServerSID(pipe windows.Handle) (string, error) {
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(pipe, &pid); err != nil {
		return "", err
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(process)
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return "", err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

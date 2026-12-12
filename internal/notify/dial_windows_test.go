//go:build windows

package notify

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// squat creates a pipe of the given name in this process, as a squatter
// that got the name before the agent would. The pipe exists when squat
// returns.
func squat(t *testing.T, name string) {
	t.Helper()
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateNamedPipe(name16, windows.PIPE_ACCESS_DUPLEX, windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT, 1, 4096, 4096, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
}

// selfSID is the account this test process runs as. It may be LocalSystem
// (the CI runner is), so the tests below decide the agent's account
// themselves instead of relying on the runner's.
func selfSID(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid
}

// withAgentAccount makes ok the check of the agent's account for one test.
func withAgentAccount(t *testing.T, ok func(*windows.SID) bool) {
	old := agentAccount
	agentAccount = ok
	t.Cleanup(func() { agentAccount = old })
}

// S-39: a pipe of the agent's name served by a process of another account
// than the agent's is not used: the notifier closes it unread. Here the
// agent's account is set to "anyone but this process", so this process's
// pipe is the squatter whatever account the test runs as. Both pipes of the
// pair are squatted, so the refusal is the account check on the first one.
func TestPipeOfAnotherAccountIsRefused(t *testing.T) {
	self := selfSID(t)
	withAgentAccount(t, func(sid *windows.SID) bool { return !sid.Equals(self) })
	name := fmt.Sprintf(`\\.\pipe\wea-notify-test-squat-%d`, os.Getpid())
	squat(t, name+"-notices")
	squat(t, name+"-taps")
	if _, err := dial(name); !errors.Is(err, errNotTheAgent) {
		t.Fatalf("dial a squatted pipe: %v, want errNotTheAgent", err)
	}
	if _, err := openPipe(name+"-taps", windows.GENERIC_WRITE); !errors.Is(err, errNotTheAgent) {
		t.Fatalf("open the squatted taps pipe: %v, want errNotTheAgent", err)
	}
}

// With this process's account as the agent's, the same open with its
// security quality of service succeeds: the refusal above is the account
// check, not the open.
func TestPipeOfTheAgentsAccountIsOpened(t *testing.T) {
	self := selfSID(t)
	withAgentAccount(t, func(sid *windows.SID) bool { return sid.Equals(self) })
	name := fmt.Sprintf(`\\.\pipe\wea-notify-test-own-%d`, os.Getpid())
	squat(t, name+"-notices")
	f, err := openPipe(name+"-notices", windows.GENERIC_READ)
	if err != nil {
		t.Fatalf("a pipe of the expected account was refused: %v", err)
	}
	f.Close()
}

// The default check takes LocalSystem, the agent's service account, and no
// other account.
func TestAgentAccountIsLocalSystem(t *testing.T) {
	for _, tc := range []struct {
		kind windows.WELL_KNOWN_SID_TYPE
		want bool
	}{
		{windows.WinLocalSystemSid, true},
		{windows.WinLocalServiceSid, false},
		{windows.WinNetworkServiceSid, false},
		{windows.WinBuiltinAdministratorsSid, false},
	} {
		sid, err := windows.CreateWellKnownSid(tc.kind)
		if err != nil {
			t.Fatal(err)
		}
		if got := agentAccount(sid); got != tc.want {
			t.Errorf("%s: agent account = %v, want %v", sid, got, tc.want)
		}
	}
}

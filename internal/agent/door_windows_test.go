//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// ownSID is the SID of the account the test runs as.
func ownSID(t *testing.T) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid.String()
}

// servePipe makes a one-instance pipe in the test's own process and
// reports, for each client, how many bytes it sent before it went away.
func servePipe(t *testing.T, name string) <-chan int {
	t.Helper()
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateNamedPipe(name16, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 512, 512, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan int, 8)
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		windows.CancelIoEx(h, nil)
		windows.CloseHandle(h)
	})
	go func() {
		for {
			err := windows.ConnectNamedPipe(h, nil)
			select {
			case <-done:
				return
			default:
			}
			if err != nil && err != windows.ERROR_PIPE_CONNECTED && err != windows.ERROR_NO_DATA {
				return
			}
			buf := make([]byte, 512)
			var n uint32
			windows.ReadFile(h, buf, &n, nil)
			got <- int(n)
			windows.DisconnectNamedPipe(h)
		}
	}()
	return got
}

// The agent learns which account serves the pipe before it writes to it.
// A server it accepts gets the request; a server it refuses gets nothing.
func TestDialDoorChecksTheServer(t *testing.T) {
	name := fmt.Sprintf(`\\.\pipe\wea-test-door-%d`, os.Getpid())
	got := servePipe(t, name)
	own := ownSID(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var seen string
	conn, err := dialDoor(ctx, name, func(sid string) error { seen = sid; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if seen != own {
		t.Fatalf("the server of the pipe was read as %q, the test runs as %q", seen, own)
	}
	if _, err := conn.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if n := <-got; n != 6 {
		t.Fatalf("the accepted server read %d bytes", n)
	}

	refused := errors.New("not the front door")
	if _, err := dialDoor(ctx, name, func(string) error { return refused }); !errors.Is(err, refused) {
		t.Fatalf("a refused server: %v", err)
	}
	if n := <-got; n != 0 {
		t.Fatalf("a refused server was sent %d bytes", n)
	}

	// The pipe of a site's front door, held by this test and not by the
	// service of that port: the dial fails unless the test is LocalSystem.
	dial := func(ctx context.Context) error {
		conn, err := dialDoor(ctx, name, func(sid string) error { return doorServer(sid, 443) })
		if err == nil {
			conn.Close()
		}
		<-got
		return err
	}
	if err := dial(ctx); own != sidLocalSystem && !errors.Is(err, errDoorServer) {
		t.Fatalf("a pipe held by %s was taken for the front door of port 443: %v", own, err)
	} else if own == sidLocalSystem && err != nil {
		t.Fatalf("a pipe held by LocalSystem was refused: %v", err)
	}
}

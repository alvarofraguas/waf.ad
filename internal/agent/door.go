package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
)

// doorTime bounds one request to a front door's operator entry.
const doorTime = 5 * time.Second

// sidLocalSystem is the SID of LocalSystem.
const sidLocalSystem = "S-1-5-18"

// errDoorServer means the operator entry of a front door is served by a
// process that is not that front door. Nothing is asked of it.
var errDoorServer = errors.New("the operator entry is not served by the front door")

// doorService is the Windows service of the front door of a port.
func doorService(port uint16) string { return "wea-frontdoor-" + strconv.Itoa(int(port)) }

// doorServer decides whether the account that serves the operator pipe of
// a port's front door is that front door. On Windows the name of the pipe
// can be taken by any local account while the front door is not running,
// so the agent asks who serves it before it sends a request: the front
// door's own service account, or LocalSystem. Any other account is refused
// and the request is not sent.
func doorServer(serverSID string, port uint16) error {
	want, err := ServiceSID(doorService(port))
	if err != nil {
		return err
	}
	if serverSID != "" && (strings.EqualFold(serverSID, want) || strings.EqualFold(serverSID, sidLocalSystem)) {
		return nil
	}
	if serverSID == "" {
		serverSID = "an account that could not be read"
	}
	return fmt.Errorf("%w: its pipe is held by %s, and the service %s runs as %s", errDoorServer, serverSID, doorService(port), want)
}

// doorAnswered looks at the result of a request to a front door. When the
// entry is served by another program the site has one needs_help case, of
// the rule of the agent's own state (the front door is part of it): the
// requests of the agent do not reach the front door until that program is
// gone and the front door has its entry back.
func (a *Agent) doorAnswered(site Site, err error) error {
	if errors.Is(err, errDoorServer) {
		a.logf("site %s: %v", site.Name, err)
		a.needsHelp("door-entry:"+site.Name, RuleIntegrity, "",
			"Another program answers on the name of this site's front door operator entry, so blocks, unblocks and edge fixes do not reach the front door. The agent sent it nothing. Find the process that holds the pipe, end it, and restart the front door service.", a.env.Now())
	}
	return err
}

// unblockThrough is Env.Unblock on a real host. The front door of a site
// keeps its operator entry in its state directory, which is where the
// site's hit queue is. The request is one typed request of package
// operator; the source is the address the case already names.
func unblockThrough(dial func(ctx context.Context, stateDir string) (io.ReadWriteCloser, error)) func(context.Context, Site, string) error {
	return func(ctx context.Context, site Site, source string) error {
		return askDoor(ctx, dial, operator.Unblock, site, source)
	}
}

// refuseThrough is Env.Refuse on a real host: the front door's part of a
// block_ip, started (on) or ended through the same entry.
func refuseThrough(dial func(ctx context.Context, stateDir string) (io.ReadWriteCloser, error)) func(context.Context, Site, string, bool) error {
	return func(ctx context.Context, site Site, source string, on bool) error {
		verb := operator.Admit
		if on {
			verb = operator.Refuse
		}
		return askDoor(ctx, dial, verb, site, source)
	}
}

func askDoor(ctx context.Context, dial func(ctx context.Context, stateDir string) (io.ReadWriteCloser, error), verb operator.Verb, site Site, source string) error {
	src, err := netip.ParseAddr(source)
	if err != nil {
		return errors.New("the case's source is not an address")
	}
	ctx, cancel := context.WithTimeout(ctx, doorTime)
	defer cancel()
	conn, err := dial(ctx, filepath.Dir(site.HitQueue))
	if err != nil {
		return fmt.Errorf("site %s: the front door's operator entry: %w", site.Name, err)
	}
	done := make(chan error, 1)
	go func() { done <- operator.AskFor(conn, verb, src) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	conn.Close()
	if err != nil {
		return fmt.Errorf("site %s: the front door's operator entry: %w", site.Name, err)
	}
	return nil
}

// missPathThrough is Env.MissPath on a real host: one miss-path request of
// package operator to the front door of the site.
func missPathThrough(dial func(ctx context.Context, stateDir string) (io.ReadWriteCloser, error)) func(context.Context, Site, string, string) error {
	return func(ctx context.Context, site Site, family, template string) error {
		ctx, cancel := context.WithTimeout(ctx, doorTime)
		defer cancel()
		conn, err := dial(ctx, filepath.Dir(site.HitQueue))
		if err != nil {
			return fmt.Errorf("site %s: the front door's operator entry: %w", site.Name, err)
		}
		done := make(chan error, 1)
		go func() { done <- operator.AskMissPath(conn, family, template) }()
		select {
		case err = <-done:
		case <-ctx.Done():
			err = ctx.Err()
		}
		conn.Close()
		if err != nil {
			return fmt.Errorf("site %s: the front door's operator entry: %w", site.Name, err)
		}
		return nil
	}
}

// fixThrough is Env.EdgeFix on a real host: one edge-fix request of package
// operator to the front door of the site, through the same root-only entry.
func fixThrough(dial func(ctx context.Context, stateDir string) (io.ReadWriteCloser, error)) func(context.Context, Site, operator.Verb, string, string, string) error {
	return func(ctx context.Context, site Site, verb operator.Verb, kind, arg, value string) error {
		ctx, cancel := context.WithTimeout(ctx, doorTime)
		defer cancel()
		conn, err := dial(ctx, filepath.Dir(site.HitQueue))
		if err != nil {
			return fmt.Errorf("site %s: the front door's operator entry: %w", site.Name, err)
		}
		done := make(chan error, 1)
		go func() { done <- operator.AskFix(conn, verb, kind, arg, value) }()
		select {
		case err = <-done:
		case <-ctx.Done():
			err = ctx.Err()
		}
		conn.Close()
		if err != nil {
			return fmt.Errorf("site %s: the front door's operator entry: %w", site.Name, err)
		}
		return nil
	}
}

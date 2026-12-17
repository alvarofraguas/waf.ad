package main

import (
	"fmt"
	"io"
	"net/netip"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
	"web-edge-agent/internal/frontdoor"
)

// operatorListener is the operator entry: a unix socket on Linux, a named
// pipe on Windows.
type operatorListener interface {
	Accept() (io.ReadWriteCloser, error)
	Close() error
	// Authorized reports whether the peer of an accepted connection is
	// root. Where the platform enforces that when the connection is
	// opened, it is always true.
	Authorized(io.ReadWriteCloser) bool
}

// operatorTime bounds one connection of the entry, so a peer that sends
// nothing cannot hold it.
const operatorTime = 2 * time.Second

type deadliner interface{ SetDeadline(time.Time) error }

// operatorRetry is how long the front door waits before it tries again to
// open an operator entry it could not open.
const operatorRetry = 5 * time.Second

// keepOperatorEntry opens the operator entry and serves it until stop is
// closed. A front door that cannot open its entry still serves the site,
// but it does not settle for that: it says why, once for each different
// reason, and tries again every retry until the entry is its own. On
// Windows the reason can be another process that took the pipe's name
// while the front door was not running; the agent refuses to talk to that
// process, and the front door takes the name back as soon as it is free.
// tried is closed after the first attempt, so the caller opens the site's
// port only once the entry is there or is known to be missing.
func keepOperatorEntry(listen func() (operatorListener, error), serve func(operatorListener), retry time.Duration, stop <-chan struct{}, tried chan<- struct{}, stderr io.Writer) {
	said := ""
	for {
		l, err := listen()
		if tried != nil {
			close(tried)
			tried = nil
		}
		if err != nil {
			if text := err.Error(); text != said {
				said = text
				fmt.Fprintf(stderr, "frontdoor: operator entry NOT open, blocks, unblocks and edge fixes of the agent do not reach this front door; trying again every %s: %v\n", retry, err)
			}
		} else {
			if said != "" {
				said = ""
				fmt.Fprintln(stderr, "frontdoor: operator entry open")
			}
			served := make(chan struct{})
			go func() {
				select {
				case <-stop:
					l.Close()
				case <-served:
				}
			}()
			serve(l)
			close(served)
			l.Close()
		}
		select {
		case <-stop:
			return
		case <-time.After(retry):
		}
	}
}

// serveOperator serves the entry with the one request "unblock <source
// address>"; it calls unblock, which is Server.Auth().Unblock.
func serveOperator(l operatorListener, unblock func(netip.Addr), stderr io.Writer) {
	serveOperatorRequests(l, func(v operator.Verb, src netip.Addr) bool {
		if v != operator.Unblock {
			return false
		}
		unblock(src)
		return true
	}, stderr)
}

// serveOperatorRequests serves the address requests only (unblock, refuse,
// admit); every other request is dropped.
func serveOperatorRequests(l operatorListener, apply func(operator.Verb, netip.Addr) bool, stderr io.Writer) {
	serveOperatorEntry(l, func(r *operator.Request) ([]frontdoor.EdgeFix, bool) {
		switch r.Verb {
		case operator.Unblock, operator.Refuse, operator.Admit:
			return nil, apply(r.Verb, r.Source)
		}
		return nil, false
	}, stderr)
}

// serveOperatorEntry takes one request per connection, one connection at a
// time. The requests are the closed list of package operator; apply carries
// one out. Everything else is dropped without an answer. The entry changes
// nothing else about the front door and the front door never waits for it.
func serveOperatorEntry(l operatorListener, apply func(*operator.Request) ([]frontdoor.EdgeFix, bool), stderr io.Writer) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		if d, ok := c.(deadliner); ok {
			d.SetDeadline(time.Now().Add(operatorTime))
		}
		if !l.Authorized(c) {
			fmt.Fprintln(stderr, "frontdoor: operator entry: a peer that is not root was refused")
		} else if r, ok := operator.ServeAny(c, apply); ok {
			switch r.Verb {
			case operator.Refuse:
				fmt.Fprintln(stderr, "frontdoor: operator entry: block_ip, new connections refused from", r.Source)
			case operator.Admit:
				fmt.Fprintln(stderr, "frontdoor: operator entry: block_ip removed for", r.Source)
			case operator.Unblock:
				fmt.Fprintln(stderr, "frontdoor: operator entry: reject_auth removed for", r.Source)
			case operator.List:
				fmt.Fprintln(stderr, "frontdoor: operator entry: edge fixes listed")
			case operator.Stats:
				fmt.Fprintln(stderr, "frontdoor: operator entry: stats returned")
			case operator.MissPath:
				// The path is not printed: the records hold none.
				fmt.Fprintln(stderr, "frontdoor: operator entry: shapes of what passed to a path recorded")
			default:
				// The fix passed the closed list, so it is safe to print.
				fmt.Fprintln(stderr, "frontdoor: operator entry: edge fix", r.Verb, r.Fix.Arg, r.Fix.Value)
			}
		} else {
			fmt.Fprintln(stderr, "frontdoor: operator entry: a request was dropped")
		}
		c.Close()
	}
}

// applyEdgeFix carries out an edge-fix request or list on the front door.
func applyEdgeFix(srv *frontdoor.Server, r operator.Request) ([]frontdoor.EdgeFix, bool) {
	switch {
	case r.Verb == operator.List:
		return srv.EdgeFixes(), true
	case r.Fix.Kind == "":
		return nil, false
	case r.Verb.Removes():
		return nil, srv.RemoveEdgeFix(r.Fix) == nil
	}
	return nil, srv.AddEdgeFix(r.Fix) == nil
}

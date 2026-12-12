package main

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	// refuseFor is the length of a block_ip (SPEC.md section 7): one hour.
	refuseFor = time.Hour
	// maxRefused bounds the list, so a flood cannot grow it.
	maxRefused = 4096
)

// refusals is the front door's part of block_ip: the sources whose new
// connections are closed before a byte is read. The agent adds a source
// through the operator entry; an entry ends on its own clock or when the
// agent asks. The list is in memory only: the firewall rule the agent keeps
// is the lasting half.
type refusals struct {
	mu    sync.Mutex
	until map[netip.Addr]time.Time
	now   func() time.Time
	// trusted reports a source on a trusted hop or network of the pack in
	// force. Such a source is never refused.
	trusted func(netip.Addr) bool
}

func newRefusals(trusted func(netip.Addr) bool) *refusals {
	return &refusals{until: map[netip.Addr]time.Time{}, now: time.Now, trusted: trusted}
}

// Refuse adds src for refuseFor. It reports false, and adds nothing, for a
// trusted or loopback source and when the list is full.
func (r *refusals) Refuse(src netip.Addr) bool {
	src = src.Unmap()
	if !src.IsValid() || src.IsLoopback() || src.IsUnspecified() || r.trusted != nil && r.trusted(src) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if _, ok := r.until[src]; !ok && len(r.until) >= maxRefused {
		for a, t := range r.until {
			if !now.Before(t) {
				delete(r.until, a)
			}
		}
		if len(r.until) >= maxRefused {
			return false
		}
	}
	r.until[src] = now.Add(refuseFor)
	return true
}

// Admit ends the refusal of src.
func (r *refusals) Admit(src netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.until, src.Unmap())
}

// Refused reports whether src is refused now.
func (r *refusals) Refused(src netip.Addr) bool {
	src = src.Unmap()
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.until[src]
	if ok && !r.now().Before(t) {
		delete(r.until, src)
		ok = false
	}
	return ok && !(r.trusted != nil && r.trusted(src))
}

// refusingListener closes a connection from a refused source as it is
// accepted. Every other connection is passed on unchanged.
type refusingListener struct {
	net.Listener
	list *refusals
}

func (l refusingListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if tcp, ok := c.RemoteAddr().(*net.TCPAddr); ok && l.list.Refused(tcp.AddrPort().Addr()) {
			c.Close()
			continue
		}
		return c, nil
	}
}

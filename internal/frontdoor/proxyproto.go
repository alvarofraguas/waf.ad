package frontdoor

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A load balancer that passes TCP through, and does not keep the client's
// address as the source of the connection, says who the client is in a
// PROXY protocol header: one line of text (version 1) or a short binary
// block (version 2) before the first byte of the client. ProxyListener
// reads it and gives the connection the client's address.
//
// The header is a claim about the source, so it is believed from a trusted
// hop only (section 6.3). With the listener in place every connection must
// come from a trusted hop and start with a header: one that does not is
// closed before anything else is read. A listener that took a header from
// any peer would let any client choose the address it is counted under.

// proxySig is the first twelve bytes of a version 2 header.
var proxySig = []byte("\r\n\r\n\x00\r\nQUIT\n")

const (
	// proxyV1Max is the longest version 1 line, with its CRLF.
	proxyV1Max = 107
	// proxyV2Max bounds the address block and the extensions of a version 2
	// header. The extensions are skipped.
	proxyV2Max = 4096
)

var (
	errProxyPeer    = errors.New("frontdoor: PROXY header from a peer that is not a trusted hop")
	errProxyHeader  = errors.New("frontdoor: no PROXY header, or one that cannot be read")
	errProxyRefused = errors.New("frontdoor: refused source")
)

// ProxyListener gives each accepted connection the source its PROXY header
// names.
type ProxyListener struct {
	net.Listener
	// Hops returns the trusted hops in force.
	Hops func() []netip.Prefix
	// Timeout bounds the wait for the header.
	Timeout time.Duration
	// Refused, when set, reports a source the front door refuses. A
	// connection whose header names one is closed.
	Refused func(netip.Addr) bool
	// Dropped, when set, is told of each connection that was closed, with
	// the peer and the reason.
	Dropped func(peer netip.Addr, err error)
}

// Accept returns the next connection. The header is read on the
// connection's first use, not here, so a slow peer holds up no other.
func (l *ProxyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &proxyConn{Conn: c, l: l}, nil
}

type proxyConn struct {
	net.Conn
	l    *ProxyListener
	once sync.Once
	br   *bufio.Reader
	src  net.Addr
	err  error
}

func (c *proxyConn) header() {
	c.once.Do(func() {
		peer := peerOf(c.Conn)
		c.src = c.Conn.RemoteAddr()
		if !inPrefixes(c.l.Hops(), peer.Addr()) {
			c.fail(peer.Addr(), errProxyPeer)
			return
		}
		timeout := c.l.Timeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		c.Conn.SetReadDeadline(time.Now().Add(timeout))
		c.br = bufio.NewReaderSize(c.Conn, readBufferSize)
		src, named, err := readProxyHeader(c.br)
		c.Conn.SetReadDeadline(time.Time{})
		switch {
		case err != nil:
			c.fail(peer.Addr(), errProxyHeader)
		case !named:
			// The balancer's own connection, such as a health check.
		case c.l.Refused != nil && c.l.Refused(src.Addr()):
			c.fail(peer.Addr(), errProxyRefused)
		default:
			c.src = net.TCPAddrFromAddrPort(src)
		}
	})
}

func (c *proxyConn) fail(peer netip.Addr, err error) {
	c.err = err
	c.Conn.Close()
	if c.l.Dropped != nil {
		c.l.Dropped(peer, err)
	}
}

func (c *proxyConn) Read(p []byte) (int, error) {
	c.header()
	if c.err != nil {
		return 0, c.err
	}
	return c.br.Read(p)
}

func (c *proxyConn) Write(p []byte) (int, error) {
	c.header()
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Write(p)
}

// RemoteAddr is the source the header named, or the peer when it named
// none.
func (c *proxyConn) RemoteAddr() net.Addr {
	c.header()
	return c.src
}

func (c *proxyConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// readProxyHeader reads one header of either version. named is false for a
// header that names no client: "UNKNOWN" in version 1, the LOCAL command in
// version 2.
func readProxyHeader(br *bufio.Reader) (src netip.AddrPort, named bool, err error) {
	head, err := br.Peek(len(proxySig))
	if err != nil {
		return src, false, err
	}
	if bytes.Equal(head, proxySig) {
		return readProxyV2(br)
	}
	if !bytes.HasPrefix(head, []byte("PROXY ")) {
		return src, false, errProxyHeader
	}
	var line []byte
	for len(line) < proxyV1Max {
		b, err := br.ReadByte()
		if err != nil {
			return src, false, err
		}
		line = append(line, b)
		if b == '\n' {
			break
		}
	}
	if !bytes.HasSuffix(line, []byte("\r\n")) {
		return src, false, errProxyHeader
	}
	f := strings.Split(string(line[:len(line)-2]), " ")
	if len(f) >= 2 && f[1] == "UNKNOWN" {
		return src, false, nil
	}
	if len(f) != 6 || f[1] != "TCP4" && f[1] != "TCP6" {
		return src, false, errProxyHeader
	}
	addr, err := netip.ParseAddr(f[2])
	port, perr := strconv.ParseUint(f[4], 10, 16)
	if err != nil || perr != nil || addr.Zone() != "" || addr.Is4() != (f[1] == "TCP4") {
		return src, false, errProxyHeader
	}
	if _, err := netip.ParseAddr(f[3]); err != nil {
		return src, false, errProxyHeader
	}
	if _, err := strconv.ParseUint(f[5], 10, 16); err != nil {
		return src, false, errProxyHeader
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), true, nil
}

func readProxyV2(br *bufio.Reader) (src netip.AddrPort, named bool, err error) {
	var head [16]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return src, false, err
	}
	version, command := head[12]>>4, head[12]&0x0f
	n := int(binary.BigEndian.Uint16(head[14:]))
	if version != 2 || command > 1 || n > proxyV2Max {
		return src, false, errProxyHeader
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return src, false, err
	}
	if command == 0 {
		return src, false, nil
	}
	switch head[13] {
	case 0x11: // TCP over IPv4
		if n < 12 {
			return src, false, errProxyHeader
		}
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(body[0:4])), binary.BigEndian.Uint16(body[8:])), true, nil
	case 0x21: // TCP over IPv6
		if n < 36 {
			return src, false, errProxyHeader
		}
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(body[0:16])).Unmap(), binary.BigEndian.Uint16(body[32:])), true, nil
	case 0x00: // unspecified: no client is named
		return src, false, nil
	}
	return src, false, errProxyHeader
}
